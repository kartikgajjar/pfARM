//! The Trends page. Last 24 hours: 144 buckets of 10 minutes from the in-memory rings. Last 30
//! days: one bar per UTC day from the daily totals of the history files (`daily.rs`, read at
//! most once an hour by `Traffic`). Both are drawn as inline SVG by the Askama template.
//! Geometry (numbers in a fixed viewBox) is computed here; every text is written by the
//! template, so Askama's escaping covers device names. Nothing here reads or writes files.

use std::collections::HashMap;
use std::net::IpAddr;

use askama::Template;

use crate::daily::{self, Daily};
use crate::history::{self, Ring, Stats, DAY};
use crate::traffic::bytes;

/// Seconds in one bucket.
pub const BUCKET: u64 = 600;
/// Buckets in 24 hours.
pub const BUCKETS: usize = (DAY / BUCKET) as usize;
/// Devices with their own chart.
const TOP_DEVICES: usize = 5;
/// Fixed viewBox of every chart.
const WIDTH: f64 = 720.0;
const HEIGHT: f64 = 120.0;

/// One chart and the numbers beside it.
pub struct Chart {
    pub heading: String,
    /// Link to the one-device view (empty for the WAN chart and in the one-device view).
    pub link: String,
    pub title: String,
    pub class_name: &'static str,
    /// Two or more buckets hold data: the chart is drawn.
    pub drawn: bool,
    /// Buckets that hold data.
    pub filled: usize,
    /// The device has no ring of its own: it is counted under "other" (one-device view).
    pub folded: bool,
    pub down: String,
    pub up: String,
    pub scale: String,
    pub summary: String,
}

/// One day's two bars (download left, upload right), as numbers in the viewBox.
pub struct DayBar {
    pub class_down: &'static str,
    pub class_up: &'static str,
    pub x_down: String,
    pub x_up: String,
    pub y_down: String,
    pub h_down: String,
    pub y_up: String,
    pub h_up: String,
}

/// One 30-day bar chart and the numbers beside it.
pub struct DayChart {
    pub heading: String,
    pub link: String,
    pub title: String,
    pub class_name: &'static str,
    /// Some day holds data: the chart is drawn.
    pub drawn: bool,
    /// Days with data only.
    pub bars: Vec<DayBar>,
    pub scale: String,
    pub summary: String,
}

/// The "Last 30 days" section.
pub struct Month {
    pub intro: String,
    /// Skipped files and lines, a refused directory.
    pub notes: Vec<String>,
    /// No history file could be read: the section says so instead of drawing.
    pub no_files: bool,
    pub wan: Option<DayChart>,
    pub devices: Vec<DayChart>,
}

impl Default for Month {
    fn default() -> Self {
        Month {
            intro: String::new(),
            notes: Vec::new(),
            no_files: true,
            wan: None,
            devices: Vec::new(),
        }
    }
}

#[derive(Template)]
#[template(path = "trends.html")]
pub struct TrendsPage {
    pub notes: Vec<String>,
    /// The one-device view (`?device=`).
    pub one_device: bool,
    pub wan: Option<Chart>,
    pub devices: Vec<Chart>,
    /// Set by `month` (the page alone has an empty one).
    pub month: Month,
    /// Set by `web.rs` when the page is rendered for a session.
    pub csrf: crate::web::Csrf,
}

/// Start of the window: the 24 hours ending with the current minute, as the Traffic page sums.
fn window_start(now: u64) -> u64 {
    let end = (now / history::MINUTE + 1) * history::MINUTE;
    end - DAY
}

fn points(values: &[u64], max: u64) -> String {
    let step = WIDTH / (BUCKETS - 1) as f64;
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let y = HEIGHT - (*v as f64 / max.max(1) as f64) * HEIGHT;
            format!("{:.1},{:.1}", i as f64 * step, y)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn chart(
    heading: String,
    link: String,
    ring: Option<&Ring>,
    start: u64,
    class_name: &'static str,
) -> Chart {
    let sums: Vec<[u64; 2]> = (0..BUCKETS as u64)
        .map(|i| {
            ring.map_or([0, 0], |r| {
                r.sum_range(start + i * BUCKET, start + (i + 1) * BUCKET)
            })
        })
        .collect();
    let down: Vec<u64> = sums.iter().map(|s| s[0]).collect();
    let up: Vec<u64> = sums.iter().map(|s| s[1]).collect();
    let filled = sums.iter().filter(|s| history::total(**s) > 0).count();
    let max = sums.iter().flatten().copied().max().unwrap_or(0);
    let total = sums.iter().fold([0u64, 0], |a, s| {
        [a[0].saturating_add(s[0]), a[1].saturating_add(s[1])]
    });
    let mut peak: Option<(usize, [u64; 2])> = None;
    for (i, s) in sums.iter().enumerate() {
        if history::total(*s) > 0
            && peak.is_none_or(|(_, p)| history::total(*s) > history::total(p))
        {
            peak = Some((i, *s));
        }
    }
    let at = |i: usize| crate::devices::format_utc(start + i as u64 * BUCKET);
    let mut summary = format!(
        "24-hour total: {} down, {} up.",
        bytes(total[0]),
        bytes(total[1])
    );
    if let Some((i, p)) = peak {
        summary.push_str(&format!(
            " Peak 10-minute bucket: {} down, {} up, starting {}.",
            bytes(p[0]),
            bytes(p[1]),
            at(i)
        ));
    }
    Chart {
        title: format!("{heading}: download and upload per 10 minutes, last 24 hours"),
        heading,
        link,
        class_name,
        drawn: filled >= 2,
        filled,
        folded: false,
        down: points(&down, max),
        up: points(&up, max),
        scale: format!(
            "Scale: the top of the chart is {} per 10 minutes (the largest bucket). First bucket {}, last bucket {}.",
            bytes(max),
            at(0),
            at(BUCKETS - 1)
        ),
        summary,
    }
}

/// The page for `now`: the WAN chart and the top devices, or one device.
pub fn page(stats: &Stats, now: u64, wan_configured: bool, device: Option<IpAddr>) -> TrendsPage {
    let start = window_start(now);
    let name = |ip: &IpAddr| format!("{} ({ip})", stats.name_of(ip).unwrap_or("-"));
    let link = |ip: &IpAddr| format!("/trends?device={ip}");
    let mut notes = Vec::new();
    if let Some(ip) = device {
        let ring = stats.devices.ring(&ip);
        let mut one = chart(name(&ip), String::new(), ring, start, "chart");
        one.folded = ring.is_none() && stats.devices.has_other();
        return TrendsPage {
            notes,
            one_device: true,
            wan: None,
            devices: vec![one],
            month: Month::default(),
            csrf: crate::web::Csrf::default(),
        };
    }
    let wan = if wan_configured {
        Some(chart(
            "WAN".to_string(),
            String::new(),
            Some(&stats.wan),
            start,
            "chart",
        ))
    } else {
        notes.push("The WAN interface is not set in the config, so there is no WAN chart.".into());
        None
    };
    let devices = stats
        .devices
        .totals(now, DAY)
        .into_iter()
        .filter_map(|(k, _)| k)
        .take(TOP_DEVICES)
        .map(|ip| {
            chart(
                name(ip),
                link(ip),
                stats.devices.ring(ip),
                start,
                "chart small",
            )
        })
        .collect();
    TrendsPage {
        notes,
        one_device: false,
        wan,
        devices,
        month: Month::default(),
        csrf: crate::web::Csrf::default(),
    }
}

/// Width of one day's slot in a 30-day chart, and of each of its two bars.
const DAY_SLOT: f64 = WIDTH / daily::DAYS as f64;
const BAR_WIDTH: f64 = 9.0;

/// `YYYY-MM-DD` of a day number (empty before the epoch).
fn day_date(day: i64) -> String {
    u64::try_from(day).map_or_else(|_| String::new(), |d| history::date_of(d * DAY))
}

/// Bar height for `v` with `max` at the top; a non-zero day is at least 1 unit high.
fn bar_height(v: u64, max: u64) -> f64 {
    if v == 0 {
        0.0
    } else {
        (v as f64 / max.max(1) as f64 * HEIGHT).max(1.0)
    }
}

/// A 30-day chart of `values` (one per day from `first`; the last one is today, partial).
fn day_chart(
    heading: String,
    link: String,
    values: &[[u64; 2]],
    first: i64,
    class_name: &'static str,
) -> DayChart {
    let max = values.iter().flatten().copied().max().unwrap_or(0);
    let last = values.len().saturating_sub(1);
    let bars = values
        .iter()
        .enumerate()
        .filter(|(_, v)| history::total(**v) > 0)
        .map(|(i, v)| {
            let partial = i == last;
            let x = i as f64 * DAY_SLOT + 2.0;
            let (hd, hu) = (bar_height(v[0], max), bar_height(v[1], max));
            DayBar {
                class_down: if partial { "down partial" } else { "down" },
                class_up: if partial { "up partial" } else { "up" },
                x_down: format!("{x:.1}"),
                x_up: format!("{:.1}", x + BAR_WIDTH + 1.0),
                y_down: format!("{:.1}", HEIGHT - hd),
                h_down: format!("{hd:.1}"),
                y_up: format!("{:.1}", HEIGHT - hu),
                h_up: format!("{hu:.1}"),
            }
        })
        .collect::<Vec<_>>();
    let total = values.iter().fold([0u64, 0], |a, v| daily::add(a, *v));
    let mut busiest: Option<(usize, [u64; 2])> = None;
    for (i, v) in values.iter().enumerate() {
        if history::total(*v) > 0
            && busiest.is_none_or(|(_, b)| history::total(*v) > history::total(b))
        {
            busiest = Some((i, *v));
        }
    }
    let date = |i: usize| day_date(first + i as i64);
    let mut summary = format!(
        "30-day total: {} down, {} up.",
        bytes(total[0]),
        bytes(total[1])
    );
    if let Some((i, b)) = busiest {
        summary.push_str(&format!(
            " Busiest day: {}, {} down, {} up.",
            date(i),
            bytes(b[0]),
            bytes(b[1])
        ));
    }
    DayChart {
        title: format!("{heading}: download and upload per day, last 30 days"),
        heading,
        link,
        class_name,
        drawn: !bars.is_empty(),
        bars,
        scale: format!(
            "Scale: the top of the chart is {} per day (the largest day). First day {}, last day {} (today, partial).",
            bytes(max),
            date(0),
            date(last)
        ),
        summary,
    }
}

/// The "Last 30 days" section from the daily totals: the WAN chart and the five devices with
/// the most traffic in those days, or one device.
pub fn month(d: &Daily, stats: &Stats, wan_configured: bool, device: Option<IpAddr>) -> Month {
    let n = daily::DAYS as usize;
    let first = d.today - daily::DAYS + 1;
    let index = |day: i64| usize::try_from(day - first).ok().filter(|i| *i < n);
    let mut notes = Vec::new();
    if d.dir_refused {
        notes.push(
            "The history directory is not a plain directory (it may be a symbolic link), so it \
             was not read."
                .to_string(),
        );
    }
    if d.skipped_files > 0 || d.skipped_lines > 0 {
        notes.push(format!(
            "Skipped while reading the history files: {} file{} (not a regular file, or larger \
             than {} MiB) and {} line{} (not valid JSON, fields missing or of the wrong type, or \
             more than {} lines in a file).",
            d.skipped_files,
            if d.skipped_files == 1 { "" } else { "s" },
            daily::MAX_FILE_BYTES / (1024 * 1024),
            d.skipped_lines,
            if d.skipped_lines == 1 { "" } else { "s" },
            daily::MAX_LINES,
        ));
    }
    let intro = format!(
        "One bar per UTC day, read from the hourly history files at most once an hour (last \
         read {}). The bar for today, {}, is partial and drawn lighter: it holds only the hours \
         written to the history file before that read, not the hour in progress.",
        crate::devices::format_utc(d.read_at),
        day_date(d.today)
    );
    if d.files == 0 {
        return Month {
            intro,
            notes,
            ..Month::default()
        };
    }
    let mut wan = vec![[0u64; 2]; n];
    let mut totals: HashMap<IpAddr, [u64; 2]> = HashMap::new();
    for day in &d.days {
        let Some(i) = index(day.day) else { continue };
        wan[i] = daily::add(wan[i], day.wan);
        for (ip, v) in &day.devices {
            let t = totals.entry(*ip).or_default();
            *t = daily::add(*t, v.t);
        }
    }
    // One device's values and the latest name the files gave it.
    let series = |ip: &IpAddr| {
        let mut values = vec![[0u64; 2]; n];
        let mut name = None;
        for day in &d.days {
            let (Some(i), Some(v)) = (index(day.day), day.devices.get(ip)) else {
                continue;
            };
            values[i] = daily::add(values[i], v.t);
            name = v.name.as_deref().or(name);
        }
        (values, name)
    };
    let heading = |ip: &IpAddr, file_name: Option<&str>| {
        format!("{} ({ip})", stats.name_of(ip).or(file_name).unwrap_or("-"))
    };
    if let Some(ip) = device {
        let (values, name) = series(&ip);
        return Month {
            intro,
            notes,
            no_files: false,
            wan: None,
            devices: vec![day_chart(
                heading(&ip, name),
                String::new(),
                &values,
                first,
                "chart",
            )],
        };
    }
    let mut top: Vec<(IpAddr, [u64; 2])> = totals
        .into_iter()
        .filter(|(_, t)| history::total(*t) > 0)
        .collect();
    top.sort_by(|a, b| {
        history::total(b.1)
            .cmp(&history::total(a.1))
            .then(a.0.cmp(&b.0))
    });
    let devices = top
        .iter()
        .take(TOP_DEVICES)
        .map(|(ip, _)| {
            let (values, name) = series(ip);
            day_chart(
                heading(ip, name),
                format!("/trends?device={ip}"),
                &values,
                first,
                "chart small",
            )
        })
        .collect();
    Month {
        intro,
        notes,
        no_files: false,
        wan: wan_configured
            .then(|| day_chart("WAN".to_string(), String::new(), &wan, first, "chart")),
        devices,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::HOUR;
    use crate::traffic::{Traffic, TrafficConfig};
    use std::time::{Duration, Instant};

    /// 2026-12-11 10:00:00 UTC.
    const T0: u64 = 1_796_983_200;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn traffic() -> (tempfile::TempDir, Traffic) {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            wan_if: Some("eth0".into()),
            lan_if: Some("br-lan".into()),
            ..TrafficConfig::default()
        });
        (dir, t)
    }

    /// Every attribute and element the Bar forbids, checked on a rendered page.
    fn assert_plain_svg_page(html: &str) {
        let lower = html.to_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        assert!(!lower.contains("url("));
        assert!(!lower.contains("xlink"));
        assert!(!lower.contains("http://") && !lower.contains("https://"));
        assert!(!lower.contains("http-equiv"), "no refresh on this page");
        let mut rest = lower.as_str();
        while let Some(a) = rest.find("<svg") {
            let b = rest[a..].find("</svg>").expect("svg is closed") + a;
            assert!(!rest[a..b].contains("href"), "href inside an svg");
            rest = &rest[b..];
        }
    }

    #[test]
    fn two_filled_buckets_draw_both_lines_and_the_numbers() {
        let (_d, t) = traffic();
        let now = T0 + 3600;
        let page = t.with_core(|core| {
            core.stats.wan.add(now - 1200, 4_000_000, 1_000_000);
            core.stats.wan.add(now - 60, 2_000_000, 500_000);
            core.stats
                .devices
                .add(&ip("192.0.2.10"), now - 1200, 900, 100);
            core.stats.devices.add(&ip("192.0.2.10"), now - 60, 100, 50);
            core.stats.set_name(ip("192.0.2.10"), Some("host-a".into()));
            page(&core.stats, now, true, None)
        });
        let html = page.render().unwrap();
        assert_plain_svg_page(&html);
        assert!(html.contains("<h1>Trends</h1>"));
        assert_eq!(html.matches("<svg").count(), 2);
        assert_eq!(html.matches("<polyline class=\"down\"").count(), 2);
        assert_eq!(html.matches("<polyline class=\"up\"").count(), 2);
        assert!(
            html.contains("<title>WAN: download and upload per 10 minutes, last 24 hours</title>")
        );
        assert!(html.contains("24-hour total: 6.0 MB down, 1.5 MB up."));
        assert!(html.contains(
            "Peak 10-minute bucket: 4.0 MB down, 1.0 MB up, starting 2026-12-11 10:31 UTC."
        ));
        assert!(html.contains("the top of the chart is 4.0 MB per 10 minutes"));
        assert!(
            html.contains("First bucket 2026-12-10 11:01 UTC, last bucket 2026-12-11 10:51 UTC.")
        );
        assert!(html.contains("<a href=\"/trends?device=192.0.2.10\">host-a (192.0.2.10)</a>"));
        let poly = html
            .split("<polyline class=\"down\" points=\"")
            .nth(1)
            .unwrap();
        let pts = poly.split('"').next().unwrap();
        assert_eq!(pts.split(' ').count(), BUCKETS);
    }

    #[test]
    fn the_five_busiest_devices_get_a_chart() {
        let (_d, t) = traffic();
        let now = T0;
        let page = t.with_core(|core| {
            for d in 0..8u64 {
                let dev = ip(&format!("192.0.2.{}", d + 10));
                core.stats.devices.add(&dev, now - 600, 100 * (d + 1), 0);
                core.stats.devices.add(&dev, now - 60, 100 * (d + 1), 0);
            }
            page(&core.stats, now, true, None)
        });
        assert_eq!(page.devices.len(), 5);
        let heads: Vec<&str> = page.devices.iter().map(|c| c.heading.as_str()).collect();
        assert_eq!(heads[0], "- (192.0.2.17)");
        assert_eq!(heads[4], "- (192.0.2.13)");
    }

    #[test]
    fn fewer_than_two_buckets_say_still_collecting() {
        let (_d, t) = traffic();
        let now = T0;
        let html = t
            .with_core(|core| {
                core.stats.wan.add(now - 60, 10, 10);
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        assert!(!html.contains("<svg"));
        assert!(html.contains("Still collecting"));
        assert_plain_svg_page(&html);
    }

    #[test]
    fn one_device_view_and_an_empty_state() {
        let (_d, t) = traffic();
        let now = T0;
        let html = t
            .with_core(|core| {
                core.stats.devices.add(&ip("192.0.2.10"), now - 600, 5, 5);
                core.stats.devices.add(&ip("192.0.2.10"), now - 60, 5, 5);
                page(&core.stats, now, true, Some(ip("192.0.2.10")))
            })
            .render()
            .unwrap();
        assert_eq!(html.matches("<svg").count(), 1);
        assert!(html.contains("- (192.0.2.10)"));
        assert!(html.contains("All trends"));
        let none = t.trends_at(now, Some(ip("192.0.2.99"))).render().unwrap();
        assert!(!none.contains("<svg"));
        assert!(none.contains("No traffic recorded for this device"));
        assert!(none.contains("192.0.2.99"));
    }

    #[test]
    fn a_name_with_markup_is_escaped_everywhere() {
        let (_d, t) = traffic();
        let now = T0;
        let bad = "<script>\"x\"</script>";
        let render = |device: Option<IpAddr>| {
            t.with_core(|core| {
                core.stats.devices.add(&ip("192.0.2.10"), now - 600, 5, 5);
                core.stats.devices.add(&ip("192.0.2.10"), now - 60, 5, 5);
                core.stats.set_name(ip("192.0.2.10"), Some(bad.into()));
                page(&core.stats, now, true, device)
            })
            .render()
            .unwrap()
        };
        for html in [render(None), render(Some(ip("192.0.2.10")))] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("\"x\""));
            assert!(html.contains("&#60;script&#62;&#34;x&#34;&#60;/script&#62; (192.0.2.10)"));
            // Inside the svg title too.
            let svg_title = html.split("<svg").nth(1).unwrap();
            assert!(svg_title.contains("<title>&#60;script&#62;"));
            assert_plain_svg_page(&html);
        }
    }

    #[test]
    fn without_a_wan_interface_the_page_says_so() {
        let (_d, t) = traffic();
        let page = t.with_core(|core| page(&core.stats, T0, false, None));
        assert!(page.wan.is_none());
        assert!(page.render().unwrap().contains("no WAN chart"));
    }

    /// Debug builds are several times slower than release ones: 50 ms is the release bound,
    /// debug gets a generous one (as the Traffic page's many-devices test).
    #[test]
    fn page_with_64_devices_and_full_rings_renders_quickly() {
        let (_d, t) = traffic();
        let now = T0 + 120;
        t.with_core(|core| {
            for m in 0..1440u64 {
                let at = now - m * 60;
                core.stats.wan.add(at, 1000 + m, 100);
                for d in 0..64u32 {
                    let dev = ip(&format!("192.0.2.{}", d + 10));
                    core.stats.devices.add(&dev, at, 10 + u64::from(d) + m, 5);
                }
            }
            for d in 0..64u32 {
                let dev = ip(&format!("192.0.2.{}", d + 10));
                core.stats.set_name(dev, Some(format!("host-{d}")));
            }
        });
        let bound = if cfg!(debug_assertions) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(50)
        };
        let start = Instant::now();
        let html = t.trends_at(now, None).render().unwrap();
        let took = start.elapsed();
        assert!(took < bound, "took {took:?}");
        assert_eq!(html.matches("<svg").count(), 6);
        assert_plain_svg_page(&html);
    }

    /// One hourly line as `hour_record` writes it.
    fn hour_line(wan: [u64; 2], devices: &[(&str, Option<&str>, u64, u64)]) -> String {
        let devices: Vec<serde_json::Value> = devices
            .iter()
            .map(|(ip, name, down, up)| {
                serde_json::json!({"ip": ip, "name": name, "down": down, "up": up})
            })
            .collect();
        serde_json::json!({
            "hour": "2026-12-11T00:00Z",
            "wan": {"in": wan[0], "out": wan[1]},
            "lan": {"in": 0, "out": 0},
            "devices": devices,
            "apps": [],
            "categories": [],
        })
        .to_string()
    }

    /// Writes `lines` as the history file of the day `back` days before T0.
    fn write_day(dir: &tempfile::TempDir, back: u64, lines: &[String]) {
        let hist = dir.path().join("history");
        std::fs::create_dir_all(&hist).unwrap();
        let name = format!("{}.jsonl", history::date_of(T0 - back * DAY));
        let mut text = lines.join("\n");
        text.push('\n');
        std::fs::write(hist.join(name), text).unwrap();
    }

    /// The part of the page after the "Last 30 days" heading.
    fn month_part(html: &str) -> &str {
        html.split("<h2>Last 30 days</h2>").nth(1).unwrap()
    }

    #[test]
    fn thirty_days_draw_daily_bars_from_the_history_files() {
        let (d, t) = traffic();
        // Seven devices on 2026-11-12 (29 days back), two hours today; 192.0.2.10 is busiest.
        let devs: Vec<String> = (0..7).map(|i| format!("192.0.2.{}", 10 + i)).collect();
        let day29: Vec<(&str, Option<&str>, u64, u64)> = devs
            .iter()
            .enumerate()
            .map(|(i, a)| (a.as_str(), None, 1000 * (7 - i as u64), 10))
            .collect();
        write_day(&d, 29, &[hour_line([3_000_000, 1_000_000], &day29)]);
        let today = hour_line(
            [1_000_000, 200_000],
            &[("192.0.2.10", Some("<b>\"x\"</b>"), 500, 50)],
        );
        write_day(&d, 0, &[today.clone(), today]);
        // Older than 30 days: not shown.
        write_day(&d, 30, &[hour_line([9_000_000_000, 0], &[])]);
        let html = t.trends_at(T0, None).render().unwrap();
        assert_plain_svg_page(&html);
        let m = month_part(&html);
        // No 24-hour data: the only charts are the 30-day WAN chart and five devices.
        assert_eq!(html.matches("<svg").count(), 6);
        assert_eq!(m.matches("<svg").count(), 6);
        assert!(m.contains("<title>WAN: download and upload per day, last 30 days</title>"));
        assert!(m.contains("30-day total: 5.0 MB down, 1.4 MB up."));
        assert!(m.contains("Busiest day: 2026-11-12, 3.0 MB down, 1.0 MB up."));
        assert!(m.contains(
            "the top of the chart is 3.0 MB per day (the largest day). First day 2026-11-12, last day 2026-12-11 (today, partial)."
        ));
        assert!(m.contains("The bar for today, 2026-12-11, is partial"));
        assert!(m.contains("last read 2026-12-11 10:00 UTC"));
        // WAN: two days, two bars each; today's are the partial ones.
        let wan_svg = m
            .split("<svg")
            .nth(1)
            .unwrap()
            .split("</svg>")
            .next()
            .unwrap();
        assert_eq!(wan_svg.matches("<rect").count(), 4);
        assert_eq!(wan_svg.matches("class=\"down partial\"").count(), 1);
        assert_eq!(wan_svg.matches("class=\"up partial\"").count(), 1);
        assert!(wan_svg
            .contains("<rect class=\"down\" x=\"2.0\" y=\"0.0\" width=\"9\" height=\"120.0\"/>"));
        assert!(wan_svg.contains(
            "<rect class=\"down partial\" x=\"698.0\" y=\"40.0\" width=\"9\" height=\"80.0\"/>"
        ));
        // The five busiest devices, the name from the file escaped.
        assert!(m.contains(
            "<a href=\"/trends?device=192.0.2.10\">&#60;b&#62;&#34;x&#34;&#60;/b&#62; (192.0.2.10)</a>"
        ));
        assert!(!m.contains("<b>"));
        assert!(m.contains("(192.0.2.14)"));
        assert!(!m.contains("(192.0.2.15)"));
        let first = m.find("(192.0.2.10)").unwrap();
        assert!(first < m.find("(192.0.2.11)").unwrap());
        assert!(!m.contains("Skipped"));
        // A name the console knows now wins over the file's.
        t.with_core(|core| core.stats.set_name(ip("192.0.2.11"), Some("host-b".into())));
        let html = t.trends_at(T0, None).render().unwrap();
        assert!(month_part(&html).contains("host-b (192.0.2.11)"));
    }

    #[test]
    fn with_no_history_file_the_section_says_so() {
        let (_d, t) = traffic();
        let html = t.trends_at(T0, None).render().unwrap();
        let m = month_part(&html);
        assert!(m.contains("No history file yet"));
        assert!(!m.contains("<svg"));
        assert!(!m.contains("Skipped"));
        assert_plain_svg_page(&html);
        let one = t.trends_at(T0, Some(ip("192.0.2.10"))).render().unwrap();
        assert!(month_part(&one).contains("No history file yet"));
        // The page alone (without the files) says so too.
        let alone = t.with_core(|core| page(&core.stats, T0, true, None));
        assert!(alone.render().unwrap().contains("No history file yet"));
    }

    #[test]
    fn skipped_files_and_lines_are_counted_on_the_page() {
        let (d, t) = traffic();
        write_day(&d, 1, &[hour_line([10, 10], &[]), "{\"wan\":".to_string()]);
        std::fs::create_dir_all(
            d.path()
                .join("history")
                .join(format!("{}.jsonl", history::date_of(T0 - 2 * DAY))),
        )
        .unwrap();
        let html = t.trends_at(T0, None).render().unwrap();
        let m = month_part(&html);
        assert!(m.contains(
            "Skipped while reading the history files: 1 file (not a regular file, or larger than 2 MiB) and 1 line (not valid JSON"
        ));
        assert_eq!(m.matches("<svg").count(), 1);
        assert_plain_svg_page(&html);
    }

    #[test]
    fn the_files_are_read_once_an_hour() {
        let (d, t) = traffic();
        write_day(&d, 0, &[hour_line([1_000, 0], &[])]);
        let a = t.trends_at(T0 + 60, None).render().unwrap();
        assert_eq!(t.daily_reads(), 1);
        // Changed and then removed within the same hour: the page still shows the first read.
        write_day(&d, 0, &[hour_line([7_000, 0], &[])]);
        let b = t.trends_at(T0 + 1800, None).render().unwrap();
        std::fs::remove_dir_all(d.path().join("history")).unwrap();
        let c = t.trends_at(T0 + HOUR - 1, None).render().unwrap();
        assert_eq!(t.daily_reads(), 1);
        for html in [&a, &b, &c] {
            assert!(month_part(html).contains("30-day total: 1.0 kB down"));
        }
        // The next hour reads again.
        let next = t.trends_at(T0 + HOUR, None).render().unwrap();
        assert_eq!(t.daily_reads(), 2);
        assert!(month_part(&next).contains("No history file yet"));
    }

    #[test]
    fn one_device_view_has_its_30_day_chart_and_says_when_it_is_folded() {
        let (d, t) = traffic();
        write_day(
            &d,
            3,
            &[hour_line(
                [5, 5],
                &[("192.0.2.200", Some("host-z"), 4000, 400)],
            )],
        );
        t.with_core(|core| {
            for i in 0..history::MAX_DEVICES as u32 {
                let dev = IpAddr::V4(std::net::Ipv4Addr::from(0xC000_0200 + i));
                core.stats.devices.add(&dev, T0 - 60, 10, 10);
            }
            core.stats.devices.add(&ip("192.0.2.200"), T0 - 60, 10, 10);
            assert!(core.stats.devices.ring(&ip("192.0.2.200")).is_none());
        });
        let html = t.trends_at(T0, Some(ip("192.0.2.200"))).render().unwrap();
        assert_plain_svg_page(&html);
        assert!(html.contains(&format!(
            "no 24-hour history of its own: the console keeps one for at most {} devices",
            history::MAX_DEVICES
        )));
        assert!(!html.contains("No traffic recorded for this device in the last 24 hours"));
        let m = month_part(&html);
        assert_eq!(m.matches("<svg").count(), 1);
        assert!(m.contains("<h3>host-z (192.0.2.200)</h3>"));
        assert!(m.contains("30-day total: 4.0 kB down, 400 B up."));
        // A device absent from the files.
        let none = t.trends_at(T0, Some(ip("192.0.2.99"))).render().unwrap();
        assert!(month_part(&none).contains(
            "No traffic recorded for this device in the history files of the last 30 days."
        ));
    }

    #[test]
    fn without_a_wan_interface_there_is_no_30_day_wan_chart() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        write_day(&dir, 0, &[hour_line([5, 5], &[("192.0.2.10", None, 5, 5)])]);
        let html = t.trends_at(T0, None).render().unwrap();
        let m = month_part(&html);
        assert!(!m.contains("WAN: download and upload per day"));
        assert_eq!(m.matches("<svg").count(), 1);
    }

    #[test]
    fn style_sheet_has_the_chart_classes_and_dashed_upload() {
        let dir = std::env::var("CARGO_MANIFEST_DIR")
            .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
        let css =
            std::fs::read_to_string(std::path::Path::new(&dir).join("static/style.css")).unwrap();
        for class in [
            "svg.chart",
            "polyline.down",
            "polyline.up",
            "stroke-dasharray",
        ] {
            assert!(css.contains(class), "{class}");
        }
    }
}
