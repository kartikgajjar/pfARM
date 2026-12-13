//! The Trends page, last 24 hours: 144 buckets of 10 minutes from the in-memory rings, drawn as
//! inline SVG by the Askama template. Geometry (point numbers in a fixed viewBox) is computed
//! here; every text is written by the template, so Askama's escaping covers device names.
//! Nothing is kept between requests and nothing is read or written.

use std::net::IpAddr;

use askama::Template;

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
    pub down: String,
    pub up: String,
    pub scale: String,
    pub summary: String,
}

#[derive(Template)]
#[template(path = "trends.html")]
pub struct TrendsPage {
    pub notes: Vec<String>,
    /// The one-device view (`?device=`).
    pub one_device: bool,
    pub wan: Option<Chart>,
    pub devices: Vec<Chart>,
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
        return TrendsPage {
            notes,
            one_device: true,
            wan: None,
            devices: vec![chart(
                name(&ip),
                String::new(),
                stats.devices.ring(&ip),
                start,
                "chart",
            )],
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
