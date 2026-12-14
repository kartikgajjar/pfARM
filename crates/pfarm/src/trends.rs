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
use crate::traffic::{bytes, domain_totals};

/// Seconds in one bucket.
pub const BUCKET: u64 = 600;
/// Buckets in 24 hours.
pub const BUCKETS: usize = (DAY / BUCKET) as usize;
/// Devices with their own chart.
const TOP_DEVICES: usize = 5;
/// Entries in each top list.
const TOP_N: usize = 3;
/// The plotted area of every chart (viewBox units), inside margins for the labels: left for the
/// vertical axis, top for the caption and the legend, bottom for the times or dates.
const WIDTH: f64 = 720.0;
const HEIGHT: f64 = 120.0;
const LEFT: f64 = 112.0;
const RIGHT: f64 = 10.0;
const TOP: f64 = 72.0;
const BOTTOM: f64 = 34.0;
/// The whole viewBox.
const VIEW_W: f64 = LEFT + WIDTH + RIGHT;
const VIEW_H: f64 = TOP + HEIGHT + BOTTOM;
/// Label size on the small device charts, in viewBox units (style.css `svg.chart.small text`).
/// The small chart is at most 30rem = 480 CSS px wide (16 px per rem) for a viewBox `VIEW_W`
/// wide, so one unit is 480 / 842 = 0.570 px and 20 units render 11.4 px high (at least 11).
#[cfg(test)]
const SMALL_LABEL: f64 = 20.0;
/// Legend text, larger than the axis labels: 16 on the big charts (axis 14), 22 on the small
/// ones (axis 20; 22 units are 12.5 px at 30rem). style.css `text.key`.
#[cfg(test)]
const KEY_LABEL: f64 = 16.0;
#[cfg(test)]
const SMALL_KEY_LABEL: f64 = 22.0;
/// Length of the line or bar sample of each legend entry.
const KEY_SAMPLE: f64 = 30.0;
/// Widest a character of a label can be, as a share of the label size (generous for sans-serif).
#[cfg(test)]
const CHAR_EM: f64 = 0.6;
/// Widest CSS width of a small chart, in px (30rem).
#[cfg(test)]
const SMALL_MAX_PX: f64 = 30.0 * 16.0;

/// A text at a position of the viewBox.
pub struct Label {
    pub x: String,
    pub text: String,
    /// `xl` (centred), `xl xl-first` (starts at x) or `xl xl-last` (ends at x): the outer labels
    /// stay inside the viewBox.
    pub class: &'static str,
}

/// One horizontal grid line and its label at the left margin.
pub struct Grid {
    pub y: String,
    pub text: String,
}

/// Grid lines at 0, 1/4, 1/2, 3/4 and the full scale `max` (the unit is in the caption).
fn grid(max: u64) -> Vec<Grid> {
    (0..=4u32)
        .map(|k| Grid {
            y: format!("{:.1}", TOP + HEIGHT - HEIGHT * f64::from(k) / 4.0),
            text: if k == 0 {
                "0".to_string()
            } else {
                bytes((u128::from(max) * u128::from(k) / 4) as u64)
            },
        })
        .collect()
}

/// The class of label `k` of `n`.
fn x_class(k: usize, n: usize) -> &'static str {
    if k == 0 {
        "xl xl-first"
    } else if k + 1 == n {
        "xl xl-last"
    } else {
        "xl"
    }
}

/// The frame of a chart: the viewBox, the axis, the label and legend positions (numbers as text).
pub struct Frame {
    pub view_box: String,
    pub left: String,
    pub right: String,
    pub base: String,
    /// Right edge (text-anchor end) of the vertical labels.
    pub y_label_x: String,
    pub caption_y: String,
    pub x_label_y: String,
    /// The legend box (its own row above the caption and the plot).
    pub box_x: String,
    pub box_y: String,
    pub box_w: String,
    pub box_h: String,
    /// Middle of the legend row (samples, and the text centred on it).
    pub key_y: String,
    pub key_rect_y: String,
    /// Legend: sample of the download (a1..a2, label at at), then of the upload (b1..b2, bt).
    pub a1: String,
    pub a2: String,
    pub at: String,
    pub b1: String,
    pub b2: String,
    pub bt: String,
}

/// `bars`: the legend names the left and right bar; otherwise a solid and a dashed line.
/// The legend is a framed box in its own row at the top (y 4 to 36), above the caption row
/// (baseline 56) and the plot (from `TOP`), so it never meets data or a label.
fn frame(bars: bool) -> Frame {
    let n = |v: f64| format!("{v:.1}");
    let key = LEFT + 12.0;
    // Second entry: after the first text (at most 18 characters on bar charts, 8 on line charts).
    let second = if bars { key + 306.0 } else { key + 176.0 };
    let (a2, at, b1, b2, bt) = (
        key + KEY_SAMPLE,
        key + KEY_SAMPLE + 8.0,
        second,
        second + KEY_SAMPLE,
        second + KEY_SAMPLE + 8.0,
    );
    Frame {
        view_box: format!("0 0 {VIEW_W} {VIEW_H}"),
        left: n(LEFT),
        right: n(LEFT + WIDTH),
        base: n(TOP + HEIGHT),
        y_label_x: n(LEFT - 8.0),
        caption_y: n(56.0),
        x_label_y: n(TOP + HEIGHT + 26.0),
        box_x: n(LEFT),
        box_y: n(4.0),
        box_w: n(WIDTH),
        box_h: n(32.0),
        key_y: n(20.0),
        key_rect_y: n(13.0),
        a1: n(key),
        a2: n(a2),
        at: n(at),
        b1: n(b1),
        b2: n(b2),
        bt: n(bt),
    }
}

/// One line of a top list.
pub struct TopEntry {
    pub label: String,
    /// Link to the one-device view (empty: plain text).
    pub link: String,
    pub down: String,
    pub up: String,
}

/// The top 3 under a chart.
pub struct Top {
    pub heading: String,
    pub entries: Vec<TopEntry>,
    /// The line for devices counted together as "other" (empty: none).
    pub other: String,
    /// What to say when `entries` is empty.
    pub empty: String,
}

/// `[down, up]` as two texts.
fn amounts(t: [u64; 2]) -> (String, String) {
    (bytes(t[0]), bytes(t[1]))
}

/// A device top 3 from `all` (label, link, [down, up]) ordered by total, largest first. The
/// "other" devices never take a place; when they would have ranked within the first three (a real
/// device wins a tie), `other` says how much they moved.
fn device_top(heading: &str, all: &[(String, String, [u64; 2])], other: [u64; 2]) -> Top {
    let entries: Vec<TopEntry> = all
        .iter()
        .take(TOP_N)
        .map(|(label, link, t)| {
            let (down, up) = amounts(*t);
            TopEntry {
                label: label.clone(),
                link: link.clone(),
                down,
                up,
            }
        })
        .collect();
    let ahead = all
        .iter()
        .filter(|e| history::total(e.2) >= history::total(other))
        .count();
    let other_line = if history::total(other) > 0 && ahead < TOP_N {
        let (down, up) = amounts(other);
        format!("Other devices, counted together: {down} down, {up} up.")
    } else {
        String::new()
    };
    let empty = if other_line.is_empty() {
        "There is no traffic yet.".to_string()
    } else {
        "There is no traffic yet from a single device.".to_string()
    };
    Top {
        heading: heading.to_string(),
        entries,
        other: other_line,
        empty,
    }
}

/// A top 3 of plain entries (websites, days).
fn plain_top(heading: &str, items: Vec<(String, [u64; 2])>) -> Top {
    Top {
        heading: heading.to_string(),
        entries: items
            .into_iter()
            .take(TOP_N)
            .map(|(label, t)| {
                let (down, up) = amounts(t);
                TopEntry {
                    label,
                    link: String::new(),
                    down,
                    up,
                }
            })
            .collect(),
        other: String::new(),
        empty: "There is no traffic yet.".to_string(),
    }
}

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
    pub frame: Frame,
    /// The top of the chart with its unit, e.g. "4.0 MB per 10 minutes".
    pub caption: String,
    /// Horizontal grid lines at 0, 1/4, 1/2, 3/4 and the full scale, with their labels.
    pub grid: Vec<Grid>,
    pub x_labels: Vec<Label>,
    pub summary: String,
    pub top: Top,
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
    pub frame: Frame,
    /// The top of the chart with its unit, e.g. "3.0 MB per day".
    pub caption: String,
    pub grid: Vec<Grid>,
    pub x_labels: Vec<Label>,
    pub summary: String,
    pub top: Top,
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
            let y = TOP + HEIGHT - (*v as f64 / max.max(1) as f64) * HEIGHT;
            format!("{:.1},{:.1}", LEFT + i as f64 * step, y)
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
    top: Top,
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
    let caption = format!("{} per 10 minutes", bytes(max));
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
        frame: frame(false),
        caption,
        grid: grid(max),
        x_labels: [0, BUCKETS / 4, BUCKETS / 2, BUCKETS * 3 / 4, BUCKETS - 1]
            .into_iter()
            .enumerate()
            .map(|(k, i)| Label {
                x: format!("{:.1}", LEFT + i as f64 * WIDTH / (BUCKETS - 1) as f64),
                text: hhmm(start + i as u64 * BUCKET),
                class: x_class(k, 5),
            })
            .collect(),
        summary,
        top,
    }
}

/// `HH:MM UTC` of a time.
fn hhmm(secs: u64) -> String {
    format!("{:02}:{:02} UTC", secs % DAY / 3600, secs % 3600 / 60)
}

/// Devices with traffic in the last 24 hours, largest first (ties by address), and the total
/// of the devices counted together as "other".
fn ranked_devices(stats: &Stats, now: u64) -> (Vec<(IpAddr, [u64; 2])>, [u64; 2]) {
    let mut other = [0, 0];
    let mut all = Vec::new();
    for (k, t) in stats.devices.totals(now, DAY) {
        match k {
            Some(ip) => all.push((*ip, t)),
            None => other = t,
        }
    }
    all.sort_by(|a, b| {
        history::total(b.1)
            .cmp(&history::total(a.1))
            .then(a.0.cmp(&b.0))
    });
    (all, other)
}

/// The three websites of one device with the largest 24-hour totals.
fn website_top(stats: &Stats, now: u64, ip: &IpAddr) -> Top {
    plain_top(
        "Top 3 websites, last 24 hours",
        domain_totals(stats, now, DAY, Some(ip))
            .into_iter()
            .map(|(d, _, _, t, _)| (d.to_string(), t))
            .collect(),
    )
}

/// The page for `now`: the WAN chart and the top devices, or one device.
pub fn page(stats: &Stats, now: u64, wan_configured: bool, device: Option<IpAddr>) -> TrendsPage {
    let start = window_start(now);
    let name = |ip: &IpAddr| format!("{} ({ip})", stats.name_of(ip).unwrap_or("-"));
    let link = |ip: &IpAddr| format!("/trends?device={ip}");
    let mut notes = Vec::new();
    if let Some(ip) = device {
        let ring = stats.devices.ring(&ip);
        let mut one = chart(
            name(&ip),
            String::new(),
            ring,
            start,
            "chart",
            website_top(stats, now, &ip),
        );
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
    let (ranked, other) = ranked_devices(stats, now);
    let wan = if wan_configured {
        let all: Vec<_> = ranked
            .iter()
            .map(|(ip, t)| (name(ip), link(ip), *t))
            .collect();
        Some(chart(
            "WAN".to_string(),
            String::new(),
            Some(&stats.wan),
            start,
            "chart",
            device_top("Top 3 devices, last 24 hours", &all, other),
        ))
    } else {
        notes.push("The WAN interface is not set in the config, so there is no WAN chart.".into());
        None
    };
    let devices = ranked
        .iter()
        .take(TOP_DEVICES)
        .map(|(ip, _)| {
            chart(
                name(ip),
                link(ip),
                stats.devices.ring(ip),
                start,
                "chart small",
                website_top(stats, now, ip),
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
    top: Top,
) -> DayChart {
    let max = values.iter().flatten().copied().max().unwrap_or(0);
    let last = values.len().saturating_sub(1);
    let bars = values
        .iter()
        .enumerate()
        .filter(|(_, v)| history::total(**v) > 0)
        .map(|(i, v)| {
            let partial = i == last;
            let x = LEFT + i as f64 * DAY_SLOT + 2.0;
            let (hd, hu) = (bar_height(v[0], max), bar_height(v[1], max));
            DayBar {
                class_down: if partial { "down partial" } else { "down" },
                class_up: if partial { "up partial" } else { "up" },
                x_down: format!("{x:.1}"),
                x_up: format!("{:.1}", x + BAR_WIDTH + 1.0),
                y_down: format!("{:.1}", TOP + HEIGHT - hd),
                h_down: format!("{hd:.1}"),
                y_up: format!("{:.1}", TOP + HEIGHT - hu),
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
    let caption = format!("{} per day", bytes(max));
    DayChart {
        title: format!("{heading}: download and upload per day, last 30 days"),
        heading,
        link,
        class_name,
        drawn: !bars.is_empty(),
        bars,
        frame: frame(true),
        caption,
        grid: grid(max),
        x_labels: [0, last / 4, last / 2, last * 3 / 4, last]
            .into_iter()
            .enumerate()
            .map(|(k, i)| Label {
                x: format!("{:.1}", LEFT + (i as f64 + 0.5) * DAY_SLOT),
                text: date(i),
                class: x_class(k, 5),
            })
            .collect(),
        summary,
        top,
    }
}

/// The three busiest days of `values` (one per day from `first`), largest total first, the
/// earlier day first on a tie.
fn busiest_days(values: &[[u64; 2]], first: i64) -> Top {
    let mut days: Vec<(usize, [u64; 2])> = values
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, v)| history::total(*v) > 0)
        .collect();
    days.sort_by(|a, b| {
        history::total(b.1)
            .cmp(&history::total(a.1))
            .then(a.0.cmp(&b.0))
    });
    plain_top(
        "Top 3 busiest days, last 30 days",
        days.into_iter()
            .map(|(i, v)| (day_date(first + i as i64), v))
            .collect(),
    )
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
    let mut other = [0u64; 2];
    for day in &d.days {
        let Some(i) = index(day.day) else { continue };
        wan[i] = daily::add(wan[i], day.wan);
        other = daily::add(other, day.other);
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
                busiest_days(&values, first),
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
                busiest_days(&values, first),
            )
        })
        .collect();
    let wan_top = || {
        let all: Vec<_> = top
            .iter()
            .map(|(ip, t)| {
                (
                    heading(ip, series(ip).1),
                    format!("/trends?device={ip}"),
                    *t,
                )
            })
            .collect();
        device_top("Top 3 devices, last 30 days", &all, other)
    };
    Month {
        intro,
        notes,
        no_files: false,
        wan: wan_configured.then(|| {
            day_chart(
                "WAN".to_string(),
                String::new(),
                &wan,
                first,
                "chart",
                wan_top(),
            )
        }),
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
        assert!(!html.contains("Solid line"));
        assert!(!html.contains("Scale:"));
        assert!(html.contains(">4.0 MB per 10 minutes</text>"));
        assert!(html.contains(">11:01 UTC</text>"));
        assert!(html.contains(">10:51 UTC</text>"));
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
        assert!(!m.contains("Scale:"));
        assert!(!m.contains("Left bar of each day"));
        assert!(m.contains(">3.0 MB per day</text>"));
        assert!(m.contains(">2026-11-12</text>"));
        assert!(m.contains(">2026-12-11</text>"));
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
        // Four bars, the legend box and its two samples.
        assert_eq!(wan_svg.matches("<rect").count(), 7);
        assert_eq!(wan_svg.matches("class=\"down partial\"").count(), 1);
        assert_eq!(wan_svg.matches("class=\"up partial\"").count(), 1);
        assert!(wan_svg.contains(
            "<rect class=\"down\" x=\"114.0\" y=\"72.0\" width=\"9\" height=\"120.0\"/>"
        ));
        assert!(wan_svg.contains(
            "<rect class=\"down partial\" x=\"810.0\" y=\"112.0\" width=\"9\" height=\"80.0\"/>"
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

    /// The `<svg>` elements of a page.
    fn svgs(html: &str) -> Vec<&str> {
        html.split("<svg")
            .skip(1)
            .map(|s| s.split("</svg>").next().unwrap())
            .collect()
    }

    /// The part of the section after `from` that follows the heading `h4`, up to the end of the
    /// section (the top list is the last thing in it).
    fn list_after<'a>(html: &'a str, from: &str, h4: &str) -> &'a str {
        let rest = html.split(from).nth(1).unwrap_or_else(|| panic!("{from}"));
        let rest = rest.split(h4).nth(1).unwrap_or_else(|| panic!("{h4}"));
        rest.split("</section>").next().unwrap()
    }

    /// The items appear in `s` in this order.
    fn assert_order(s: &str, items: &[&str]) {
        let mut at = 0;
        for i in items {
            let p = s[at..]
                .find(i)
                .unwrap_or_else(|| panic!("{i} not found in order in {s}"));
            at += p + i.len();
        }
    }

    /// Four devices with websites and a WAN with two buckets: host-a is the busiest.
    fn fill_24h(stats: &mut Stats, now: u64) {
        stats.wan.add(now - 1200, 4_000_000, 1_000_000);
        stats.wan.add(now - 60, 2_000_000, 500_000);
        type Host<'a> = (&'a str, &'a str, &'a [(&'a str, u64)]);
        let hosts: [Host; 4] = [
            (
                "192.0.2.10",
                "host-a",
                &[
                    ("a.example", 400_000),
                    ("b.example", 300_000),
                    ("c.example", 200_000),
                    ("d.example", 100_000),
                ],
            ),
            ("192.0.2.11", "host-b", &[("e.example", 300_000)]),
            ("192.0.2.12", "host-c", &[("f.example", 200_000)]),
            ("192.0.2.13", "host-d", &[("g.example", 100_000)]),
        ];
        for (addr, name, sites) in hosts {
            let dev = ip(addr);
            for (domain, down) in sites {
                for at in [now - 1200, now - 60] {
                    stats.record(at, dev, domain, "App", "Web", *down, 5);
                }
            }
            stats.set_name(dev, Some(name.into()));
        }
    }

    fn page_24h(t: &Traffic, now: u64, device: Option<IpAddr>) -> String {
        t.with_core(|core| {
            fill_24h(&mut core.stats, now);
            page(&core.stats, now, true, device)
        })
        .render()
        .unwrap()
    }

    fn assert_labels(svg: &str, down: &str, up: &str, unit: &str) {
        assert!(svg.contains("<title>"), "{svg}");
        assert!(svg.contains(&format!(">{down}</text>")), "{svg}");
        assert!(svg.contains(&format!(">{up}</text>")), "{svg}");
        assert!(svg.contains(">0</text>"), "{svg}");
        assert!(svg.contains(&format!("{unit}</text>")), "{svg}");
        assert!(svg.matches("class=\"xl").count() >= 3, "{svg}");
        assert_eq!(svg.matches("class=\"xl xl-first\"").count(), 1, "{svg}");
        assert_eq!(svg.matches("class=\"xl xl-last\"").count(), 1, "{svg}");
        assert!(svg.matches("class=\"yl\"").count() >= 2, "{svg}");
    }

    #[test]
    fn every_24_hour_chart_has_a_legend_and_axis_labels() {
        let (_d, t) = traffic();
        let now = T0 + 3600;
        for device in [None, Some(ip("192.0.2.10"))] {
            let html = page_24h(&t, now, device);
            assert_plain_svg_page(&html);
            let charts = svgs(&html);
            assert_eq!(charts.len(), if device.is_some() { 1 } else { 5 });
            for svg in charts {
                assert_labels(svg, "Download", "Upload", "per 10 minutes");
                assert!(svg.contains("<line class=\"key-down\""));
                assert!(svg.contains("<line class=\"key-up\""));
                assert!(svg.matches(" UTC</text>").count() >= 3);
            }
        }
        let html = page_24h(&t, now, None);
        assert!(!html.contains("Solid line"));
        assert!(!html.contains("Dashed line"));
        assert!(!html.contains("Scale:"));
        assert!(html.contains("24-hour total: "));
    }

    #[test]
    fn the_24_hour_wan_top_3_lists_the_three_busiest_devices() {
        let (_d, t) = traffic();
        let html = page_24h(&t, T0 + 3600, None);
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 24 hours</h4>");
        assert_order(
            list,
            &[
                "<a href=\"/trends?device=192.0.2.10\">host-a (192.0.2.10)</a>: 2.0 MB down, 40 B up",
                "<a href=\"/trends?device=192.0.2.11\">host-b (192.0.2.11)</a>: 600.0 kB down, 10 B up",
                "<a href=\"/trends?device=192.0.2.12\">host-c (192.0.2.12)</a>: 400.0 kB down, 10 B up",
            ],
        );
        assert_eq!(list.matches("<li>").count(), 3);
        assert!(!list.contains("host-d"));
        assert!(!list.contains("Other devices"));
    }

    #[test]
    fn the_24_hour_device_top_3_lists_the_three_busiest_websites() {
        let (_d, t) = traffic();
        let (_d2, t2) = traffic();
        let now = T0 + 3600;
        let overview = page_24h(&t, now, None);
        let one = page_24h(&t2, now, Some(ip("192.0.2.10")));
        let chart_a = "<h3><a href=\"/trends?device=192.0.2.10\">host-a (192.0.2.10)</a></h3>";
        let h4 = "Top 3 websites, last 24 hours</h4>";
        for list in [
            list_after(&overview, chart_a, h4),
            list_after(&one, "<h3>host-a (192.0.2.10)</h3>", h4),
        ] {
            assert_order(
                list,
                &[
                    "<li>a.example: 800.0 kB down, 10 B up</li>",
                    "<li>b.example: 600.0 kB down, 10 B up</li>",
                    "<li>c.example: 400.0 kB down, 10 B up</li>",
                ],
            );
            assert_eq!(list.matches("<li>").count(), 3);
            assert!(!list.contains("d.example"));
        }
    }

    #[test]
    fn fewer_than_three_entries_are_not_padded_and_none_says_so() {
        let (_d, t) = traffic();
        let now = T0 + 3600;
        let html = t
            .with_core(|core| {
                fill_24h(&mut core.stats, now);
                // A device with a chart but no website.
                let e = ip("192.0.2.14");
                core.stats.devices.add(&e, now - 1200, 10, 10);
                core.stats.devices.add(&e, now - 60, 10, 10);
                core.stats.set_name(e, Some("host-e".into()));
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        let h4 = "Top 3 websites, last 24 hours</h4>";
        let one = list_after(
            &html,
            "<h3><a href=\"/trends?device=192.0.2.13\">host-d (192.0.2.13)</a></h3>",
            h4,
        );
        assert_eq!(one.matches("<li>").count(), 1);
        assert!(one.contains("<li>g.example: 200.0 kB down, 10 B up</li>"));
        let none = list_after(
            &html,
            "<h3><a href=\"/trends?device=192.0.2.14\">host-e (192.0.2.14)</a></h3>",
            h4,
        );
        assert_eq!(none.matches("<li>").count(), 0);
        assert!(none.contains("There is no traffic yet."));
        // The WAN has two devices only here: no padding either.
        let (_d2, t2) = traffic();
        let html = t2
            .with_core(|core| {
                core.stats.wan.add(now - 1200, 5, 5);
                core.stats.wan.add(now - 60, 5, 5);
                for a in ["192.0.2.10", "192.0.2.11"] {
                    core.stats.devices.add(&ip(a), now - 60, 50, 5);
                }
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 24 hours</h4>");
        assert_eq!(list.matches("<li>").count(), 2);
    }

    /// 64 devices with 1000 bytes each, one more counted as "other" with `other` bytes.
    fn many_devices(other: u64) -> String {
        let (_d, t) = traffic();
        let now = T0 + 3600;
        t.with_core(|core| {
            core.stats.wan.add(now - 1200, 5, 5);
            core.stats.wan.add(now - 60, 5, 5);
            for i in 0..history::MAX_DEVICES as u32 {
                let dev = IpAddr::V4(std::net::Ipv4Addr::from(0xC000_0200 + i));
                core.stats.devices.add(&dev, now - 60, 1000, 0);
            }
            core.stats
                .devices
                .add(&ip("192.0.2.200"), now - 60, other, 0);
            assert!(core.stats.devices.ring(&ip("192.0.2.200")).is_none());
            page(&core.stats, now, true, None)
        })
        .render()
        .unwrap()
    }

    #[test]
    fn other_never_takes_a_place_but_gets_a_line_when_it_would_rank() {
        let html = many_devices(50_000);
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 24 hours</h4>");
        assert_eq!(list.matches("<li>").count(), 3);
        assert!(!list.contains("192.0.2.200"));
        assert!(list.contains("Other devices, counted together: 50.0 kB down, 0 B up."));
        // Small: the 64 real devices rank ahead of it, so no line.
        let html = many_devices(5);
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 24 hours</h4>");
        assert_eq!(list.matches("<li>").count(), 3);
        assert!(!list.contains("Other devices"));
    }

    #[test]
    fn a_device_name_with_markup_is_escaped_in_a_top_3_entry() {
        let (_d, t) = traffic();
        let now = T0 + 3600;
        let html = t
            .with_core(|core| {
                fill_24h(&mut core.stats, now);
                core.stats
                    .set_name(ip("192.0.2.10"), Some("<i>a</i>&\"x\"".into()));
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 24 hours</h4>");
        assert!(list.contains("&#60;i&#62;a&#60;/i&#62;&#38;&#34;x&#34; (192.0.2.10)</a>"));
        assert!(!list.contains("<i>"));
        assert_plain_svg_page(&html);
    }

    /// Files for the 30-day tests: 192.0.2.10 on four days, three more devices and "other" on
    /// the fifth day back.
    fn write_month(d: &tempfile::TempDir) {
        let dev = |a: &'static str, down, up| (a, None, down, up);
        write_day(d, 9, &[hour_line([10, 10], &[dev("192.0.2.10", 200, 0)])]);
        write_day(
            d,
            5,
            &[hour_line(
                [1_000_000, 100_000],
                &[
                    dev("192.0.2.10", 5000, 100),
                    dev("192.0.2.11", 3000, 50),
                    dev("192.0.2.12", 2000, 0),
                    dev("192.0.2.13", 1000, 0),
                    dev("other", 4000, 0),
                ],
            )],
        );
        write_day(d, 2, &[hour_line([10, 10], &[dev("192.0.2.10", 7000, 0)])]);
        write_day(d, 0, &[hour_line([10, 10], &[dev("192.0.2.10", 100, 100)])]);
    }

    #[test]
    fn every_30_day_chart_has_a_legend_and_axis_labels() {
        let (d, t) = traffic();
        write_month(&d);
        for device in [None, Some(ip("192.0.2.10"))] {
            let html = t.trends_at(T0, device).render().unwrap();
            assert_plain_svg_page(&html);
            let m = month_part(&html);
            let charts = svgs(m);
            assert_eq!(charts.len(), if device.is_some() { 1 } else { 5 });
            for svg in charts {
                assert_labels(svg, "Download, left bar", "Upload, right bar", "per day");
                assert!(svg.contains("<rect class=\"key-down\""));
                assert!(svg.contains("<rect class=\"key-up\""));
                assert!(svg.contains(">2026-11-12</text>"));
                assert!(svg.contains(">2026-12-11</text>"));
            }
            assert!(!m.contains("Left bar of each day"));
            assert!(m.contains("30-day total: "));
        }
    }

    #[test]
    fn the_30_day_wan_top_3_lists_devices_and_the_other_line() {
        let (d, t) = traffic();
        write_month(&d);
        let html = t.trends_at(T0, None).render().unwrap();
        let list = list_after(
            month_part(&html),
            "<h3>WAN</h3>",
            "Top 3 devices, last 30 days</h4>",
        );
        assert_order(
            list,
            &[
                "<a href=\"/trends?device=192.0.2.10\">- (192.0.2.10)</a>: 12.3 kB down, 200 B up",
                "<a href=\"/trends?device=192.0.2.11\">- (192.0.2.11)</a>: 3.0 kB down, 50 B up",
                "<a href=\"/trends?device=192.0.2.12\">- (192.0.2.12)</a>: 2.0 kB down, 0 B up",
            ],
        );
        assert_eq!(list.matches("<li>").count(), 3);
        assert!(!list.contains("192.0.2.13"));
        assert!(list.contains("Other devices, counted together: 4.0 kB down, 0 B up."));
    }

    #[test]
    fn the_30_day_device_top_3_lists_the_busiest_days_with_ties_by_date() {
        let (d, t) = traffic();
        write_month(&d);
        let html = t.trends_at(T0, None).render().unwrap();
        let day = |back: u64| history::date_of(T0 - back * DAY);
        let h4 = "Top 3 busiest days, last 30 days</h4>";
        let a = "<h3><a href=\"/trends?device=192.0.2.10\">- (192.0.2.10)</a></h3>";
        let list = list_after(month_part(&html), a, h4);
        // Today (200 B) and the day 9 back (200 B) tie: the earlier day takes the third place.
        assert_order(
            list,
            &[
                &format!("<li>{}: 7.0 kB down, 0 B up</li>", day(2)),
                &format!("<li>{}: 5.0 kB down, 100 B up</li>", day(5)),
                &format!("<li>{}: 200 B down, 0 B up</li>", day(9)),
            ],
        );
        assert_eq!(list.matches("<li>").count(), 3);
        assert!(!list.contains(&day(0)));
        // A device with one busy day lists that one only.
        let d_chart = "<h3><a href=\"/trends?device=192.0.2.13\">- (192.0.2.13)</a></h3>";
        let one = list_after(month_part(&html), d_chart, h4);
        assert_eq!(one.matches("<li>").count(), 1);
        assert!(one.contains(&format!("<li>{}: 1.0 kB down, 0 B up</li>", day(5))));
        // The one-device view has the same list.
        let html = t.trends_at(T0, Some(ip("192.0.2.10"))).render().unwrap();
        let list = list_after(month_part(&html), "<h3>- (192.0.2.10)</h3>", h4);
        assert_eq!(list.matches("<li>").count(), 3);
    }

    #[test]
    fn a_30_day_top_3_without_devices_says_there_is_no_traffic_yet() {
        let (d, t) = traffic();
        write_day(&d, 0, &[hour_line([1000, 0], &[])]);
        // One day alone draws a chart with bars.
        let html = t.trends_at(T0, None).render().unwrap();
        let list = list_after(
            month_part(&html),
            "<h3>WAN</h3>",
            "Top 3 devices, last 30 days</h4>",
        );
        assert!(list.contains("There is no traffic yet."));
        assert_eq!(list.matches("<li>").count(), 0);
    }

    #[test]
    fn labels_sit_in_the_margins_and_small_ones_are_readable() {
        let num = |s: &str| s.parse::<f64>().unwrap();
        for bars in [false, true] {
            let f = frame(bars);
            assert!(num(&f.caption_y) < TOP, "caption above the plot");
            // The legend box is its own row: it ends above the caption text (20 units high).
            assert!(
                num(&f.box_y) + num(&f.box_h) < num(&f.caption_y) - SMALL_LABEL * 0.8,
                "legend above the caption"
            );
            assert!(num(&f.x_label_y) > num(&f.base), "times below the plot");
            assert!(
                num(&f.x_label_y) + 6.0 <= VIEW_H,
                "times inside the viewBox"
            );
            assert!(num(&f.y_label_x) < num(&f.left), "values left of the plot");
            assert_eq!(f.view_box, format!("0 0 {VIEW_W} {VIEW_H}"));
        }
        // 20 units at 30rem (480 px) wide for a 842-unit viewBox: 20 * 480 / 842 = 11.4 px.
        const { assert!(SMALL_LABEL * SMALL_MAX_PX / VIEW_W >= 11.0) };
        let css = include_str!("../static/style.css");
        assert!(css.contains(&format!(
            "svg.chart.small text {{ font-size: {}px; }}",
            SMALL_LABEL as u32
        )));
    }

    #[test]
    fn every_x_label_lies_inside_the_viewbox_at_both_sizes() {
        let (d, t) = traffic();
        write_month(&d);
        let now = T0 + 3600;
        let (_d2, t2) = traffic();
        let p24 = t2.with_core(|core| {
            fill_24h(&mut core.stats, now);
            page(&core.stats, now, true, None)
        });
        let p30 = t.trends_at(T0, None);
        let mut sets: Vec<(&str, &Vec<Label>)> = vec![
            ("24h wan", &p24.wan.as_ref().unwrap().x_labels),
            ("24h device", &p24.devices[0].x_labels),
            ("30d wan", &p30.month.wan.as_ref().unwrap().x_labels),
            ("30d device", &p30.month.devices[0].x_labels),
        ];
        sets.dedup_by_key(|s| s.0);
        for (name, labels) in sets {
            assert_eq!(labels.len(), 5, "{name}");
            for size in [14.0, SMALL_LABEL] {
                for l in labels {
                    let x: f64 = l.x.parse().unwrap();
                    let w = l.text.chars().count() as f64 * size * CHAR_EM;
                    let (a, b) = if l.class.contains("xl-first") {
                        (x, x + w)
                    } else if l.class.contains("xl-last") {
                        (x - w, x)
                    } else {
                        (x - w / 2.0, x + w / 2.0)
                    };
                    assert!(
                        a >= 0.0 && b <= VIEW_W,
                        "{name} {} at {size}: {a}..{b}",
                        l.text
                    );
                }
            }
        }
    }

    #[test]
    fn only_other_traffic_still_says_there_is_no_traffic_yet() {
        let (d, t) = traffic();
        write_day(&d, 0, &[hour_line([1000, 0], &[("other", None, 4000, 0)])]);
        let html = t.trends_at(T0, None).render().unwrap();
        let list = list_after(
            month_part(&html),
            "<h3>WAN</h3>",
            "Top 3 devices, last 30 days</h4>",
        );
        assert!(list.contains("no traffic yet"));
        assert!(list.contains("Other devices, counted together: 4.0 kB down, 0 B up."));
        assert_eq!(list.matches("<li>").count(), 0);
    }

    /// The legend is a box in its own row: its samples are at least 24 units long, its texts
    /// (larger than the axis labels) fit in the box and do not run into each other, and a long
    /// caption below it cannot meet it.
    #[test]
    fn the_legend_is_a_box_that_fits_and_a_large_value_cannot_meet_it() {
        let num = |s: &str| s.parse::<f64>().unwrap();
        const { assert!(KEY_LABEL > 14.0 && SMALL_KEY_LABEL > SMALL_LABEL) };
        const { assert!(KEY_SAMPLE >= 24.0) };
        for bars in [false, true] {
            let f = frame(bars);
            let (first, last) = if bars { (18.0, 17.0) } else { (8.0, 6.0) };
            for size in [KEY_LABEL, SMALL_KEY_LABEL] {
                let em = size * CHAR_EM;
                assert!(num(&f.a2) - num(&f.a1) >= 24.0);
                assert!(num(&f.b2) - num(&f.b1) >= 24.0);
                assert!(num(&f.at) + first * em < num(&f.b1), "texts apart, {bars}");
                assert!(
                    num(&f.bt) + last * em <= num(&f.box_x) + num(&f.box_w),
                    "text inside the box, {bars}"
                );
                assert!(num(&f.box_x) + num(&f.box_w) <= VIEW_W);
                assert!(num(&f.a1) > num(&f.box_x));
            }
            // The box (y 4..36) holds the samples and the text (22 units high).
            assert!(num(&f.key_y) - 11.0 >= num(&f.box_y));
            assert!(num(&f.key_y) + 11.0 <= num(&f.box_y) + num(&f.box_h));
        }
        // Rendered, with 999.9 GB in one bucket: the caption is one more row, below the box.
        let (_d, t) = traffic();
        let now = T0 + 3600;
        let html = t
            .with_core(|core| {
                core.stats.wan.add(now - 1200, 999_900_000_000, 5);
                core.stats.wan.add(now - 60, 5, 5);
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        assert!(html.contains(">999.9 GB per 10 minutes</text>"));
        assert!(html.contains(">999.9 GB</text>"));
        assert!(html.contains(">749.9 GB</text>"));
        // "999.9 GB per 10 minutes" (23 characters) at the small size ends inside the viewBox.
        const { assert!(23.0 * SMALL_LABEL * CHAR_EM <= VIEW_W) };
    }

    /// Five light grid lines behind the data, each with its label at the left margin, on every
    /// chart kind (24-hour and 30-day, WAN and device).
    #[test]
    fn every_chart_has_five_grid_lines_with_labels() {
        let (d, t) = traffic();
        write_month(&d);
        let (_d2, t2) = traffic();
        let now = T0 + 3600;
        let html24 = page_24h(&t2, now, None);
        let html30 = t.trends_at(T0, None).render().unwrap();
        let m = month_part(&html30);
        let mut seen = 0;
        for (html, wan_max) in [(html24.as_str(), "4.0 MB"), (m, "1.0 MB")] {
            let charts = svgs(html);
            assert!(charts.len() >= 2);
            for svg in &charts {
                assert_eq!(svg.matches("<line class=\"grid\"").count(), 5, "{svg}");
                let first_grid = svg.find("<line class=\"grid\"").unwrap();
                // Behind the data and the axis.
                for later in ["<polyline", "<rect class=\"down", "<line class=\"axis\""] {
                    if let Some(p) = svg.find(later) {
                        assert!(first_grid < p, "{later} drawn before the grid");
                    }
                }
                let labels = svg.matches("<text class=\"yl\"").count();
                assert_eq!(labels, 5, "{svg}");
                assert!(svg.contains(">0</text>"));
                seen += 1;
            }
            // The WAN chart: 0, 1/4, 1/2, 3/4 and the full scale, from the same maximum.
            assert!(charts[0].contains(&format!(">{wan_max}</text>")));
        }
        assert!(seen >= 10);
        // 24-hour WAN: maximum 4.0 MB (largest bucket); the labels run from 0 up to it.
        let wan = svgs(&html24)[0];
        assert_order(
            wan,
            &[
                ">0</text>",
                ">1.0 MB</text>",
                ">2.0 MB</text>",
                ">3.0 MB</text>",
                ">4.0 MB</text>",
            ],
        );
        // 30-day WAN: maximum 1.0 MB (largest day).
        let wan30 = svgs(m)[0];
        assert_order(
            wan30,
            &[
                ">0</text>",
                ">250.0 kB</text>",
                ">500.0 kB</text>",
                ">750.0 kB</text>",
                ">1.0 MB</text>",
            ],
        );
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
