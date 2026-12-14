//! The Trends page. The summary and the one chart under it (`chart.rs`: 24 hourly bars, or 7 or
//! 30 daily bars in the display zone) come from the hourly cache of the history files
//! (`daily.rs`, read at most once an hour by `Traffic`) and the live rings. The busiest devices
//! below it (until row R3 replaces them): last 24 hours, 144 buckets of 10 minutes from the
//! rings, and one bar pair per UTC day for 30 days. All are inline SVG drawn by the Askama
//! template.
//! Geometry (numbers in a fixed viewBox) is computed here; every text is written by the
//! template, so Askama's escaping covers device names. Nothing here reads or writes files.

use std::collections::HashMap;
use std::net::IpAddr;

use askama::Template;

use crate::config::UtcOffset;
use crate::daily::{self, Daily};
use crate::history::{self, Ring, Stats, DAY};
use crate::traffic::{bytes, domain_totals};

mod chart;
pub use chart::{range_chart, RangeChart};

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

/// The "Last 30 days" section: the busiest devices by UTC day.
pub struct Month {
    pub intro: String,
    /// Skipped files and lines, a refused directory.
    pub notes: Vec<String>,
    /// No history file could be read: the section says so instead of drawing.
    pub no_files: bool,
    pub devices: Vec<DayChart>,
}

impl Default for Month {
    fn default() -> Self {
        Month {
            intro: String::new(),
            notes: Vec::new(),
            no_files: true,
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
    /// One-device view: the device has no ring of its own, it is counted under "other".
    pub folded: bool,
    /// The busiest devices of the last 24 hours (overview only; row R3 replaces them).
    pub devices: Vec<Chart>,
    /// The device ranking of the last 24 hours and "other", made once for the request and used
    /// again by the list under the chart (overview only).
    pub ranked: Option<Ranked>,
    /// Set by `month` (the page alone has an empty one).
    pub month: Month,
    /// The numbers at the top, set by `Traffic::trends_with` (the page alone has none).
    pub summary: Option<Summary>,
    /// The chart under the summary, set by `Traffic::trends_with`.
    pub chart: Option<RangeChart>,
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

/// The ranked devices and the total of "other".
pub type Ranked = (Vec<(IpAddr, [u64; 2])>, [u64; 2]);

/// Devices with traffic in the last 24 hours, largest first (ties by address), and the total
/// of the devices counted together as "other".
fn ranked_devices(stats: &Stats, now: u64) -> Ranked {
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

/// The page for `now`: the busiest devices of the last 24 hours (overview), or the one-device
/// frame. The chart under the summary is `range_chart`.
pub fn page(stats: &Stats, now: u64, wan_configured: bool, device: Option<IpAddr>) -> TrendsPage {
    let start = window_start(now);
    let name = |ip: &IpAddr| format!("{} ({ip})", stats.name_of(ip).unwrap_or("-"));
    let link = |ip: &IpAddr| format!("/trends?device={ip}");
    let mut notes = Vec::new();
    if let Some(ip) = device {
        return TrendsPage {
            notes,
            one_device: true,
            folded: stats.devices.ring(&ip).is_none() && stats.devices.has_other(),
            devices: Vec::new(),
            ranked: None,
            month: Month::default(),
            summary: None,
            chart: None,
            csrf: crate::web::Csrf::default(),
        };
    }
    let ranked = ranked_devices(stats, now);
    if !wan_configured {
        notes.push("The WAN interface is not set in the config, so there is no WAN chart.".into());
    }
    let devices = ranked
        .0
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
        folded: false,
        devices,
        ranked: Some(ranked),
        month: Month::default(),
        summary: None,
        chart: None,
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

#[cfg(test)]
thread_local! {
    /// Calls of `series` in `month` on this thread (a test counts them).
    static SERIES_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The "Last 30 days" section from the hourly sums, cut at UTC days: the five devices with the
/// most traffic in those days (row R3 replaces it). The one-device view has only the notes.
pub fn month(d: &Daily, stats: &Stats, device: Option<IpAddr>) -> Month {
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
    if device.is_some() {
        return Month {
            intro,
            notes,
            no_files: false,
            devices: Vec::new(),
        };
    }
    if d.files == 0 {
        return Month {
            intro,
            notes,
            ..Month::default()
        };
    }
    let mut totals: HashMap<IpAddr, [u64; 2]> = HashMap::new();
    let day_index = |h: &daily::Hour| index((h.hour / 24) as i64);
    for hr in &d.hours {
        if day_index(hr).is_none() {
            continue;
        }
        for (ip, t) in &hr.devices {
            let e = totals.entry(*ip).or_default();
            *e = daily::add(*e, *t);
        }
    }
    // One device's values and the latest name the files gave it.
    let series = |ip: &IpAddr| {
        #[cfg(test)]
        SERIES_CALLS.with(|c| c.set(c.get() + 1));
        let mut values = vec![[0u64; 2]; n];
        for hr in &d.hours {
            if let Some(i) = day_index(hr) {
                values[i] = daily::add(values[i], hr.device(ip));
            }
        }
        (values, d.names.get(ip).map(String::as_str))
    };
    let heading = |ip: &IpAddr, file_name: Option<&str>| {
        format!("{} ({ip})", stats.name_of(ip).or(file_name).unwrap_or("-"))
    };
    let mut top: Vec<(IpAddr, [u64; 2])> = totals
        .into_iter()
        .filter(|(_, t)| history::total(*t) > 0)
        .collect();
    top.sort_by(|a, b| {
        history::total(b.1)
            .cmp(&history::total(a.1))
            .then(a.0.cmp(&b.0))
    });
    // Work per request is bounded: one pass over the hours for the totals, at most
    // `TOP_DEVICES` calls of `series` (each one pass over the hours), and headings only for the
    // entries shown (names come from the per-read map in O(1)). The device list is cut to the
    // entries shown before anything is built from it.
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
    Month {
        intro,
        notes,
        no_files: false,
        devices,
    }
}

/// At most this many bytes of the query string are looked at; a longer one gives the defaults.
pub const MAX_QUERY: usize = 512;

/// The period of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Range {
    #[default]
    H24,
    D7,
    D30,
}

impl Range {
    pub const ALL: [Range; 3] = [Range::H24, Range::D7, Range::D30];

    pub fn as_str(self) -> &'static str {
        match self {
            Range::H24 => "24h",
            Range::D7 => "7d",
            Range::D30 => "30d",
        }
    }

    fn parse(s: &str) -> Option<Range> {
        Range::ALL.into_iter().find(|r| r.as_str() == s)
    }

    fn label(self) -> &'static str {
        match self {
            Range::H24 => "Last 24 hours",
            Range::D7 => "Last 7 days",
            Range::D30 => "Last 30 days",
        }
    }
}

/// Which direction a chart shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Dir {
    #[default]
    Total,
    Down,
    Up,
}

impl Dir {
    pub fn as_str(self) -> &'static str {
        match self {
            Dir::Total => "total",
            Dir::Down => "down",
            Dir::Up => "up",
        }
    }

    fn parse(s: &str) -> Option<Dir> {
        [Dir::Total, Dir::Down, Dir::Up]
            .into_iter()
            .find(|d| d.as_str() == s)
    }
}

/// How the device table is ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sort {
    #[default]
    Total,
    Down,
    Up,
    Name,
}

impl Sort {
    pub fn as_str(self) -> &'static str {
        match self {
            Sort::Total => "total",
            Sort::Down => "down",
            Sort::Up => "up",
            Sort::Name => "name",
        }
    }

    fn parse(s: &str) -> Option<Sort> {
        [Sort::Total, Sort::Down, Sort::Up, Sort::Name]
            .into_iter()
            .find(|d| d.as_str() == s)
    }
}

/// The parameters of the page, from the query string. Every field has a default and holds only
/// a value from a fixed set (or an address): the raw text never reaches the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    pub range: Range,
    pub dir: Dir,
    pub device: Option<IpAddr>,
    pub sort: Sort,
    /// 1 to 4.
    pub page: u8,
}

impl Default for Query {
    fn default() -> Self {
        Query {
            range: Range::default(),
            dir: Dir::default(),
            device: None,
            sort: Sort::default(),
            page: 1,
        }
    }
}

/// What a key has been given so far.
enum Given {
    Unseen,
    Value(String),
    /// Given twice with different values.
    Conflict,
}

impl Given {
    fn give(&mut self, v: String) {
        *self = match std::mem::replace(self, Given::Unseen) {
            Given::Unseen => Given::Value(v),
            Given::Value(old) if old == v => Given::Value(old),
            _ => Given::Conflict,
        };
    }

    fn get(&self) -> Option<&str> {
        match self {
            Given::Value(v) => Some(v),
            _ => None,
        }
    }
}

/// `%XX` decoded; `None` for a bad escape or bytes that are not UTF-8.
fn percent_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            let hex = std::str::from_utf8(hex).ok()?;
            if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl Query {
    /// Reads the raw query string (without the `?`). Unknown keys are ignored; an unknown, bad,
    /// out-of-range or conflicting value gives that key's default; a query of more than
    /// `MAX_QUERY` bytes gives the defaults altogether.
    pub fn parse(raw: Option<&str>) -> Query {
        let Some(raw) = raw.filter(|r| r.len() <= MAX_QUERY) else {
            return Query::default();
        };
        const KEYS: [&str; 5] = ["range", "dir", "device", "sort", "page"];
        let mut slots = [
            Given::Unseen,
            Given::Unseen,
            Given::Unseen,
            Given::Unseen,
            Given::Unseen,
        ];
        for pair in raw.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if let Some(i) = KEYS.iter().position(|key| *key == k) {
                // A bad escape never matches a value.
                slots[i].give(percent_decode(v).unwrap_or_default());
            }
        }
        let get = |i: usize| slots[i].get();
        Query {
            range: get(0).and_then(Range::parse).unwrap_or_default(),
            dir: get(1).and_then(Dir::parse).unwrap_or_default(),
            device: get(2).and_then(|v| v.parse().ok()),
            sort: get(3).and_then(Sort::parse).unwrap_or_default(),
            page: match get(4) {
                Some("1") => 1,
                Some("2") => 2,
                Some("3") => 3,
                Some("4") => 4,
                _ => 1,
            },
        }
    }

    /// The link to this page with these parameters (only non-default ones; the values come from
    /// fixed sets and an address, so nothing needs escaping).
    pub fn href(&self) -> String {
        let mut parts = Vec::new();
        if self.range != Range::default() {
            parts.push(format!("range={}", self.range.as_str()));
        }
        if self.dir != Dir::default() {
            parts.push(format!("dir={}", self.dir.as_str()));
        }
        if let Some(ip) = self.device {
            parts.push(format!("device={ip}"));
        }
        if self.sort != Sort::default() {
            parts.push(format!("sort={}", self.sort.as_str()));
        }
        if self.page != 1 {
            parts.push(format!("page={}", self.page));
        }
        if parts.is_empty() {
            "/trends".to_string()
        } else {
            format!("/trends?{}", parts.join("&"))
        }
    }
}

/// A link to the page for one range.
pub struct RangeLink {
    pub label: &'static str,
    pub href: String,
    pub current: bool,
}

/// One hour of the range: `None` when no history line and no live counter covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HourSlot {
    /// Epoch hours (UTC).
    pub hour: u64,
    /// [down, up].
    pub value: Option<[u64; 2]>,
}

/// One display day of a 7 d or 30 d range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayTotal {
    /// Days since the epoch in the display zone.
    pub day: i64,
    /// [down, up] of the hours present.
    pub total: [u64; 2],
    /// Hours of the day that are in the range and present.
    pub present: usize,
    /// Hours of the day that are in the range (24, fewer for today).
    pub hours: usize,
}

/// The change from the previous period of equal length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// 30 d: history is 30 days, so there is no earlier period.
    NoEarlier,
    /// An hour of the earlier period has no history line.
    Incomplete,
    /// The earlier total is zero.
    New,
    /// Percent, rounded.
    Percent(i64),
}

impl Change {
    pub fn text(self) -> String {
        match self {
            Change::NoEarlier => "no earlier period to compare".to_string(),
            Change::Incomplete => {
                "not shown: the earlier period has hours with no history line".to_string()
            }
            Change::New => "new: no traffic in the earlier period".to_string(),
            Change::Percent(0) => "no change from the earlier period".to_string(),
            Change::Percent(p) if p > 0 => format!("up {p}% from the earlier period"),
            Change::Percent(p) => format!("down {}% from the earlier period", -p),
        }
    }
}

/// The numbers at the top of the page, for one range (and one device) in the display zone.
/// The text fields are numbers and fixed words only. The raw fields (`slots`, `days`, `change`
/// and others) feed the chart (`range_chart`) and the tests.
#[allow(dead_code)]
pub struct Summary {
    pub range: Range,
    pub range_label: &'static str,
    /// "UTC" or "UTC+05:30".
    pub zone: String,
    pub links: Vec<RangeLink>,
    /// [down, up] of the hours present.
    pub total: [u64; 2],
    pub total_text: String,
    pub down_text: String,
    pub up_text: String,
    /// Average per display day (7 d and 30 d), of down and up together.
    pub average: Option<String>,
    /// "Busiest hour" or "Busiest day".
    pub peak_label: &'static str,
    /// When and how much, e.g. "2026-12-11 10:00, 4.0 MB".
    pub peak: Option<String>,
    /// Hours of the range, and how many of them are present or missing.
    pub hours: usize,
    pub present: usize,
    pub missing: usize,
    /// Display days of the range with at least one hour present.
    pub days_covered: usize,
    /// Every hour of the range, oldest first.
    pub slots: Vec<HourSlot>,
    /// 7 d and 30 d: one entry per display day, oldest first (empty for 24 h).
    pub days: Vec<DayTotal>,
    pub change: Change,
    pub change_text: String,
}

/// `YYYY-MM-DD HH:MM` of an epoch second in the zone.
fn local_time(utc: u64, off: i64) -> String {
    let s = u64::try_from(utc as i64 + off).unwrap_or(0);
    format!(
        "{} {:02}:{:02}",
        history::date_of(s),
        s % DAY / 3600,
        s % 3600 / 60
    )
}

/// The [down, up] of an hour in the live rings (the hour in progress).
fn live_hour(stats: &Stats, device: Option<IpAddr>, hour: u64) -> [u64; 2] {
    let (from, to) = (hour * history::HOUR, (hour + 1) * history::HOUR);
    match device {
        None => stats.wan.sum_range(from, to),
        Some(ip) => stats
            .devices
            .ring(&ip)
            .map_or([0, 0], |r| r.sum_range(from, to)),
    }
}

/// Rounded percent change from `earlier` (not zero) to `now`.
fn percent(now: u64, earlier: u64) -> i64 {
    let e = i128::from(earlier);
    let p = (i128::from(now) - e) * 100;
    let half = e / 2;
    let r = (if p >= 0 { p + half } else { p - half }) / e;
    i64::try_from(r).unwrap_or(i64::MAX)
}

/// The summary for `q` at `now`. The hour in progress comes from the live rings, every earlier
/// hour from the hourly cache (`Daily`): an hour with no line there is missing and counted as
/// such, never as zero. An hour belongs to the display day its start falls in (offsets are
/// whole quarter hours, so with one that is not a whole hour the edge hour straddles two
/// days). 24 h is the 24 hours ending with the current one, 7 d and 30 d are 7 and 30 display
/// days ending with today (partial). The change compares the last 24 h (or 7 d) of complete
/// hours with the same number of complete hours before them; the hour just ended is taken from
/// the rings when the cache was read before its line was written.
pub fn summary(daily: &Daily, stats: &Stats, now: u64, q: &Query, offset: UtcOffset) -> Summary {
    let off = offset.seconds();
    let h_now = now / history::HOUR;
    let local_day = |h: u64| (h as i64 * 3600 + off).div_euclid(DAY as i64);
    let (day_count, shift) = match q.range {
        Range::H24 => (0, 24),
        Range::D7 => (7, 168),
        Range::D30 => (30, 0),
    };
    let first = if day_count == 0 {
        h_now.saturating_sub(23)
    } else {
        let start = (local_day(h_now) - (day_count - 1)) * DAY as i64 - off;
        u64::try_from(start).map_or(0, |s| s.div_ceil(history::HOUR))
    };
    let pick = |x: &daily::Hour| match q.device {
        None => x.wan,
        Some(ip) => x.device(&ip),
    };
    let value = |h: u64| -> Option<[u64; 2]> {
        if h == h_now {
            Some(live_hour(stats, q.device, h))
        } else if let Some(x) = daily.hour(h) {
            Some(pick(x))
        } else if h + 1 == h_now
            && history::total(
                stats
                    .wan
                    .sum_range(h * history::HOUR, h_now * history::HOUR),
            ) > 0
        {
            // The hour just ended and the cache was read before the sampler wrote its line:
            // the rings (24 h) still hold it. An hour with no WAN traffic stays missing, as
            // nothing tells a quiet hour from one that was never counted.
            Some(live_hour(stats, q.device, h))
        } else {
            None
        }
    };
    let slots: Vec<HourSlot> = (first..=h_now)
        .map(|hour| HourSlot {
            hour,
            value: value(hour),
        })
        .collect();
    let present = slots.iter().filter(|s| s.value.is_some()).count();
    let total = slots
        .iter()
        .filter_map(|s| s.value)
        .fold([0, 0], daily::add);
    let mut days: Vec<DayTotal> = Vec::new();
    if day_count > 0 {
        for s in &slots {
            let day = local_day(s.hour);
            if days.last().is_none_or(|d| d.day != day) {
                days.push(DayTotal {
                    day,
                    total: [0, 0],
                    present: 0,
                    hours: 0,
                });
            }
            if let Some(d) = days.last_mut() {
                d.hours += 1;
                if let Some(v) = s.value {
                    d.total = daily::add(d.total, v);
                    d.present += 1;
                }
            }
        }
    }
    let days_covered = days.iter().filter(|d| d.present > 0).count();
    // The first busiest one wins a tie.
    let busiest = |items: Vec<(String, [u64; 2])>| {
        let mut best: Option<(String, [u64; 2])> = None;
        for (label, t) in items {
            if history::total(t) > 0
                && best
                    .as_ref()
                    .is_none_or(|(_, b)| history::total(t) > history::total(*b))
            {
                best = Some((label, t));
            }
        }
        best.map(|(label, t)| format!("{label}, {}", bytes(history::total(t))))
    };
    let (peak_label, peak) = if day_count == 0 {
        (
            "Busiest hour",
            busiest(
                slots
                    .iter()
                    .filter_map(|s| Some((local_time(s.hour * history::HOUR, off), s.value?)))
                    .collect(),
            ),
        )
    } else {
        (
            "Busiest day",
            busiest(
                days.iter()
                    .map(|d| {
                        let secs = u64::try_from(d.day).unwrap_or(0) * DAY;
                        (history::date_of(secs), d.total)
                    })
                    .collect(),
            ),
        )
    };
    let average = (day_count > 0 && days_covered > 0).then(|| {
        let avg = u128::from(history::total(total)) / days_covered as u128;
        format!("{} per day", bytes(u64::try_from(avg).unwrap_or(u64::MAX)))
    });
    // The last `shift` complete hours against the `shift` complete hours before them; the hour
    // in progress is in neither (it would bias the comparison). Every hour of both must be
    // present. The totals above may still include the hour in progress.
    let change = if shift == 0 {
        Change::NoEarlier
    } else if h_now < 2 * shift {
        Change::Incomplete
    } else {
        let sum_of = |from: u64, to: u64| -> Option<u64> {
            (from..=to)
                .map(value)
                .collect::<Option<Vec<[u64; 2]>>>()
                .map(|v| history::total(v.into_iter().fold([0, 0], daily::add)))
        };
        match (
            sum_of(h_now - shift, h_now - 1),
            sum_of(h_now - 2 * shift, h_now - shift - 1),
        ) {
            (Some(_), Some(0)) => Change::New,
            (Some(now_total), Some(before)) => Change::Percent(percent(now_total, before)),
            _ => Change::Incomplete,
        }
    };
    // The range links keep the direction (and the device); sort and page start again.
    let link = |range: Range| Query {
        range,
        sort: Sort::default(),
        page: 1,
        ..*q
    };
    Summary {
        range: q.range,
        range_label: q.range.label(),
        zone: offset.to_string(),
        links: Range::ALL
            .into_iter()
            .map(|r| RangeLink {
                label: r.label(),
                href: link(r).href(),
                current: r == q.range,
            })
            .collect(),
        total,
        total_text: bytes(history::total(total)),
        down_text: bytes(total[0]),
        up_text: bytes(total[1]),
        average,
        peak_label,
        peak,
        hours: slots.len(),
        present,
        missing: slots.len() - present,
        days_covered,
        slots,
        days,
        change,
        change_text: change.text(),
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
        // The device chart only: the WAN chart is the one under the summary.
        assert_eq!(html.matches("<svg").count(), 1);
        assert_eq!(html.matches("<polyline class=\"down\"").count(), 1);
        assert_eq!(html.matches("<polyline class=\"up\"").count(), 1);
        assert!(html.contains(
            "<title>host-a (192.0.2.10): download and upload per 10 minutes, last 24 hours</title>"
        ));
        assert!(html.contains("24-hour total: 1.0 kB down, 150 B up."));
        assert!(html.contains(
            "Peak 10-minute bucket: 900 B down, 100 B up, starting 2026-12-11 10:31 UTC."
        ));
        assert!(!html.contains("Solid line"));
        assert!(!html.contains("Scale:"));
        assert!(html.contains(">900 B per 10 minutes</text>"));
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
                core.stats.devices.add(&ip("192.0.2.10"), now - 60, 10, 10);
                page(&core.stats, now, true, None)
            })
            .render()
            .unwrap();
        assert!(!html.contains("<svg"));
        assert!(html.contains("Still collecting"));
        assert_plain_svg_page(&html);
    }

    #[test]
    fn one_device_view_has_the_chart_and_no_device_charts() {
        let (_d, t) = traffic();
        let now = T0;
        t.with_core(|core| {
            core.stats.devices.add(&ip("192.0.2.10"), now - 600, 5, 5);
            core.stats.devices.add(&ip("192.0.2.10"), now - 60, 5, 5);
        });
        let html = t.trends_at(now, Some(ip("192.0.2.10"))).render().unwrap();
        // One svg: the chart under the summary; no 24-hour or 30-day device chart.
        assert_eq!(html.matches("<svg").count(), 1);
        assert_eq!(html.matches("<polyline").count(), 0);
        assert!(html.contains("<h2>- (192.0.2.10)</h2>"));
        assert!(html.contains("All trends"));
        assert!(!html.contains("<h2>Last 30 days</h2>"));
        assert!(!html.contains("Busiest devices"));
        // A device with no traffic at all still gets its chart (hours with no line are no-data).
        let none = t.trends_at(now, Some(ip("192.0.2.99"))).render().unwrap();
        assert_eq!(none.matches("<svg").count(), 1);
        assert!(none.contains("192.0.2.99"));
        assert!(none.contains("class=\"nodata"));
    }

    #[test]
    fn a_name_with_markup_is_escaped_everywhere() {
        let (_d, t) = traffic();
        let now = T0;
        let bad = "<script>\"x\"</script>";
        t.with_core(|core| {
            core.stats.devices.add(&ip("192.0.2.10"), now - 600, 5, 5);
            core.stats.devices.add(&ip("192.0.2.10"), now - 60, 5, 5);
            core.stats.set_name(ip("192.0.2.10"), Some(bad.into()));
        });
        let render = |device: Option<IpAddr>| t.trends_at(now, device).render().unwrap();
        for html in [render(None), render(Some(ip("192.0.2.10")))] {
            assert!(!html.contains("<script"));
            assert!(!html.contains("\"x\""));
            assert!(html.contains("&#60;script&#62;&#34;x&#34;&#60;/script&#62; (192.0.2.10)"));
            // Inside the svg title too.
            assert!(html.contains("<title>&#60;script&#62;"));
            assert_plain_svg_page(&html);
        }
    }

    #[test]
    fn without_a_wan_interface_the_page_says_so() {
        let (_d, t) = traffic();
        let page = t.with_core(|core| page(&core.stats, T0, false, None));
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
        let date = history::date_of(T0 - back * DAY);
        let name = format!("{date}.jsonl");
        // `hour_line` writes the hour of T0's day; move it into the file's own day.
        let lines: Vec<String> = lines
            .iter()
            .map(|l| l.replace("\"2026-12-11T00:00Z\"", &format!("\"{date}T00:00Z\"")))
            .collect();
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
        // No 24-hour data: the charts are the one under the summary and the five devices of the
        // 30-day section (the WAN 30-day chart is gone).
        assert_eq!(html.matches("<svg").count(), 6);
        assert_eq!(m.matches("<svg").count(), 5);
        assert!(!m.contains("<title>WAN"));
        assert!(m.contains("30-day total: 8.0 kB down, 110 B up."));
        assert!(m.contains("Busiest day: 2026-11-12, 7.0 kB down, 10 B up."));
        assert!(!m.contains("Scale:"));
        assert!(!m.contains("Left bar of each day"));
        assert!(m.contains(">7.0 kB per day</text>"));
        assert!(m.contains(">2026-11-12</text>"));
        assert!(m.contains(">2026-12-11</text>"));
        assert!(m.contains("The bar for today, 2026-12-11, is partial"));
        assert!(m.contains("last read 2026-12-11 10:00 UTC"));
        // The first device: two days, two bars each; today's are the partial ones.
        let dev_svg = m
            .split("<svg")
            .nth(1)
            .unwrap()
            .split("</svg>")
            .next()
            .unwrap();
        // Four bars, the legend box and its two samples.
        assert_eq!(dev_svg.matches("<rect").count(), 7);
        assert_eq!(dev_svg.matches("class=\"down partial\"").count(), 1);
        assert_eq!(dev_svg.matches("class=\"up partial\"").count(), 1);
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
        // The one-device view has no 30-day section.
        let one = t.trends_at(T0, Some(ip("192.0.2.10"))).render().unwrap();
        assert!(!one.contains("<h2>Last 30 days</h2>"));
        assert!(!one.contains("No history file yet"));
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
        assert_eq!(m.matches("<svg").count(), 0);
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
            assert!(html.contains("<dt>Total</dt><dd>1.0 kB</dd>"));
        }
        // The next hour reads again.
        let next = t.trends_at(T0 + HOUR, None).render().unwrap();
        assert_eq!(t.daily_reads(), 2);
        assert!(month_part(&next).contains("No history file yet"));
    }

    #[test]
    fn one_device_view_charts_the_cache_and_says_when_it_is_folded() {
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
        let q7 = |device| Query {
            range: Range::D7,
            device: Some(ip(device)),
            ..Query::default()
        };
        let html = t.trends_with(T0, &q7("192.0.2.200")).render().unwrap();
        assert_plain_svg_page(&html);
        assert!(html.contains(&format!(
            "no 24-hour history of its own: the console keeps one for at most {} devices",
            history::MAX_DEVICES
        )));
        assert_eq!(html.matches("<svg").count(), 1);
        // The name is the one the history file gave the address.
        assert!(html.contains("<h2>host-z (192.0.2.200)</h2>"));
        assert!(html.contains("<dt>Total</dt><dd>4.4 kB</dd>"));
        // A device absent from the files: its chart shows zero, not an error.
        let none = t.trends_with(T0, &q7("192.0.2.99")).render().unwrap();
        assert_eq!(none.matches("<svg").count(), 1);
        assert!(none.contains("<dt>Total</dt><dd>0 B</dd>"));
    }

    #[test]
    fn without_a_wan_interface_there_is_no_wan_chart() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        write_day(&dir, 0, &[hour_line([5, 5], &[("192.0.2.10", None, 5, 5)])]);
        let html = t.trends_at(T0, None).render().unwrap();
        assert!(!html.contains("<h2>WAN</h2>"));
        assert!(html.contains("no WAN chart"));
        // The device of the 30-day section is the only chart.
        assert_eq!(html.matches("<svg").count(), 1);
        assert_eq!(month_part(&html).matches("<svg").count(), 1);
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

    /// The whole page (summary, chart, lists) after `fill_24h`.
    fn full_24h(t: &Traffic, now: u64, device: Option<IpAddr>) -> String {
        t.with_core(|core| fill_24h(&mut core.stats, now));
        t.trends_at(now, device).render().unwrap()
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
        // The four busiest devices (the WAN and device charts of 24 hours are the main chart now).
        let html = page_24h(&t, now, None);
        assert_plain_svg_page(&html);
        let charts = svgs(&html);
        assert_eq!(charts.len(), 4);
        for svg in charts {
            assert_labels(svg, "Download", "Upload", "per 10 minutes");
            assert!(svg.contains("<line class=\"key-down\""));
            assert!(svg.contains("<line class=\"key-up\""));
            assert!(svg.matches(" UTC</text>").count() >= 3);
        }
        assert!(!html.contains("Solid line"));
        assert!(!html.contains("Dashed line"));
        assert!(!html.contains("Scale:"));
        assert!(html.contains("24-hour total: "));
    }

    #[test]
    fn the_24_hour_wan_top_3_lists_the_three_busiest_devices() {
        let (_d, t) = traffic();
        let html = full_24h(&t, T0 + 3600, None);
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
        let one = full_24h(&t2, now, Some(ip("192.0.2.10")));
        let chart_a = "<h3><a href=\"/trends?device=192.0.2.10\">host-a (192.0.2.10)</a></h3>";
        let h4 = "Top 3 websites, last 24 hours</h4>";
        for list in [
            list_after(&overview, chart_a, h4),
            list_after(&one, "<h2>host-a (192.0.2.10)</h2>", h4),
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
        t2.with_core(|core| {
            core.stats.wan.add(now - 1200, 5, 5);
            core.stats.wan.add(now - 60, 5, 5);
            for a in ["192.0.2.10", "192.0.2.11"] {
                core.stats.devices.add(&ip(a), now - 60, 50, 5);
            }
        });
        let html = t2.trends_at(now, None).render().unwrap();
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
        });
        t.trends_at(now, None).render().unwrap()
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
        t.with_core(|core| {
            fill_24h(&mut core.stats, now);
            core.stats
                .set_name(ip("192.0.2.10"), Some("<i>a</i>&\"x\"".into()));
        });
        let html = t.trends_at(now, None).render().unwrap();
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
        // The four devices of the 30-day section (the WAN and device charts are the main chart).
        let html = t.trends_at(T0, None).render().unwrap();
        assert_plain_svg_page(&html);
        let m = month_part(&html);
        let charts = svgs(m);
        assert_eq!(charts.len(), 4);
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

    fn q30(device: Option<IpAddr>) -> Query {
        Query {
            range: Range::D30,
            device,
            ..Query::default()
        }
    }

    #[test]
    fn the_30_day_wan_top_3_lists_devices_and_the_other_line() {
        let (d, t) = traffic();
        write_month(&d);
        let html = t.trends_with(T0, &q30(None)).render().unwrap();
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 30 days</h4>");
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
        // The one-device view lists the busiest days of the range under its chart, as the weekday
        // and date of the display zone.
        let html = t
            .trends_with(T0, &q30(Some(ip("192.0.2.10"))))
            .render()
            .unwrap();
        let list = list_after(&html, "<h2>- (192.0.2.10)</h2>", h4);
        let label = |back: u64| chart::day_label(((T0 - back * DAY) / DAY) as i64);
        assert_order(
            list,
            &[
                &format!("<li>{}: 7.0 kB down, 0 B up</li>", label(2)),
                &format!("<li>{}: 5.0 kB down, 100 B up</li>", label(5)),
                &format!("<li>{}: 200 B down, 0 B up</li>", label(9)),
            ],
        );
        assert_eq!(list.matches("<li>").count(), 3);
    }

    #[test]
    fn a_30_day_top_3_without_devices_says_there_is_no_traffic_yet() {
        let (d, t) = traffic();
        write_day(&d, 0, &[hour_line([1000, 0], &[])]);
        // One day alone draws a chart with bars.
        let html = t.trends_with(T0, &q30(None)).render().unwrap();
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 30 days</h4>");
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
        let sets: Vec<(&str, &Vec<Label>)> = vec![
            ("24h device", &p24.devices[0].x_labels),
            ("30d device", &p30.month.devices[0].x_labels),
        ];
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
        let html = t.trends_with(T0, &q30(None)).render().unwrap();
        let list = list_after(&html, "<h2>WAN</h2>", "Top 3 devices, last 30 days</h4>");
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
                let dev = ip("192.0.2.10");
                core.stats.devices.add(&dev, now - 1200, 999_900_000_000, 5);
                core.stats.devices.add(&dev, now - 60, 5, 5);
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
        for (html, first_max) in [(html24.as_str(), "1.0 MB"), (m, "7.0 kB")] {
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
            // The busiest device: 0, 1/4, 1/2, 3/4 and the full scale, from the same maximum.
            assert!(charts[0].contains(&format!(">{first_max}</text>")));
        }
        assert!(seen >= 8);
        // 24 hours: host-a, maximum 1.0 MB (largest bucket); the labels run from 0 up to it.
        assert_order(
            svgs(&html24)[0],
            &[
                ">0</text>",
                ">250.0 kB</text>",
                ">500.0 kB</text>",
                ">750.0 kB</text>",
                ">1.0 MB</text>",
            ],
        );
        // The chart under the summary has its five grid lines and labels too.
        let (_d3, t3) = traffic();
        let full = full_24h(&t3, now, None);
        let main = svgs(&full)[0];
        assert_eq!(main.matches("<line class=\"grid\"").count(), 5);
        assert_eq!(
            main.matches("<text class=\"ylab t-end central\"").count(),
            5
        );
    }

    // ---- Query, summary ----

    const NOW: u64 = T0 + 120;

    fn q(raw: &str) -> Query {
        Query::parse(Some(raw))
    }

    #[test]
    fn query_defaults_for_nothing_and_for_bad_input() {
        let d = Query::default();
        assert_eq!(
            d,
            Query {
                range: Range::H24,
                dir: Dir::Total,
                device: None,
                sort: Sort::Total,
                page: 1
            }
        );
        assert_eq!(Query::parse(None), d);
        assert_eq!(q(""), d);
        let long = format!("x={}&range=7d", "a".repeat(MAX_QUERY));
        let at_limit = format!("range=7d&x={}", "a".repeat(MAX_QUERY - "range=7d&x=".len()));
        assert_eq!(at_limit.len(), MAX_QUERY);
        assert_eq!(q(&at_limit).range, Range::D7);
        let over_limit = format!("{at_limit}a");
        for raw in [
            "x=1&y=2&=&&&=range",
            "range=1y&dir=sideways&sort=size&device=host-a",
            "range=&dir=&sort=&device=&page=",
            "range=24H&dir=TOTAL&sort=Name",
            "range=7d%00&range",
            "page=0",
            "page=5",
            "page=-1",
            "page=99999999999",
            "page=01",
            "page=%2B1",
            "page=1.0",
            "page=%",
            "page=%zz",
            "device=192.0.2",
            "device=192.0.2.1/24",
            "device=999.0.0.1",
            "device=%C3%28",
            "device=",
            long.as_str(),
            over_limit.as_str(),
            // Conflicting repeats fall back, even with a valid last value.
            "range=7d&range=30d",
            "range=7d&range=30d&range=7d",
            "page=2&page=3",
            "device=192.0.2.1&device=192.0.2.2",
        ] {
            assert_eq!(q(raw), d, "{raw}");
        }
        // The same value twice is not a conflict.
        assert_eq!(q("range=7d&range=7d").range, Range::D7);
        // One bad key does not spoil the others.
        let mixed = q("range=7d&dir=bad&page=9&sort=name");
        assert_eq!(
            (mixed.range, mixed.dir, mixed.page, mixed.sort),
            (Range::D7, Dir::Total, 1, Sort::Name)
        );
    }

    #[test]
    fn query_parses_every_valid_value() {
        for (s, r) in [("24h", Range::H24), ("7d", Range::D7), ("30d", Range::D30)] {
            assert_eq!(q(&format!("range={s}")).range, r);
            assert_eq!(r.as_str(), s);
        }
        for (s, v) in [("total", Dir::Total), ("down", Dir::Down), ("up", Dir::Up)] {
            assert_eq!(q(&format!("dir={s}")).dir, v);
        }
        for (s, v) in [
            ("total", Sort::Total),
            ("down", Sort::Down),
            ("up", Sort::Up),
            ("name", Sort::Name),
        ] {
            assert_eq!(q(&format!("sort={s}")).sort, v);
        }
        for p in 1..=4u8 {
            assert_eq!(q(&format!("page={p}")).page, p);
        }
        assert_eq!(q("device=192.0.2.10").device, Some(ip("192.0.2.10")));
        assert_eq!(q("device=2001:db8::a").device, Some(ip("2001:db8::a")));
        assert_eq!(
            q("device=2001%3Adb8%3A%3Aa").device,
            Some(ip("2001:db8::a"))
        );
        assert_eq!(
            q("device=2001%3adb8%3a%3aa").device,
            Some(ip("2001:db8::a"))
        );
        let all = q("page=3&sort=up&device=192.0.2.10&dir=down&range=30d&other=1");
        assert_eq!(
            all,
            Query {
                range: Range::D30,
                dir: Dir::Down,
                device: Some(ip("192.0.2.10")),
                sort: Sort::Up,
                page: 3
            }
        );
        assert_eq!(
            all.href(),
            "/trends?range=30d&dir=down&device=192.0.2.10&sort=up&page=3"
        );
        assert_eq!(Query::default().href(), "/trends");
        assert_eq!(Query::parse(Some(&all.href()[8..])), all);
    }

    #[test]
    fn no_raw_query_text_reaches_the_page() {
        let (_d, t) = traffic();
        let raw = "range=MARK<b>1&dir=MARK<i>2&device=MARK<u>3&sort=MARK\"4&page=MARK<s>5&MARK=<p>";
        let page = t.trends_with(NOW, &q(raw));
        let html = page.render().unwrap();
        assert_plain_svg_page(&html);
        for text in ["MARK", "<b>", "<i>", "<u>", "<s>"] {
            assert!(!html.contains(text), "{text}");
        }
        // A device that is an address is shown as that address, and nothing else.
        let html = t
            .trends_with(NOW, &q("device=2001%3Adb8%3A%3Aa&range=<b>"))
            .render()
            .unwrap();
        assert!(html.contains("2001:db8::a"));
        assert!(!html.contains("<b>") && !html.contains("%3A"));
    }

    fn mk_daily(hours: Vec<(u64, [u64; 2])>) -> Daily {
        let mut hours: Vec<daily::Hour> = hours
            .into_iter()
            .map(|(hour, wan)| daily::Hour {
                hour,
                wan,
                ..daily::Hour::default()
            })
            .collect();
        hours.sort_by_key(|h| h.hour);
        Daily {
            hour: NOW / HOUR,
            read_at: NOW,
            today: (NOW / DAY) as i64,
            hours,
            files: 1,
            ..Daily::default()
        }
    }

    /// `[from, to]` (epoch hours), every hour with `v`.
    fn span(from: u64, to: u64, v: [u64; 2]) -> Vec<(u64, [u64; 2])> {
        (from..=to).map(|h| (h, v)).collect()
    }

    fn live(stats: &mut Stats, down: u64, up: u64) {
        stats.wan.add(NOW - 30, down, up);
    }

    fn sum(q: &Query, daily: &Daily, stats: &Stats, off: &str) -> Summary {
        summary(daily, stats, NOW, q, UtcOffset::parse(off).unwrap())
    }

    #[test]
    fn the_24_hour_summary_counts_the_live_hour_and_the_cache() {
        let hn = NOW / HOUR;
        let mut hours = span(hn - 24, hn - 1, [1000, 100]);
        hours.retain(|(h, _)| *h != hn - 5);
        hours.push((hn - 5, [5000, 500]));
        hours.extend(span(hn - 48, hn - 25, [500, 0]));
        let d = mk_daily(hours);
        let mut stats = Stats::default();
        live(&mut stats, 200, 20);
        let s = sum(&Query::default(), &d, &stats, "+00:00");
        assert_eq!((s.hours, s.present, s.missing), (24, 24, 0));
        assert_eq!(s.total, [27_200, 2_720]);
        assert_eq!(s.total_text, "29.9 kB");
        assert_eq!(
            (s.down_text.as_str(), s.up_text.as_str()),
            ("27.2 kB", "2.7 kB")
        );
        assert_eq!(s.zone, "UTC");
        assert!(s.average.is_none());
        assert_eq!(s.peak_label, "Busiest hour");
        // hn - 5 is 05:00 (10:00 now, hour 10 in progress).
        assert_eq!(s.peak.as_deref(), Some("2026-12-11 05:00, 5.5 kB"));
        // Last 24 complete hours: 30 800; the 24 before: 12 000; up 156.67 %, rounded.
        assert_eq!(s.change, Change::Percent(157));
        assert_eq!(s.change_text, "up 157% from the earlier period");
        assert!(s.days.is_empty());
        assert_eq!(s.slots.len(), 24);
        assert_eq!(s.slots[23].value, Some([200, 20]));
        // The same at +05:30: the peak hour is named in the zone, the sums do not move.
        let z = sum(&Query::default(), &d, &stats, "+05:30");
        assert_eq!(z.total, s.total);
        assert_eq!(z.peak.as_deref(), Some("2026-12-11 10:30, 5.5 kB"));
        assert_eq!(z.zone, "UTC+05:30");
        // One device: its own numbers, an hour without it counts as zero (present).
        let mut d2 = d.clone();
        let i = d2.hours.iter().position(|h| h.hour == hn - 3).unwrap();
        d2.hours[i].devices.push((ip("192.0.2.10"), [40, 8]));
        let dev = Query {
            device: Some(ip("192.0.2.10")),
            ..Query::default()
        };
        let sd = sum(&dev, &d2, &stats, "+00:00");
        assert_eq!((sd.total, sd.present), ([40, 8], 24));
        assert_eq!(sd.peak.as_deref(), Some("2026-12-11 07:00, 48 B"));
    }

    #[test]
    fn days_are_cut_at_the_display_offset_and_agree_with_the_hours() {
        let hn = NOW / HOUR;
        let hour = |s: &str| daily::parse_hour(s).unwrap();
        let (a, b) = (hour("2026-12-10T20:00Z"), hour("2026-12-10T07:00Z"));
        let mut hours = span(hn - 24 * 12, hn - 1, [1, 0]);
        for h in &mut hours {
            if h.0 == a {
                h.1 = [1001, 0];
            }
            if h.0 == b {
                h.1 = [501, 0];
            }
        }
        let d = mk_daily(hours);
        let mut stats = Stats::default();
        live(&mut stats, 7, 0);
        let q7 = Query {
            range: Range::D7,
            ..Query::default()
        };
        let d0 = (NOW / DAY) as i64;
        let day = |s: &Summary, back: i64| *s.days.iter().find(|x| x.day == d0 - back).unwrap();
        // UTC: 10 hours of today (00 to 09) and the live one; Dec 10 whole, with both hours.
        let utc = sum(&q7, &d, &stats, "+00:00");
        assert_eq!(utc.days.len(), 7);
        assert_eq!(day(&utc, 0).total, [10 + 7, 0]);
        assert_eq!(day(&utc, 0).present, 11);
        assert_eq!(day(&utc, 1).total, [24 + 1000 + 500, 0]);
        assert_eq!(day(&utc, 2).total, [24, 0]);
        // +05:30: an hour belongs to the day its start falls in there; 20:00Z is 01:30 on Dec 11.
        let east = sum(&q7, &d, &stats, "+05:30");
        assert_eq!(day(&east, 0).total, [15 + 1000 + 7, 0]);
        assert_eq!(day(&east, 0).present, 16);
        assert_eq!(day(&east, 1).total, [24 + 500, 0]);
        assert_eq!(day(&east, 2).total, [24, 0]);
        // -08:00: 07:00Z is 23:00 on Dec 9; 20:00Z is 12:00 on Dec 10.
        let west = sum(&q7, &d, &stats, "-08:00");
        assert_eq!(day(&west, 0).total, [2 + 7, 0]);
        assert_eq!(day(&west, 1).total, [24 + 1000, 0]);
        assert_eq!(day(&west, 2).total, [24 + 500, 0]);
        // Every zone: the total is the sum of the days and of the hourly lines in the range.
        for s in [&utc, &east, &west] {
            let by_days = s.days.iter().fold([0, 0], |x, y| daily::add(x, y.total));
            let by_slots = s
                .slots
                .iter()
                .filter_map(|x| x.value)
                .fold([0, 0], daily::add);
            assert_eq!((s.total, by_slots), (by_days, by_days));
            assert_eq!(s.days_covered, 7);
            assert_eq!(s.missing, 0);
        }
        assert_eq!(utc.peak_label, "Busiest day");
        assert_eq!(utc.peak.as_deref(), Some("2026-12-10, 1.5 kB"));
        assert_eq!(east.peak.as_deref(), Some("2026-12-11, 1.0 kB"));
        assert_eq!(west.peak.as_deref(), Some("2026-12-10, 1.0 kB"));
        // The average is the total over the days covered.
        assert_eq!(utc.average.as_deref(), Some("237 B per day"));
        assert_eq!(west.zone, "UTC-08:00");
    }

    #[test]
    fn the_30_day_summary_for_the_wan_and_for_one_device() {
        let hn = NOW / HOUR;
        let dec10 = daily::parse_hour("2026-12-10T00:00Z").unwrap();
        let mut d = mk_daily(span(hn - 24 * 35, hn - 1, [10, 10]));
        for h in &mut d.hours {
            if (dec10..dec10 + 24).contains(&h.hour) {
                h.devices.push((ip("192.0.2.10"), [3, 1]));
            }
        }
        let mut stats = Stats::default();
        live(&mut stats, 7, 0);
        let q30 = Query {
            range: Range::D30,
            ..Query::default()
        };
        let s = sum(&q30, &d, &stats, "+00:00");
        // 2026-11-12 00:00Z to 2026-12-11 09:00Z: 29 days and 10 hours, and the live hour.
        assert_eq!(
            (s.hours, s.present, s.missing),
            (29 * 24 + 11, 29 * 24 + 11, 0)
        );
        assert_eq!(s.total, [10 * 706 + 7, 10 * 706]);
        assert_eq!(s.days.len(), 30);
        assert_eq!(s.average.as_deref(), Some("470 B per day"));
        assert_eq!(s.change, Change::NoEarlier);
        assert!(s.change_text.contains("no earlier period to compare"));
        let dev = Query {
            device: Some(ip("192.0.2.10")),
            ..q30
        };
        let sd = sum(&dev, &d, &stats, "+00:00");
        assert_eq!(sd.total, [72, 24]);
        assert_eq!(sd.present, 29 * 24 + 11);
        assert_eq!(sd.average.as_deref(), Some("3 B per day"));
        assert_eq!(sd.peak.as_deref(), Some("2026-12-10, 96 B"));
        assert_eq!(sd.change, Change::NoEarlier);
    }

    #[test]
    fn the_change_needs_a_complete_earlier_period() {
        let hn = NOW / HOUR;
        let mut stats = Stats::default();
        live(&mut stats, 100, 0);
        let day = |n: u64| {
            let mut h = span(hn - 24, hn - 1, [100, 0]);
            h.extend(span(hn - 48, hn - 25, [n, 0]));
            h
        };
        // Complete: earlier 24 x 50 = 1 200; now 2 300 + 100: up 100 %.
        let d = mk_daily(day(50));
        let s = sum(&Query::default(), &d, &stats, "+00:00");
        assert_eq!(s.change, Change::Percent(100));
        // One earlier hour missing: no change shown, and the page says why.
        let mut gap = day(50);
        gap.retain(|(h, _)| *h != hn - 30);
        let s = sum(&Query::default(), &mk_daily(gap), &stats, "+00:00");
        assert_eq!(s.change, Change::Incomplete);
        assert!(s.change_text.contains("no history line"));
        // The oldest and the newest hour of the earlier period count too.
        for edge in [hn - 48, hn - 25, hn - 24, hn - 10, hn - 1] {
            let mut gap = day(50);
            gap.retain(|(h, _)| *h != edge);
            let s = sum(&Query::default(), &mk_daily(gap), &stats, "+00:00");
            assert_eq!(s.change, Change::Incomplete, "{edge}");
        }
        // The whole earlier period is missing.
        let s = sum(
            &Query::default(),
            &mk_daily(span(hn - 24, hn - 1, [1, 1])),
            &stats,
            "+00:00",
        );
        assert_eq!(s.change, Change::Incomplete);
        // A zero earlier total is "new", never a division.
        let s = sum(&Query::default(), &mk_daily(day(0)), &stats, "+00:00");
        assert_eq!(s.change, Change::New);
        assert!(s.change_text.starts_with("new"));
        // Both zero: still "new" (nothing to divide by).
        let empty = Stats::default();
        let s = sum(
            &Query::default(),
            &mk_daily(span(hn - 48, hn - 1, [0, 0])),
            &empty,
            "+00:00",
        );
        assert_eq!(s.change, Change::New);
        // A counter reset is a smaller hour after a larger one: sums only, no underflow.
        let mut reset = span(hn - 24, hn - 1, [200, 0]);
        reset.extend(span(hn - 48, hn - 37, [200, 0]));
        reset.extend(span(hn - 36, hn - 25, [5, 0]));
        let s = sum(&Query::default(), &mk_daily(reset), &empty, "+00:00");
        // Earlier 12 x 200 + 12 x 5 = 2 460; now 24 x 200 = 4 800: up 95 %.
        assert_eq!(s.change, Change::Percent(95));
        // Down, and saturating numbers.
        let s = sum(&Query::default(), &mk_daily(day(1000)), &stats, "+00:00");
        assert_eq!(s.change, Change::Percent(-90));
        let huge = [u64::MAX, u64::MAX];
        let mut big = span(hn - 24, hn - 1, huge);
        big.extend(span(hn - 48, hn - 25, huge));
        let s = sum(&Query::default(), &mk_daily(big), &stats, "+00:00");
        assert_eq!(s.total, [u64::MAX, u64::MAX]);
        assert_eq!(s.change, Change::Percent(0));
    }

    #[test]
    fn the_7_day_change_compares_the_same_hours_a_week_earlier() {
        let hn = NOW / HOUR;
        let mut stats = Stats::default();
        live(&mut stats, 10, 0);
        let q7 = Query {
            range: Range::D7,
            ..Query::default()
        };
        // 7 days ending today at 10:00Z start at 2026-12-05 00:00Z: first = hn - 6 * 24 - 10.
        let first = hn - 6 * 24 - 10;
        let mut hours = span(hn - 168, hn - 1, [10, 0]);
        hours.extend(span(hn - 336, hn - 169, [5, 0]));
        let s = sum(&q7, &mk_daily(hours.clone()), &stats, "+00:00");
        assert_eq!(s.hours as u64, hn - first + 1);
        // Range total: 154 past hours x 10 + 10 live = 1 550; the change: 168 x 10 against 168 x 5.
        assert_eq!(s.total, [1550, 0]);
        assert_eq!(s.change, Change::Percent(100));
        let mut gap = hours.clone();
        gap.retain(|(h, _)| *h != hn - 336);
        let s = sum(&q7, &mk_daily(gap), &stats, "+00:00");
        assert_eq!(s.change, Change::Incomplete);
        // Less history than a week and a week: nothing to compare, no panic near the epoch.
        let s = summary(
            &Daily::default(),
            &Stats::default(),
            3 * HOUR,
            &q7,
            UtcOffset::UTC,
        );
        assert_eq!(s.change, Change::Incomplete);
    }

    #[test]
    fn missing_hours_are_counted_not_shown_as_zero() {
        let hn = NOW / HOUR;
        let mut hours = span(hn - 23, hn - 1, [100, 10]);
        for gone in [hn - 2, hn - 9, hn - 23] {
            hours.retain(|(h, _)| *h != gone);
        }
        let stats = Stats::default();
        let s = sum(&Query::default(), &mk_daily(hours), &stats, "+00:00");
        assert_eq!((s.hours, s.present, s.missing), (24, 21, 3));
        assert_eq!(s.total, [2000, 200]);
        let none: Vec<u64> = s
            .slots
            .iter()
            .filter(|x| x.value.is_none())
            .map(|x| x.hour)
            .collect();
        assert_eq!(none, vec![hn - 23, hn - 9, hn - 2]);
        // A present hour of zero is not missing.
        let mut z = span(hn - 23, hn - 1, [0, 0]);
        z.retain(|(h, _)| *h != hn - 4);
        let s = sum(&Query::default(), &mk_daily(z), &stats, "+00:00");
        assert_eq!((s.present, s.missing, s.total), (23, 1, [0, 0]));
        assert!(s.peak.is_none());
        // Nothing at all: only the live hour is present.
        let s = sum(&Query::default(), &Daily::default(), &stats, "+00:00");
        assert_eq!((s.present, s.missing), (1, 23));
    }

    #[test]
    fn the_page_shows_the_summary_first_with_the_zone_and_the_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            wan_if: Some("eth0".into()),
            display_utc_offset: UtcOffset::parse("+05:30").unwrap(),
            ..TrafficConfig::default()
        });
        write_day(
            &dir,
            0,
            &[hour_line([3000, 500], &[("192.0.2.10", None, 40, 8)])],
        );
        let html = t.trends_at(NOW, None).render().unwrap();
        assert_plain_svg_page(&html);
        let at = |s: &str| html.find(s).unwrap_or_else(|| panic!("{s}"));
        assert!(at("<h2>Summary</h2>") < at("<h2>WAN</h2>"));
        assert!(at("<h1>Trends</h1>") < at("<h2>Summary</h2>"));
        assert!(html.contains("Last 24 hours, times in UTC+05:30."));
        assert!(html.contains("<dt>Total</dt><dd>3.5 kB</dd>"));
        assert!(html.contains("<dt>Download</dt><dd>3.0 kB</dd>"));
        assert!(html.contains("<dt>Upload</dt><dd>500 B</dd>"));
        assert!(html.contains("<dt>Busiest hour</dt><dd>2026-12-11 05:30, 3.5 kB</dd>"));
        // Only the 00:00Z hour and the live one have data: 22 of 24 hours have no line.
        assert!(html.contains(
            "2 of 24 hours have data; 22 hours have no history line and are not counted"
        ));
        assert!(html.contains("no history line"));
        assert!(html.contains("<strong>Last 24 hours</strong>"));
        assert!(html.contains("<a href=\"/trends?range=7d\">Last 7 days</a>"));
        assert!(html.contains("<a href=\"/trends?range=30d\">Last 30 days</a>"));
        // The zone is named once, the old UTC note is gone; the chart and the 30-day section of
        // the busiest devices are there.
        assert_eq!(html.matches("times in ").count(), 1);
        assert!(!html.contains("10-minute buckets, times in UTC"));
        assert!(html.contains("<h2>Last 30 days</h2>"));
        assert!(html.contains("30-day total: 40 B down, 8 B up."));
        // The links of one device keep the device.
        let one = t
            .trends_with(
                NOW,
                &Query {
                    device: Some(ip("192.0.2.10")),
                    range: Range::D7,
                    ..Query::default()
                },
            )
            .render()
            .unwrap();
        assert!(one.contains("<strong>Last 7 days</strong>"));
        assert!(one.contains("<a href=\"/trends?device=192.0.2.10\">Last 24 hours</a>"));
        assert!(
            one.contains("<a href=\"/trends?range=30d&#38;device=192.0.2.10\">Last 30 days</a>")
        );
        assert!(one.contains("<dt>Total</dt><dd>48 B</dd>"));
    }

    #[test]
    fn a_page_request_opens_no_history_file_once_the_cache_is_current() {
        let (d, t) = traffic();
        write_day(&d, 0, &[hour_line([1_000, 0], &[])]);
        let a = t.trends_with(NOW, &Query::default());
        assert_eq!(t.daily_reads(), 1);
        std::fs::remove_dir_all(d.path().join("history")).unwrap();
        for raw in [
            "range=7d",
            "range=30d&device=192.0.2.10",
            "dir=up&sort=name&page=2",
            "",
        ] {
            let page = t.trends_with(NOW + 600, &q(raw));
            assert!(page.summary.is_some(), "{raw}");
            assert!(page.render().unwrap().contains("<h2>Summary</h2>"));
        }
        assert_eq!(t.daily_reads(), 1);
        assert!(a.summary.unwrap().present >= 2);
        // The next hour reads once more.
        t.trends_with(NOW + HOUR, &Query::default());
        assert_eq!(t.daily_reads(), 2);
    }

    #[test]
    fn the_hour_just_ended_comes_from_the_rings_when_the_cache_lacks_it() {
        let hn = NOW / HOUR;
        // A cache read before the sampler wrote hour hn - 1.
        let mut hours = span(hn - 24, hn - 2, [100, 10]);
        hours.extend(span(hn - 48, hn - 25, [50, 5]));
        let d = mk_daily(hours);
        let mut stats = Stats::default();
        // Traffic counted in the last minutes of hour hn - 1, and some in the hour in progress.
        stats.wan.add(hn * HOUR - 120, 400, 40);
        live(&mut stats, 7, 0);
        let s = sum(&Query::default(), &d, &stats, "+00:00");
        assert_eq!((s.present, s.missing), (24, 0));
        assert_eq!(s.slots[22].hour, hn - 1);
        assert_eq!(s.slots[22].value, Some([400, 40]));
        assert_eq!(s.total, [22 * 100 + 400 + 7, 22 * 10 + 40]);
        // The change counts that hour too: 23 x 100 + 400 = 2 700 + 253 against 24 x 55.
        assert!(matches!(s.change, Change::Percent(_)), "{:?}", s.change);
        // A device has no WAN-style gap: its ring has nothing, the hour is present as zero.
        let dev = Query {
            device: Some(ip("192.0.2.10")),
            ..Query::default()
        };
        let sd = sum(&dev, &d, &stats, "+00:00");
        assert_eq!(sd.slots[22].value, Some([0, 0]));
        // No traffic in the rings for that hour: it stays missing, never zero.
        let s = sum(&Query::default(), &d, &Stats::default(), "+00:00");
        assert_eq!((s.present, s.missing), (23, 1));
        assert_eq!(s.slots[22].value, None);
        assert_eq!(s.change, Change::Incomplete);
        // An older hour missing from the cache is not taken from the rings.
        let mut stats = Stats::default();
        stats.wan.add((hn - 5) * HOUR + 60, 9, 9);
        let mut gap = span(hn - 24, hn - 1, [100, 10]);
        gap.retain(|(h, _)| *h != hn - 5);
        let s = sum(&Query::default(), &mk_daily(gap), &stats, "+00:00");
        assert_eq!(s.slots[18].value, None);
    }

    #[test]
    fn the_change_compares_complete_hours_not_the_hour_in_progress() {
        let hn = NOW / HOUR;
        let mut hours = span(hn - 24, hn - 1, [100, 0]);
        hours.extend(span(hn - 48, hn - 25, [50, 0]));
        let d = mk_daily(hours);
        let mut quiet = Stats::default();
        live(&mut quiet, 1, 0);
        let mut busy = Stats::default();
        live(&mut busy, 5_000_000, 0);
        let a = sum(&Query::default(), &d, &quiet, "+00:00");
        let b = sum(&Query::default(), &d, &busy, "+00:00");
        // The totals include the hour in progress, the change does not: 2 400 against 1 200.
        assert_eq!(a.total, [2300 + 1, 0]);
        assert_eq!(b.total, [2300 + 5_000_000, 0]);
        assert_eq!(a.change, Change::Percent(100));
        assert_eq!(b.change, Change::Percent(100));
    }

    /// One file a day for 31 days (today up to 09:00), every hour of it.
    fn write_every_hour(hist: &std::path::Path) {
        std::fs::create_dir_all(hist).unwrap();
        for back in 0..=30u64 {
            let date = history::date_of(T0 - back * DAY);
            let hours = if back == 0 { 10 } else { 24 };
            let text: String = (0..hours)
                .map(|h| {
                    format!(
                        "{}\n",
                        serde_json::json!({
                            "hour": format!("{date}T{h:02}:00Z"),
                            "wan": {"in": 10, "out": 1},
                            "devices": [],
                        })
                    )
                })
                .collect();
            std::fs::write(hist.join(format!("{date}.jsonl")), text).unwrap();
        }
    }

    #[test]
    fn the_30_day_range_in_any_zone_finds_its_first_hours_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let hist = dir.path().join("history");
        write_every_hour(&hist);
        let d = daily::read(&hist, NOW);
        assert_eq!(d.files, 31);
        assert!(d.within_bounds());
        let q30 = Query {
            range: Range::D30,
            ..Query::default()
        };
        for off in ["+00:00", "+05:30", "-08:00", "+14:00", "-12:00", "+05:45"] {
            let s = sum(&q30, &d, &Stats::default(), off);
            assert_eq!(s.days.len(), 30, "{off}");
            assert_eq!(s.missing, 0, "{off}");
            assert_eq!(s.present, s.hours, "{off}");
            assert!(s.slots.iter().all(|x| x.value.is_some()), "{off}");
        }
        // +05:30: the first display day starts at 18:30Z two UTC days before the 30th file.
        let s = sum(&q30, &d, &Stats::default(), "+05:30");
        assert_eq!(
            s.slots[0].hour,
            daily::parse_hour("2026-11-11T19:00Z").unwrap()
        );
        // The extra file is not shown by the 30-day section by UTC day.
        let m = month(&d, &Stats::default(), None);
        assert!(!m.no_files);
    }

    #[test]
    fn the_wan_top_names_come_from_the_name_map_and_the_work_is_bounded() {
        // 30 days x 24 hours x 64 devices, every address different: 46 080 devices.
        let today = (NOW / DAY) as i64;
        let first_hour = (today as u64 - 29) * 24;
        let mut hours = Vec::new();
        let mut n: u128 = 0;
        for h in 0..720u64 {
            let mut devices = Vec::new();
            for _ in 0..history::MAX_DEVICES {
                n += 1;
                let addr = IpAddr::V6(std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) | n));
                devices.push((addr, [n as u64, 0]));
            }
            hours.push(daily::Hour {
                hour: first_hour + h,
                devices,
                ..daily::Hour::default()
            });
        }
        let biggest = IpAddr::V6(std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) | n));
        let mut d = mk_daily(Vec::new());
        d.hours = hours;
        d.names.insert(biggest, "host-top".to_string());
        SERIES_CALLS.with(|c| c.set(0));
        let m = month(&d, &Stats::default(), None);
        // Only the five charts of the busiest devices read the hours again, none for the names.
        assert_eq!(SERIES_CALLS.with(|c| c.get()), TOP_DEVICES);
        assert_eq!(m.devices.len(), TOP_DEVICES);
        // The one-device view has no 30-day chart: no pass at all.
        SERIES_CALLS.with(|c| c.set(0));
        let one = month(&d, &Stats::default(), Some(biggest));
        assert_eq!(SERIES_CALLS.with(|c| c.get()), 0);
        assert!(one.devices.is_empty() && !one.no_files);
        // The WAN top of the 30-day range: one bounded pass over the hours, the name from the
        // name map, entries cut to the three that are shown.
        let q30 = Query {
            range: Range::D30,
            ..Query::default()
        };
        let s = summary(&d, &Stats::default(), NOW, &q30, UtcOffset::UTC);
        let (from, to) = (s.slots[0].hour, s.slots[s.slots.len() - 1].hour);
        // The hour in progress is not in the cache: the biggest device of the range is the last
        // one of the hour before it.
        let in_range = (to - 1 - first_hour + 1) as u128 * history::MAX_DEVICES as u128;
        let best = IpAddr::V6(std::net::Ipv6Addr::from((0x2001_0db8u128 << 96) | in_range));
        d.names.insert(best, "host-top".to_string());
        let top = chart::devices_top(&d, &Stats::default(), from, to, "Top 3 devices");
        assert_eq!(top.entries.len(), TOP_N);
        assert_eq!(top.entries[0].label, format!("host-top ({best})"));
        assert!(top.entries[1].label.starts_with("- ("));
        // An empty or reversed range gives an empty list and no panic.
        assert!(chart::devices_top(&d, &Stats::default(), to, from, "x")
            .entries
            .is_empty());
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

    // ---- The chart under the summary ----

    /// A chart from a summary alone (it needs nothing else), WAN heading, no list.
    fn chart_of(s: &Summary, q: &Query, off: i64) -> RangeChart {
        chart::build_chart(
            s,
            q,
            off,
            "WAN".to_string(),
            plain_top("List", Vec::new()),
            String::new(),
        )
    }

    fn num(s: &str) -> f64 {
        s.parse().unwrap()
    }

    /// A page with `c` as its chart, rendered.
    fn page_with(c: RangeChart) -> String {
        let mut p = page(&Stats::default(), NOW, true, None);
        p.chart = Some(c);
        p.render().unwrap()
    }

    #[test]
    fn the_chart_has_one_bar_per_period_for_every_range_and_direction() {
        let hn = NOW / HOUR;
        let d = mk_daily(span(hn - 24 * 35, hn - 1, [3000, 1000]));
        let mut stats = Stats::default();
        live(&mut stats, 600, 200);
        for (range, bars) in [(Range::H24, 24), (Range::D7, 7), (Range::D30, 30)] {
            for dir in [Dir::Total, Dir::Down, Dir::Up] {
                let q = Query {
                    range,
                    dir,
                    ..Query::default()
                };
                let s = sum(&q, &d, &stats, "+00:00");
                let c = chart_of(&s, &q, 0);
                assert_eq!(c.bars.len(), bars, "{range:?} {dir:?}");
                assert!(c.bars.iter().all(|b| !b.no_data));
                let seg = |i: usize, k: usize| &c.bars[i].segs[k];
                match dir {
                    Dir::Total => {
                        // Download at the bottom (on the axis), upload stacked on top of it.
                        assert_eq!(c.bars[0].segs.len(), 2);
                        assert_eq!(seg(0, 0).class, "bar-down");
                        assert_eq!(seg(0, 1).class, "bar-up");
                        let (yd, hd) = (num(&seg(0, 0).y), num(&seg(0, 0).h));
                        let (yu, hu) = (num(&seg(0, 1).y), num(&seg(0, 1).h));
                        assert!((yd + hd - num(&c.base)).abs() < 0.2);
                        assert!((yu + hu - yd).abs() < 0.2);
                        // Download is three times the upload in the data.
                        assert!((hd / hu - 3.0).abs() < 0.2, "{hd} {hu}");
                    }
                    Dir::Down => {
                        assert_eq!(c.bars[0].segs.len(), 1);
                        assert_eq!(seg(0, 0).class, "bar-down");
                    }
                    Dir::Up => {
                        assert_eq!(c.bars[0].segs.len(), 1);
                        assert_eq!(seg(0, 0).class, "bar-up");
                    }
                }
                // The legend names what is drawn.
                let keys: Vec<&str> = c.keys.iter().map(|k| k.text).collect();
                let want: &[&str] = match dir {
                    Dir::Total => &["Download", "Upload", "No data", "So far"],
                    Dir::Down => &["Download", "No data", "So far"],
                    Dir::Up => &["Upload", "No data", "So far"],
                };
                assert_eq!(keys, want);
                assert!(c.title.contains(match dir {
                    Dir::Total => "download and upload",
                    Dir::Down => "download per",
                    Dir::Up => "upload per",
                }));
            }
        }
    }

    #[test]
    fn the_page_draws_that_chart_for_the_wan_and_for_a_device() {
        let (d, t) = traffic();
        write_every_hour(&d.path().join("history"));
        for (range, bars) in [(Range::H24, 24), (Range::D7, 7), (Range::D30, 30)] {
            for dir in [Dir::Total, Dir::Down, Dir::Up] {
                for device in [None, Some(ip("192.0.2.10"))] {
                    let q = Query {
                        range,
                        dir,
                        device,
                        ..Query::default()
                    };
                    let html = t.trends_with(NOW, &q).render().unwrap();
                    assert_plain_svg_page(&html);
                    assert_eq!(html.matches("<svg class=\"chart main\"").count(), 1);
                    assert_eq!(html.matches("<g class=\"bar").count(), bars);
                    // It replaces the WAN and device charts of 24 hours and 30 days: no
                    // polyline, and the 30-day WAN and one-device charts are not there.
                    let h2 = if device.is_some() {
                        "<h2>- ("
                    } else {
                        "<h2>WAN</h2>"
                    };
                    assert!(html.contains(h2), "{h2}");
                    if device.is_some() {
                        assert!(!html.contains("<h2>Last 30 days</h2>"));
                        assert_eq!(html.matches("<svg").count(), 1);
                    }
                }
            }
        }
    }

    #[test]
    fn missing_periods_are_outlined_no_data_bars_and_today_is_so_far() {
        let hn = NOW / HOUR;
        let mut hours = span(hn - 23, hn - 1, [100, 10]);
        hours.retain(|(h, _)| *h != hn - 2 && *h != hn - 9);
        let mut stats = Stats::default();
        live(&mut stats, 50, 5);
        let q = Query::default();
        let s = sum(&q, &mk_daily(hours), &stats, "+00:00");
        let c = chart_of(&s, &q, 0);
        for (h, i) in [(hn - 2, 21), (hn - 9, 14)] {
            assert_eq!(s.slots[i].hour, h);
            let b = &c.bars[i];
            assert!(b.no_data);
            assert_eq!(b.segs.len(), 1);
            assert_eq!(b.segs[0].class, "nodata");
            // A fixed height, never zero, and it sits on the axis.
            assert_eq!(b.segs[0].h, "14.0");
            assert!((num(&b.segs[0].y) + 14.0 - num(&c.base)).abs() < 0.2);
            assert!(b.title.contains("no data"), "{}", b.title);
        }
        assert_eq!(c.bars.iter().filter(|b| b.no_data).count(), 2);
        assert!(c.bars.iter().flat_map(|b| &b.segs).all(|g| num(&g.h) > 0.0));
        // The hour in progress is marked in class and in text.
        let last = c.bars.last().unwrap();
        assert!(last.so_far && !last.no_data);
        assert!(last.segs.iter().all(|g| g.class.ends_with("so-far")));
        assert!(last.title.contains(", so far: "), "{}", last.title);
        assert!(c.bars[..23].iter().all(|b| !b.so_far));
        assert!(c.so_far_note.contains("so far"));
        let html = page_with(c);
        assert_eq!(html.matches("<g class=\"bar no-data\">").count(), 2);
        assert_eq!(html.matches("<g class=\"bar so-far\">").count(), 1);
        assert!(html.contains("(so far)"));
        // A page from files with one hour only: every other hour is a no-data bar.
        let (dir, t) = traffic();
        write_day(&dir, 0, &[hour_line([3000, 500], &[])]);
        let html = t.trends_at(NOW, None).render().unwrap();
        assert_eq!(html.matches("<g class=\"bar no-data").count(), 22);
        assert!(!html.contains("height=\"0\""));
        assert!(!html.contains("height=\"0.0\""));
    }

    #[test]
    fn a_day_with_missing_hours_says_how_many_and_a_day_without_any_is_no_data() {
        let hn = NOW / HOUR;
        let d0 = (NOW / DAY) as i64;
        let day_hours = |back: i64| -> std::ops::Range<u64> {
            let from = (d0 - back) as u64 * 24;
            from..from + 24
        };
        let mut hours = span(hn - 24 * 9, hn - 1, [100, 10]);
        hours.retain(|(h, _)| {
            // Day 1 back: no hour at all; day 3 back: 5 hours missing.
            !day_hours(1).contains(h) && !(day_hours(3).start..day_hours(3).start + 5).contains(h)
        });
        let q = Query {
            range: Range::D7,
            ..Query::default()
        };
        let s = sum(&q, &mk_daily(hours), &Stats::default(), "+00:00");
        let c = chart_of(&s, &q, 0);
        assert_eq!(c.bars.len(), 7);
        // Index 6 is today, 5 is one day back, 3 is three days back.
        assert!(c.bars[5].no_data);
        assert_eq!(c.bars[5].segs[0].class, "nodata");
        assert_eq!(c.bars[5].segs[0].h, "14.0");
        assert!(!c.bars[3].no_data);
        assert!(
            c.bars[3].title.contains("5 of 24 hours have no data"),
            "{}",
            c.bars[3].title
        );
        assert!(c.bars[3].segs[0].class == "bar-down");
        assert!(!c.bars[4].title.contains("have no data"));
        // Today: the hours so far, no gap text, marked so far.
        assert!(c.bars[6].so_far);
        assert!(c.bars[6].title.contains(", so far: "));
        assert!(!c.bars[6].title.contains("have no data"));
        assert!(c.so_far_note.contains("today (so far)"));
        assert_eq!(c.bars.iter().filter(|b| b.no_data).count(), 1);
    }

    #[test]
    fn wan_and_device_views_agree_on_which_hours_are_missing() {
        let hn = NOW / HOUR;
        let (a, b) = (ip("192.0.2.10"), ip("192.0.2.11"));
        // Hours hn - 9 and hn - 15 are not in the cache, hn - 1 was not written yet.
        let mut hours = span(hn - 23, hn - 2, [100, 10]);
        hours.retain(|(h, _)| *h != hn - 9 && *h != hn - 15);
        let mut d = mk_daily(hours);
        for hr in &mut d.hours {
            if hr.hour % 3 == 0 {
                hr.devices.push((a, [7, 1]));
            }
        }
        let missing = |s: &Summary| -> Vec<u64> {
            s.slots
                .iter()
                .filter(|x| x.value.is_none())
                .map(|x| x.hour)
                .collect()
        };
        let views = |stats: &Stats, dir: Dir| {
            [None, Some(a), Some(b)].map(|device| {
                let q = Query {
                    device,
                    dir,
                    ..Query::default()
                };
                let s = sum(&q, &d, stats, "+00:00");
                let c = chart_of(&s, &q, 0);
                let gaps: Vec<bool> = c.bars.iter().map(|x| x.no_data).collect();
                (missing(&s), gaps, s)
            })
        };
        // The rings hold the hour just ended (WAN traffic in it): present for all three views.
        let mut stats = Stats::default();
        stats.wan.add(hn * HOUR - 120, 400, 40);
        live(&mut stats, 7, 0);
        let v = views(&stats, Dir::Total);
        assert_eq!(v[0].0, vec![hn - 15, hn - 9]);
        assert_eq!(v[0].0, v[1].0);
        assert_eq!(v[0].0, v[2].0);
        assert_eq!(v[0].1, v[1].1);
        assert_eq!(v[0].1, v[2].1);
        // Within a present hour a device with no traffic counts 0, it is not missing.
        let idx = |s: &Summary, h: u64| s.slots.iter().position(|x| x.hour == h).unwrap();
        assert_eq!(v[2].2.slots[idx(&v[2].2, hn - 5)].value, Some([0, 0]));
        assert_eq!((hn - 7) % 3, 0);
        assert_eq!(v[1].2.slots[idx(&v[1].2, hn - 7)].value, Some([7, 1]));
        assert_eq!(v[2].2.slots[idx(&v[2].2, hn - 1)].value, Some([0, 0]));
        // No WAN traffic in the hour just ended: missing for the WAN and for every device, even
        // when a device ring holds something (the rule is the WAN's, one rule for all views).
        let mut stats = Stats::default();
        stats.devices.add(&a, hn * HOUR - 120, 50, 5);
        live(&mut stats, 7, 0);
        let v = views(&stats, Dir::Down);
        assert_eq!(v[0].0, vec![hn - 15, hn - 9, hn - 1]);
        assert_eq!(v[0].0, v[1].0);
        assert_eq!(v[0].0, v[2].0);
        assert_eq!(v[0].1, v[1].1);
        assert_eq!(v[0].1, v[2].1);
    }

    /// The `<text>` elements of an svg: class, x, y, text.
    fn texts(svg: &str) -> Vec<(String, f64, f64, String)> {
        svg.split("<text ")
            .skip(1)
            .map(|t| {
                let attr = |name: &str| -> String {
                    let k = format!("{name}=\"");
                    let rest = &t[t.find(&k).unwrap() + k.len()..];
                    rest[..rest.find('"').unwrap()].to_string()
                };
                let body = &t[t.find('>').unwrap() + 1..];
                (
                    attr("class"),
                    num(&attr("x")),
                    num(&attr("y")),
                    body[..body.find("</text>").unwrap()].to_string(),
                )
            })
            .collect()
    }

    /// Horizontal extent of a text from its anchor, and its vertical one from the font size
    /// (centred on y for `central`, else y is the baseline).
    fn extent(class: &str, x: f64, y: f64, text: &str) -> (f64, f64, f64, f64) {
        let w = text.chars().count() as f64 * chart::C_FONT * chart::C_CHAR;
        let (a, b) = if class.contains("t-start") {
            (x, x + w)
        } else if class.contains("t-end") {
            (x - w, x)
        } else {
            assert!(class.contains("t-mid"), "{class}");
            (x - w / 2.0, x + w / 2.0)
        };
        let (top, bottom) = if class.contains("central") {
            (y - chart::C_FONT / 2.0, y + chart::C_FONT / 2.0)
        } else {
            (y - chart::C_FONT, y + chart::C_FONT * 0.25)
        };
        (a, b, top, bottom)
    }

    #[test]
    fn every_label_of_the_chart_lies_inside_the_viewbox() {
        // 2026-09-30 10:02 UTC is a Wednesday: "Wed 30 Sep" is the longest day label.
        let now = T0 - 72 * DAY + 120;
        let hn = now / HOUR;
        let mut stats = Stats::default();
        stats.wan.add(now - 30, 41_662_500_000, 41_662_500_000);
        for (range, per_hour) in [
            (Range::H24, 999_900_000_000u64),
            (Range::D7, 41_662_500_000),
            (Range::D30, 41_662_500_000),
        ] {
            let d = mk_daily(span(hn - 24 * 35, hn - 1, [per_hour, per_hour]));
            for dir in [Dir::Total, Dir::Down, Dir::Up] {
                for off in ["+00:00", "+05:45", "-11:30"] {
                    let q = Query {
                        range,
                        dir,
                        ..Query::default()
                    };
                    let o = UtcOffset::parse(off).unwrap();
                    let s = summary(&d, &stats, now, &q, o);
                    let c = chart_of(&s, &q, o.seconds());
                    let html = page_with(c);
                    assert_plain_svg_page(&html);
                    let svg = svgs(&html)[0];
                    let all = texts(svg);
                    assert!(all.len() > 12, "{range:?} {dir:?}: {}", all.len());
                    for (class, x, y, text) in &all {
                        let (a, b, top, bottom) = extent(class, *x, *y, text);
                        assert!(
                            a >= 0.0 && b <= chart::C_W && top >= 0.0 && bottom <= chart::C_VIEW_H,
                            "{range:?} {dir:?} {off} {text:?}: x {a}..{b}, y {top}..{bottom}"
                        );
                    }
                    // Two labels of one row never overlap.
                    let mut row: Vec<(f64, f64, f64)> = all
                        .iter()
                        .filter(|t| t.0.contains("xlab"))
                        .map(|(c, x, y, t)| {
                            let e = extent(c, *x, *y, t);
                            (*y, e.0, e.1)
                        })
                        .collect();
                    row.sort_by(|p, q| p.partial_cmp(q).unwrap());
                    for w in row.windows(2) {
                        assert!(w[0].0 != w[1].0 || w[0].2 <= w[1].1, "{range:?}: {w:?}");
                    }
                    if dir == Dir::Down && range != Range::H24 {
                        assert!(all.iter().any(|t| t.3 == "999.9 GB per day"), "{all:?}");
                    }
                    if dir == Dir::Down && range == Range::H24 {
                        assert!(all.iter().any(|t| t.3 == "999.9 GB per hour"));
                    }
                    if range != Range::H24 && off == "+00:00" {
                        assert!(all.iter().any(|t| t.3 == "Wed 30 Sep"), "{all:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_stack_of_u64_max_values_stays_inside_the_plot_and_the_viewbox() {
        let hn = NOW / HOUR;
        let big = [u64::MAX, u64::MAX];
        let d = mk_daily(span(hn - 24 * 35, hn - 1, big));
        let mut stats = Stats::default();
        live(&mut stats, u64::MAX, u64::MAX);
        for range in Range::ALL {
            for dir in [Dir::Total, Dir::Down, Dir::Up] {
                let q = Query {
                    range,
                    dir,
                    ..Query::default()
                };
                let s = sum(&q, &d, &stats, "+00:00");
                let html = page_with(chart_of(&s, &q, 0));
                let svg = svgs(&html)[0];
                let mut rects = 0;
                for r in svg.split("<rect ").skip(1) {
                    let attr = |n: &str| -> f64 {
                        let k = format!(" {n}=\"");
                        let k = if r.starts_with(&k[1..]) {
                            k[1..].to_string()
                        } else {
                            k
                        };
                        let at = r.find(&k).unwrap() + k.len();
                        num(&r[at..at + r[at..].find('"').unwrap()])
                    };
                    let (y, h) = (attr("y"), attr("height"));
                    assert!(h > 0.0, "{range:?} {dir:?}");
                    // Bars rise no higher than the top of the plot (84); the legend is above it.
                    if y > 40.0 {
                        assert!(
                            y >= 84.0 - 0.1 && y + h <= 194.1,
                            "{range:?} {dir:?}: {y} {h}"
                        );
                    }
                    assert!(y >= 0.0 && y + h <= chart::C_VIEW_H);
                    rects += 1;
                }
                assert!(rects > 8);
                for (class, x, y, text) in texts(svg) {
                    let (a, b, top, bottom) = extent(&class, x, y, &text);
                    assert!(
                        a >= 0.0 && b <= chart::C_W && top >= 0.0 && bottom <= chart::C_VIEW_H,
                        "{range:?} {dir:?} {text:?}: {a}..{b} {top}..{bottom}"
                    );
                }
            }
        }
    }

    #[test]
    fn labels_are_times_or_dates_in_the_display_zone_with_units_and_a_peak() {
        let hn = NOW / HOUR;
        let d = mk_daily(span(hn - 24 * 35, hn - 1, [1000, 100]));
        let mut stats = Stats::default();
        live(&mut stats, 20, 5);
        let ticks =
            |c: &RangeChart| -> Vec<String> { c.x_labels.iter().map(|t| t.text.clone()).collect() };
        // 24 hours at +05:30: HH:MM, hour 10 UTC is 15:30, the first bar is 23 hours earlier.
        let q = Query::default();
        let s = sum(&q, &d, &stats, "+05:30");
        let c = chart_of(&s, &q, 19_800);
        let t = ticks(&c);
        assert!(t.len() >= 4, "{t:?}");
        assert_eq!(t.first().unwrap(), "16:30");
        assert_eq!(t.last().unwrap(), "15:30");
        assert!(t
            .iter()
            .all(|x| x.len() == 5 && x.as_bytes()[2] == b':' && x.ends_with(":30")));
        assert_eq!(c.caption, "1.1 kB per hour");
        assert_eq!(c.peak.as_ref().unwrap().text, "Peak 1.1 kB");
        // The unit is on the axis caption, the labels are the quarter steps of the maximum.
        assert_eq!(c.grid.len(), 5);
        assert_eq!(c.grid[0].text, "0");
        assert_eq!(c.grid[4].text, "1.1 kB");
        // 7 days: every day, "Fri 11 Dec" style, oldest first.
        let q7 = Query {
            range: Range::D7,
            ..Query::default()
        };
        let s7 = sum(&q7, &d, &stats, "+00:00");
        let c7 = chart_of(&s7, &q7, 0);
        let want: Vec<String> = s7.days.iter().map(|x| chart::day_label(x.day)).collect();
        assert_eq!(ticks(&c7), want);
        assert_eq!(want[0], "Sat 5 Dec");
        assert_eq!(want[6], "Fri 11 Dec");
        assert!(c7.caption.ends_with(" per day"));
        // The peak of a day bar is the day with the most (the full days tie, the first wins).
        assert_eq!(c7.peak.as_ref().unwrap().text, "Peak 26.4 kB");
        // 30 days: the first, every 7th that fits and the last.
        let q30 = Query {
            range: Range::D30,
            ..Query::default()
        };
        let s30 = sum(&q30, &d, &stats, "+00:00");
        let c30 = chart_of(&s30, &q30, 0);
        let t30 = ticks(&c30);
        let label = |i: usize| chart::day_label(s30.days[i].day);
        assert_eq!(s30.days.len(), 30);
        assert_eq!(t30.first().unwrap(), &label(0));
        assert_eq!(t30.last().unwrap(), &label(29));
        assert_eq!(label(0), "Thu 12 Nov");
        for i in [7, 14, 21] {
            assert!(t30.contains(&label(i)), "{i}: {t30:?}");
        }
        // The rendered svg carries the same texts, the legend and the peak.
        let html = page_with(c30);
        let svg = svgs(&html)[0];
        for text in ["Download", "Upload", "No data", "So far", "Thu 12 Nov"] {
            assert!(svg.contains(&format!(">{text}</text>")), "{text}");
        }
        assert!(svg.contains(">Peak "));
        assert_eq!(
            svg.matches("<text class=\"lkey t-start central\"").count(),
            4
        );
    }

    #[test]
    fn the_chart_is_built_from_the_summary_alone() {
        // Nothing but the summary reaches the builder: the cache and the rings can be gone.
        let hn = NOW / HOUR;
        let d = mk_daily(span(hn - 30, hn - 1, [10, 10]));
        let mut stats = Stats::default();
        live(&mut stats, 1, 1);
        let q = Query::default();
        let s = sum(&q, &d, &stats, "+00:00");
        drop((d, stats));
        let c = chart_of(&s, &q, 0);
        assert_eq!(c.bars.len(), s.slots.len());
        // One pass: as many bars as slots, as many days as bars for the day ranges.
        let q = Query {
            range: Range::D30,
            ..Query::default()
        };
        let s = summary(
            &Daily::default(),
            &Stats::default(),
            NOW,
            &q,
            UtcOffset::UTC,
        );
        assert_eq!(chart_of(&s, &q, 0).bars.len(), s.days.len());
    }

    #[test]
    fn the_form_and_links_choose_range_and_direction_without_script() {
        let (_d, t) = traffic();
        let dev = ip("192.0.2.10");
        let q = Query {
            range: Range::D7,
            dir: Dir::Down,
            device: Some(dev),
            ..Query::default()
        };
        let html = t.trends_with(NOW, &q).render().unwrap();
        assert_plain_svg_page(&html);
        let lower = html.to_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("style="));
        // No event handler attribute anywhere.
        for (at, _) in lower.match_indices(" on") {
            let name: String = lower[at + 1..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            assert!(!lower[at + 1 + name.len()..].starts_with('='), "{name}");
        }
        // One GET form to /trends, next to the Log out form of the base page.
        assert_eq!(
            html.matches("<form method=\"get\" action=\"/trends\">")
                .count(),
            1
        );
        assert_eq!(html.matches("<form").count(), 2);
        assert!(html.contains("<select name=\"range\">"));
        assert!(html.contains("<option value=\"7d\" selected>Last 7 days</option>"));
        assert!(html.contains("<option value=\"24h\">Last 24 hours</option>"));
        assert!(html.contains("<select name=\"dir\">"));
        assert!(html.contains("<option value=\"down\" selected>Download only</option>"));
        assert!(html.contains("<input type=\"hidden\" name=\"device\" value=\"192.0.2.10\">"));
        assert!(html.contains("<button type=\"submit\">"));
        // The links keep the other parameters.
        assert!(html.contains(
            "<a href=\"/trends?range=7d&#38;device=192.0.2.10\">Download and upload</a>"
        ));
        assert!(html.contains(
            "<a href=\"/trends?range=7d&#38;dir=up&#38;device=192.0.2.10\">Upload only</a>"
        ));
        assert!(html.contains("<strong>Download only</strong>"));
        assert!(html.contains(
            "<a href=\"/trends?range=30d&#38;dir=down&#38;device=192.0.2.10\">Last 30 days</a>"
        ));
        // Without a device there is no hidden field.
        let wan = t.trends_with(NOW, &Query::default()).render().unwrap();
        assert!(!wan.contains("type=\"hidden\" name=\"device\""));
        assert!(wan.contains("<option value=\"total\" selected>Download and upload</option>"));
    }

    #[test]
    fn the_chart_scales_with_the_page_and_its_text_is_readable_at_390_px() {
        let css = include_str!("../static/style.css");
        // The svg has a viewBox and no fixed size; the style sheet gives it the page width.
        assert!(css.contains("svg.chart { width: 100%; height: auto;"));
        assert!(css.contains("svg.chart.main { max-width: 48rem; }"));
        let (_d, t) = traffic();
        let html = t.trends_at(NOW, None).render().unwrap();
        let tag = html.split("<svg class=\"chart main\"").nth(1).unwrap();
        let tag = tag.split('>').next().unwrap();
        assert!(tag.contains("viewBox=\"0 0 460 236\""), "{tag}");
        assert!(!tag.contains("width=") && !tag.contains("height="), "{tag}");
        // 390 px page, 24 px padding each side: 342 px for 460 units; the text is 15 units.
        const { assert!(chart::C_FONT * (390.0 - 48.0) / chart::C_W >= 11.0) };
        assert!(css.contains(&format!(
            "svg.chart.main text {{ font-size: {}px; }}",
            chart::C_FONT as u32
        )));
        // No table, pre or fixed width can push the page wider than its box.
        assert!(!html.contains("<table") && !html.contains("<pre"));
    }

    #[test]
    fn the_style_sheet_has_the_bar_classes() {
        let css = include_str!("../static/style.css");
        for rule in [
            "svg.chart.main rect.bar-down {",
            "svg.chart.main rect.bar-up {",
            "svg.chart.main rect.so-far { fill-opacity: 0.4; }",
            "svg.chart.main rect.nodata { fill: none;",
            "stroke-dasharray: 4 3",
        ] {
            assert!(css.contains(rule), "{rule}");
        }
    }
}
