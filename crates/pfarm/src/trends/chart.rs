//! The one chart under the summary of the Trends page: 24 hourly bars, or 7 or 30 daily bars in
//! the display zone, for one direction. Built from the summary (its `slots` or `days`) in one
//! pass; it reads neither the cache nor the rings for the bars. Geometry is computed here as
//! numbers in a fixed viewBox; every text is written by the Askama template (which escapes it).

use super::*;

/// The viewBox of the chart, in units. Text size: the page content is 390 - 2 x 24 (the padding
/// of `main`) = 342 px wide at 390 px, so one unit is 342 / 460 = 0.743 px and the 15-unit text
/// of style.css `svg.chart.main text` is 11.15 px high (at least 11). At 820 and 1280 px the
/// chart is limited to 48rem, so the text is larger still.
pub(super) const C_W: f64 = 460.0;
pub(super) const C_LEFT: f64 = 84.0;
/// Right margin: with it the centred label of the last of 7 daily bars ("Wed 30 Sep", 90 units)
/// stays inside the viewBox.
const C_RIGHT: f64 = 24.0;
const C_TOP: f64 = 84.0;
const C_H: f64 = 110.0;
const C_BASE: f64 = C_TOP + C_H;
pub(super) const C_VIEW_H: f64 = 236.0;
const C_PLOT_W: f64 = C_W - C_LEFT - C_RIGHT;
/// Text size in units (style.css).
pub(super) const C_FONT: f64 = 15.0;
/// Widest a character can be, as a share of the text size.
pub(super) const C_CHAR: f64 = 0.6;
/// Height of the outlined no-data bar.
const C_NODATA_H: f64 = 14.0;
/// Free space kept between two labels of one row.
const C_GAP: f64 = 6.0;

/// Estimated width of a text in units.
fn text_w(s: &str) -> f64 {
    s.chars().count() as f64 * C_FONT * C_CHAR
}

fn f1(v: f64) -> String {
    format!("{v:.1}")
}

/// One rectangle of a bar.
pub struct Seg {
    /// `bar-down`, `bar-up`, `nodata`, each with `so-far` for the current period.
    pub class: &'static str,
    pub x: String,
    pub y: String,
    pub w: String,
    pub h: String,
}

/// One hour or day: the title says what it holds (or that it has no data).
pub struct BarOut {
    pub title: String,
    pub no_data: bool,
    pub so_far: bool,
    pub segs: Vec<Seg>,
}

/// A text of the chart: `class` holds the anchor (`t-start`, `t-mid`, `t-end`).
pub struct Tick {
    pub x: String,
    pub y: String,
    pub text: String,
    pub class: &'static str,
}

/// One legend entry: a sample rectangle and its text.
pub struct Key {
    pub class: &'static str,
    pub sx: String,
    pub sy: String,
    pub tx: String,
    pub ty: String,
    pub text: &'static str,
}

/// An option of a select.
pub struct Opt {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

/// The one chart of the page, for one range and direction, with the form and the top list.
pub struct RangeChart {
    pub heading: String,
    pub title: String,
    pub view_box: String,
    pub bars: Vec<BarOut>,
    pub grid: Vec<Grid>,
    pub ylabels: Vec<Tick>,
    pub x_labels: Vec<Tick>,
    pub caption: String,
    pub caption_y: String,
    pub peak: Option<Tick>,
    pub keys: Vec<Key>,
    pub left: String,
    pub right: String,
    pub base: String,
    pub dir_links: Vec<RangeLink>,
    pub range_opts: Vec<Opt>,
    pub dir_opts: Vec<Opt>,
    /// The device of the page for the hidden form field (empty: none).
    pub device: String,
    pub so_far_note: String,
    pub top: Top,
}

impl Dir {
    fn label(self) -> &'static str {
        match self {
            Dir::Total => "Download and upload",
            Dir::Down => "Download only",
            Dir::Up => "Upload only",
        }
    }

    /// The part of `[down, up]` the chart shows.
    fn shown(self, v: [u64; 2]) -> [u64; 2] {
        match self {
            Dir::Total => v,
            Dir::Down => [v[0], 0],
            Dir::Up => [0, v[1]],
        }
    }
}

/// `Mon 14 Dec` of a day number (days since the epoch).
pub(super) fn day_label(day: i64) -> String {
    const WEEK: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTH: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let date = history::date_of(u64::try_from(day).unwrap_or(0) * DAY);
    let num = |a: usize, b: usize| date.get(a..b).and_then(|s| s.parse::<usize>().ok());
    let month = num(5, 7).filter(|m| (1..=12).contains(m)).unwrap_or(1);
    format!(
        "{} {} {}",
        WEEK[day.rem_euclid(7) as usize],
        num(8, 10).unwrap_or(1),
        MONTH[month - 1]
    )
}

/// The x labels (`texts`, centred on `centers`) in two rows: each candidate of `order` takes the
/// first row where it meets no label already placed (with `C_GAP` between), else it is left out.
/// A label that would leave the viewBox is anchored at its bar instead of centred.
fn x_ticks(centers: &[f64], texts: &[String], order: &[usize]) -> Vec<Tick> {
    let mut rows: [Vec<(f64, f64)>; 2] = [Vec::new(), Vec::new()];
    let mut out: Vec<(usize, Tick)> = Vec::new();
    for &i in order {
        let (cx, w) = (centers[i], text_w(&texts[i]));
        let (a, b, class) = if cx - w / 2.0 < 2.0 {
            (cx, cx + w, "xlab t-start")
        } else if cx + w / 2.0 > C_W - 2.0 {
            (cx - w, cx, "xlab t-end")
        } else {
            (cx - w / 2.0, cx + w / 2.0, "xlab t-mid")
        };
        let Some(r) = (0..2).find(|r| {
            rows[*r]
                .iter()
                .all(|(p, q)| b + C_GAP <= *p || *q + C_GAP <= a)
        }) else {
            continue;
        };
        rows[r].push((a, b));
        out.push((
            i,
            Tick {
                x: f1(cx),
                y: f1(C_BASE + 18.0 + 18.0 * r as f64),
                text: texts[i].clone(),
                class,
            },
        ));
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, t)| t).collect()
}

/// One period of the chart before it is drawn.
struct Item {
    /// For the title ("2026-12-11 10:00" or "Fri 11 Dec").
    when: String,
    /// The x label ("10:00" or "Fri 11 Dec").
    label: String,
    value: Option<[u64; 2]>,
    /// A day with some data: hours with no history line, of the hours of the day in the range.
    gap: Option<(usize, usize)>,
}

/// The chart for `s` (one pass over its slots, or over its days): the bars, grid, labels, peak
/// and legend as numbers and fixed words. `off` is the display offset in seconds.
pub fn build_chart(
    s: &Summary,
    q: &Query,
    off: i64,
    heading: String,
    top: Top,
    device: String,
) -> RangeChart {
    let hourly = q.range == Range::H24;
    let items: Vec<Item> = if hourly {
        s.slots
            .iter()
            .map(|sl| {
                let when = local_time(sl.hour * history::HOUR, off);
                Item {
                    label: when.get(11..).unwrap_or("").to_string(),
                    when,
                    value: sl.value,
                    gap: None,
                }
            })
            .collect()
    } else {
        s.days
            .iter()
            .map(|d| {
                let label = day_label(d.day);
                Item {
                    when: label.clone(),
                    label,
                    value: (d.present > 0).then_some(d.total),
                    gap: (d.present > 0 && d.present < d.hours)
                        .then_some((d.hours - d.present, d.hours)),
                }
            })
            .collect()
    };
    let n = items.len().max(1);
    let last = items.len().saturating_sub(1);
    let max = items
        .iter()
        .filter_map(|i| i.value)
        .map(|v| history::total(q.dir.shown(v)))
        .max()
        .unwrap_or(0);
    let slot = C_PLOT_W / n as f64;
    let bw = (slot * 0.72).max(2.0);
    let scale = (C_H - 2.0) / max.max(1) as f64;
    let mut peak: Option<(usize, u64, f64)> = None;
    let bars: Vec<BarOut> = items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let so_far = i == last;
            let x = C_LEFT + i as f64 * slot + (slot - bw) / 2.0;
            let sf = if so_far { ", so far" } else { "" };
            let Some(v) = it.value else {
                return BarOut {
                    title: format!("{}{sf}: no data (no history line)", it.when),
                    no_data: true,
                    so_far,
                    segs: vec![Seg {
                        class: if so_far { "nodata so-far" } else { "nodata" },
                        x: f1(x),
                        y: f1(C_BASE - C_NODATA_H),
                        w: f1(bw),
                        h: f1(C_NODATA_H),
                    }],
                };
            };
            let v = q.dir.shown(v);
            let text = match q.dir {
                Dir::Total => format!("{} down, {} up", bytes(v[0]), bytes(v[1])),
                Dir::Down => format!("{} down", bytes(v[0])),
                Dir::Up => format!("{} up", bytes(v[1])),
            };
            let gap = it.gap.map_or(String::new(), |(m, h)| {
                format!("; {m} of {h} hours have no data")
            });
            // A non-zero part is at least one unit high; a present bar with nothing in it is one
            // unit of the shown direction, so it is a thin line and not a no-data bar.
            let height = |b: u64| {
                if b == 0 {
                    0.0
                } else {
                    (b as f64 * scale).max(1.0)
                }
            };
            // Download plus upload can pass u64::MAX (the maximum is a saturating sum): the stack
            // never rises above the plot.
            let hd = height(v[0]);
            let hu = height(v[1]).min((C_H - 2.0 - hd).max(0.0));
            let seg = |class: &'static str, y: f64, h: f64| Seg {
                class,
                x: f1(x),
                y: f1(y),
                w: f1(bw),
                h: f1(h),
            };
            let cls = |down: bool| match (down, so_far) {
                (true, false) => "bar-down",
                (true, true) => "bar-down so-far",
                (false, false) => "bar-up",
                (false, true) => "bar-up so-far",
            };
            let mut segs = Vec::new();
            if hd > 0.0 {
                segs.push(seg(cls(true), C_BASE - hd, hd));
            }
            if hu > 0.0 {
                segs.push(seg(cls(false), C_BASE - hd - hu, hu));
            }
            if segs.is_empty() {
                segs.push(seg(cls(q.dir != Dir::Up), C_BASE - 1.0, 1.0));
            }
            let t = history::total(v);
            if t > 0 && peak.is_none_or(|(_, p, _)| t > p) {
                peak = Some((i, t, hd + hu));
            }
            BarOut {
                title: format!("{}{sf}: {text}{gap}", it.when),
                no_data: false,
                so_far,
                segs,
            }
        })
        .collect();
    let unit = if hourly { "hour" } else { "day" };
    let centers: Vec<f64> = (0..items.len())
        .map(|i| C_LEFT + (i as f64 + 0.5) * slot)
        .collect();
    let texts: Vec<String> = items.iter().map(|i| i.label.clone()).collect();
    let step = match q.range {
        Range::H24 => 3,
        Range::D7 => 1,
        Range::D30 => 7,
    };
    let mut order: Vec<usize> = Vec::new();
    if !items.is_empty() {
        order.push(0);
        if last > 0 {
            order.push(last);
        }
        order.extend((step..last).step_by(step));
    }
    let peak = peak.map(|(i, t, h)| {
        let text = format!("Peak {}", bytes(t));
        let (cx, w) = (centers[i], text_w(&text));
        let (x, class) = if cx - w / 2.0 < C_LEFT {
            (cx - bw / 2.0, "peak t-start")
        } else if cx + w / 2.0 > C_W - C_RIGHT {
            (cx + bw / 2.0, "peak t-end")
        } else {
            (cx, "peak t-mid")
        };
        Tick {
            x: f1(x),
            y: f1(C_BASE - h - 5.0),
            text,
            class,
        }
    });
    let mut keys = Vec::new();
    let mut cursor = 4.0;
    let mut key = |class: &'static str, text: &'static str| {
        keys.push(Key {
            class,
            sx: f1(cursor),
            sy: f1(10.0),
            tx: f1(cursor + 20.0),
            ty: f1(16.0),
            text,
        });
        cursor += 20.0 + text_w(text) + 14.0;
    };
    if q.dir != Dir::Up {
        key("bar-down", "Download");
    }
    if q.dir != Dir::Down {
        key("bar-up", "Upload");
    }
    key("nodata", "No data");
    key("bar-down so-far", "So far");
    let grid: Vec<Grid> = (0..=4u32)
        .map(|k| Grid {
            y: f1(C_BASE - C_H * f64::from(k) / 4.0),
            text: if k == 0 {
                "0".to_string()
            } else {
                bytes((u128::from(max) * u128::from(k) / 4) as u64)
            },
        })
        .collect();
    // Axis values sit right-aligned at the plot; one too wide for the margin (a huge value)
    // starts at the left edge of the viewBox instead.
    let ylabels = grid
        .iter()
        .map(|g| {
            let fits = text_w(&g.text) <= C_LEFT - 6.0 - 2.0;
            Tick {
                x: f1(if fits { C_LEFT - 6.0 } else { 2.0 }),
                y: g.y.clone(),
                text: g.text.clone(),
                class: if fits {
                    "ylab t-end central"
                } else {
                    "ylab t-start central"
                },
            }
        })
        .collect();
    let range_opts = Range::ALL
        .into_iter()
        .map(|r| Opt {
            value: r.as_str(),
            label: r.label(),
            selected: r == q.range,
        })
        .collect();
    let dirs = [Dir::Total, Dir::Down, Dir::Up];
    let dir_opts = dirs
        .into_iter()
        .map(|d| Opt {
            value: d.as_str(),
            label: d.label(),
            selected: d == q.dir,
        })
        .collect();
    let dir_links = dirs
        .into_iter()
        .map(|d| RangeLink {
            label: d.label(),
            href: Query {
                dir: d,
                sort: Sort::default(),
                page: 1,
                ..*q
            }
            .href(),
            current: d == q.dir,
        })
        .collect();
    let so_far_note = match items.last() {
        Some(it) if hourly => format!(
            "The last bar, the hour from {}, is still in progress (so far): it is not complete.",
            it.label
        ),
        Some(it) => format!(
            "The last bar, {}, is today (so far): the day is not over.",
            it.label
        ),
        None => String::new(),
    };
    let dir_word = match q.dir {
        Dir::Total => "download and upload",
        Dir::Down => "download",
        Dir::Up => "upload",
    };
    RangeChart {
        title: format!(
            "{heading}: {dir_word} per {unit}, {}",
            q.range.label().to_lowercase()
        ),
        heading,
        view_box: format!("0 0 {C_W} {C_VIEW_H}"),
        bars,
        grid,
        ylabels,
        x_labels: x_ticks(&centers, &texts, &order),
        caption: format!("{} per {unit}", bytes(max)),
        caption_y: f1(50.0),
        peak,
        keys,
        left: f1(C_LEFT),
        right: f1(C_LEFT + C_PLOT_W),
        base: f1(C_BASE),
        dir_links,
        range_opts,
        dir_opts,
        device,
        so_far_note,
        top,
    }
}

/// The top 3 devices of `[from, to)` (epoch hours) from the hourly cache: one bounded pass over
/// the hours of the range (the cache is sorted by hour), names from the console or the files.
pub(super) fn devices_top(daily: &Daily, stats: &Stats, from: u64, to: u64, heading: &str) -> Top {
    let lo = daily.hours.partition_point(|h| h.hour < from);
    let hi = daily.hours.partition_point(|h| h.hour < to).max(lo);
    let mut totals: HashMap<IpAddr, [u64; 2]> = HashMap::new();
    let mut other = [0u64; 2];
    for hr in &daily.hours[lo..hi] {
        other = daily::add(other, hr.other);
        for (ip, t) in &hr.devices {
            let e = totals.entry(*ip).or_default();
            *e = daily::add(*e, *t);
        }
    }
    let mut ranked: Vec<(IpAddr, [u64; 2])> = totals
        .into_iter()
        .filter(|(_, t)| history::total(*t) > 0)
        .collect();
    ranked.sort_by(|a, b| {
        history::total(b.1)
            .cmp(&history::total(a.1))
            .then(a.0.cmp(&b.0))
    });
    // Only the first `TOP_N` rank: `device_top` looks at no more than those.
    let all: Vec<_> = ranked
        .iter()
        .take(TOP_N)
        .map(|(ip, t)| {
            let name = stats
                .name_of(ip)
                .or(daily.names.get(ip).map(String::as_str))
                .unwrap_or("-");
            (format!("{name} ({ip})"), format!("/trends?device={ip}"), *t)
        })
        .collect();
    device_top(heading, &all, other)
}

/// The list under the chart: top devices of the range (WAN), top websites (one device, 24 h) or
/// the busiest days of the range (one device, 7 d and 30 d).
fn range_top(
    s: &Summary,
    q: &Query,
    daily: &Daily,
    stats: &Stats,
    now: u64,
    ranked: Option<&Ranked>,
) -> Top {
    let range = match q.range {
        Range::H24 => "last 24 hours",
        Range::D7 => "last 7 days",
        Range::D30 => "last 30 days",
    };
    match (q.device, q.range) {
        (Some(ip), Range::H24) => website_top(stats, now, &ip),
        (Some(_), _) => {
            let mut days: Vec<(usize, [u64; 2])> = s
                .days
                .iter()
                .map(|d| d.total)
                .enumerate()
                .filter(|(_, t)| history::total(*t) > 0)
                .collect();
            days.sort_by(|a, b| {
                history::total(b.1)
                    .cmp(&history::total(a.1))
                    .then(a.0.cmp(&b.0))
            });
            plain_top(
                &format!("Top 3 busiest days, {range}"),
                days.into_iter()
                    .take(TOP_N)
                    .map(|(i, t)| (day_label(s.days[i].day), t))
                    .collect(),
            )
        }
        (None, Range::H24) => {
            // The ranking `page` made for this request, else made here (one per request).
            let own;
            let (ranked, other) = match ranked {
                Some(r) => (&r.0, r.1),
                None => {
                    own = ranked_devices(stats, now);
                    (&own.0, own.1)
                }
            };
            let all: Vec<_> = ranked
                .iter()
                .map(|(ip, t)| {
                    (
                        format!("{} ({ip})", stats.name_of(ip).unwrap_or("-")),
                        format!("/trends?device={ip}"),
                        *t,
                    )
                })
                .collect();
            device_top(&format!("Top 3 devices, {range}"), &all, other)
        }
        (None, _) => {
            // The hour in progress is not in the cache: the hours before it.
            let from = s.slots.first().map_or(0, |x| x.hour);
            let to = s.slots.last().map_or(0, |x| x.hour);
            devices_top(daily, stats, from, to, &format!("Top 3 devices, {range}"))
        }
    }
}

/// The chart under the summary, or `None` for the WAN view when the config has no WAN interface.
/// `ranked` is the ranking `page` made for this request (see `TrendsPage::ranked`).
#[allow(clippy::too_many_arguments)]
pub fn range_chart(
    s: &Summary,
    q: &Query,
    daily: &Daily,
    stats: &Stats,
    now: u64,
    offset: UtcOffset,
    wan_configured: bool,
    ranked: Option<&Ranked>,
) -> Option<RangeChart> {
    let heading = match q.device {
        Some(ip) => {
            let name = stats
                .name_of(&ip)
                .or(daily.names.get(&ip).map(String::as_str))
                .unwrap_or("-");
            format!("{name} ({ip})")
        }
        None if wan_configured => "WAN".to_string(),
        None => return None,
    };
    let device = q.device.map(|ip| ip.to_string()).unwrap_or_default();
    Some(build_chart(
        s,
        q,
        offset.seconds(),
        heading,
        range_top(s, q, daily, stats, now, ranked),
        device,
    ))
}
