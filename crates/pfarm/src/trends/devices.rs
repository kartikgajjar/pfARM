//! The device section of the Trends page (the overview only): the five busiest devices of the
//! selected range with their share of the range total, an "other" line, and one page of a table
//! of all devices in the order of `Query.sort`.
//!
//! One request makes one pass over the hours of the range in the hourly cache (the hour in
//! progress, and the hour just ended when the cache lacks it, come from the rings, as in the
//! summary) and one sort of at most `MAX_DEVICES` + 1 entries. Names come from the console's own
//! name map or the one the history files gave (both hash maps, looked up only for the entries
//! kept): there is no walk over the hours per device. Every text is written by the template, so
//! Askama escapes device names.

use std::cmp::Ordering;
use std::collections::HashMap;

use super::*;
use crate::history::MAX_DEVICES;

/// Rows of the table on one page.
pub const PAGE_ROWS: usize = 20;

#[cfg(test)]
thread_local! {
    /// Passes over the cached hours made by `DeviceSection::build` on this thread (a test counts
    /// them), and sorts of the table entries.
    pub(super) static PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SORTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One device (or the "other" line) as text.
pub struct Row {
    pub name: String,
    /// The address, or "-" for the "other" line.
    pub ip: String,
    /// Link to the device page (empty: plain text).
    pub link: String,
    pub down: String,
    pub up: String,
    pub total: String,
    /// Share of the range total in whole percent (top list only, else empty).
    pub share: String,
    /// `w-0` to `w-100` in steps of 5 (top list only, else empty): the bar width in style.css.
    pub class: &'static str,
    /// Table rows: the last 7 display days (None: not in the series, or no day has data).
    pub spark: Option<spark::Spark>,
    /// Table rows: "+12%", "-5%", "0%", "new" or "-" (the column exists only when the earlier
    /// period is complete).
    pub change: String,
}

/// A column header or a page number: a link, or the current one as plain text.
pub struct NavLink {
    pub label: String,
    pub href: String,
    pub current: bool,
}

pub struct DeviceSection {
    pub heading: String,
    /// Said instead of the section when no device moved traffic in the range (else empty).
    pub empty: String,
    /// The five busiest devices, largest total first (ties by address).
    pub top: Vec<Row>,
    /// Everything not in `top`: the "other" bucket and the devices ranked below five.
    pub other: Option<Row>,
    pub heads: Vec<NavLink>,
    pub rows: Vec<Row>,
    pub page_links: Vec<NavLink>,
    /// "Rows 21 to 40 of 65."
    pub rows_text: String,
    /// The table has a change column (the earlier period of the range is complete).
    pub has_change: bool,
    /// Why there is none (empty when there is one).
    pub change_note: String,
}

/// A device (or the "other" bucket, `ip` None) with its numbers.
struct Entry {
    ip: Option<IpAddr>,
    name: Option<String>,
    t: [u64; 2],
}

/// Largest total first, ties by address.
fn by_total(a: &(IpAddr, [u64; 2]), b: &(IpAddr, [u64; 2])) -> Ordering {
    history::total(b.1)
        .cmp(&history::total(a.1))
        .then(a.0.cmp(&b.0))
}

/// By address; the "other" line (no address) last.
fn by_ip(a: &Option<IpAddr>, b: &Option<IpAddr>) -> Ordering {
    (a.is_none(), a).cmp(&(b.is_none(), b))
}

/// The order of the table: total, download and upload largest first, name A to Z without regard
/// to case with unnamed devices (and "other") last. Ties by address.
fn order(sort: Sort, a: &Entry, b: &Entry) -> Ordering {
    let main = match sort {
        Sort::Total => history::total(b.t).cmp(&history::total(a.t)),
        Sort::Down => b.t[0].cmp(&a.t[0]),
        Sort::Up => b.t[1].cmp(&a.t[1]),
        Sort::Name => match (&a.name, &b.name) {
            (Some(x), Some(y)) => x.to_lowercase().cmp(&y.to_lowercase()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
    };
    main.then_with(|| by_ip(&a.ip, &b.ip))
}

/// Whole percents of `values` that add up to exactly 100 (all zero when the values are): each
/// gets its share rounded down, and the points left go to the largest remainders (the earlier
/// one wins a tie), so the shares of the five and "other" always sum to 100.
pub(super) fn shares(values: &[u128]) -> Vec<u8> {
    let sum: u128 = values.iter().sum();
    if sum == 0 {
        return vec![0; values.len()];
    }
    let mut out: Vec<u128> = values.iter().map(|v| v * 100 / sum).collect();
    let mut left = 100 - out.iter().sum::<u128>();
    let mut by_rest: Vec<usize> = (0..values.len()).collect();
    by_rest.sort_by(|a, b| {
        (values[*b] * 100 % sum)
            .cmp(&(values[*a] * 100 % sum))
            .then(a.cmp(b))
    });
    for i in by_rest {
        if left == 0 {
            break;
        }
        out[i] += 1;
        left -= 1;
    }
    out.into_iter().map(|v| v as u8).collect()
}

/// The width class of a bar: the share rounded to a step of 5, at least 5 when there is any.
pub(super) fn bar_class(share: u8) -> &'static str {
    const CLASSES: [&str; 21] = [
        "w-0", "w-5", "w-10", "w-15", "w-20", "w-25", "w-30", "w-35", "w-40", "w-45", "w-50",
        "w-55", "w-60", "w-65", "w-70", "w-75", "w-80", "w-85", "w-90", "w-95", "w-100",
    ];
    if share == 0 {
        return CLASSES[0];
    }
    CLASSES[((usize::from(share) + 2) / 5).clamp(1, 20)]
}

fn sat(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl DeviceSection {
    /// The section for the range of `s` (the hours of its slots) and the table page of `q`.
    pub fn build(
        s: &Summary,
        q: &Query,
        daily: &Daily,
        stats: &Stats,
        series: &crate::snapshot::Series,
    ) -> DeviceSection {
        let heading = format!("Busiest devices, {}", q.range.label().to_lowercase());
        let from = s.slots.first().map_or(0, |x| x.hour);
        let now_hour = s.slots.last().map_or(0, |x| x.hour);
        // Hours before the one in progress come from the cache. The hour just ended comes from
        // the rings when the summary took it from there (its slot is present, the cache lacks
        // it); the hour in progress always does.
        let ended_from_rings = s.slots.len() >= 2
            && s.slots[s.slots.len() - 2].value.is_some()
            && daily.hour(now_hour - 1).is_none();
        let ring_from = if ended_from_rings {
            now_hour - 1
        } else {
            now_hour
        };
        // The change column: the last `shift` complete hours against the `shift` before them,
        // the periods of the summary, and only when the summary found the earlier one complete.
        let shift: u64 = match q.range {
            Range::H24 => 24,
            Range::D7 => 168,
            Range::D30 => 0,
        };
        let with_change = shift > 0
            && !s.slots.is_empty()
            && matches!(s.change, Change::Percent(_) | Change::New);
        let cur_from = now_hour.saturating_sub(shift);
        let prev_from = now_hour.saturating_sub(2 * shift);
        let scan_from = if with_change {
            from.min(prev_from)
        } else {
            from
        };
        let mut totals: HashMap<IpAddr, [u64; 2]> = HashMap::new();
        // [last period, the one before] in bytes per device.
        let mut periods: HashMap<IpAddr, [u64; 2]> = HashMap::new();
        let mut other = [0u64; 2];
        #[cfg(test)]
        PASSES.with(|c| c.set(c.get() + 1));
        let lo = daily.hours.partition_point(|h| h.hour < scan_from);
        let hi = daily.hours.partition_point(|h| h.hour < now_hour).max(lo);
        for hr in &daily.hours[lo..hi] {
            if hr.hour >= from {
                other = daily::add(other, hr.other);
            }
            for (ip, t) in &hr.devices {
                if hr.hour >= from {
                    let e = totals.entry(*ip).or_default();
                    *e = daily::add(*e, *t);
                }
                if with_change && hr.hour >= prev_from {
                    let p = periods.entry(*ip).or_default();
                    let k = usize::from(hr.hour < cur_from);
                    p[k] = p[k].saturating_add(history::total(*t));
                }
            }
        }
        if !s.slots.is_empty() {
            let (a, b) = (ring_from * history::HOUR, (now_hour + 1) * history::HOUR);
            for (k, t) in stats.devices.sums(a, b) {
                match k {
                    Some(ip) => {
                        let e = totals.entry(*ip).or_default();
                        *e = daily::add(*e, t);
                    }
                    None => other = daily::add(other, t),
                }
            }
        }
        if with_change && ended_from_rings {
            // The hour just ended is complete and part of the last period.
            let (a, b) = ((now_hour - 1) * history::HOUR, now_hour * history::HOUR);
            for (k, t) in stats.devices.sums(a, b) {
                if let Some(ip) = k {
                    let p = periods.entry(*ip).or_default();
                    p[0] = p[0].saturating_add(history::total(t));
                }
            }
        }
        let mut devs: Vec<(IpAddr, [u64; 2])> = totals
            .into_iter()
            .filter(|(_, t)| history::total(*t) > 0)
            .collect();
        // At most `MAX_DEVICES` devices are kept (the hours name different ones): the rest are
        // counted under "other". A partition, not a sort.
        if devs.len() > MAX_DEVICES {
            devs.select_nth_unstable_by(MAX_DEVICES, by_total);
            for (_, t) in devs.drain(MAX_DEVICES..) {
                other = daily::add(other, t);
            }
        }
        let range_total = devs
            .iter()
            .fold([u128::from(other[0]), u128::from(other[1])], |a, (_, t)| {
                [a[0] + u128::from(t[0]), a[1] + u128::from(t[1])]
            });
        let empty = if range_total[0] + range_total[1] == 0 {
            format!(
                "No device traffic in the {} yet.",
                q.range.label().to_lowercase()
            )
        } else {
            String::new()
        };
        let name_of = |ip: &IpAddr| {
            stats
                .name_of(ip)
                .or(daily.names.get(ip).map(String::as_str))
                .map(str::to_string)
        };
        let row = |ip: Option<IpAddr>, name: &str, t: [u64; 2]| {
            let (down, up) = amounts(t);
            Row {
                name: name.to_string(),
                ip: ip.map_or_else(|| "-".to_string(), |a| a.to_string()),
                link: ip.map_or_else(String::new, |a| {
                    Query {
                        device: Some(a),
                        sort: Sort::default(),
                        page: 1,
                        ..*q
                    }
                    .href()
                }),
                down,
                up,
                total: bytes(history::total(t)),
                share: String::new(),
                class: "",
                spark: None,
                change: "-".to_string(),
            }
        };
        // The sparkline (from the snapshot's series, the 7 display days before today) and the
        // change of a table row. A device not in the series, and "other", have no sparkline.
        let decorate = |r: &mut Row, ip: Option<IpAddr>| {
            let Some(ip) = ip else { return };
            if let Some((_, v)) = series.devices.iter().find(|(i, _)| *i == ip) {
                let mut pts = [None; spark::POINTS];
                for (d, p) in pts.iter_mut().enumerate() {
                    *p = (series.present[d] > 0).then(|| history::total(v[d]));
                }
                let sp = spark::sparkline(&pts);
                r.spark = (!sp.d.is_empty()).then_some(sp);
            }
            if with_change {
                let [now_t, before] = periods.get(&ip).copied().unwrap_or_default();
                r.change = change_text(now_t, before);
            }
        };

        // The five busiest: selected without sorting the whole list, then the five put in order.
        let mut head = devs.clone();
        if head.len() > TOP_DEVICES {
            head.select_nth_unstable_by(TOP_DEVICES, by_total);
            head.truncate(TOP_DEVICES);
        }
        head.sort_by(by_total);
        let shown = head.iter().fold([0u128; 2], |a, (_, t)| {
            [a[0] + u128::from(t[0]), a[1] + u128::from(t[1])]
        });
        let rest = [range_total[0] - shown[0], range_total[1] - shown[1]];
        let rest_t = [sat(rest[0]), sat(rest[1])];
        let mut values: Vec<u128> = head
            .iter()
            .map(|(_, t)| u128::from(history::total(*t)))
            .collect();
        let has_rest = rest[0] + rest[1] > 0;
        if has_rest {
            values.push(rest[0] + rest[1]);
        }
        let pct = shares(&values);
        let mut top: Vec<Row> = head
            .iter()
            .map(|(ip, t)| row(Some(*ip), name_of(ip).as_deref().unwrap_or("-"), *t))
            .collect();
        for (r, p) in top.iter_mut().zip(&pct) {
            r.share = format!("{p}%");
            r.class = bar_class(*p);
        }
        let other_row = has_rest.then(|| {
            let mut r = row(None, "Other devices", rest_t);
            let p = pct[pct.len() - 1];
            r.share = format!("{p}%");
            r.class = bar_class(p);
            r
        });

        // The table: every device and "other", sorted once, one page of it.
        let mut entries: Vec<Entry> = devs
            .iter()
            .map(|(ip, t)| Entry {
                ip: Some(*ip),
                name: name_of(ip),
                t: *t,
            })
            .collect();
        if history::total(other) > 0 {
            entries.push(Entry {
                ip: None,
                name: None,
                t: other,
            });
        }
        #[cfg(test)]
        SORTS.with(|c| c.set(c.get() + 1));
        entries.sort_by(|a, b| order(q.sort, a, b));
        let pages = entries.len().div_ceil(PAGE_ROWS).max(1);
        let page = usize::from(q.page).clamp(1, pages);
        let first = (page - 1) * PAGE_ROWS;
        let rows: Vec<Row> = entries
            .iter()
            .skip(first)
            .take(PAGE_ROWS)
            .map(|e| {
                let mut r = match e.ip {
                    Some(_) => row(e.ip, e.name.as_deref().unwrap_or("-"), e.t),
                    None => row(None, "Other devices", e.t),
                };
                decorate(&mut r, e.ip);
                r
            })
            .collect();
        let change_note = match (q.range, s.change) {
            (Range::D30, _) => {
                "No change column: the history is 30 days, so there is no earlier period."
            }
            (_, Change::Incomplete) => {
                "No change column: the earlier period has hours with no history line."
            }
            _ => "",
        }
        .to_string();
        let rows_text = if rows.is_empty() {
            String::new()
        } else {
            format!(
                "Rows {} to {} of {}.",
                first + 1,
                first + rows.len(),
                entries.len()
            )
        };
        // Sort links go to the first page; every link keeps range, direction and the sort.
        let heads = [
            ("Name", Sort::Name),
            ("Download", Sort::Down),
            ("Upload", Sort::Up),
            ("Total", Sort::Total),
        ]
        .into_iter()
        .map(|(label, sort)| NavLink {
            label: label.to_string(),
            href: Query {
                sort,
                page: 1,
                ..*q
            }
            .href(),
            current: sort == q.sort,
        })
        .collect();
        let page_links = if pages > 1 {
            (1..=pages)
                .map(|p| NavLink {
                    label: p.to_string(),
                    href: Query {
                        page: u8::try_from(p).unwrap_or(1),
                        ..*q
                    }
                    .href(),
                    current: p == page,
                })
                .collect()
        } else {
            Vec::new()
        };
        DeviceSection {
            heading,
            empty,
            top,
            other: other_row,
            heads,
            rows,
            page_links,
            rows_text,
            has_change: with_change,
            change_note,
        }
    }
}
