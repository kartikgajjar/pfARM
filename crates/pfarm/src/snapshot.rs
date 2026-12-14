//! The history snapshot the Trends page reads: the hourly cache (`Daily`) and the aggregates
//! built from it, immutable once built and published whole behind an `Arc` (`traffic.rs`).
//!
//! The sampler builds one at start, after the one read of the files, and once an hour after it
//! appended the hour's line; a page request only clones the `Arc`. `build` is one pass over the
//! cached hours (at most `MAX_CACHED_HOURS`), then sorts and cuts the per-day and per-device
//! sums it gathered.
//!
//! Display days are days in the configured fixed offset (`display_utc_offset`, U62): an hour
//! belongs to the display day its start falls in, as in the summary. A day's `present` count
//! says how many of its hours have a line, so a partial day is never read as a quiet one.
//!
//! - `days`: the `SNAPSHOT_DAYS` display days ending with today (partial), each with the WAN
//!   sums, the busiest `MAX_DAY_DEVICES` devices of that day and "other" (the hours' own
//!   "other" plus the devices beyond the cut), and the present hours.
//! - `heat`: 7 weekdays (Monday first) x 24 hours over the `HEAT_DAYS` = 28 complete display
//!   days before today (U66): per cell the sum of WAN download and upload over the present
//!   hours and their number (0 to 4); an average exists only for a count above 0.
//! - `series`: the 7 display days before today and today so far, per device (the busiest
//!   `MAX_SERIES_DEVICES` over those days), with the present hours of each day.
//!
//! - `findings`: the insights of `findings.rs`, made from the aggregates above at the end of
//!   `build` (no second pass over the files).
//!
//! Not built here: the heatmap of one device. Choosing its devices needs the device totals
//! first, so it would be a second pass over the hours; `trends/heat.rs` makes those cells on the
//! request, from the cached hours of the same window.
//!
//! Sums saturate. Worst case beyond the `Daily` held: `WORST_CASE_BYTES`, under 1 MiB.
//!
use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::UtcOffset;
use crate::daily::{self, Daily};
use crate::findings::{self, DeviceFindings, Finding, Findings};
use crate::history::{self, DAY, HOUR, MAX_DEVICES};

/// Display days in `days`: the `DAYS` shown and the one before them.
pub const SNAPSHOT_DAYS: usize = daily::MAX_CACHED_DAYS;
/// Complete display days in the heatmap (U66: four of each weekday).
pub const HEAT_DAYS: i64 = 28;
const _: () = assert!(HEAT_DAYS < SNAPSHOT_DAYS as i64);
/// Days of a series: the 7 before today and today.
pub const SERIES_DAYS: usize = 8;
/// Devices kept per display day.
pub const MAX_DAY_DEVICES: usize = MAX_DEVICES;
/// Devices with a series.
pub const MAX_SERIES_DEVICES: usize = MAX_DEVICES;

/// One display day.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Day {
    /// Days since the epoch in the display zone.
    pub day: i64,
    /// Hours of this day with a line (0 to 24).
    pub present: u8,
    /// WAN [in, out].
    pub wan: [u64; 2],
    /// [down, up] of the busiest devices of the day, busiest first (address order on a tie).
    pub devices: Vec<(IpAddr, [u64; 2])>,
    /// [down, up] of the hours' "other" and of the devices beyond `MAX_DAY_DEVICES`.
    pub other: [u64; 2],
}

/// One weekday-hour cell of the heatmap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cell {
    /// WAN download plus upload over the present hours.
    pub sum: u64,
    /// Present hours (0 to 4).
    pub count: u8,
}

impl Cell {
    /// Bytes per present hour; `None` (no data, never 0) when no hour is present.
    pub fn average(self) -> Option<u64> {
        (self.count > 0).then(|| self.sum / u64::from(self.count))
    }
}

/// Per-device totals of the last `SERIES_DAYS` display days.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Series {
    /// The display day of the first value.
    pub first: i64,
    /// Hours with a line per day; a day with 0 is a gap, not a zero.
    pub present: [u8; SERIES_DAYS],
    /// [down, up] per day, the busiest devices over the days first (address order on a tie).
    pub devices: Vec<(IpAddr, [[u64; 2]; SERIES_DAYS])>,
}

/// What a Trends request reads: built once, never changed.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// The hourly cache the aggregates come from.
    pub daily: Daily,
    /// When it was built (seconds); read by the tests only.
    #[allow(dead_code)]
    pub built_at: u64,
    /// False until the files were read once (the page says it is reading them).
    pub loaded: bool,
    /// Today in the display zone (days since the epoch).
    pub today: i64,
    /// `SNAPSHOT_DAYS` display days, oldest first, today last.
    pub days: Vec<Day>,
    /// [weekday, Monday = 0][hour of the display day].
    pub heat: [[Cell; 24]; 7],
    pub series: Series,
    /// The findings (R060-3), made at the end of `build`; a request only reads them.
    pub findings: Findings,
}

/// The most memory a snapshot holds beyond its `Daily` (bytes, sizes of the parts).
pub const WORST_CASE_BYTES: usize = std::mem::size_of::<Snapshot>()
    + SNAPSHOT_DAYS
        * (std::mem::size_of::<Day>()
            + MAX_DAY_DEVICES * std::mem::size_of::<(IpAddr, [u64; 2])>())
    + MAX_SERIES_DEVICES * std::mem::size_of::<(IpAddr, [[u64; 2]; SERIES_DAYS])>()
    + findings::MAX_OVERVIEW * std::mem::size_of::<Finding>()
    + MAX_DEVICES * std::mem::size_of::<DeviceFindings>();
const _: () = assert!(WORST_CASE_BYTES < 1024 * 1024);

#[cfg(test)]
thread_local! {
    /// Hours visited by `build` on this thread (a test checks it is one pass).
    pub static HOURS_VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Monday = 0 (1970-01-01, day 0, was a Thursday).
pub fn weekday(day: i64) -> usize {
    (day + 3).rem_euclid(7) as usize
}

/// The display day and hour of the day of an epoch hour's start.
pub fn local(hour: u64, offset: UtcOffset) -> (i64, usize) {
    let t = i64::try_from(hour)
        .unwrap_or(i64::MAX / 3600)
        .saturating_mul(3600)
        .saturating_add(offset.seconds());
    (
        t.div_euclid(DAY as i64),
        (t.rem_euclid(DAY as i64) / HOUR as i64) as usize,
    )
}

fn by_total<T>(list: &mut [(IpAddr, T)], total: impl Fn(&T) -> u64) {
    list.sort_by(|a, b| total(&b.1).cmp(&total(&a.1)).then(a.0.cmp(&b.0)));
}

/// The devices of one display day, cut to `MAX_DAY_DEVICES`; the rest go to `other`.
fn close_day(day: &mut Day, devices: HashMap<IpAddr, [u64; 2]>) {
    let mut list: Vec<(IpAddr, [u64; 2])> = devices.into_iter().collect();
    by_total(&mut list, |t| history::total(*t));
    for (_, t) in list.iter().skip(MAX_DAY_DEVICES) {
        day.other = daily::add(day.other, *t);
    }
    list.truncate(MAX_DAY_DEVICES);
    list.shrink_to_fit();
    day.devices = list;
}

/// The snapshot of `daily` at `now` in the display zone `offset`.
pub fn build(daily: Daily, now: u64, offset: UtcOffset) -> Snapshot {
    let today = local(now / HOUR, offset).0;
    let first = today - (SNAPSHOT_DAYS as i64 - 1);
    let series_first = today - (SERIES_DAYS as i64 - 1);
    let mut days: Vec<Day> = (first..=today)
        .map(|day| Day {
            day,
            ..Day::default()
        })
        .collect();
    let mut heat = [[Cell::default(); 24]; 7];
    let mut series = Series {
        first: series_first,
        ..Series::default()
    };
    let mut per_device: HashMap<IpAddr, [[u64; 2]; SERIES_DAYS]> = HashMap::new();
    // The display day being summed: hours are sorted, so its days come in order.
    let mut open: Option<(usize, HashMap<IpAddr, [u64; 2]>)> = None;
    for h in &daily.hours {
        #[cfg(test)]
        HOURS_VISITED.with(|c| c.set(c.get() + 1));
        let (day, hour_of_day) = local(h.hour, offset);
        let Some(i) = usize::try_from(day - first)
            .ok()
            .filter(|i| *i < SNAPSHOT_DAYS)
        else {
            continue;
        };
        if open.as_ref().is_none_or(|(o, _)| *o != i) {
            if let Some((o, devices)) = open.take() {
                close_day(&mut days[o], devices);
            }
            open = Some((i, HashMap::new()));
        }
        let d = &mut days[i];
        d.present = d.present.saturating_add(1);
        d.wan = daily::add(d.wan, h.wan);
        d.other = daily::add(d.other, h.other);
        let s = usize::try_from(day - series_first)
            .ok()
            .filter(|s| *s < SERIES_DAYS);
        if let Some(s) = s {
            series.present[s] = series.present[s].saturating_add(1);
        }
        if let Some((_, devices)) = open.as_mut() {
            for (ip, t) in &h.devices {
                let e = devices.entry(*ip).or_default();
                *e = daily::add(*e, *t);
                if let Some(s) = s {
                    let v = per_device.entry(*ip).or_default();
                    v[s] = daily::add(v[s], *t);
                }
            }
        }
        if (today - HEAT_DAYS..today).contains(&day) {
            let c = &mut heat[weekday(day)][hour_of_day];
            c.sum = c.sum.saturating_add(history::total(h.wan));
            c.count = c.count.saturating_add(1);
        }
    }
    if let Some((o, devices)) = open {
        close_day(&mut days[o], devices);
    }
    let mut list: Vec<(IpAddr, [[u64; 2]; SERIES_DAYS])> = per_device.into_iter().collect();
    by_total(&mut list, |v| {
        v.iter()
            .fold(0u64, |a, t| a.saturating_add(history::total(*t)))
    });
    list.truncate(MAX_SERIES_DEVICES);
    list.shrink_to_fit();
    series.devices = list;
    // The findings read the aggregates above and at most the last 24 cached hours by lookup.
    let findings = findings::compute(&days, &heat, &daily, today, now, offset);
    Snapshot {
        daily,
        built_at: now,
        loaded: true,
        today,
        days,
        heat,
        series,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daily::Hour;
    use crate::history::date_of;
    use std::path::Path;

    /// 2026-12-11 10:00:00 UTC, a Friday.
    const T0: u64 = 1_796_983_200;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn off(s: &str) -> UtcOffset {
        UtcOffset::parse(s).unwrap()
    }

    /// A history line for the epoch hour `hour`.
    fn line(hour: u64, wan: [u64; 2], devices: &[(&str, u64, u64)], other: [u64; 2]) -> String {
        let mut devs: Vec<serde_json::Value> = devices
            .iter()
            .map(|(ip, d, u)| serde_json::json!({"ip": ip, "down": d, "up": u}))
            .collect();
        if other != [0, 0] {
            devs.push(serde_json::json!({"ip": "other", "down": other[0], "up": other[1]}));
        }
        serde_json::json!({
            "hour": format!("{}T{:02}:00Z", date_of(hour * HOUR), hour % 24),
            "wan": {"in": wan[0], "out": wan[1]},
            "devices": devs,
        })
        .to_string()
    }

    /// Writes the lines into their day files under `dir`.
    fn write(dir: &Path, lines: &[(u64, String)]) {
        std::fs::create_dir_all(dir).unwrap();
        let mut files: HashMap<String, String> = HashMap::new();
        for (hour, l) in lines {
            let f = files
                .entry(format!("{}.jsonl", date_of(hour * HOUR)))
                .or_default();
            f.push_str(l);
            f.push('\n');
        }
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
    }

    fn built(lines: &[(u64, String)], now: u64, offset: &str) -> Snapshot {
        let dir = tempfile::tempdir().unwrap();
        let hist = dir.path().join("history");
        write(&hist, lines);
        build(daily::read(&hist, now), now, off(offset))
    }

    fn day(s: &Snapshot, d: i64) -> &Day {
        s.days.iter().find(|x| x.day == d).unwrap()
    }

    #[test]
    fn weekday_and_local_time() {
        // 1970-01-01 a Thursday, 2026-12-11 a Friday, 2026-12-14 a Monday.
        assert_eq!(weekday(0), 3);
        assert_eq!(weekday((T0 / DAY) as i64), 4);
        assert_eq!(weekday((T0 / DAY) as i64 + 3), 0);
        assert_eq!(weekday(-1), 2);
        let h = T0 / HOUR;
        let d = (T0 / DAY) as i64;
        assert_eq!(local(h, UtcOffset::UTC), (d, 10));
        assert_eq!(local(h, off("+14:00")), (d + 1, 0));
        assert_eq!(local(h, off("-12:00")), (d - 1, 22));
        assert_eq!(local(h, off("+05:30")), (d, 15));
        assert_eq!(local(0, off("-01:00")), (-1, 23));
    }

    /// Per display day sums and present hours against hand-made files: missing hours, a partial
    /// today, an hour lower than the one before it (a counter reset is data), an "other" line,
    /// and saturation at u64::MAX; then the same hours under a negative and a positive offset.
    #[test]
    fn days_hold_the_hourly_sums_with_present_hours() {
        let now = T0 + 30 * 60;
        let h0 = (T0 / DAY) * 24; // today 00:00 UTC
        let lines = vec![
            // Yesterday: three hours of 24, the last lower than the one before.
            (
                h0 - 24,
                line(h0 - 24, [100, 10], &[("192.0.2.10", 60, 6)], [0, 0]),
            ),
            (
                h0 - 23,
                line(h0 - 23, [900, 90], &[("192.0.2.10", 800, 80)], [5, 5]),
            ),
            (
                h0 - 1,
                line(h0 - 1, [50, 5], &[("192.0.2.11", 40, 4)], [0, 0]),
            ),
            // Today: hours 0 and 9, hour 9 at the limit twice (two lines of one hour).
            (h0, line(h0, [1, 1], &[], [0, 0])),
            (
                h0 + 9,
                line(
                    h0 + 9,
                    [u64::MAX, 1],
                    &[("192.0.2.10", u64::MAX, 0)],
                    [0, 0],
                ),
            ),
            (
                h0 + 9,
                line(h0 + 9, [u64::MAX, 1], &[("192.0.2.10", 5, 0)], [0, 0]),
            ),
        ];
        let s = built(&lines, now, "+00:00");
        let today = (T0 / DAY) as i64;
        assert_eq!(s.today, today);
        assert_eq!(s.days.len(), SNAPSHOT_DAYS);
        assert_eq!(s.days.last().unwrap().day, today);
        let y = day(&s, today - 1);
        assert_eq!((y.present, y.wan, y.other), (3, [1050, 105], [5, 5]));
        assert_eq!(
            y.devices,
            vec![(ip("192.0.2.10"), [860, 86]), (ip("192.0.2.11"), [40, 4])]
        );
        let t = day(&s, today);
        assert_eq!((t.present, t.wan), (2, [u64::MAX, 3]));
        assert_eq!(t.devices, vec![(ip("192.0.2.10"), [u64::MAX, 0])]);
        // Days with no line are present 0, not quiet days.
        assert!(s
            .days
            .iter()
            .filter(|d| d.day < today - 1)
            .all(|d| d.present == 0 && d.wan == [0, 0] && d.devices.is_empty()));

        // UTC-05:00: yesterday 00:00Z and 01:00Z belong to the day before; today 00:00Z to
        // yesterday (19:00), today 09:00Z to today (04:00).
        let s = built(&lines, now, "-05:00");
        assert_eq!(s.today, today);
        assert_eq!(day(&s, today - 2).present, 2);
        assert_eq!(day(&s, today - 2).wan, [1000, 100]);
        assert_eq!(day(&s, today - 1).present, 2);
        assert_eq!(day(&s, today - 1).wan, [51, 6]);
        assert_eq!(day(&s, today).present, 1);
        // UTC+14:00: now (10:30Z) is already tomorrow at 00:30; 09:00Z is 23:00 today.
        let s = built(&lines, now, "+14:00");
        assert_eq!(s.today, today + 1);
        assert_eq!(day(&s, today + 1).present, 0);
        assert_eq!(day(&s, today).present, 3);
        assert_eq!(day(&s, today).wan, [u64::MAX, 8]);
        assert_eq!(day(&s, today - 1).present, 2);
    }

    #[test]
    fn devices_beyond_the_day_cut_go_to_other() {
        let h0 = (T0 / DAY) * 24;
        // 64 devices in hour 1 and 10 others in hour 2: 74 in the day.
        let names: Vec<String> = (0..74).map(|i| format!("2001:db8::{:x}", i + 1)).collect();
        let first: Vec<(&str, u64, u64)> = names[..64]
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), 1000 + i as u64, 0))
            .collect();
        let second: Vec<(&str, u64, u64)> =
            names[64..].iter().map(|n| (n.as_str(), 1, 1)).collect();
        let lines = vec![
            (h0 + 1, line(h0 + 1, [0, 0], &first, [0, 0])),
            (h0 + 2, line(h0 + 2, [0, 0], &second, [3, 0])),
        ];
        let s = built(&lines, T0, "+00:00");
        let t = day(&s, (T0 / DAY) as i64);
        assert_eq!(t.devices.len(), MAX_DAY_DEVICES);
        assert_eq!(t.devices[0], (ip("2001:db8::40"), [1063, 0]));
        // The ten small ones are folded, with the hour's own "other".
        assert_eq!(t.other, [13, 10]);
    }

    /// The heatmap: the 28 complete display days before today only; each cell the WAN sum
    /// and the number of present hours (up to 4); a cell with no hour has no average.
    #[test]
    fn heat_cells_sum_the_last_28_complete_days() {
        let today = (T0 / DAY) as i64;
        let h0 = today as u64 * 24;
        let mut lines = Vec::new();
        // Hour 10 on every day from 30 back to today: only 28 back to 1 back count.
        for back in 0..=30u64 {
            let h = h0 - back * 24 + 10;
            lines.push((h, line(h, [back, 1], &[], [0, 0])));
        }
        // Hour 3 on the Fridays 7 and 14 back, one at the limit.
        for back in [7u64, 14] {
            let h = h0 - back * 24 + 3;
            lines.push((h, line(h, [u64::MAX, 0], &[], [0, 0])));
        }
        let s = built(&lines, T0 + 3 * HOUR, "+00:00");
        let total: u32 = s.heat.iter().flatten().map(|c| u32::from(c.count)).sum();
        assert_eq!(total, 28 + 2);
        for wd in 0..7 {
            let c = s.heat[wd][10];
            assert_eq!(c.count, 4, "weekday {wd}");
            // The four days of this weekday among 1..=28 back.
            let backs: Vec<u64> = (1..=28u64)
                .filter(|b| weekday(today - *b as i64) == wd)
                .collect();
            assert_eq!(c.sum, backs.iter().map(|b| b + 1).sum::<u64>());
            assert_eq!(c.average(), Some(c.sum / 4));
        }
        let fri = weekday(today);
        assert_eq!(
            s.heat[fri][3],
            Cell {
                sum: u64::MAX,
                count: 2
            }
        );
        // A cell with no present hour is no data, never 0.
        assert_eq!(s.heat[0][0], Cell::default());
        assert_eq!(s.heat[0][0].average(), None);

        // In UTC+05:30 the 10:00Z hours start at 15:30, in the cell of 15:00.
        let s = built(&lines, T0 + 3 * HOUR, "+05:30");
        assert!((0..7).all(|wd| s.heat[wd][15].count == 4 && s.heat[wd][10].count == 0));
    }

    /// The series: 7 days before today and today so far, per device, with the present hours.
    #[test]
    fn series_hold_the_last_days_per_device_with_presence() {
        let today = (T0 / DAY) as i64;
        let h0 = today as u64 * 24;
        let mut lines = Vec::new();
        for back in [0u64, 1, 3, 7, 8] {
            let h = h0 - back * 24 + 5;
            lines.push((
                h,
                line(
                    h,
                    [1, 1],
                    &[("192.0.2.10", 10 * back + 1, 1), ("192.0.2.11", 1, 0)],
                    [0, 0],
                ),
            ));
        }
        // A second hour today, without 192.0.2.11.
        lines.push((
            h0 + 6,
            line(h0 + 6, [1, 1], &[("192.0.2.10", u64::MAX, 0)], [0, 0]),
        ));
        let s = built(&lines, T0, "+00:00");
        assert_eq!(s.series.first, today - 7);
        assert_eq!(s.series.present, [1, 0, 0, 0, 1, 0, 1, 2]);
        assert_eq!(s.series.devices.len(), 2);
        let (a, v) = s.series.devices[0];
        assert_eq!(a, ip("192.0.2.10"));
        assert_eq!(
            v,
            [
                [71, 1],
                [0, 0],
                [0, 0],
                [0, 0],
                [31, 1],
                [0, 0],
                [11, 1],
                [u64::MAX, 1]
            ]
        );
        let (b, w) = s.series.devices[1];
        assert_eq!(b, ip("192.0.2.11"));
        assert_eq!(w[0], [1, 0]);
        assert_eq!(w[7], [1, 0]);
        // 8 back is outside the series.
        assert_eq!(day(&s, today - 8).present, 1);
    }

    #[test]
    fn the_build_is_one_pass_over_the_cached_hours() {
        let h0 = (T0 / DAY) * 24;
        let lines: Vec<(u64, String)> = (0..200u64)
            .map(|i| {
                (
                    h0 + 10 - i,
                    line(h0 + 10 - i, [i, i], &[("192.0.2.10", i, i)], [0, 0]),
                )
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("h"), &lines);
        let d = daily::read(&dir.path().join("h"), T0 + HOUR);
        assert_eq!(d.hours.len(), 200);
        HOURS_VISITED.with(|c| c.set(0));
        let s = build(d, T0 + HOUR, UtcOffset::UTC);
        assert_eq!(HOURS_VISITED.with(|c| c.get()), s.daily.hours.len());
    }

    /// A worst-case snapshot (31 days of 24 hours of 64 distinct devices each) holds no more
    /// than `WORST_CASE_BYTES` beyond its `Daily`.
    #[test]
    fn the_worst_case_snapshot_stays_within_its_bound() {
        let today = (T0 / DAY) as i64;
        let mut hours = Vec::new();
        for h in ((today - 30) as u64 * 24)..((today + 1) as u64 * 24) {
            let devices = (0..MAX_DEVICES as u64)
                .map(|i| {
                    let ip = IpAddr::V6(std::net::Ipv6Addr::from(
                        (0x2001_0db8u128 << 96) | u128::from(h * 100 + i),
                    ));
                    (ip, [h + i, 1])
                })
                .collect();
            hours.push(Hour {
                hour: h,
                wan: [h, h],
                devices,
                other: [1, 1],
            });
        }
        let d = Daily {
            hours,
            ..Daily::empty(T0)
        };
        assert_eq!(d.hours.len(), daily::MAX_CACHED_HOURS);
        let s = build(d, T0, off("+14:00"));
        let held = std::mem::size_of::<Snapshot>()
            + s.days.capacity() * std::mem::size_of::<Day>()
            + s.days
                .iter()
                .map(|d| d.devices.capacity() * std::mem::size_of::<(IpAddr, [u64; 2])>())
                .sum::<usize>()
            + s.series.devices.capacity()
                * std::mem::size_of::<(IpAddr, [[u64; 2]; SERIES_DAYS])>()
            + s.findings.overview.capacity() * std::mem::size_of::<Finding>()
            + s.findings.per_device.capacity() * std::mem::size_of::<DeviceFindings>();
        assert!(held <= WORST_CASE_BYTES, "{held} > {WORST_CASE_BYTES}");
        assert!(held < 1024 * 1024, "{held}");
        assert!(s.days.iter().all(|d| d.devices.len() <= MAX_DAY_DEVICES));
        assert_eq!(s.series.devices.len(), MAX_SERIES_DEVICES);
    }
}
