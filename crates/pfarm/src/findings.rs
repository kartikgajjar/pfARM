//! The findings of the Trends page (R060-3): a few deterministic observations made from the
//! snapshot's aggregates in the hourly rebuild and stored in the snapshot. A page request only
//! reads them (`trends/insights.rs` makes the words); nothing here runs on a request.
//!
//! Numbers only: the words are fixed at render. A finding exists only when the data of its
//! periods is complete: a display day is complete when every one of its 24 hours has a history
//! line (`Day::present`), a period of hours when each hour has a line. The hour in progress and
//! today are never part of a compared period. A hour lower than the one before it is data (a
//! counter reset): hours are only added, never subtracted. A device missing from a day's kept
//! list was folded into "other" that day: that is not a 0, so the device has no finding that
//! needs the day. Sums are `u128`; shown values saturate at `u64::MAX`.
//!
//! - F1 `Change`: the last 7 complete display days against the 7 before, at least 20 % either
//!   way (the 14 days complete, the earlier week not zero).
//! - F2 `Concentration`: the smallest number of devices reaching 50 % of the device traffic of
//!   the last 7 complete days, shown when it is at most 3.
//! - F3 `BusiestHours`: the 3-hour window (may wrap past midnight) with the largest sum of the
//!   heatmap's hourly averages; at least 14 complete days among the heatmap's 28.
//! - F4 `Weekend`: weekend day average against weekday average over the 28 complete days
//!   before today (4 of each weekday), shown outside 0.8 to 1.25.
//! - F5 `AboveBaseline` (U67): a device's last 24 complete hours at least 3x the median of its
//!   7 complete display days before them and at least 1 GB. A zero median gives no finding.
use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::UtcOffset;
use crate::daily::Daily;
use crate::history::{HOUR, MAX_DEVICES};
use crate::snapshot::{local, weekday, Cell, Day, HEAT_DAYS};

/// Findings on the overview.
pub const MAX_OVERVIEW: usize = 5;
/// F5: bytes the last 24 hours must reach (decimal GB, as the page's `bytes`).
pub const MIN_BYTES: u64 = 1_000_000_000;
/// F5: the last 24 hours against the median day.
pub const FACTOR: u128 = 3;
/// Days of a week.
const WEEK: i64 = 7;
/// Hours of the window F5 looks at.
const WINDOW_HOURS: u64 = 24;
/// Hours in the window of F3.
const BUSY_HOURS: usize = 3;

#[cfg(test)]
thread_local! {
    /// Calls of `compute` on this thread (a test checks that a request makes none).
    pub static COMPUTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One finding, as numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// F1: bytes of the last 7 days and of the 7 before; the rounded change in percent (signed).
    Change {
        recent: u64,
        prior: u64,
        percent: i64,
    },
    /// F2: `devices` (1 to 3) used `percent` of the device traffic.
    Concentration { devices: u8, percent: u8 },
    /// F3: the window starts at this hour of the display day and is 3 hours long.
    BusiestHours { start: u8 },
    /// F4: weekend average per day over weekday average per day, in tenths.
    Weekend { ratio_tenths: u32 },
    /// F5: `last_24h` bytes against the median day `median` (not zero), the ratio in tenths.
    AboveBaseline {
        ip: IpAddr,
        last_24h: u64,
        median: u64,
        ratio_tenths: u32,
    },
}

/// What one device has: F5, and its own F1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceFindings {
    pub ip: IpAddr,
    pub f5: Option<Finding>,
    pub f1: Option<Finding>,
}

/// All findings of one snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// At most `MAX_OVERVIEW`, in the order F5 (largest first), F1, F2, F3, F4.
    pub overview: Vec<Finding>,
    /// Devices with an F5 or their own F1, at most `MAX_DEVICES`, in address order.
    pub per_device: Vec<DeviceFindings>,
    /// Complete display days among the 7 before today (0 to 7; 6 at most while not `complete`).
    pub history_days: u8,
    /// The data of F1 (14 days) and of F5 (24 hours and 7 days) is complete.
    pub complete: bool,
}

impl Findings {
    /// The findings of one device (its F5, then its F1).
    pub fn of(&self, ip: &IpAddr) -> Vec<Finding> {
        self.per_device
            .iter()
            .find(|d| d.ip == *ip)
            .map(|d| d.f5.into_iter().chain(d.f1).collect())
            .unwrap_or_default()
    }
}

fn sum_u128(v: [u64; 2]) -> u128 {
    u128::from(v[0]) + u128::from(v[1])
}

fn clamp(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// `a` over `b` (not zero) rounded to the nearest, as tenths of `scale`.
fn ratio(a: u128, b: u128, scale: u128) -> u128 {
    a.saturating_mul(scale).saturating_add(b / 2) / b
}

/// F1 for two periods of bytes: `None` for a zero earlier period or a change under 20 %.
fn change(recent: u128, prior: u128) -> Option<Finding> {
    if prior == 0 {
        return None;
    }
    let diff = recent.abs_diff(prior);
    // diff / prior >= 20 %
    if diff.saturating_mul(5) < prior {
        return None;
    }
    let p = i64::try_from(ratio(diff, prior, 100)).unwrap_or(i64::MAX);
    Some(Finding::Change {
        recent: clamp(recent),
        prior: clamp(prior),
        percent: if recent >= prior { p } else { -p },
    })
}

/// The middle value of 7.
fn median(mut v: [u128; 7]) -> u128 {
    v.sort_unstable();
    v[3]
}

/// The findings of a snapshot's parts at `now` in the display zone `offset`. `days` are the
/// snapshot's display days (oldest first, today last), `heat` its heatmap.
pub fn compute(
    days: &[Day],
    heat: &[[Cell; 24]; 7],
    daily: &Daily,
    today: i64,
    now: u64,
    offset: UtcOffset,
) -> Findings {
    #[cfg(test)]
    COMPUTES.with(|c| c.set(c.get() + 1));
    let first = days.first().map_or(0, |d| d.day);
    let at = |d: i64| usize::try_from(d - first).ok().and_then(|i| days.get(i));
    // The complete display days `from` to `to` (inclusive), or none when one is not.
    let span = |from: i64, to: i64| -> Option<Vec<&Day>> {
        (from..=to)
            .map(|d| at(d).filter(|x| x.present >= 24))
            .collect()
    };
    let recent = span(today - WEEK, today - 1);
    let prior = span(today - 2 * WEEK, today - WEEK - 1);
    let wan = |v: &[&Day]| v.iter().map(|d| sum_u128(d.wan)).sum::<u128>();

    // F1.
    let f1 = match (&recent, &prior) {
        (Some(r), Some(p)) => change(wan(r), wan(p)),
        _ => None,
    };
    let f1_complete = recent.is_some() && prior.is_some();

    // F2.
    let f2 = recent.as_ref().and_then(|r| {
        let mut per: HashMap<IpAddr, u128> = HashMap::new();
        let mut all: u128 = 0;
        for d in r {
            all += sum_u128(d.other);
            for (ip, t) in &d.devices {
                *per.entry(*ip).or_default() += sum_u128(*t);
                all += sum_u128(*t);
            }
        }
        if all == 0 {
            return None;
        }
        let mut list: Vec<(IpAddr, u128)> = per.into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut cum: u128 = 0;
        for (k, (_, t)) in list.iter().enumerate() {
            cum += t;
            if cum * 2 >= all {
                return (k < 3).then(|| Finding::Concentration {
                    devices: (k + 1) as u8,
                    percent: u8::try_from(ratio(cum, all, 100)).unwrap_or(100),
                });
            }
        }
        None
    });

    // F3.
    let heat_complete = (today - HEAT_DAYS..today)
        .filter(|d| at(*d).is_some_and(|x| x.present >= 24))
        .count();
    let f3 = (heat_complete >= 14)
        .then(|| {
            let avg: Vec<Option<u128>> = (0..24)
                .map(|h| {
                    let (sum, count) = heat.iter().fold((0u128, 0u128), |(s, c), row| {
                        (s + u128::from(row[h].sum), c + u128::from(row[h].count))
                    });
                    (count > 0).then(|| sum / count)
                })
                .collect();
            let mut best: Option<(u128, usize)> = None;
            let mut least: Option<u128> = None;
            for start in 0..24 {
                let w: Option<u128> = (0..BUSY_HOURS).map(|i| avg[(start + i) % 24]).sum();
                if let Some(w) = w {
                    least = Some(least.map_or(w, |l| l.min(w)));
                    if best.is_none_or(|(b, _)| w > b) {
                        best = Some((w, start));
                    }
                }
            }
            // A flat day (every window equal) has no busiest hours.
            best.filter(|(b, _)| *b > 0 && Some(*b) > least)
                .map(|(_, s)| Finding::BusiestHours { start: s as u8 })
        })
        .flatten();

    // F4.
    let f4 = span(today - HEAT_DAYS, today - 1).and_then(|v| {
        let (mut we, mut wd) = (0u128, 0u128);
        for d in &v {
            if weekday(d.day) >= 5 {
                we += sum_u128(d.wan);
            } else {
                wd += sum_u128(d.wan);
            }
        }
        // (we / 8) / (wd / 20) outside 0.8 to 1.25.
        if wd == 0 || (we * 100 >= wd * 32 && we * 2 <= wd) {
            return None;
        }
        let tenths = ratio(we * 5, wd * 2, 10);
        Some(Finding::Weekend {
            ratio_tenths: u32::try_from(tenths).unwrap_or(u32::MAX),
        })
    });

    // F5 and the devices' own F1, in one walk over the days' lists and the last 24 hours.
    let h_now = now / HOUR;
    let window = (h_now >= WINDOW_HOURS)
        .then(|| h_now - WINDOW_HOURS..h_now)
        .filter(|w| w.clone().all(|h| daily.hour(h).is_some()));
    let start_day = local(h_now.saturating_sub(WINDOW_HOURS), offset).0;
    let base = span(start_day - WEEK, start_day - 1);
    let f5_complete = window.is_some() && base.is_some();
    let mut devs: HashMap<IpAddr, (Option<Finding>, Option<Finding>, u128)> = HashMap::new();
    if let (Some(w), Some(base)) = (window, &base) {
        let mut last: HashMap<IpAddr, u128> = HashMap::new();
        for h in w.filter_map(|h| daily.hour(h)) {
            for (ip, t) in &h.devices {
                *last.entry(*ip).or_default() += sum_u128(*t);
            }
        }
        let mut days7: HashMap<IpAddr, ([u128; 7], u8)> = HashMap::new();
        for (i, d) in base.iter().enumerate() {
            for (ip, t) in &d.devices {
                let e = days7.entry(*ip).or_default();
                e.0[i] += sum_u128(*t);
                e.1 += 1;
            }
        }
        for (ip, l) in last {
            let Some((v, 7)) = days7.get(&ip).copied() else {
                continue;
            };
            let m = median(v);
            if m == 0 || l < u128::from(MIN_BYTES) || l < FACTOR * m {
                continue;
            }
            devs.insert(
                ip,
                (
                    Some(Finding::AboveBaseline {
                        ip,
                        last_24h: clamp(l),
                        median: clamp(m),
                        ratio_tenths: u32::try_from(ratio(l, m, 10)).unwrap_or(u32::MAX),
                    }),
                    None,
                    l,
                ),
            );
        }
    }
    if let (Some(r), Some(p)) = (&recent, &prior) {
        let mut sums: HashMap<IpAddr, (u128, u128, u8)> = HashMap::new();
        for (i, d) in r.iter().chain(p.iter()).enumerate() {
            for (ip, t) in &d.devices {
                let e = sums.entry(*ip).or_default();
                if i < WEEK as usize {
                    e.0 += sum_u128(*t);
                } else {
                    e.1 += sum_u128(*t);
                }
                e.2 += 1;
            }
        }
        for (ip, (a, b, n)) in sums {
            if n != 14 {
                continue;
            }
            if let Some(c) = change(a, b) {
                let e = devs.entry(ip).or_insert((None, None, a));
                e.1 = Some(c);
            }
        }
    }

    // Overview: F5 largest first, then F1 to F4.
    let mut f5s: Vec<(u128, IpAddr, Finding)> = devs
        .iter()
        .filter_map(|(ip, (f5, _, l))| f5.map(|f| (*l, *ip, f)))
        .collect();
    f5s.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let overview: Vec<Finding> = f5s
        .into_iter()
        .map(|(_, _, f)| f)
        .chain([f1, f2, f3, f4].into_iter().flatten())
        .take(MAX_OVERVIEW)
        .collect();

    // Per device: the ones with an F5 first, then the larger.
    let mut list: Vec<(IpAddr, Option<Finding>, Option<Finding>, u128)> = devs
        .into_iter()
        .map(|(ip, (a, b, k))| (ip, a, b, k))
        .collect();
    list.sort_by(|a, b| {
        b.1.is_some()
            .cmp(&a.1.is_some())
            .then(b.3.cmp(&a.3))
            .then(a.0.cmp(&b.0))
    });
    list.truncate(MAX_DEVICES);
    list.sort_by_key(|e| e.0);
    let per_device: Vec<DeviceFindings> = list
        .into_iter()
        .map(|(ip, f5, f1, _)| DeviceFindings { ip, f5, f1 })
        .collect();

    let complete = f1_complete && f5_complete;
    let n = (today - WEEK..today)
        .filter(|d| at(*d).is_some_and(|x| x.present >= 24))
        .count() as u8;
    Findings {
        overview,
        per_device,
        history_days: if complete { n } else { n.min(6) },
        complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daily::Hour;
    use crate::history::DAY;
    use crate::snapshot::build;

    /// 2026-12-11 10:00:00 UTC, a Friday; `NOW` is half an hour later.
    const T0: u64 = 1_796_983_200;
    const NOW: u64 = T0 + 1800;

    fn ip(n: u8) -> IpAddr {
        format!("192.0.2.{n}").parse().unwrap()
    }

    fn today() -> i64 {
        (NOW / DAY) as i64
    }

    fn h_now() -> u64 {
        NOW / HOUR
    }

    /// First hour of the display day `back` days before today (UTC).
    fn day_start(back: i64) -> u64 {
        ((today() - back) * 24) as u64
    }

    /// One hour with `wan` bytes down and the devices `[(address, bytes down)]`.
    fn hour(h: u64, wan: u64, devices: &[(u8, u64)]) -> Hour {
        Hour {
            hour: h,
            wan: [wan, 0],
            devices: devices.iter().map(|(a, b)| (ip(*a), [*b, 0])).collect(),
            other: [0, 0],
        }
    }

    /// The hours from the start of the day `back` days ago to the hour before the hour in
    /// progress, from `f(hour)`.
    fn hours(back: i64, f: impl Fn(u64) -> Hour) -> Vec<Hour> {
        (day_start(back)..h_now()).map(f).collect()
    }

    fn found(hours: Vec<Hour>) -> Findings {
        let d = Daily {
            hours,
            ..Daily::empty(NOW)
        };
        build(d, NOW, UtcOffset::UTC).findings
    }

    /// The display day `back` days before today of an epoch hour.
    fn back_of(h: u64) -> i64 {
        today() - (h / 24) as i64
    }

    /// F1: wan per hour `r` in the last 7 days and `p` in the 7 before (14 complete days).
    fn two_weeks(r: u64, p: u64) -> Findings {
        found(hours(14, |h| {
            hour(h, if back_of(h) <= 7 { r } else { p }, &[])
        }))
    }

    fn change_of(f: &Findings) -> Option<(i64, u64, u64)> {
        f.overview.iter().find_map(|x| match x {
            Finding::Change {
                percent,
                recent,
                prior,
            } => Some((*percent, *recent, *prior)),
            _ => None,
        })
    }

    #[test]
    fn f1_change_at_and_under_20_percent_either_way() {
        // 120 against 100: exactly +20 %. The sums are 7 days x 24 hours.
        let f = two_weeks(120, 100);
        assert_eq!(change_of(&f), Some((20, 120 * 168, 100 * 168)));
        assert_eq!(change_of(&two_weeks(119, 100)), None);
        // Down by exactly 20 % and by less.
        assert_eq!(
            change_of(&two_weeks(80, 100)),
            Some((-20, 80 * 168, 100 * 168))
        );
        assert_eq!(change_of(&two_weeks(81, 100)), None);
        // 138 against 100 reads +38 %.
        assert_eq!(change_of(&two_weeks(138, 100)).unwrap().0, 38);
        // A zero earlier week: no division, no finding. Both zero too.
        assert_eq!(change_of(&two_weeks(50, 0)), None);
        assert_eq!(change_of(&two_weeks(0, 0)), None);
        // Saturated bytes do not overflow.
        assert!(change_of(&two_weeks(u64::MAX, 1)).is_some());
    }

    #[test]
    fn f1_needs_every_hour_of_both_weeks() {
        let all = hours(14, |h| {
            hour(h, if back_of(h) <= 7 { 200 } else { 100 }, &[])
        });
        assert!(change_of(&found(all.clone())).is_some());
        // An hour with no line in the earlier week, in the recent week, and a week missing.
        for gone in [day_start(10) + 5, day_start(3) + 5] {
            let mut v = all.clone();
            v.retain(|h| h.hour != gone);
            let f = found(v);
            assert_eq!(change_of(&f), None, "{gone}");
            assert!(!f.complete);
        }
        let f = found(
            all.iter()
                .filter(|h| back_of(h.hour) <= 7)
                .cloned()
                .collect(),
        );
        assert_eq!(change_of(&f), None);
        // Today and the hour in progress are not part of it: a huge today changes nothing.
        let mut v = all.clone();
        v.push(hour(day_start(0), u64::MAX, &[]));
        assert_eq!(change_of(&found(v)).unwrap().0, 100);
    }

    #[test]
    fn a_counter_reset_is_data_not_an_error() {
        // Every day: hour 0 is 1000 and the later hours are lower (a reset), never subtracted.
        let f = found(hours(14, |h| {
            let v = if h % 24 == 0 { 1000 } else { 10 };
            hour(h, if back_of(h) <= 7 { v * 2 } else { v }, &[])
        }));
        assert_eq!(
            change_of(&f),
            Some((100, 2 * 7 * (1000 + 23 * 10), 7 * (1000 + 23 * 10)))
        );
    }

    fn f2_of(shares: &[u64]) -> Option<Finding> {
        let devices: Vec<(u8, u64)> = shares
            .iter()
            .enumerate()
            .map(|(i, s)| (10 + i as u8, *s))
            .collect();
        let f = found(hours(7, |h| hour(h, 1, &devices)));
        f.overview
            .iter()
            .copied()
            .find(|x| matches!(x, Finding::Concentration { .. }))
    }

    #[test]
    fn f2_smallest_number_of_devices_reaching_half_at_most_three() {
        // 50 % exactly: one device.
        assert_eq!(
            f2_of(&[50, 25, 25]),
            Some(Finding::Concentration {
                devices: 1,
                percent: 50
            })
        );
        // 27 + 12 + 11 = 50 %: three devices, at the edge.
        assert_eq!(
            f2_of(&[27, 12, 11, 10, 10, 10, 10, 10]),
            Some(Finding::Concentration {
                devices: 3,
                percent: 50
            })
        );
        // 26 + 12 + 11 = 49 %: it takes four, so no finding.
        assert_eq!(f2_of(&[26, 12, 11, 10, 10, 10, 10, 11]), None);
        // 81 % for two.
        assert_eq!(
            f2_of(&[40, 41, 19]),
            Some(Finding::Concentration {
                devices: 2,
                percent: 81
            })
        );
        // No device traffic: nothing, no division by zero.
        assert_eq!(f2_of(&[0, 0]), None);
        assert_eq!(f2_of(&[]), None);
    }

    /// 14 complete days with `v(hour of day)` bytes in each hour.
    fn heat_of(v: impl Fn(u64) -> u64) -> Findings {
        found(hours(14, |h| hour(h, v(h % 24), &[])))
    }

    fn busy(f: &Findings) -> Option<u8> {
        f.overview.iter().find_map(|x| match x {
            Finding::BusiestHours { start } => Some(*start),
            _ => None,
        })
    }

    #[test]
    fn f3_busiest_three_hours_may_wrap_past_midnight() {
        assert_eq!(
            busy(&heat_of(|h| if (19..22).contains(&h) { 1000 } else { 10 })),
            Some(19)
        );
        // 22:00 to 01:00.
        assert_eq!(
            busy(&heat_of(|h| if h >= 22 || h == 0 { 1000 } else { 10 })),
            Some(22)
        );
        // A flat day has all windows equal: no busiest hours.
        assert_eq!(busy(&heat_of(|_| 10)), None);
        // No traffic at all: no busiest hours.
        assert_eq!(busy(&heat_of(|_| 0)), None);
        // 13 complete days among the 28: not enough history.
        let mut v = hours(14, |h| hour(h, if h % 24 == 20 { 1000 } else { 10 }, &[]));
        assert_eq!(busy(&found(v.clone())), Some(18));
        v.retain(|h| h.hour != day_start(5) + 3);
        assert_eq!(busy(&found(v)), None);
    }

    /// 28 complete days: `we` bytes per hour on Saturdays and Sundays, `wd` on the other days.
    fn f4_of(we: u64, wd: u64) -> Option<u32> {
        let f = found(hours(28, |h| {
            hour(
                h,
                if weekday(today() - back_of(h)) >= 5 {
                    we
                } else {
                    wd
                },
                &[],
            )
        }));
        f.overview.iter().find_map(|x| match x {
            Finding::Weekend { ratio_tenths } => Some(*ratio_tenths),
            _ => None,
        })
    }

    #[test]
    fn f4_weekend_against_weekday_outside_0_8_to_1_25() {
        // Exactly 1.25 and exactly 0.8: inside. Just outside: shown.
        assert_eq!(f4_of(125, 100), None);
        assert_eq!(f4_of(126, 100), Some(13));
        assert_eq!(f4_of(80, 100), None);
        assert_eq!(f4_of(79, 100), Some(8));
        assert_eq!(f4_of(140, 100), Some(14));
        assert_eq!(f4_of(100, 100), None);
        // Zero weekday traffic: no ratio.
        assert_eq!(f4_of(100, 0), None);
        // Weekend 0: shown as 0.0.
        assert_eq!(f4_of(0, 100), Some(0));
    }

    #[test]
    fn f4_needs_four_of_every_weekday() {
        let all = hours(28, |h| {
            hour(
                h,
                if weekday(today() - back_of(h)) >= 5 {
                    300
                } else {
                    100
                },
                &[],
            )
        });
        let has = |v: Vec<Hour>| {
            found(v)
                .overview
                .iter()
                .any(|x| matches!(x, Finding::Weekend { .. }))
        };
        assert!(has(all.clone()));
        // One hour missing in the oldest day, and only 27 days.
        let mut v = all.clone();
        v.retain(|h| h.hour != day_start(28) + 7);
        assert!(!has(v));
        assert!(!has(all
            .into_iter()
            .filter(|h| back_of(h.hour) < 28)
            .collect()));
    }

    /// Hours for F5: 8 baseline days (back 2 to 8) of `b` bytes per hour for the device
    /// 10, and the 24 hours of the window of `t` bytes in all (the first hour holds the rest).
    fn f5_hours(b: u64, t: u64) -> Vec<Hour> {
        let w0 = h_now() - 24;
        hours(15, |h| {
            let v = if h >= w0 {
                if h == w0 {
                    t - 23 * (t / 24)
                } else {
                    t / 24
                }
            } else {
                b
            };
            hour(h, v, &[(10, v)])
        })
    }

    fn f5_of(f: &Findings) -> Option<Finding> {
        f.overview
            .iter()
            .copied()
            .find(|x| matches!(x, Finding::AboveBaseline { .. }))
    }

    #[test]
    fn f5_three_times_the_median_day_and_at_least_one_gb() {
        // Median day 24 x 25 MB = 600 MB; 3x is 1.8 GB.
        let b = 25_000_000;
        let at = 3 * 24 * b;
        let f = found(f5_hours(b, at));
        assert_eq!(
            f5_of(&f),
            Some(Finding::AboveBaseline {
                ip: ip(10),
                last_24h: at,
                median: 24 * b,
                ratio_tenths: 30
            })
        );
        assert!(f.complete);
        assert_eq!(f5_of(&found(f5_hours(b, at - 1))), None);
        // At least 1 GB: median 300 MB (12.5 MB an hour), 3.33x is 1 GB.
        let b = 12_500_000;
        assert!(f5_of(&found(f5_hours(b, 1_000_000_000))).is_some());
        assert_eq!(f5_of(&found(f5_hours(b, 999_999_999))), None);
        // Median 100 MB: 4 x is over 3x but under 1 GB.
        assert_eq!(f5_of(&found(f5_hours(100_000_000 / 24, 400_000_000))), None);
        // 4.1 GB against a 1 GB median day: 4.1x.
        let g = found(f5_hours(1_000_000_000 / 24, 4_100_000_000));
        let Some(Finding::AboveBaseline { ratio_tenths, .. }) = f5_of(&g) else {
            panic!("{g:?}")
        };
        assert_eq!(ratio_tenths, 41);
    }

    #[test]
    fn f5_uses_the_median_not_the_mean() {
        let w0 = h_now() - 24;
        let b = 25_000_000;
        let mut v = f5_hours(b, 3 * 24 * b + 24);
        // One huge baseline day does not move the median.
        for h in v.iter_mut().filter(|h| back_of(h.hour) == 5 && h.hour < w0) {
            h.devices[0].1[0] = u64::MAX / 100;
        }
        assert!(f5_of(&found(v)).is_some());
    }

    #[test]
    fn f5_has_no_finding_for_a_zero_baseline_or_missing_data() {
        let w0 = h_now() - 24;
        // A zero baseline day set (lines with 0): no finding, no division by zero, even at 5 GB.
        let f = found(f5_hours(0, 5_000_000_000));
        assert_eq!(f5_of(&f), None);
        assert!(f.complete);
        // An hour of the window with no line: incomplete.
        let mut v = f5_hours(25_000_000, 5_000_000_000);
        v.retain(|h| h.hour != w0 + 7);
        let f = found(v);
        assert_eq!(f5_of(&f), None);
        assert!(!f.complete);
        // A baseline day with an hour missing.
        let mut v = f5_hours(25_000_000, 5_000_000_000);
        v.retain(|h| h.hour != day_start(4) + 1);
        let f = found(v);
        assert_eq!(f5_of(&f), None);
        assert!(!f.complete);
        // The device missing from every line of one baseline day was folded into "other":
        // fewer than 7 known days, no finding.
        let mut v = f5_hours(25_000_000, 5_000_000_000);
        for h in v.iter_mut().filter(|h| back_of(h.hour) == 4) {
            h.devices.clear();
        }
        let f = found(v);
        assert_eq!(f5_of(&f), None);
        assert!(f.complete);
        // The window crosses into today: today's hours count, the hour in progress does not.
        let mut v = f5_hours(25_000_000, 5_000_000_000);
        v.push(hour(h_now(), 1, &[(10, u64::MAX)]));
        assert!(f5_of(&found(v)).is_some());
    }

    #[test]
    fn a_week_of_a_full_install_has_each_finding_in_order_and_five_at_most() {
        let w0 = h_now() - 24;
        let b = 20_000_000u64;
        let value = |h: u64, dev: u64| -> u64 {
            if h >= w0 {
                if dev == 10 {
                    300_000_000
                } else {
                    400_000_000
                }
            } else {
                let mut v = b * if back_of(h) <= 7 { 2 } else { 1 };
                if (19..22).contains(&(h % 24)) {
                    v *= 3;
                }
                if weekday(today() - back_of(h)) >= 5 {
                    v *= 2;
                }
                v
            }
        };
        let make = |both: bool| {
            hours(28, |h| {
                let mut devs = vec![(10u8, value(h, 10)), (12u8, 1)];
                if both {
                    devs.push((11, value(h, 11)));
                }
                let wan = devs.iter().map(|d| d.1).sum();
                hour(h, wan, &devs)
            })
        };
        let f = found(make(true));
        let kinds: Vec<&str> = f
            .overview
            .iter()
            .map(|x| match x {
                Finding::AboveBaseline { .. } => "f5",
                Finding::Change { .. } => "f1",
                Finding::Concentration { .. } => "f2",
                Finding::BusiestHours { .. } => "f3",
                Finding::Weekend { .. } => "f4",
            })
            .collect();
        assert_eq!(kinds, ["f5", "f5", "f1", "f2", "f3"], "{f:?}");
        // The larger device first.
        assert!(matches!(f.overview[0], Finding::AboveBaseline { ip: a, .. } if a == ip(11)));
        // With one device above its baseline all five fit: F4 is last.
        let g = found(make(false));
        let kinds: Vec<bool> = g
            .overview
            .iter()
            .map(|x| matches!(x, Finding::Weekend { .. }))
            .collect();
        assert_eq!(g.overview.len(), 5, "{g:?}");
        assert_eq!(kinds, [false, false, false, false, true]);
        // The drill-down data: that device's F5 and its own F1.
        let own = f.of(&ip(10));
        assert_eq!(own.len(), 2);
        assert!(matches!(own[0], Finding::AboveBaseline { .. }));
        assert!(matches!(own[1], Finding::Change { .. }));
        assert!(f.of(&ip(99)).is_empty());
        // The device that is quiet has no F5.
        assert!(f
            .of(&ip(12))
            .iter()
            .all(|x| !matches!(x, Finding::AboveBaseline { .. })));
        assert!(f.per_device.windows(2).all(|w| w[0].ip < w[1].ip));
        assert!(f.per_device.len() <= MAX_DEVICES);
    }

    #[test]
    fn history_days_count_the_complete_days_of_the_week_and_stay_under_seven_while_incomplete() {
        assert_eq!(found(vec![]).history_days, 0);
        let f = found(hours(3, |h| hour(h, 1, &[])));
        assert_eq!(f.history_days, 3);
        assert!(!f.complete);
        // 7 complete days but not the 14 of F1: still "not enough".
        let f = found(hours(7, |h| hour(h, 1, &[])));
        assert_eq!((f.history_days, f.complete), (6, false));
    }
}
