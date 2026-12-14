//! The one-device page below the chart and the heatmap: the device's 30 daily totals, newest
//! first, each with its change against the median of the device's own 7 display days before it.
//!
//! Everything comes from the snapshot's `days` (the busiest devices of every display day): the
//! page makes no walk over the cached hours for it, only one lookup of the device in each of at
//! most `SNAPSHOT_DAYS` day lists. A device not in a day's list moved nothing that day (or was
//! below the busiest `MAX_DAY_DEVICES`, which are counted under "other"). A day with no hour of
//! history is "no data", never 0. The change is shown only when each of the 7 days before has
//! data; today is partial, so it has none. Every text is written by the template, so Askama
//! escapes device names.

use std::net::IpAddr;

use super::*;
use crate::snapshot::{Snapshot, SNAPSHOT_DAYS};

/// Days in the table.
const SHOWN: usize = SNAPSHOT_DAYS - 1;
/// Days before one that the median is taken over.
const BEFORE: usize = 7;

/// One display day of the device.
pub struct DrillDay {
    pub label: String,
    /// "24 of 24", or "so far, 10 of 24" for today.
    pub hours: String,
    pub down: String,
    pub up: String,
    pub total: String,
    /// "+12%", "-5%", "0%", "new" or "-".
    pub change: String,
}

pub struct Drill {
    pub heading: String,
    /// Said above the heatmap when the device has no history of its own (else empty).
    pub no_history: String,
    /// Newest day first; empty before the first snapshot.
    pub rows: Vec<DrillDay>,
}

/// The middle value of 7 totals.
fn median(mut v: [u64; BEFORE]) -> u64 {
    v.sort_unstable();
    v[BEFORE / 2]
}

/// The drill-down part for `ip`.
pub fn build(snap: &Snapshot, stats: &Stats, ip: &IpAddr, offset: UtcOffset) -> Drill {
    let of = |d: &crate::snapshot::Day| -> [u64; 2] {
        d.devices
            .iter()
            .find(|(i, _)| i == ip)
            .map_or([0, 0], |(_, t)| *t)
    };
    // The totals of the days with data (index as in `snap.days`), found once.
    let totals: Vec<Option<[u64; 2]>> = snap
        .days
        .iter()
        .map(|d| (d.present > 0).then(|| of(d)))
        .collect();
    let seen = stats.devices.ring(ip).is_some()
        || snap
            .days
            .iter()
            .any(|d| d.devices.iter().any(|(i, _)| i == ip));
    let no_history = if seen || !snap.loaded {
        String::new()
    } else {
        "This device has no history of its own: it has not been seen, or the console counts it \
         with the devices beyond the first 64 as \"other\"."
            .to_string()
    };
    let n = snap.days.len();
    let rows = (n.saturating_sub(SHOWN)..n)
        .rev()
        .map(|i| {
            let day = &snap.days[i];
            let label = chart::day_label(day.day);
            let Some(t) = totals[i] else {
                return DrillDay {
                    label,
                    hours: "0 of 24".to_string(),
                    down: "no data".to_string(),
                    up: "no data".to_string(),
                    total: "no data".to_string(),
                    change: "-".to_string(),
                };
            };
            let today = day.day == snap.today;
            let hours = if today {
                format!("so far, {} of 24", day.present)
            } else {
                format!("{} of 24", day.present)
            };
            let earlier: Option<Vec<u64>> = (i >= BEFORE && !today)
                .then(|| {
                    totals[i - BEFORE..i]
                        .iter()
                        .map(|x| x.map(history::total))
                        .collect::<Option<Vec<u64>>>()
                })
                .flatten();
            let change = earlier
                .and_then(|v| <[u64; BEFORE]>::try_from(v).ok())
                .map_or_else(
                    || "-".to_string(),
                    |v| match (history::total(t), median(v)) {
                        // Nothing then and nothing now is no change, not "new".
                        (0, 0) => "0%".to_string(),
                        (now, base) => change_text(now, base),
                    },
                );
            let (down, up) = amounts(t);
            DrillDay {
                label,
                hours,
                down,
                up,
                total: bytes(history::total(t)),
                change,
            }
        })
        .collect();
    Drill {
        heading: format!("Daily totals, last {SHOWN} days, display zone {offset}"),
        no_history,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_median_is_the_middle_of_seven() {
        assert_eq!(median([5, 1, 9, 3, 7, 2, 8]), 5);
        assert_eq!(median([0, 0, 0, 0, 4, 4, 4]), 0);
    }
}
