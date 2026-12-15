//! The weekday x hour heatmap of the Trends page: 7 rows (Monday first) of 24 cells over the
//! last `HEAT_DAYS` complete display days (U66), read from the snapshot only.
//!
//! The overview takes `Snapshot::heat` as built. One device has no cells in the snapshot, so
//! `device_cells` makes them on the request in one pass over the cached hours of the window
//! (at most 28 x 24, one device looked up per hour), with the same window, `local` and `weekday`
//! as `snapshot::build`. A cell with no present sample is "no data", never 0. Shades are six
//! classes from the quantiles of the present cells; the value is also text (a visually hidden
//! span) and in the cell's title, so colour is never the only carrier. Every text is written by
//! the template, so Askama escapes the heading.

use std::net::IpAddr;

use super::*;
use crate::history::HOUR;
use crate::snapshot::{self, Cell, Snapshot, HEAT_DAYS};

#[cfg(test)]
thread_local! {
    /// Hours visited by `device_cells` on this thread (a test checks it is one bounded pass).
    pub(super) static HOURS_VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const SHADES: usize = 6;
const CLASSES: [&str; SHADES] = ["heat-0", "heat-1", "heat-2", "heat-3", "heat-4", "heat-5"];
const NONE_CLASS: &str = "heat-none";
const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// One cell: shade class, hidden text and title.
pub struct HeatCell {
    pub class: &'static str,
    /// The value as short text ("no data" for a cell without a present sample).
    pub text: String,
    pub title: String,
}

/// One weekday.
pub struct HeatRow {
    pub day: &'static str,
    pub cells: Vec<HeatCell>,
}

/// One legend entry: a shade and its lower bound.
pub struct LegendItem {
    pub class: &'static str,
    pub text: String,
}

/// The table and its legend.
pub struct Heatmap {
    pub heading: String,
    /// Window and zone, e.g. "Average bytes per hour over the last 28 complete days, times in UTC".
    pub caption: String,
    /// "00" to "23".
    pub hours: Vec<String>,
    /// 7 rows, Monday first.
    pub rows: Vec<HeatRow>,
    pub legend: Vec<LegendItem>,
}

/// Lower bounds of the six shades from the sorted present averages: the minimum, then the
/// quantiles at 1/6 to 5/6.
fn bounds(sorted: &[u64]) -> [u64; SHADES] {
    let n = sorted.len();
    let mut b = [0; SHADES];
    for (k, v) in b.iter_mut().enumerate() {
        *v = sorted[(k * n / SHADES).min(n - 1)];
    }
    b
}

/// The shade (0 to 5) of `v`: the number of quantile bounds above the minimum that it reaches.
/// The minimum (so also a single value, all-equal cells and zero) is shade 0.
fn shade(v: u64, b: &[u64; SHADES]) -> usize {
    (1..SHADES).filter(|&k| b[k] > b[0] && v >= b[k]).count()
}

/// The table for `cells`; heading and caption are left empty for the caller.
pub fn heatmap(cells: &[[Cell; 24]; 7]) -> Heatmap {
    let mut sorted: Vec<u64> = cells.iter().flatten().filter_map(|c| c.average()).collect();
    sorted.sort_unstable();
    let b = (!sorted.is_empty()).then(|| bounds(&sorted));
    let rows = cells
        .iter()
        .enumerate()
        .map(|(wd, row)| HeatRow {
            day: WEEKDAYS[wd],
            cells: row
                .iter()
                .map(|c| match (c.average(), b.as_ref()) {
                    (Some(avg), Some(b)) => HeatCell {
                        class: CLASSES[shade(avg, b)],
                        text: bytes(avg),
                        title: format!("{} average per hour, {} of 4 samples", bytes(avg), c.count),
                    },
                    _ => HeatCell {
                        class: NONE_CLASS,
                        text: "no data".to_string(),
                        title: "no data: no sample in this hour".to_string(),
                    },
                })
                .collect(),
        })
        .collect();
    let legend = b.map_or_else(Vec::new, |b| {
        (0..SHADES)
            .filter(|&k| k == 0 || b[k] > b[0])
            .map(|k| LegendItem {
                class: CLASSES[k],
                text: format!("from {}", bytes(b[k])),
            })
            .collect()
    });
    Heatmap {
        heading: String::new(),
        caption: String::new(),
        hours: (0..24).map(|h| format!("{h:02}")).collect(),
        rows,
        legend,
    }
}

/// The cells of one device from the cached hours of the window: one pass, one device looked up
/// per hour. An hour with a line counts as a present sample even when the device moved nothing.
pub fn device_cells(daily: &Daily, today: i64, ip: &IpAddr, offset: UtcOffset) -> [[Cell; 24]; 7] {
    let mut cells = [[Cell::default(); 24]; 7];
    let days = today - HEAT_DAYS..today;
    // Epoch hours that can fall in the window (offsets may cut an hour across a day edge).
    let first = (days.start * DAY as i64 - offset.seconds()).div_euclid(HOUR as i64);
    let last = (days.end * DAY as i64 - offset.seconds()).div_euclid(HOUR as i64);
    let from = daily
        .hours
        .partition_point(|h| i64::try_from(h.hour).is_ok_and(|x| x < first));
    for h in &daily.hours[from..] {
        if i64::try_from(h.hour).is_ok_and(|x| x > last) {
            break;
        }
        #[cfg(test)]
        HOURS_VISITED.with(|c| c.set(c.get() + 1));
        let (day, hour_of_day) = snapshot::local(h.hour, offset);
        if !days.contains(&day) {
            continue;
        }
        let c = &mut cells[snapshot::weekday(day)][hour_of_day];
        c.sum = c.sum.saturating_add(history::total(h.device(ip)));
        c.count = c.count.saturating_add(1);
    }
    cells
}

/// The heading of one device's heatmap; `label` is the chart's heading ("Device A (192.0.2.1)").
pub fn device_heading(label: &str) -> String {
    format!("By weekday and hour: {label}")
}

/// The heatmap for a page. `label` is the chart's heading (the device's name and address, or
/// "WAN"); `None` for the overview means there is no WAN chart, so no heatmap. A device kept
/// only under "other" (`folded`) has none either, and a snapshot not yet loaded has none.
pub fn page_heat(
    snap: &Snapshot,
    device: Option<IpAddr>,
    folded: bool,
    label: Option<&str>,
    offset: UtcOffset,
) -> Option<Heatmap> {
    if !snap.loaded || folded {
        return None;
    }
    let label = label?;
    let (cells, heading) = match device {
        None => (snap.heat, format!("{label} by weekday and hour")),
        Some(ip) => (
            device_cells(&snap.daily, snap.today, &ip, offset),
            device_heading(label),
        ),
    };
    let mut h = heatmap(&cells);
    h.heading = heading;
    h.caption = format!(
        "Average bytes per hour over the last {HEAT_DAYS} complete days, display zone {offset}"
    );
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(sum: u64, count: u8) -> Cell {
        Cell { sum, count }
    }

    fn grid(f: impl Fn(usize, usize) -> Cell) -> [[Cell; 24]; 7] {
        let mut g = [[Cell::default(); 24]; 7];
        for (d, row) in g.iter_mut().enumerate() {
            for (h, c) in row.iter_mut().enumerate() {
                *c = f(d, h);
            }
        }
        g
    }

    fn classes(h: &Heatmap) -> Vec<&'static str> {
        h.rows
            .iter()
            .flat_map(|r| r.cells.iter().map(|c| c.class))
            .collect()
    }

    #[test]
    fn all_equal_cells_get_the_lowest_shade_even_zero() {
        for v in [0u64, 500] {
            let h = heatmap(&grid(|_, _| cell(v * 4, 4)));
            assert!(classes(&h).iter().all(|c| *c == "heat-0"));
            assert_eq!(h.legend.len(), 1);
        }
    }

    #[test]
    fn one_cell_is_valid_and_the_rest_have_no_data() {
        let h = heatmap(&grid(|d, hr| {
            if (d, hr) == (2, 5) {
                cell(900, 3)
            } else {
                cell(0, 0)
            }
        }));
        let c = classes(&h);
        assert_eq!(c[2 * 24 + 5], "heat-0");
        assert_eq!(c.iter().filter(|c| **c == "heat-none").count(), 167);
        assert_eq!(h.rows[2].cells[5].text, "300 B");
        assert!(h.rows[2].cells[5].title.contains("3 of 4 samples"));
    }

    #[test]
    fn all_missing_cells_say_no_data_and_never_zero() {
        let h = heatmap(&grid(|_, _| Cell::default()));
        assert_eq!(h.rows.len(), 7);
        assert!(h.legend.is_empty());
        for r in &h.rows {
            assert_eq!(r.cells.len(), 24);
            for c in &r.cells {
                assert_eq!(c.class, "heat-none");
                assert_eq!(c.text, "no data");
                assert!(!c.text.contains('0') && !c.title.contains('0'));
            }
        }
    }

    #[test]
    fn typical_cells_spread_over_the_six_shades_in_order() {
        // 168 cells with averages 1..=168 (count 1).
        let h = heatmap(&grid(|d, hr| cell((d * 24 + hr + 1) as u64, 1)));
        let c = classes(&h);
        assert_eq!(c[0], "heat-0");
        assert_eq!(c[167], "heat-5");
        // Never decreasing as the value rises.
        let idx = |s: &str| CLASSES.iter().position(|x| *x == s).unwrap();
        assert!(c.windows(2).all(|w| idx(w[0]) <= idx(w[1])));
        for class in CLASSES {
            assert!(c.contains(&class), "{class} unused");
        }
        assert_eq!(h.legend.len(), 6);
        assert_eq!(h.legend[0].text, "from 1 B");
        // A zero among them is a present value and the lowest shade, not "no data".
        let z = heatmap(&grid(|d, hr| cell((d * 24 + hr) as u64, 1)));
        assert_eq!(z.rows[0].cells[0].class, "heat-0");
        assert_eq!(z.rows[0].cells[0].text, "0 B");
    }
}
