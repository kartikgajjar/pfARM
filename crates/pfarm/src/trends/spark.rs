//! The sparkline of a device row: seven display-day totals as one inline SVG path.
//!
//! The path is built from numbers only (commands `M` and `L`, integers, spaces): no text and no
//! name goes into the SVG. A day without data is a gap: the path is split there, never drawn as
//! 0. The size is set in the style sheet (class `spark`), the viewBox only fixes the geometry.

/// Days in a sparkline.
pub const POINTS: usize = 7;
/// The geometry of the SVG.
pub const VIEW_BOX: &str = "0 0 66 20";
const STEP: u128 = 10;
const LEFT: u128 = 3;
const TOP: u128 = 2;
const HEIGHT: u128 = 16;

/// What the template draws: `<svg aria-hidden="true" class="spark" viewBox=..><path d=..></svg>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spark {
    pub view_box: &'static str,
    /// Path data; empty when no day has data.
    pub d: String,
}

/// The path of seven day totals (`None`: no data that day). The largest total reaches the top,
/// the scale starts at 0, so a flat line at the bottom means no traffic. A day alone between gaps
/// is a short horizontal stroke.
pub fn sparkline(points: &[Option<u64>; POINTS]) -> Spark {
    let max = points.iter().flatten().copied().max().unwrap_or(0);
    let at = |i: usize, v: u64| -> (u128, u128) {
        let up = if max == 0 {
            0
        } else {
            u128::from(v) * HEIGHT / u128::from(max)
        };
        (LEFT + i as u128 * STEP, TOP + HEIGHT - up)
    };
    let mut d = String::new();
    let mut i = 0;
    while i < POINTS {
        if points[i].is_none() {
            i += 1;
            continue;
        }
        let start = i;
        while i < POINTS && points[i].is_some() {
            i += 1;
        }
        if !d.is_empty() {
            d.push(' ');
        }
        if i - start == 1 {
            let (x, y) = at(start, points[start].unwrap_or(0));
            d.push_str(&format!("M{} {} L{} {}", x - 2, y, x + 2, y));
        } else {
            for (k, v) in points[start..i].iter().enumerate() {
                let (x, y) = at(start + k, v.unwrap_or(0));
                d.push_str(&format!("{}{} {}", if k == 0 { "M" } else { " L" }, x, y));
            }
        }
    }
    Spark {
        view_box: VIEW_BOX,
        d,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_day_splits_the_path_and_is_never_zero() {
        let s = sparkline(&[Some(10), Some(20), None, Some(5), Some(5), None, Some(1)]);
        assert_eq!(s.d.matches('M').count(), 3, "{}", s.d);
        // The gap day (index 2, x = 23) has no point.
        assert!(!s.d.contains("23 "), "{}", s.d);
        // A zero day is a point at the bottom, not a gap.
        let z = sparkline(&[
            Some(0),
            Some(10),
            Some(10),
            Some(10),
            Some(10),
            Some(10),
            Some(10),
        ]);
        assert_eq!(z.d.matches('M').count(), 1);
        assert!(z.d.starts_with("M3 18 L13 2"), "{}", z.d);
    }

    #[test]
    fn the_path_holds_only_numbers_and_commands() {
        for pts in [
            [None; 7],
            [Some(0); 7],
            [Some(u64::MAX); 7],
            [Some(1), None, Some(u64::MAX), None, Some(3), Some(4), None],
        ] {
            let s = sparkline(&pts);
            assert!(s.d.chars().all(|c| "ML0123456789 ".contains(c)), "{}", s.d);
            // Every coordinate is inside the viewBox (66 x 20).
            let nums: Vec<u32> =
                s.d.split(|c: char| !c.is_ascii_digit())
                    .filter(|t| !t.is_empty())
                    .map(|t| t.parse().unwrap())
                    .collect();
            assert!(nums.chunks(2).all(|p| p[0] <= 66 && p[1] <= 20), "{nums:?}");
        }
        assert!(sparkline(&[None; 7]).d.is_empty());
    }
}
