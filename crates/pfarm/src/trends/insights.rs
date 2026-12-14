//! The "Findings" section at the top of the overview and of a device's page. It only reads the
//! findings the hourly rebuild stored in the snapshot (`findings.rs`, numbers only) and says them
//! in fixed words; the amounts go through the page's formatter and device names are written by
//! the template, so Askama escapes them. Nothing here computes a finding.

use std::net::IpAddr;

use crate::findings::Finding;
use crate::history::Stats;
use crate::snapshot::Snapshot;
use crate::traffic::bytes;

/// One line: an optional device (name and address, written by the template) and the words.
pub struct FindingLine {
    /// The device's name (empty: none known).
    pub name: String,
    /// The device's address (empty: the finding is not about one device).
    pub ip: String,
    pub text: String,
}

pub struct FindingsView {
    pub lines: Vec<FindingLine>,
    /// What to say when there is no line.
    pub empty: String,
}

/// `4.1` for 41 tenths.
fn tenths(v: u32) -> String {
    format!("{}.{}", v / 10, v % 10)
}

/// The words of one finding; `own` says "This device" for a device's own F1.
fn line(f: &Finding, own: bool, name_of: &dyn Fn(&IpAddr) -> String) -> FindingLine {
    let plain = |text: String| FindingLine {
        name: String::new(),
        ip: String::new(),
        text,
    };
    match f {
        Finding::Change { percent, .. } => {
            let how = if *percent >= 0 { "higher" } else { "lower" };
            let lead = if own { "This device's usage" } else { "Usage" };
            plain(format!(
                "{lead} in the last 7 days is {}% {how} than the 7 days before",
                percent.unsigned_abs()
            ))
        }
        Finding::Concentration { devices, percent } => plain(format!(
            "{devices} {} used {percent}% of the data in the last 7 days",
            if *devices == 1 { "device" } else { "devices" }
        )),
        Finding::BusiestHours { start } => plain(format!(
            "The busiest hours are {:02}:00 to {:02}:00",
            start,
            (u32::from(*start) + 3) % 24
        )),
        Finding::Weekend { ratio_tenths } => plain(format!(
            "Weekend days average {}x a weekday",
            tenths(*ratio_tenths)
        )),
        Finding::AboveBaseline {
            ip,
            last_24h,
            ratio_tenths,
            ..
        } => FindingLine {
            name: name_of(ip),
            ip: ip.to_string(),
            text: format!(
                "used {} in the last 24 hours, {}x its usual day",
                bytes(*last_24h),
                tenths(*ratio_tenths)
            ),
        },
    }
}

/// The section for the overview (`device` none) or for one device; none before the first
/// snapshot.
pub fn view(snap: &Snapshot, stats: &Stats, device: Option<IpAddr>) -> Option<FindingsView> {
    if !snap.loaded {
        return None;
    }
    let name_of = |ip: &IpAddr| {
        stats
            .name_of(ip)
            .or(snap.daily.names.get(ip).map(String::as_str))
            .unwrap_or_default()
            .to_string()
    };
    let f = &snap.findings;
    let lines: Vec<FindingLine> = match device {
        None => f
            .overview
            .iter()
            .map(|x| line(x, false, &name_of))
            .collect(),
        Some(ip) => f.of(&ip).iter().map(|x| line(x, true, &name_of)).collect(),
    };
    let empty = if f.complete {
        "Nothing unusual in the last 7 days".to_string()
    } else {
        format!(
            "Not enough history yet for findings ({} of 7 days)",
            f.history_days
        )
    };
    Some(FindingsView { lines, empty })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UtcOffset;
    use crate::daily::{Daily, Hour};
    use crate::findings::COMPUTES;
    use crate::history::{DAY, HOUR};
    use crate::snapshot::build;
    use askama::Template;

    /// 2026-12-11 10:00:00 UTC, and half an hour later.
    const NOW: u64 = 1_796_983_200 + 1800;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// 9 days of hours (back 9 to the hour before the one in progress): the device
    /// 192.0.2.10 moves `b` bytes an hour, and `w` an hour in the last 24 hours; `gap` removes
    /// the hour at that offset from the first of the hours.
    fn snap(b: u64, w: u64, gap: Option<u64>) -> Snapshot {
        let h_now = NOW / HOUR;
        let first = (NOW / DAY - 9) * 24;
        let hours = (first..h_now)
            .filter(|h| gap != Some(*h - first))
            .map(|h| {
                let v = if h >= h_now - 24 { w } else { b };
                // Seven steady devices keep F2 (concentration) quiet.
                let mut devices = vec![(ip("192.0.2.10"), [v, 0])];
                devices.extend((20..27).map(|i| (ip(&format!("192.0.2.{i}")), [b, 0])));
                Hour {
                    hour: h,
                    wan: [v, 0],
                    devices,
                    other: [0, 0],
                }
            })
            .collect();
        build(
            Daily {
                hours,
                ..Daily::empty(NOW)
            },
            NOW,
            UtcOffset::UTC,
        )
    }

    fn render(v: Option<FindingsView>) -> String {
        let mut p = crate::trends::page(&Stats::default(), true, None);
        p.findings = v;
        p.render().unwrap()
    }

    #[test]
    fn the_empty_states_and_the_finding_words() {
        let mut stats = Stats::default();
        stats.set_name(ip("192.0.2.10"), Some("<b>x</b>\"".to_string()));
        // Nothing unusual: the F5 data is complete, F1's 14 days are not, so it says how much.
        let quiet = snap(1000, 1000, None);
        let v = view(&quiet, &stats, None).unwrap();
        assert!(v.lines.is_empty());
        assert_eq!(v.empty, "Not enough history yet for findings (6 of 7 days)");
        let html = render(Some(v));
        assert!(html.contains("<h2>Findings</h2>"));
        assert!(html.contains("Not enough history yet for findings (6 of 7 days)"));
        assert!(!html.contains("Nothing unusual"));
        // Nothing before the first snapshot.
        assert!(view(&Snapshot::default(), &stats, None).is_none());

        // Above its baseline: 25 MB an hour usual, 75 MB an hour in the last day (3x, 1.8 GB).
        let loud = snap(25_000_000, 75_000_000, None);
        for device in [None, Some(ip("192.0.2.10"))] {
            let v = view(&loud, &stats, device).unwrap();
            assert_eq!(v.lines.len(), 1, "{device:?}");
            assert_eq!(
                v.lines[0].text,
                "used 1.8 GB in the last 24 hours, 3.0x its usual day"
            );
            assert_eq!(v.lines[0].ip, "192.0.2.10");
            let html = render(Some(v));
            // The name is escaped by the template (this Askama writes `&#60;` for `<`).
            assert!(html.contains("&#60;b&#62;x&#60;/b&#62;&#34; (192.0.2.10) used 1.8 GB"));
            assert!(!html.contains("<b>x"));
            assert!(!html.to_lowercase().contains("<script"));
        }
        // Another device has none of it.
        let other = view(&loud, &stats, Some(ip("192.0.2.11"))).unwrap();
        assert!(other.lines.is_empty());
    }

    #[test]
    fn the_nothing_unusual_line_needs_complete_data() {
        let stats = Stats::default();
        // 15 days of hours: both weeks and the window complete, nothing above 20 %.
        let h_now = NOW / HOUR;
        let hours = (((NOW / DAY - 15) * 24)..h_now)
            .map(|h| Hour {
                hour: h,
                wan: [800, 0],
                devices: (10..18)
                    .map(|i| (ip(&format!("192.0.2.{i}")), [100, 0]))
                    .collect(),
                other: [0, 0],
            })
            .collect::<Vec<_>>();
        let mk = |hours: Vec<Hour>| {
            build(
                Daily {
                    hours,
                    ..Daily::empty(NOW)
                },
                NOW,
                UtcOffset::UTC,
            )
        };
        let v = view(&mk(hours.clone()), &stats, None).unwrap();
        assert!(v.lines.iter().all(|l| l.ip.is_empty()), "no F5");
        assert!(v.lines.is_empty());
        assert_eq!(v.empty, "Nothing unusual in the last 7 days");
        let html = render(Some(v));
        assert!(html.contains("Nothing unusual in the last 7 days"));
        assert!(!html.contains("Not enough history"));
        // One hour missing: the same data is "not enough", with a count.
        let mut gap = hours;
        gap.retain(|h| h.hour != h_now - 30);
        let v = view(&mk(gap), &stats, Some(ip("192.0.2.10"))).unwrap();
        assert!(v.lines.is_empty());
        assert_eq!(v.empty, "Not enough history yet for findings (6 of 7 days)");
    }

    #[test]
    fn a_request_reads_the_findings_and_computes_none() {
        COMPUTES.with(|c| c.set(0));
        let s = snap(25_000_000, 75_000_000, None);
        assert_eq!(COMPUTES.with(|c| c.get()), 1);
        assert!(s.daily.hours.len() > 100);
        let stats = Stats::default();
        for _ in 0..3 {
            view(&s, &stats, None);
            view(&s, &stats, Some(ip("192.0.2.10")));
        }
        let (_d, t) = {
            let dir = tempfile::tempdir().unwrap();
            let t = crate::traffic::Traffic::new(crate::traffic::TrafficConfig {
                apps_file: dir.path().join("apps.toml"),
                history_dir: dir.path().join("history"),
                ..crate::traffic::TrafficConfig::default()
            });
            (dir, t)
        };
        let q = crate::trends::Query::default();
        let _ = t.trends_with(NOW, &q).render().unwrap();
        let _ = t.trends_at(NOW, Some(ip("192.0.2.10"))).render().unwrap();
        assert_eq!(COMPUTES.with(|c| c.get()), 1);
    }

    #[test]
    fn words_for_each_finding() {
        let n = |_: &IpAddr| String::new();
        let t = |f: Finding, own| line(&f, own, &n).text;
        assert_eq!(
            t(
                Finding::Change {
                    recent: 138,
                    prior: 100,
                    percent: 38
                },
                false
            ),
            "Usage in the last 7 days is 38% higher than the 7 days before"
        );
        assert_eq!(
            t(
                Finding::Change {
                    recent: 70,
                    prior: 100,
                    percent: -30
                },
                true
            ),
            "This device's usage in the last 7 days is 30% lower than the 7 days before"
        );
        assert_eq!(
            t(
                Finding::Concentration {
                    devices: 3,
                    percent: 81
                },
                false
            ),
            "3 devices used 81% of the data in the last 7 days"
        );
        assert_eq!(
            t(
                Finding::Concentration {
                    devices: 1,
                    percent: 60
                },
                false
            ),
            "1 device used 60% of the data in the last 7 days"
        );
        assert_eq!(
            t(Finding::BusiestHours { start: 19 }, false),
            "The busiest hours are 19:00 to 22:00"
        );
        assert_eq!(
            t(Finding::BusiestHours { start: 22 }, false),
            "The busiest hours are 22:00 to 01:00"
        );
        assert_eq!(
            t(Finding::Weekend { ratio_tenths: 14 }, false),
            "Weekend days average 1.4x a weekday"
        );
    }
}
