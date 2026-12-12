//! Interface byte counters from /proc/net/dev and the speed between two readings.

use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfCounters {
    pub name: String,
    /// Bytes received by the router on this interface.
    pub rx: u64,
    /// Bytes sent by the router on this interface.
    pub tx: u64,
}

/// Parses /proc/net/dev: two header lines, then `name: rx_bytes 7 more, tx_bytes 7 more`.
pub fn parse(text: &str) -> Vec<IfCounters> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || name.contains(' ') || name.contains('|') {
                return None;
            }
            let nums: Vec<u64> = rest
                .split_whitespace()
                .map(|w| w.parse().ok())
                .collect::<Option<_>>()?;
            if nums.len() < 16 {
                return None;
            }
            Some(IfCounters {
                name: name.to_string(),
                rx: nums[0],
                tx: nums[8],
            })
        })
        .collect()
}

/// Which interfaces are shown: the configured WAN and LAN, or every one except `lo`.
pub fn select<'a>(
    all: &'a [IfCounters],
    wan_if: Option<&str>,
    lan_if: Option<&str>,
) -> Vec<(&'static str, &'a IfCounters)> {
    if wan_if.is_none() && lan_if.is_none() {
        return all
            .iter()
            .filter(|c| c.name != "lo")
            .map(|c| ("", c))
            .collect();
    }
    let mut out = Vec::new();
    for (label, name) in [("WAN", wan_if), ("LAN", lan_if)] {
        if let Some(c) = name.and_then(|n| all.iter().find(|c| c.name == n)) {
            out.push((label, c));
        }
    }
    out
}

/// Speed of one interface, bits per second.
#[derive(Debug, Clone, PartialEq)]
pub struct Rate {
    pub label: &'static str,
    pub name: String,
    pub in_bps: f64,
    pub out_bps: f64,
}

/// Growth of a counter; a counter that went down (reset) gives 0.
pub fn grew(now: u64, before: u64) -> u64 {
    now.saturating_sub(before)
}

/// Speed between two readings `secs` apart, for the selected interfaces present in both.
pub fn rates(
    before: &[IfCounters],
    after: &[IfCounters],
    secs: f64,
    wan_if: Option<&str>,
    lan_if: Option<&str>,
) -> Vec<Rate> {
    if secs <= 0.0 {
        return Vec::new();
    }
    select(after, wan_if, lan_if)
        .into_iter()
        .filter_map(|(label, a)| {
            let b = before.iter().find(|b| b.name == a.name)?;
            Some(Rate {
                label,
                name: a.name.clone(),
                in_bps: grew(a.rx, b.rx) as f64 * 8.0 / secs,
                out_bps: grew(a.tx, b.tx) as f64 * 8.0 / secs,
            })
        })
        .collect()
}

/// The reading the page compares with, and the last speed computed.
#[derive(Debug, Default)]
pub struct Speed {
    last: Option<(Instant, Vec<IfCounters>)>,
    rates: Vec<Rate>,
}

impl Speed {
    /// Takes a new reading. Readings less than 1 s apart (two open pages) keep the older one
    /// and the speed already computed.
    pub fn update(
        &mut self,
        now: Instant,
        reading: Vec<IfCounters>,
        wan_if: Option<&str>,
        lan_if: Option<&str>,
    ) -> Vec<Rate> {
        match &self.last {
            Some((at, _)) if now.saturating_duration_since(*at).as_secs_f64() < 1.0 => {}
            Some((at, before)) => {
                let secs = now.saturating_duration_since(*at).as_secs_f64();
                self.rates = rates(before, &reading, secs, wan_if, lan_if);
                self.last = Some((now, reading));
            }
            None => self.last = Some((now, reading)),
        }
        self.rates.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    5000      50    0    0    0     0          0         0     5000      50    0    0    0     0       0          0
  eth0:1000000    1000    0    0    0     0          0         0   200000     500    0    0    0     0       0          0
br-lan:  300000     800    0    0    0     0          0         0   900000     900    0    0    0     0       0          0
";

    fn later(text: &str) -> String {
        text.replace("1000000 ", "2000000 ")
            .replace("200000 ", "450000 ")
            .replace("900000 ", "1900000 ")
    }

    #[test]
    fn parses_counters() {
        let c = parse(DEV);
        assert_eq!(c.len(), 3);
        assert_eq!(
            c[1],
            IfCounters {
                name: "eth0".into(),
                rx: 1_000_000,
                tx: 200_000
            }
        );
        assert_eq!(c[2].name, "br-lan");
        assert_eq!(c[2].tx, 900_000);
    }

    #[test]
    fn speed_is_the_difference_over_time() {
        let a = parse(DEV);
        let b = parse(&later(DEV));
        // 1 000 000 bytes in 10 s = 800 000 bit/s.
        let r = rates(&a, &b, 10.0, Some("eth0"), Some("br-lan"));
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].label, r[0].name.as_str()), ("WAN", "eth0"));
        assert_eq!(r[0].in_bps, 800_000.0);
        assert_eq!(r[0].out_bps, 200_000.0);
        assert_eq!((r[1].label, r[1].name.as_str()), ("LAN", "br-lan"));
        assert_eq!(r[1].out_bps, 800_000.0);
    }

    #[test]
    fn without_config_every_interface_but_lo_is_listed() {
        let a = parse(DEV);
        let names: Vec<&str> = select(&a, None, None)
            .iter()
            .map(|(_, c)| c.name.as_str())
            .collect();
        assert_eq!(names, ["eth0", "br-lan"]);
        let only_wan: Vec<&str> = select(&a, Some("eth0"), None)
            .iter()
            .map(|(l, _)| *l)
            .collect();
        assert_eq!(only_wan, ["WAN"]);
    }

    #[test]
    fn counter_reset_is_not_negative() {
        let b = parse(DEV);
        let a = parse(&later(DEV));
        let r = rates(&a, &b, 5.0, None, None);
        assert!(r.iter().all(|r| r.in_bps == 0.0 && r.out_bps == 0.0));
    }

    #[test]
    fn speed_state_compares_readings_at_least_a_second_apart() {
        let t0 = Instant::now();
        let mut s = Speed::default();
        assert!(s.update(t0, parse(DEV), None, None).is_empty());
        let r = s.update(
            t0 + Duration::from_millis(200),
            parse(&later(DEV)),
            None,
            None,
        );
        assert!(r.is_empty());
        let r = s.update(t0 + Duration::from_secs(5), parse(&later(DEV)), None, None);
        assert_eq!(r[0].in_bps, 1_600_000.0);
    }
}
