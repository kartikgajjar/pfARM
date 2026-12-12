//! Conntrack lines (the /proc/net/nf_conntrack layout, which `conntrack -L -o extended` also
//! prints) and the per-flow byte growth between two samples. Pure functions over text.

use std::collections::HashMap;
use std::net::IpAddr;

/// Most flows kept from one answer; the helper's 8 MiB cap allows about this many lines.
pub const MAX_FLOWS: usize = 65_536;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// One connection: the original direction (from the side that opened it) and the reply direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    /// IP protocol number (6 tcp, 17 udp, 1 icmp, ...).
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// Bytes sent by the original source; None when byte accounting is off.
    pub orig_bytes: Option<u64>,
    /// Bytes sent back to the original source; None when byte accounting is off.
    pub reply_bytes: Option<u64>,
}

/// Identity of a flow across samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    sport: Option<u16>,
    dport: Option<u16>,
}

impl Flow {
    pub fn key(&self) -> FlowKey {
        FlowKey {
            proto: self.proto,
            src: self.src,
            dst: self.dst,
            sport: self.sport,
            dport: self.dport,
        }
    }

    pub fn has_bytes(&self) -> bool {
        self.orig_bytes.is_some() || self.reply_bytes.is_some()
    }
}

/// Parses one line: family, family number, protocol name, protocol number, timeout, an optional
/// state, then `key=value` fields. The first `src=` starts the original direction, the second
/// the reply direction. Lines that do not fit return None.
pub fn parse_line(line: &str) -> Option<Flow> {
    let mut words = line.split_whitespace();
    let family = words.next()?;
    if family != "ipv4" && family != "ipv6" {
        return None;
    }
    let _family_number = words.next()?;
    let _proto_name = words.next()?;
    let proto: u8 = words.next()?.parse().ok()?;
    let _timeout: u64 = words.next()?.parse().ok()?;
    let mut dir = 0usize; // 1 original, 2 reply
    let (mut src, mut dst) = (None, None);
    let (mut sport, mut dport) = (None, None);
    let (mut orig_bytes, mut reply_bytes) = (None, None);
    for word in words {
        let Some((key, value)) = word.split_once('=') else {
            continue; // the state, [ASSURED], [UNREPLIED]
        };
        if key == "src" {
            dir += 1;
        }
        match (dir, key) {
            (1, "src") => src = Some(value.parse::<IpAddr>().ok()?),
            (1, "dst") => dst = Some(value.parse::<IpAddr>().ok()?),
            (1, "sport") => sport = value.parse().ok(),
            (1, "dport") => dport = value.parse().ok(),
            (1, "bytes") => orig_bytes = value.parse().ok(),
            (2, "bytes") => reply_bytes = value.parse().ok(),
            _ => {}
        }
    }
    Some(Flow {
        proto,
        src: src?,
        dst: dst?,
        sport,
        dport,
        orig_bytes,
        reply_bytes,
    })
}

/// Last line pfarm-helper adds when it cut the table at its answer limit
/// (`pfarm_helper::TRUNCATED_MARKER`).
pub const TRUNCATED_MARKER: &str = "# pfarm-helper: truncated";

/// True when the helper cut the answer: some flows are missing from this sample.
pub fn truncated(text: &str) -> bool {
    text.trim_end().ends_with(TRUNCATED_MARKER)
}

/// All flows in the text, at most `MAX_FLOWS`.
pub fn parse(text: &str) -> Vec<Flow> {
    text.lines()
        .filter_map(parse_line)
        .take(MAX_FLOWS)
        .collect()
}

/// True when there are flows and none of them carries byte counters
/// (`net.netfilter.nf_conntrack_acct=0` on the router).
pub fn accounting_off(flows: &[Flow]) -> bool {
    !flows.is_empty() && !flows.iter().any(Flow::has_bytes)
}

/// Remembers each flow's counters from the last sample, to count only the growth.
#[derive(Debug, Default)]
pub struct FlowTracker {
    last: HashMap<FlowKey, (u64, u64)>,
}

impl FlowTracker {
    /// For each flow with counters: (flow, upload growth, download growth) since the last call.
    /// A flow not seen before counts fully; a counter that went down (a new flow with the same
    /// addresses and ports) also counts fully. Only the current flows are remembered, except
    /// after a `partial` sample: then flows missing from it keep their last counters (up to
    /// `MAX_FLOWS`), so they are not counted again in full when they come back.
    pub fn growth<'a>(&mut self, flows: &'a [Flow], partial: bool) -> Vec<(&'a Flow, u64, u64)> {
        let mut next = HashMap::with_capacity(flows.len().min(MAX_FLOWS));
        let mut out = Vec::new();
        for f in flows {
            if !f.has_bytes() {
                continue;
            }
            let up = f.orig_bytes.unwrap_or(0);
            let down = f.reply_bytes.unwrap_or(0);
            let (up0, down0) = self.last.get(&f.key()).copied().unwrap_or((0, 0));
            let grow = |now: u64, before: u64| now.checked_sub(before).unwrap_or(now);
            let (du, dd) = if up < up0 || down < down0 {
                (up, down)
            } else {
                (grow(up, up0), grow(down, down0))
            };
            next.insert(f.key(), (up, down));
            if du > 0 || dd > 0 {
                out.push((f, du, dd));
            }
        }
        if partial {
            for (k, v) in self.last.drain() {
                if next.len() >= MAX_FLOWS {
                    break;
                }
                next.entry(k).or_insert(v);
            }
        }
        self.last = next;
        out
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.last.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &str = "\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=51000 dport=443 packets=10 bytes=1200 src=203.0.113.5 dst=198.51.100.2 sport=443 dport=51000 packets=12 bytes=15000 [ASSURED] mark=0 zone=0 use=2
ipv4     2 udp      17 29 src=192.0.2.11 dst=198.51.100.53 sport=40000 dport=53 packets=1 bytes=70 src=198.51.100.53 dst=198.51.100.2 sport=53 dport=40000 packets=1 bytes=120 mark=0 zone=0 use=2
ipv4     2 icmp     1 20 src=192.0.2.10 dst=203.0.113.9 type=8 code=0 id=7 packets=1 bytes=84 src=203.0.113.9 dst=198.51.100.2 type=0 code=0 id=7 packets=1 bytes=84 mark=0 zone=0 use=2
ipv6     10 tcp      6 300 ESTABLISHED src=2001:0db8:0000:0000:0000:0000:0000:000a dst=2001:0db8:0000:0000:0000:0000:0000:0050 sport=50000 dport=443 packets=3 bytes=300 src=2001:0db8:0000:0000:0000:0000:0000:0050 dst=2001:0db8:0000:0000:0000:0000:0000:000a sport=443 dport=50000 packets=4 bytes=4000 [ASSURED] mark=0 zone=0 use=2
not a conntrack line
ipv4 2 tcp 6 x src=192.0.2.10
";

    const NO_BYTES: &str = "\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=51000 dport=443 src=203.0.113.5 dst=198.51.100.2 sport=443 dport=51000 [ASSURED] mark=0 zone=0 use=2
ipv4     2 udp      17 29 src=192.0.2.11 dst=198.51.100.53 sport=40000 dport=53 [UNREPLIED] src=198.51.100.53 dst=198.51.100.2 sport=53 dport=40000 mark=0 zone=0 use=2
";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_procfs_lines() {
        let f = parse(LINES);
        assert_eq!(f.len(), 4);
        assert_eq!(
            f[0],
            Flow {
                proto: TCP,
                src: ip("192.0.2.10"),
                dst: ip("203.0.113.5"),
                sport: Some(51000),
                dport: Some(443),
                orig_bytes: Some(1200),
                reply_bytes: Some(15000),
            }
        );
        assert_eq!(f[1].proto, UDP);
        assert_eq!(f[1].dport, Some(53));
        assert_eq!(f[1].reply_bytes, Some(120));
        assert_eq!(f[2].proto, 1);
        assert_eq!(f[2].dport, None);
        assert_eq!(f[2].orig_bytes, Some(84));
        assert_eq!(f[3].src, ip("2001:db8::a"));
        assert_eq!(f[3].dst, ip("2001:db8::50"));
        assert_eq!(f[3].reply_bytes, Some(4000));
        assert!(!accounting_off(&f));
    }

    #[test]
    fn lines_without_bytes_have_no_counts() {
        let f = parse(NO_BYTES);
        assert_eq!(f.len(), 2);
        assert!(f
            .iter()
            .all(|f| f.orig_bytes.is_none() && f.reply_bytes.is_none()));
        assert_eq!(f[1].dst, ip("198.51.100.53"));
        assert!(accounting_off(&f));
        assert!(!accounting_off(&[]));
    }

    #[test]
    fn only_growth_is_counted() {
        let mut t = FlowTracker::default();
        let a = parse(LINES);
        let g = t.growth(&a, false);
        // New flows count fully.
        assert_eq!(g.len(), 4);
        assert_eq!((g[0].1, g[0].2), (1200, 15000));
        // Same counters again: nothing.
        assert!(t.growth(&a, false).is_empty());
        // Growth only.
        let mut b = a.clone();
        b[0].orig_bytes = Some(1500);
        b[0].reply_bytes = Some(20000);
        let g = t.growth(&b, false);
        assert_eq!(g.len(), 1);
        assert_eq!((g[0].1, g[0].2), (300, 5000));
        // Counter went down: a new flow on the same ports counts fully.
        let mut c = b.clone();
        c[0].orig_bytes = Some(100);
        c[0].reply_bytes = Some(200);
        let g = t.growth(&c, false);
        assert_eq!((g[0].1, g[0].2), (100, 200));
        // Flows that ended are forgotten.
        t.growth(&c[..1], false);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn partial_sample_keeps_missing_flows() {
        let mut t = FlowTracker::default();
        let a = parse(LINES);
        t.growth(&a, false);
        // A cut sample holds only the first flow; the others keep their counters.
        let text = format!("{}\n{TRUNCATED_MARKER}\n", LINES.lines().next().unwrap());
        assert!(truncated(&text));
        assert!(!truncated(LINES));
        let cut = parse(&text);
        assert_eq!(cut.len(), 1);
        assert!(t.growth(&cut, true).is_empty());
        assert_eq!(t.len(), 4);
        // When they come back unchanged, nothing is counted again.
        assert!(t.growth(&a, false).is_empty());
    }

    #[test]
    fn flows_without_bytes_are_not_counted() {
        let mut t = FlowTracker::default();
        assert!(t.growth(&parse(NO_BYTES), false).is_empty());
    }
}
