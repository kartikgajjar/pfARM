//! Website names from captured handshakes: the helper's `handshakes` answer (hex packets) is
//! parsed here, unprivileged, with pfarm-classify, and each flow's server name is kept in a
//! table of at most `MAX_NAMES` flows. A name expires `NAME_TTL` seconds after its flow was
//! last seen (in a handshake or in a counted sample), so a long-lived flow keeps its name while
//! it carries traffic. Packet bytes are dropped as soon as they are parsed; only the flow and
//! its name are kept.

use std::collections::HashMap;
use std::net::IpAddr;

use pfarm_classify::packet;

/// Most flows with a handshake name.
pub const MAX_NAMES: usize = 4096;
/// Seconds a name is kept after its flow was last seen.
pub const NAME_TTL: u64 = 600;
/// Most packets read from one answer (the helper holds at most 512).
const MAX_PACKETS: usize = 512;
/// Longest packet line: 1500 bytes in hex.
const MAX_LINE: usize = 3000;

/// A flow as conntrack and the capture both see it: protocol, source, destination, ports.
pub type FlowKey = (u8, IpAddr, IpAddr, u16, u16);

/// One `handshakes` answer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// `on`, `off` or `failed`.
    pub capture: String,
    pub packets: Vec<Vec<u8>>,
    /// Packets the helper dropped since its last answer.
    pub dropped: u64,
}

fn unhex(line: &str) -> Option<Vec<u8>> {
    let b = line.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(2) || b.len() > MAX_LINE {
        return None;
    }
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    b.chunks(2)
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Parses the answer (format in pfarm-helper's header comment). None if the header is wrong;
/// a bad packet line is skipped.
pub fn parse_answer(text: &str) -> Option<Answer> {
    let mut lines = text.lines();
    let mut head = lines.next()?.split(' ');
    if head.next()? != "handshakes" {
        return None;
    }
    let capture = head.next()?.strip_prefix("capture=")?.to_string();
    let _count: usize = head.next()?.strip_prefix("packets=")?.parse().ok()?;
    let dropped = head.next()?.strip_prefix("dropped=")?.parse().ok()?;
    if head.next().is_some() {
        return None;
    }
    let packets = lines.take(MAX_PACKETS).filter_map(unhex).collect();
    Some(Answer {
        capture,
        packets,
        dropped,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    name: String,
    /// The hello offered ECH: the name is only the outer (public) name.
    ech: bool,
    seen: u64,
}

/// Flow to server name, from handshakes.
#[derive(Debug, Default)]
pub struct Names {
    map: HashMap<FlowKey, Entry>,
    /// Names pushed out of the full table before they expired.
    pub evicted: u64,
}

impl Names {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Reads the packets of one answer into the table; returns how many named a flow.
    pub fn feed(&mut self, packets: &[Vec<u8>], now: u64) -> usize {
        self.expire(now);
        let mut named = 0;
        for p in packets {
            let Ok(packet::Seen {
                flow,
                name: Some(name),
            }) = packet::inspect(p)
            else {
                continue;
            };
            let key = (flow.proto, flow.src, flow.dst, flow.sport, flow.dport);
            if !self.map.contains_key(&key) && self.map.len() >= MAX_NAMES {
                self.evict_oldest();
            }
            self.map.insert(
                key,
                Entry {
                    name: name.name,
                    ech: name.ech,
                    seen: now,
                },
            );
            named += 1;
        }
        named
    }

    /// The flow's name and its ECH mark, without touching it.
    pub fn get(&self, key: &FlowKey, now: u64) -> Option<(&str, bool)> {
        self.map
            .get(key)
            .filter(|e| now.saturating_sub(e.seen) < NAME_TTL)
            .map(|e| (e.name.as_str(), e.ech))
    }

    /// Like `get`, and marks the flow as seen now.
    pub fn touch(&mut self, key: &FlowKey, now: u64) -> Option<(&str, bool)> {
        let e = self
            .map
            .get_mut(key)
            .filter(|e| now.saturating_sub(e.seen) < NAME_TTL)?;
        e.seen = now;
        Some((e.name.as_str(), e.ech))
    }

    /// Drops names not seen for `NAME_TTL` seconds.
    pub fn expire(&mut self, now: u64) {
        self.map
            .retain(|_, e| now.saturating_sub(e.seen) < NAME_TTL);
    }

    fn evict_oldest(&mut self) {
        if let Some(key) = self
            .map
            .iter()
            .min_by_key(|(k, e)| (e.seen, **k))
            .map(|(k, _)| *k)
        {
            self.map.remove(&key);
            self.evicted += 1;
        }
    }
}

/// The table key of a conntrack flow (None when it has no ports).
pub fn key(
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    sport: Option<u16>,
    dport: Option<u16>,
) -> Option<FlowKey> {
    Some((proto, src, dst, sport?, dport?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pfarm_classify::fixtures::{self as fx, Hello};

    fn tls_packet(src: [u8; 4], sport: u16, dst: [u8; 4], name: &str) -> Vec<u8> {
        let hello = fx::record(&fx::hello(&Hello::named(name)));
        fx::ipv4(fx::TCP, src, dst, sport, 443, &hello)
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn answer_parses_and_bad_lines_are_skipped() {
        let p = tls_packet([192, 0, 2, 10], 51000, [203, 0, 113, 5], "www.example.com");
        let text = format!(
            "handshakes capture=on packets=4 dropped=7\n{}\nzz\n0\n{}\n",
            hex(&p),
            "00".repeat(1501)
        );
        let a = parse_answer(&text).unwrap();
        assert_eq!(a.capture, "on");
        assert_eq!(a.dropped, 7);
        assert_eq!(a.packets, vec![p]);
        assert_eq!(
            parse_answer("handshakes capture=off packets=0 dropped=0\n"),
            Some(Answer {
                capture: "off".into(),
                ..Answer::default()
            })
        );
        for bad in [
            "",
            "error: unknown request\n",
            "handshakes capture=on packets=x dropped=0\n",
            "handshakes capture=on packets=0\n",
            "handshakes capture=on packets=0 dropped=0 more\n",
            "conntrack capture=on packets=0 dropped=0\n",
        ] {
            assert_eq!(parse_answer(bad), None, "{bad:?}");
        }
        // At most 512 packets are read from one answer.
        let mut many = "handshakes capture=on packets=600 dropped=0\n".to_string();
        for _ in 0..600 {
            many.push_str("45\n");
        }
        assert_eq!(parse_answer(&many).unwrap().packets.len(), 512);
    }

    #[test]
    fn names_come_from_tls_and_quic_packets() {
        let mut names = Names::default();
        let quic = fx::unhex(pfarm_classify::rfc_vectors::V1_CLIENT_INITIAL);
        let packets = vec![
            tls_packet([192, 0, 2, 10], 51000, [203, 0, 113, 5], "www.example.com"),
            fx::ipv4(
                fx::UDP,
                [192, 0, 2, 11],
                [203, 0, 113, 6],
                40000,
                443,
                &quic,
            ),
            fx::ipv6(
                fx::TCP,
                fx::v6(10),
                fx::v6(0x50),
                50000,
                443,
                &fx::record(&fx::hello(&Hello::default())),
            ),
            vec![0x45, 0, 0],
        ];
        assert_eq!(names.feed(&packets, 100), 2);
        let k = (6, ip("192.0.2.10"), ip("203.0.113.5"), 51000, 443);
        assert_eq!(names.get(&k, 100), Some(("www.example.com", false)));
        let k = (17, ip("192.0.2.11"), ip("203.0.113.6"), 40000, 443);
        assert_eq!(names.get(&k, 100), Some(("example.com", false)));
        assert_eq!(names.len(), 2);
        let ech = Hello {
            ech: true,
            ..Hello::named("public.example.net")
        };
        let p = fx::ipv4(
            fx::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 9],
            51001,
            443,
            &fx::record(&fx::hello(&ech)),
        );
        names.feed(&[p], 100);
        let k = (6, ip("192.0.2.10"), ip("203.0.113.9"), 51001, 443);
        assert_eq!(names.get(&k, 100), Some(("public.example.net", true)));
    }

    #[test]
    fn names_expire_after_10_minutes_unless_seen() {
        let mut names = Names::default();
        let p = tls_packet([192, 0, 2, 10], 51000, [203, 0, 113, 5], "a.example.com");
        let q = tls_packet([192, 0, 2, 10], 51001, [203, 0, 113, 5], "b.example.com");
        names.feed(&[p, q], 0);
        let a = (6, ip("192.0.2.10"), ip("203.0.113.5"), 51000, 443);
        let b = (6, ip("192.0.2.10"), ip("203.0.113.5"), 51001, 443);
        assert_eq!(NAME_TTL, 600);
        // b's flow carries traffic at 5 minutes; a's does not.
        assert!(names.touch(&b, 300).is_some());
        assert!(names.get(&a, 599).is_some());
        assert_eq!(names.get(&a, 600), None);
        assert_eq!(names.touch(&a, 600), None);
        assert_eq!(names.get(&b, 899), Some(("b.example.com", false)));
        assert_eq!(names.get(&b, 900), None);
        names.expire(600);
        assert_eq!(names.len(), 1);
        names.expire(900);
        assert_eq!(names.len(), 0);
    }

    #[test]
    fn table_holds_at_most_4096_names_oldest_out_first() {
        let mut names = Names::default();
        assert_eq!(MAX_NAMES, 4096);
        let mut packets = Vec::new();
        for i in 0..5000u32 {
            let sport = 1024 + (i % 60000) as u16;
            let dst = [203, 0, 113, (i / 60000) as u8 + 1];
            packets.push(tls_packet([192, 0, 2, 10], sport, dst, "www.example.com"));
        }
        // The first 1000 arrive earlier than the rest.
        names.feed(&packets[..1000], 10);
        names.feed(&packets[1000..], 20);
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(names.evicted, 5000 - 4096);
        let first = (6, ip("192.0.2.10"), ip("203.0.113.1"), 1024, 443);
        let last = (6, ip("192.0.2.10"), ip("203.0.113.1"), 1024 + 4999, 443);
        assert_eq!(names.get(&first, 20), None);
        assert!(names.get(&last, 20).is_some());
        // The same flow again replaces its entry without evicting another.
        names.feed(&packets[4999..], 30);
        assert_eq!(names.evicted, 5000 - 4096);
    }

    #[test]
    fn flows_without_ports_have_no_key() {
        assert_eq!(
            key(1, ip("192.0.2.10"), ip("203.0.113.5"), None, None),
            None
        );
        assert_eq!(
            key(6, ip("192.0.2.10"), ip("203.0.113.5"), Some(1), Some(443)),
            Some((6, ip("192.0.2.10"), ip("203.0.113.5"), 1, 443))
        );
    }
}
