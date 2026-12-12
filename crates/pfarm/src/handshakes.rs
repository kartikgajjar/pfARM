//! Flows from captured handshakes: the helper's `handshakes` answer (hex packets) is parsed
//! here, unprivileged, with pfarm-classify. Each flow the capture saw is kept in a table of at
//! most `MAX_NAMES` flows with its protocol engine state (decided after at most
//! `engine::MAX_PAYLOADS` payloads) and the server name of its TLS or QUIC handshake. An entry
//! expires `NAME_TTL` seconds after its flow was last seen (in a handshake or in a counted
//! sample), so a long-lived flow keeps its name and protocol while it carries traffic. The
//! first name seen for a flow stays until its entry expires; a later, different name (a
//! forged hello with the flow's addresses and ports) does not replace it. Packet
//! bytes are dropped as soon as they are parsed; only the flow, its engine state and its name
//! are kept.

use std::collections::HashMap;
use std::net::IpAddr;

use pfarm_classify::engine::{self, Flow, FlowState, Known, Side, Transport, Verdict};
use pfarm_classify::{packet, quic, tls};

/// Most flows in the table.
pub const MAX_NAMES: usize = 4096;
/// Seconds an entry is kept after its flow was last seen.
pub const NAME_TTL: u64 = 600;
/// Most packets read from one answer (the helper holds at most 2048).
const MAX_PACKETS: usize = 2048;
/// Longest packet line: 1500 bytes in hex.
const MAX_LINE: usize = 3000;

/// A flow as conntrack sees it (client first): protocol, source, destination, ports.
pub type FlowKey = (u8, IpAddr, IpAddr, u16, u16);

/// One `handshakes` answer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// `on`, `off` or `failed`.
    pub capture: String,
    pub packets: Vec<Vec<u8>>,
    /// Packets the helper dropped since its last answer.
    pub dropped: u64,
    /// Packets the helper did not keep since its last answer because their flow had reached
    /// its per-flow cap (0 from a helper without the field).
    pub evicted: u64,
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
    // `evicted` (packets over the helper's per-flow cap) is absent in an older helper's answer.
    let evicted = match head.next() {
        Some(field) => field.strip_prefix("evicted=")?.parse().ok()?,
        None => 0,
    };
    if head.next().is_some() {
        return None;
    }
    let packets = lines.take(MAX_PACKETS).filter_map(unhex).collect();
    Some(Answer {
        capture,
        packets,
        dropped,
        evicted,
    })
}

/// What is kept of one flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The flow, client to server, as the engine reads it.
    flow: Flow,
    state: FlowState,
    /// Server name and whether the hello offered ECH (then it is only the outer, public name).
    name: Option<(String, bool)>,
    seen: u64,
}

impl Entry {
    /// The server name and its ECH mark.
    pub fn name(&self) -> Option<(&str, bool)> {
        self.name.as_ref().map(|(n, ech)| (n.as_str(), *ech))
    }

    /// The flow's protocol and how it is known (None: unknown).
    pub fn verdict(&self, known: &Known) -> Option<Verdict> {
        let name = self.name.as_ref().map(|(n, _)| n.as_str());
        self.state.verdict(&self.flow, name, known)
    }
}

/// Flows seen in handshakes: their protocol state and server name.
#[derive(Debug, Default)]
pub struct Names {
    map: HashMap<FlowKey, Entry>,
    /// Entries pushed out of the full table before they expired.
    pub evicted: u64,
}

impl Names {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Which way a packet goes: true when the client sent it. An entry already in the table
    /// decides; else the message itself (a ClientHello, an HTTP request, a WireGuard or
    /// OpenVPN handshake); else the ports (the lower one is the server's).
    fn sent_by_client(&self, fwd: &FlowKey, rev: &FlowKey, t: Transport, payload: &[u8]) -> bool {
        if self.map.contains_key(fwd) {
            return true;
        }
        if self.map.contains_key(rev) {
            return false;
        }
        match engine::sender(t, payload) {
            Some(side) => side == Side::Client,
            None => fwd.3 >= fwd.4,
        }
    }

    /// Reads the packets of one answer into the table; returns how many named a flow.
    pub fn feed(&mut self, packets: &[Vec<u8>], now: u64) -> usize {
        self.expire(now);
        let mut named = 0;
        for p in packets {
            let Ok((f, payload)) = packet::split(p) else {
                continue;
            };
            let Some(transport) = Transport::from_ip(f.proto) else {
                continue;
            };
            if payload.is_empty() {
                continue;
            }
            let fwd = (f.proto, f.src, f.dst, f.sport, f.dport);
            let rev = (f.proto, f.dst, f.src, f.dport, f.sport);
            let client = self.sent_by_client(&fwd, &rev, transport, payload);
            let key = if client { fwd } else { rev };
            if !self.map.contains_key(&key) && self.map.len() >= MAX_NAMES {
                self.evict_oldest();
            }
            let e = self.map.entry(key).or_insert_with(|| Entry {
                flow: Flow {
                    transport,
                    client_port: key.3,
                    server_port: key.4,
                    server: key.2,
                },
                state: FlowState::default(),
                name: None,
                seen: now,
            });
            e.seen = now;
            e.state.feed(&e.flow, payload);
            // The server name, from the client's TLS ClientHello or QUIC Initial.
            let name = match (client, e.state.detected()) {
                (true, Some(engine::TLS)) => tls::server_name(payload).ok().flatten(),
                (true, Some(engine::QUIC)) => quic::server_name(payload).ok().flatten(),
                _ => None,
            };
            // The first name wins while the entry lives (security review PF-2, finding
            // PF2-S3): a later hello on the same flow, forged or not, does not replace it.
            if let (Some(n), None) = (name, &e.name) {
                e.name = Some((n.name, n.ech));
                named += 1;
            }
        }
        named
    }

    fn live(&self, key: &FlowKey, now: u64) -> Option<&Entry> {
        self.map
            .get(key)
            .filter(|e| now.saturating_sub(e.seen) < NAME_TTL)
    }

    /// The flow's name and its ECH mark, without touching it.
    pub fn get(&self, key: &FlowKey, now: u64) -> Option<(&str, bool)> {
        self.live(key, now)?.name()
    }

    /// The flow's protocol, without touching it.
    #[cfg(test)]
    pub fn verdict(&self, key: &FlowKey, now: u64, known: &Known) -> Option<Verdict> {
        self.live(key, now)?.verdict(known)
    }

    /// The flow's entry, and marks the flow as seen now.
    pub fn touch(&mut self, key: &FlowKey, now: u64) -> Option<&Entry> {
        let e = self
            .map
            .get_mut(key)
            .filter(|e| now.saturating_sub(e.seen) < NAME_TTL)?;
        e.seen = now;
        Some(e)
    }

    /// Drops entries not seen for `NAME_TTL` seconds.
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
        // The helper's evicted count, when it sends one.
        let a = parse_answer("handshakes capture=on packets=0 dropped=2 evicted=9996\n").unwrap();
        assert_eq!((a.dropped, a.evicted), (2, 9996));
        assert_eq!(
            parse_answer("handshakes capture=on packets=0 dropped=0 evicted=x\n"),
            None
        );
        assert_eq!(
            parse_answer("handshakes capture=on packets=0 dropped=0 evicted=1 more\n"),
            None
        );
        // At most 2048 packets are read from one answer.
        let mut many = "handshakes capture=on packets=2100 dropped=0\n".to_string();
        for _ in 0..2100 {
            many.push_str("45\n");
        }
        assert_eq!(parse_answer(&many).unwrap().packets.len(), 2048);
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
        // The hello without a server name still opens a TLS flow, with no name.
        assert_eq!(names.len(), 3);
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
        assert!(names.touch(&a, 600).is_none());
        assert_eq!(names.get(&b, 899), Some(("b.example.com", false)));
        assert_eq!(names.get(&b, 900), None);
        names.expire(600);
        assert_eq!(names.len(), 1);
        names.expire(900);
        assert_eq!(names.len(), 0);
    }

    #[test]
    fn the_first_name_of_a_flow_wins_until_it_expires() {
        let mut names = Names::default();
        let k = (6, ip("192.0.2.10"), ip("203.0.113.5"), 51000, 443);
        let real = tls_packet([192, 0, 2, 10], 51000, [203, 0, 113, 5], "www.example.com");
        let forged = tls_packet(
            [192, 0, 2, 10],
            51000,
            [203, 0, 113, 5],
            "forged.example.net",
        );
        assert_eq!(names.feed(std::slice::from_ref(&real), 100), 1);
        // A forged hello with the flow's addresses and ports, in the same answer or a later one.
        assert_eq!(names.feed(&[forged.clone(), forged.clone()], 101), 0);
        assert_eq!(names.get(&k, 101), Some(("www.example.com", false)));
        assert_eq!(names.feed(std::slice::from_ref(&forged), 400), 0);
        assert_eq!(names.get(&k, 400), Some(("www.example.com", false)));
        // Once the entry expired (not seen for NAME_TTL), the flow is new and takes a new name.
        names.expire(400 + NAME_TTL);
        assert_eq!(names.get(&k, 400 + NAME_TTL), None);
        assert_eq!(names.feed(std::slice::from_ref(&forged), 400 + NAME_TTL), 1);
        assert_eq!(
            names.get(&k, 400 + NAME_TTL),
            Some(("forged.example.net", false))
        );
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

    fn known() -> Known {
        let mut k = Known::default();
        k.add_doh_addr(ip("198.51.100.53"));
        k.add_doh_name("doh.example.net");
        k
    }

    fn proto(names: &Names, key: &FlowKey, now: u64) -> Option<(&'static str, bool)> {
        names
            .verdict(key, now, &known())
            .map(|v| (v.protocol, v.is_guess()))
    }

    fn wg(kind: u8, len: usize) -> Vec<u8> {
        let mut p = vec![kind, 0, 0, 0];
        p.resize(len, 0x5a);
        p
    }

    #[test]
    fn flows_keep_their_protocol_client_first() {
        let mut names = Names::default();
        let ovpn = vec![8 << 3, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];
        let packets = vec![
            // A WireGuard response, then its initiation: both count for the initiator's flow.
            fx::ipv4(
                fx::UDP,
                [203, 0, 113, 7],
                [192, 0, 2, 10],
                51820,
                40000,
                &wg(2, 92),
            ),
            fx::ipv4(
                fx::UDP,
                [192, 0, 2, 10],
                [203, 0, 113, 7],
                40000,
                51820,
                &wg(1, 148),
            ),
            // An SSH server banner on a non-standard port: the lower port is the server's.
            fx::ipv4(
                fx::TCP,
                [203, 0, 113, 8],
                [192, 0, 2, 10],
                2222,
                50000,
                b"SSH-2.0-Example_1.0\r\n",
            ),
            // An HTTP request on port 8000.
            fx::ipv6(
                fx::TCP,
                fx::v6(10),
                fx::v6(0x50),
                50001,
                8000,
                b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
            ),
            // An OpenVPN server reset (from the server, on port 443).
            fx::ipv4(
                fx::UDP,
                [203, 0, 113, 9],
                [192, 0, 2, 10],
                443,
                40001,
                &ovpn,
            ),
            // TLS to port 853, and TLS to a DoH name.
            fx::ipv4(
                fx::TCP,
                [192, 0, 2, 10],
                [203, 0, 113, 10],
                50002,
                853,
                &fx::record(&fx::hello(&Hello::named("dot.example.net"))),
            ),
            tls_packet([192, 0, 2, 10], 50003, [203, 0, 113, 11], "doh.example.net"),
            // QUIC to a DoH address.
            fx::ipv4(
                fx::UDP,
                [192, 0, 2, 10],
                [198, 51, 100, 53],
                40002,
                443,
                &fx::unhex(pfarm_classify::rfc_vectors::V1_CLIENT_INITIAL),
            ),
        ];
        assert_eq!(names.feed(&packets, 100), 3);
        assert_eq!(names.len(), 7);
        let wg_key = (17, ip("192.0.2.10"), ip("203.0.113.7"), 40000, 51820);
        assert_eq!(proto(&names, &wg_key, 100), Some(("WireGuard", false)));
        assert_eq!(names.get(&wg_key, 100), None);
        let ssh = (6, ip("192.0.2.10"), ip("203.0.113.8"), 50000, 2222);
        assert_eq!(proto(&names, &ssh, 100), Some(("SSH", false)));
        let http = (6, ip("2001:db8::a"), ip("2001:db8::50"), 50001, 8000);
        assert_eq!(proto(&names, &http, 100), Some(("HTTP", false)));
        let vpn = (17, ip("192.0.2.10"), ip("203.0.113.9"), 40001, 443);
        assert_eq!(proto(&names, &vpn, 100), Some(("OpenVPN", false)));
        let dot = (6, ip("192.0.2.10"), ip("203.0.113.10"), 50002, 853);
        assert_eq!(proto(&names, &dot, 100), Some(("DoT", false)));
        assert_eq!(names.get(&dot, 100), Some(("dot.example.net", false)));
        let doh = (6, ip("192.0.2.10"), ip("203.0.113.11"), 50003, 443);
        assert_eq!(proto(&names, &doh, 100), Some(("DoH", false)));
        let doh_addr = (17, ip("192.0.2.10"), ip("198.51.100.53"), 40002, 443);
        assert_eq!(proto(&names, &doh_addr, 100), Some(("DoH", true)));
        assert_eq!(names.get(&doh_addr, 100), Some(("example.com", false)));
        // The protocol expires with the entry.
        assert_eq!(proto(&names, &wg_key, 100 + NAME_TTL), None);
        names.expire(100 + NAME_TTL);
        assert_eq!(names.len(), 0);
    }

    #[test]
    fn undecided_flows_stop_after_four_payloads() {
        let mut names = Names::default();
        // Unknown UDP payloads to port 53: never confirmed, still guessed from the port.
        let p = fx::ipv4(
            fx::UDP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            40000,
            53,
            &[0xc0; 9],
        );
        for _ in 0..10 {
            names.feed(std::slice::from_ref(&p), 5);
        }
        let k = (17, ip("192.0.2.10"), ip("203.0.113.5"), 40000, 53);
        assert_eq!(proto(&names, &k, 5), Some(("DNS", true)));
        let e = names.touch(&k, 6).unwrap();
        assert!(e.state.payloads() <= engine::MAX_PAYLOADS);
        assert_eq!(e.name(), None);
        // Packets with no payload or no ports open no entry.
        let empty = fx::ipv4(fx::TCP, [192, 0, 2, 10], [203, 0, 113, 5], 1, 2, &[]);
        let mut icmp = empty.clone();
        icmp[9] = 1;
        names.feed(&[empty, icmp], 7);
        assert_eq!(names.len(), 1);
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
