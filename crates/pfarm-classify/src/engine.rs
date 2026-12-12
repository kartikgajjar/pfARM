//! The protocol engine: given a flow (transport, ports, server address) and up to its first
//! `MAX_PAYLOADS` captured payloads, it names the flow's protocol and says how it knew: detected
//! from a payload by a dissector, or guessed from the server port or the server address. A guess
//! is always marked as one ([`How::is_guess`]).
//!
//! Each dissector (`crate::dissect`) answers yes, no or "need another payload" for one payload.
//! A flow is decided at the first yes; after `MAX_PAYLOADS` payloads, or once every dissector of
//! its transport said no, it is done and costs nothing more. Two protocols are decided across
//! payloads: RTP (two headers of one stream, `dissect::rtp`) and WebRTC (STUN, then media on
//! the same flow, `dissect::stun`; after the STUN yes the engine reads up to `MAX_MEDIA_WAIT`
//! more payloads for the media). ESP and AH have no ports and no payload to read: conntrack's
//! IP protocol number names them ([`by_ip_protocol`]). The protocol list (name, category,
//! transport, usual ports) is the embedded `protocols.toml`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::dissect::{self, ipsec, rtp, stun, Answer, DISSECTORS};

/// Most payloads of one flow the dissectors read.
pub const MAX_PAYLOADS: usize = 4;
/// Most payloads read after a STUN yes while waiting for media (STUN checks and the DTLS
/// handshake come first). Only their first byte is looked at.
pub const MAX_MEDIA_WAIT: usize = 16;

pub const TLS: &str = "TLS";
pub const QUIC: &str = "QUIC";
pub const DOT: &str = "DoT";
pub const DOH: &str = "DoH";
pub const STUN: &str = "STUN";
pub const WEBRTC: &str = "WebRTC";
pub const RTP: &str = "RTP";
pub const IPSEC: &str = "IPsec";
/// The DNS-over-TLS port (RFC 7858).
pub const DOT_PORT: u16 = 853;
/// The port DNS-over-HTTPS resolvers serve on (RFC 8484 uses HTTPS).
pub const HTTPS_PORT: u16 = 443;

const LIST: &str = include_str!("protocols.toml");

/// TCP or UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    /// From an IP protocol number (6 TCP, 17 UDP).
    pub fn from_ip(proto: u8) -> Option<Transport> {
        match proto {
            6 => Some(Transport::Tcp),
            17 => Some(Transport::Udp),
            _ => None,
        }
    }
}

/// A flow, oriented from the client (the side that opened it) to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub transport: Transport,
    pub client_port: u16,
    pub server_port: u16,
    pub server: IpAddr,
}

/// Which side of a flow sent a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

/// How the engine knew a flow's protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// A dissector recognised a payload.
    Payload,
    /// Guessed from the server port.
    Port,
    /// Guessed from the server address (a known resolver).
    Address,
    /// Guessed from the shape of a payload that proves little alone (one RTP-looking header).
    Shape,
    /// The IP protocol number names it (ESP and AH, which carry no ports).
    IpProtocol,
}

impl How {
    pub fn is_guess(self) -> bool {
        !matches!(self, How::Payload | How::IpProtocol)
    }
}

/// A flow's protocol (a name in the protocol list) and how it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub protocol: &'static str,
    pub how: How,
}

impl Verdict {
    pub fn is_guess(&self) -> bool {
        self.how.is_guess()
    }
}

/// One entry of the protocol list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    pub name: String,
    pub category: String,
    pub transport: Vec<Transport>,
    /// Usual server ports, for guessing only.
    pub ports: Vec<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    protocol: Vec<Protocol>,
}

fn parse_list(text: &str) -> Result<Vec<Protocol>, String> {
    let file: ListFile = toml::from_str(text).map_err(|e| e.to_string())?;
    Ok(file.protocol)
}

/// The embedded protocol list (a test checks that it parses; were it broken, the list would be
/// empty and every flow unknown).
pub fn protocols() -> &'static [Protocol] {
    static LIST_CELL: OnceLock<Vec<Protocol>> = OnceLock::new();
    LIST_CELL.get_or_init(|| parse_list(LIST).unwrap_or_default())
}

/// The list entry named `name`.
pub fn protocol(name: &str) -> Option<&'static Protocol> {
    protocols().iter().find(|p| p.name == name)
}

/// Known DNS-over-HTTPS resolvers, by address and by server name (pfarm fills it from its
/// apps list).
#[derive(Debug, Clone, Default)]
pub struct Known {
    doh_addrs: HashSet<IpAddr>,
    /// Lower case, without a trailing dot; a name matches itself and its subdomains.
    doh_names: HashSet<String>,
}

impl Known {
    pub fn add_doh_addr(&mut self, ip: IpAddr) {
        self.doh_addrs.insert(ip);
    }

    pub fn add_doh_name(&mut self, name: &str) {
        let n = name.trim().trim_matches('.').to_ascii_lowercase();
        if !n.is_empty() {
            self.doh_names.insert(n);
        }
    }

    pub fn is_doh_addr(&self, ip: &IpAddr) -> bool {
        self.doh_addrs.contains(ip)
    }

    /// True when `name` or one of its parent domains is a known resolver name.
    pub fn is_doh_name(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if self.doh_names.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, r)) => rest = r,
                None => return false,
            }
        }
    }
}

/// What the engine keeps of one flow between payloads: no payload bytes, only counts, which
/// dissectors are still in the running, and a few header fields (an RTP header's SSRC, sequence
/// number and payload type; whether media followed STUN).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowState {
    payloads: u8,
    /// Bit i: dissector i said no.
    ruled_out: u32,
    /// Index of the dissector that said yes.
    found: Option<u8>,
    /// The first RTP-looking header of the flow.
    rtp: Option<rtp::Header>,
    /// After STUN: whether the first payload that was neither STUN nor DTLS was media.
    media: Option<bool>,
    /// Payloads read after the STUN yes.
    waited: u8,
}

fn applies(i: usize, flow: &Flow) -> bool {
    DISSECTORS[i].transport.contains(&flow.transport)
}

fn index_of(name: &str) -> Option<usize> {
    DISSECTORS.iter().position(|d| d.name == name)
}

/// ESP (50) and AH (51) flows, named by their IP protocol number alone (RFC 4303, RFC 4302).
pub fn by_ip_protocol(proto: u8) -> Option<Verdict> {
    matches!(proto, ipsec::ESP | ipsec::AH).then_some(Verdict {
        protocol: IPSEC,
        how: How::IpProtocol,
    })
}

impl FlowState {
    /// Payloads read so far.
    pub fn payloads(&self) -> usize {
        usize::from(self.payloads)
    }

    /// A STUN flow still waiting to see whether media follows.
    fn awaits_media(&self) -> bool {
        self.detected() == Some(STUN)
            && self.media.is_none()
            && usize::from(self.waited) < MAX_MEDIA_WAIT
    }

    /// Decided, or nothing more to learn: further payloads are ignored.
    pub fn is_done(&self, flow: &Flow) -> bool {
        if self.found.is_some() {
            return !self.awaits_media();
        }
        self.payloads() >= MAX_PAYLOADS
            || (0..DISSECTORS.len()).all(|i| !applies(i, flow) || self.ruled_out & (1 << i) != 0)
    }

    /// Reads one payload (from either side). Returns false when it was not read: the flow is
    /// done, or the payload is empty.
    pub fn feed(&mut self, flow: &Flow, payload: &[u8]) -> bool {
        if payload.is_empty() || self.is_done(flow) {
            return false;
        }
        if self.found.is_some() {
            // A STUN flow waiting for media: skip STUN and DTLS, decide on the next payload.
            self.waited += 1;
            if !stun::is_message(payload) && !stun::is_dtls(payload) {
                self.media = Some(stun::is_media(payload));
            }
            return true;
        }
        self.payloads += 1;
        for (i, d) in DISSECTORS.iter().enumerate() {
            if !applies(i, flow) || self.ruled_out & (1 << i) != 0 {
                continue;
            }
            match (d.detect)(flow, payload) {
                Answer::Yes => {
                    self.found = Some(i as u8);
                    return true;
                }
                Answer::No => self.ruled_out |= 1 << i,
                Answer::More => {}
            }
        }
        if let Some(i) = self.rtp_index(flow) {
            if let Some(h) = rtp::header(payload) {
                match self.rtp {
                    None => self.rtp = Some(h),
                    Some(first) if rtp::follows(&first, &h) => self.found = Some(i as u8),
                    Some(_) => {}
                }
            }
        }
        true
    }

    /// The RTP dissector's index, while it is still in the running for this flow.
    fn rtp_index(&self, flow: &Flow) -> Option<usize> {
        index_of(RTP).filter(|&i| applies(i, flow) && self.ruled_out & (1 << i) == 0)
    }

    /// The protocol a dissector detected, before DoT and DoH are told apart from TLS and QUIC.
    pub fn detected(&self) -> Option<&'static str> {
        self.found.map(|i| DISSECTORS[usize::from(i)].name)
    }

    /// The flow's protocol: detected (with DoT and DoH told apart by port, server name and
    /// address), else guessed from the address or the port. `name` is the server name from the
    /// flow's handshake, if any. None: unknown.
    pub fn verdict(&self, flow: &Flow, name: Option<&str>, known: &Known) -> Option<Verdict> {
        let v = |protocol: &'static str, how| Some(Verdict { protocol, how });
        if let Some(p) = self.detected() {
            let tls_or_quic = p == TLS || p == QUIC;
            return if p == TLS && flow.server_port == DOT_PORT {
                v(DOT, How::Payload)
            } else if tls_or_quic && name.is_some_and(|n| known.is_doh_name(n)) {
                v(DOH, How::Payload)
            } else if tls_or_quic && known.is_doh_addr(&flow.server) {
                v(DOH, How::Address)
            } else if p == STUN && self.media == Some(true) {
                v(WEBRTC, How::Payload)
            } else {
                v(p, How::Payload)
            };
        }
        if flow.server_port == HTTPS_PORT && known.is_doh_addr(&flow.server) {
            return v(DOH, How::Address);
        }
        if self.rtp.is_some() && self.rtp_index(flow).is_some() {
            return v(RTP, How::Shape);
        }
        protocols()
            .iter()
            .find(|p| p.transport.contains(&flow.transport) && p.ports.contains(&flow.server_port))
            .map(|p| Verdict {
                protocol: p.name.as_str(),
                how: How::Port,
            })
    }
}

/// The protocol of a flow from its first payloads: up to `MAX_PAYLOADS` read by the
/// dissectors, and after a STUN yes up to `MAX_MEDIA_WAIT` more looked at for media. Payloads
/// after the flow is done are ignored.
pub fn classify(
    flow: &Flow,
    payloads: &[&[u8]],
    name: Option<&str>,
    known: &Known,
) -> Option<Verdict> {
    let mut state = FlowState::default();
    for p in payloads {
        if state.is_done(flow) {
            break;
        }
        state.feed(flow, p);
    }
    state.verdict(flow, name, known)
}

/// The guess for a flow of which no payload was seen.
pub fn guess(flow: &Flow, known: &Known) -> Option<Verdict> {
    FlowState::default().verdict(flow, None, known)
}

/// The side that sent `payload`, when the message itself says so (a ClientHello, an HTTP
/// request, a WireGuard or OpenVPN handshake message). None: either side could have sent it.
pub fn sender(transport: Transport, payload: &[u8]) -> Option<Side> {
    dissect::sender(transport, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{hello, record, Hello};
    use crate::rfc_vectors::V1_CLIENT_INITIAL;

    fn flow(transport: Transport, server_port: u16, server: &str) -> Flow {
        Flow {
            transport,
            client_port: 50000,
            server_port,
            server: server.parse().unwrap(),
        }
    }

    fn known() -> Known {
        let mut k = Known::default();
        k.add_doh_addr("203.0.113.53".parse().unwrap());
        k.add_doh_name("dns.example.net.");
        k
    }

    fn wg_init() -> Vec<u8> {
        let mut p = vec![1, 0, 0, 0];
        p.resize(148, 7);
        p
    }

    #[test]
    fn protocol_list_parses_and_every_dissector_has_an_entry() {
        let list = parse_list(LIST).unwrap();
        assert_eq!(protocols(), &list[..]);
        let mut names = HashSet::new();
        for p in &list {
            assert!(names.insert(p.name.as_str()), "{} twice", p.name);
            assert!(!p.category.is_empty(), "{}", p.name);
            assert!(!p.transport.is_empty(), "{}", p.name);
        }
        for d in DISSECTORS {
            let entry = protocol(d.name).unwrap_or_else(|| panic!("{} has no entry", d.name));
            for t in d.transport {
                assert!(entry.transport.contains(t), "{} {t:?}", d.name);
            }
        }
        for derived in [DOT, DOH, "DNS", "NTP", WEBRTC, IPSEC] {
            assert!(protocol(derived).is_some(), "{derived}");
        }
        // The twenty protocols (U30; STUN and WebRTC are two entries for one of them), and
        // every dissector has a bit in the set.
        assert_eq!(list.len(), 21);
        assert!(DISSECTORS.len() <= 32);
        // A broken list is an error, not a panic.
        assert!(parse_list("[[protocol]]\nname = 3\n").is_err());
        assert!(parse_list(
            "[[protocol]]\nname = \"X\"\ncategory = \"c\"\ntransport = [\"sctp\"]\nports = []\n"
        )
        .is_err());
    }

    #[test]
    fn detected_from_the_payload() {
        let k = known();
        let tls = record(&hello(&Hello::named("www.example.com")));
        // TLS on any port.
        for port in [443, 8443, 25] {
            let v = classify(
                &flow(Transport::Tcp, port, "198.51.100.1"),
                &[&tls],
                None,
                &k,
            );
            assert_eq!(
                v,
                Some(Verdict {
                    protocol: TLS,
                    how: How::Payload
                })
            );
            assert!(!v.unwrap().is_guess());
        }
        let quic = crate::fixtures::unhex(V1_CLIENT_INITIAL);
        let v = classify(
            &flow(Transport::Udp, 4433, "198.51.100.1"),
            &[&quic],
            None,
            &k,
        );
        assert_eq!(v.unwrap().protocol, QUIC);
        let v = classify(
            &flow(Transport::Udp, 9999, "198.51.100.1"),
            &[&wg_init()],
            None,
            &k,
        );
        assert_eq!(v.unwrap().protocol, "WireGuard");
        let v = classify(
            &flow(Transport::Tcp, 2222, "198.51.100.1"),
            &[b"SSH-2.0-OpenSSH_9.6\r\n"],
            None,
            &k,
        );
        assert_eq!(
            v,
            Some(Verdict {
                protocol: "SSH",
                how: How::Payload
            })
        );
    }

    #[test]
    fn guesses_are_marked() {
        let k = known();
        let g = |t, port, server: &str| guess(&flow(t, port, server), &k);
        for (t, port, name) in [
            (Transport::Tcp, 443, TLS),
            (Transport::Udp, 443, QUIC),
            (Transport::Tcp, 80, "HTTP"),
            (Transport::Udp, 53, "DNS"),
            (Transport::Tcp, 53, "DNS"),
            (Transport::Udp, 123, "NTP"),
            (Transport::Tcp, 853, DOT),
            (Transport::Tcp, 22, "SSH"),
            (Transport::Udp, 51820, "WireGuard"),
            (Transport::Udp, 1194, "OpenVPN"),
            (Transport::Udp, 500, IPSEC),
            (Transport::Udp, 4500, IPSEC),
            (Transport::Udp, 3478, STUN),
            (Transport::Udp, 5353, "mDNS"),
            (Transport::Udp, 1900, "SSDP"),
            (Transport::Udp, 67, "DHCP"),
            (Transport::Udp, 68, "DHCP"),
            (Transport::Tcp, 6881, "BitTorrent"),
            (Transport::Udp, 6881, "BitTorrent"),
            (Transport::Tcp, 3389, "RDP"),
            (Transport::Tcp, 445, "SMB"),
            (Transport::Tcp, 139, "SMB"),
            (Transport::Tcp, 1883, "MQTT"),
        ] {
            let v = g(t, port, "198.51.100.1").unwrap();
            assert_eq!(v.protocol, name, "{t:?} {port}");
            assert_eq!(v.how, How::Port);
            assert!(v.is_guess());
        }
        assert_eq!(g(Transport::Tcp, 9999, "198.51.100.1"), None);
        assert_eq!(
            g(Transport::Udp, 123, "198.51.100.1").unwrap().how,
            How::Port
        );
        // A known resolver address on 443: DoH, guessed from the address.
        for t in [Transport::Tcp, Transport::Udp] {
            assert_eq!(
                g(t, 443, "203.0.113.53"),
                Some(Verdict {
                    protocol: DOH,
                    how: How::Address
                })
            );
        }
        // A payload that no dissector knows leaves the port guess.
        let v = classify(
            &flow(Transport::Tcp, 22, "198.51.100.1"),
            &[b"\x00\x01binary"],
            None,
            &k,
        );
        assert_eq!(v.unwrap().how, How::Port);
    }

    #[test]
    fn dns_and_ntp_are_guesses_until_a_payload_confirms() {
        let k = known();
        let dns = flow(Transport::Udp, 53, "198.51.100.53");
        assert!(guess(&dns, &k).unwrap().is_guess());
        let query = crate::fixtures::dns_query("www.example.com");
        let v = classify(&dns, &[&query], None, &k).unwrap();
        assert_eq!((v.protocol, v.how), ("DNS", How::Payload));
        // A DNS-looking payload on another port is not DNS; on 5353 it is mDNS.
        let other = flow(Transport::Udp, 5300, "198.51.100.53");
        assert_eq!(classify(&other, &[&query], None, &k), None);
        let mdns = flow(Transport::Udp, 5353, "198.51.100.53");
        let v = classify(&mdns, &[&query], None, &k).unwrap();
        assert_eq!((v.protocol, v.how), ("mDNS", How::Payload));
        let ntp = flow(Transport::Udp, 123, "198.51.100.123");
        assert!(guess(&ntp, &k).unwrap().is_guess());
        let mut req = vec![0x23];
        req.resize(48, 0);
        let v = classify(&ntp, &[&req], None, &k).unwrap();
        assert_eq!((v.protocol, v.how), ("NTP", How::Payload));
    }

    #[test]
    fn dot_and_doh() {
        let k = known();
        let tls = record(&hello(&Hello::named("dns.example.net")));
        // TLS to 853 is DoT.
        let v = classify(
            &flow(Transport::Tcp, 853, "198.51.100.1"),
            &[&tls],
            None,
            &k,
        );
        assert_eq!(
            v,
            Some(Verdict {
                protocol: DOT,
                how: How::Payload
            })
        );
        // TLS to a known resolver name is DoH, also a subdomain of it.
        for name in ["dns.example.net", "eu.dns.example.net"] {
            let v = classify(
                &flow(Transport::Tcp, 443, "198.51.100.1"),
                &[&tls],
                Some(name),
                &k,
            );
            assert_eq!(
                v,
                Some(Verdict {
                    protocol: DOH,
                    how: How::Payload
                })
            );
        }
        // QUIC to a known resolver name too.
        let quic = crate::fixtures::unhex(V1_CLIENT_INITIAL);
        let v = classify(
            &flow(Transport::Udp, 443, "198.51.100.1"),
            &[&quic],
            Some("dns.example.net"),
            &k,
        );
        assert_eq!(v.unwrap().protocol, DOH);
        // TLS to a known resolver address: DoH, but a guess from the address.
        let v = classify(
            &flow(Transport::Tcp, 443, "203.0.113.53"),
            &[&tls],
            None,
            &k,
        );
        assert_eq!(
            v,
            Some(Verdict {
                protocol: DOH,
                how: How::Address
            })
        );
        // Another name to another address stays TLS.
        let v = classify(
            &flow(Transport::Tcp, 443, "198.51.100.1"),
            &[&tls],
            Some("www.example.com"),
            &k,
        );
        assert_eq!(v.unwrap().protocol, TLS);
        assert!(!k.is_doh_name("notdns.example.net"));
        assert!(!k.is_doh_name("example.net"));
        assert!(k.is_doh_name("DNS.Example.NET."));
    }

    #[test]
    fn a_flow_is_decided_after_at_most_four_payloads() {
        let k = known();
        let f = flow(Transport::Tcp, 9999, "198.51.100.1");
        // "Need more" from the HTTP dissector keeps the flow open...
        let mut s = FlowState::default();
        assert!(s.feed(&f, b"GE"));
        assert!(!s.is_done(&f));
        // ...four payloads end it, and later ones are not read.
        for _ in 0..3 {
            assert!(s.feed(&f, b"GE"));
        }
        assert!(s.is_done(&f));
        assert_eq!(s.payloads(), MAX_PAYLOADS);
        assert!(!s.feed(&f, b"GET / HTTP/1.1\r\n"));
        assert_eq!(s.detected(), None);
        // A yes ends it at once.
        let mut s = FlowState::default();
        assert!(s.feed(&f, b"GET / HTTP/1.1\r\nHost: www.example.com\r\n"));
        assert!(s.is_done(&f));
        assert!(!s.feed(&f, b"SSH-2.0-x\r\n"));
        assert_eq!(s.verdict(&f, None, &k).unwrap().protocol, "HTTP");
        // Every dissector saying no ends it too.
        let mut s = FlowState::default();
        s.feed(&f, &[0xff; 64]);
        assert!(s.is_done(&f));
        assert_eq!(s.payloads(), 1);
        // classify reads at most four.
        let ssh: &[u8] = b"SSH-2.0-x\r\n";
        let five: Vec<&[u8]> = vec![b"GE", b"GE", b"GE", b"GE", ssh];
        assert_eq!(classify(&f, &five, None, &k), None);
        // Empty payloads do not count.
        let mut s = FlowState::default();
        assert!(!s.feed(&f, &[]));
        assert_eq!(s.payloads(), 0);
    }

    #[test]
    fn senders() {
        let tls = record(&hello(&Hello::named("www.example.com")));
        assert_eq!(sender(Transport::Tcp, &tls), Some(Side::Client));
        assert_eq!(
            sender(Transport::Tcp, b"GET / HTTP/1.1\r\n"),
            Some(Side::Client)
        );
        assert_eq!(sender(Transport::Udp, &wg_init()), Some(Side::Client));
        let mut resp = vec![2, 0, 0, 0];
        resp.resize(92, 7);
        assert_eq!(sender(Transport::Udp, &resp), Some(Side::Server));
        assert_eq!(sender(Transport::Tcp, b"SSH-2.0-x\r\n"), None);
        assert_eq!(sender(Transport::Udp, &[]), None);
    }

    #[test]
    fn esp_and_ah_by_ip_protocol() {
        for proto in [50, 51] {
            let v = by_ip_protocol(proto).unwrap();
            assert_eq!((v.protocol, v.how), (IPSEC, How::IpProtocol));
            assert!(!v.is_guess());
        }
        for proto in [0, 1, 6, 17, 47, 52, 255] {
            assert_eq!(by_ip_protocol(proto), None);
        }
    }

    #[test]
    fn a_stun_flow_waits_a_bounded_number_of_payloads_for_media() {
        let k = known();
        let f = flow(Transport::Udp, 3478, "203.0.113.9");
        let stun = crate::fixtures::stun_binding();
        let mut s = FlowState::default();
        assert!(s.feed(&f, &stun));
        assert!(!s.is_done(&f));
        for _ in 0..MAX_MEDIA_WAIT {
            assert!(s.feed(&f, &stun));
        }
        assert!(s.is_done(&f));
        assert!(!s.feed(&f, &crate::fixtures::rtp(1, 1, 0)));
        assert_eq!(s.payloads(), 1);
        assert_eq!(s.verdict(&f, None, &k).unwrap().protocol, STUN);
    }

    #[test]
    fn transports() {
        assert_eq!(Transport::from_ip(6), Some(Transport::Tcp));
        assert_eq!(Transport::from_ip(17), Some(Transport::Udp));
        assert_eq!(Transport::from_ip(1), None);
    }
}
