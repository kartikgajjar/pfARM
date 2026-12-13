//! mDNS (RFC 6762): DNS messages (RFC 1035 section 4.1) on UDP port 5353. The header has
//! opcode 0 and response code 0 (RFC 6762 sections 18.3 and 18.11) and at least one question
//! or answer. The first record's name (labels of at most 63 bytes, at most 255 bytes in all,
//! no compression pointer since nothing precedes it) is followed by its type and class, and for
//! an answer by its TTL and a data length that fits the message.
//!
//! Seen by the router only. mDNS, SSDP and DHCP are link-local: two LAN devices exchange them
//! through the LAN switch or bridge, not through the router's forwarding path, so conntrack and
//! the capture never see those. pfARM counts these protocols only for packets the router itself
//! sends or receives (multicast it hears, its own DHCP server); traffic between two LAN devices
//! is not counted, and the Traffic page must not suggest it is.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "mDNS",
    transport: &[Transport::Udp],
    detect,
};

pub const PORT: u16 = 5353;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;

/// Where the uncompressed name starting at `at` ends (after its root label).
fn name_end(m: &[u8], mut at: usize) -> Option<usize> {
    let mut total = 0usize;
    loop {
        let len = usize::from(*m.get(at)?);
        at += 1;
        if len == 0 {
            return Some(at);
        }
        if len > 63 {
            return None; // a pointer or a reserved label type
        }
        total += len + 1;
        if total > MAX_NAME {
            return None;
        }
        at += len;
    }
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// An mDNS message whose first record is well formed.
pub fn is_message(m: &[u8]) -> bool {
    if m.len() < HEADER {
        return false;
    }
    let flags = u16::from_be_bytes([m[2], m[3]]);
    let opcode = (flags >> 11) & 0x0f;
    let rcode = flags & 0x0f;
    let questions = u16::from_be_bytes([m[4], m[5]]);
    let answers = u16::from_be_bytes([m[6], m[7]]);
    if opcode != 0 || rcode != 0 || (questions == 0 && answers == 0) {
        return false;
    }
    let Some(end) = name_end(m, HEADER) else {
        return false;
    };
    if questions > 0 {
        return m.len() >= end + 4;
    }
    // An answer: type, class, TTL, data length, data.
    match u16_at(m, end + 8) {
        Some(len) => m.len() >= end + 10 + usize::from(len),
        None => false,
    }
}

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    if flow.server_port == PORT && is_message(p) {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{dns_query, mdns_answer, mdns_query};

    fn flow(port: u16) -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 5353,
            server_port: port,
            server: "224.0.0.251".parse().unwrap(),
        }
    }

    #[test]
    fn queries_and_answers_on_5353_are_mdns() {
        let f = flow(5353);
        assert_eq!(detect(&f, &mdns_query("_ipp._tcp.local")), Answer::Yes);
        assert_eq!(detect(&f, &mdns_answer("printer.local")), Answer::Yes);
        // A plain DNS query (recursion desired) sent to 5353 is read as mDNS too.
        assert_eq!(detect(&f, &dns_query("printer.local")), Answer::Yes);
        let v6 = Flow {
            server: "ff02::fb".parse().unwrap(),
            ..f
        };
        assert_eq!(detect(&v6, &mdns_query("_ipp._tcp.local")), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_mdns() {
        let q = mdns_query("_ipp._tcp.local");
        let a = mdns_answer("printer.local");
        // Another port (DNS has the same layout); opcode 1; a response code; no records; a
        // pointer as first name; the class cut off; an answer whose data is cut off.
        assert_eq!(detect(&flow(53), &q), Answer::No);
        let mut op = q.clone();
        op[2] |= 1 << 3;
        let mut rcode = a.clone();
        rcode[3] |= 3;
        let mut none = q.clone();
        none[5] = 0;
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        for bad in [
            op,
            rcode,
            none,
            pointer,
            q[..q.len() - 1].to_vec(),
            a[..a.len() - 1].to_vec(),
            q[..HEADER].to_vec(),
        ] {
            assert_eq!(detect(&flow(5353), &bad), Answer::No, "{bad:?}");
        }
        let long = vec!["a".repeat(63); 5].join(".");
        assert_eq!(detect(&flow(5353), &mdns_query(&long)), Answer::No);
    }
}
