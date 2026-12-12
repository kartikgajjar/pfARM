//! DNS: a message to or from port 53 (RFC 1035 section 4.1), over UDP or over TCP with its
//! 2-byte length prefix (section 4.2.2). Port 53 alone only gives a guess; this dissector
//! confirms it when a payload is there: a 12-byte header with the Z bit clear, a standard
//! opcode (query, notify or update), exactly one question, and that question's name (labels of
//! at most 63 bytes, at most 255 bytes in all, no compression in a question) followed by its
//! type and class.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "DNS",
    transport: &[Transport::Udp, Transport::Tcp],
    detect,
};

pub const PORT: u16 = 53;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;

/// A DNS message with one well-formed question.
fn message(m: &[u8]) -> bool {
    if m.len() < HEADER {
        return false;
    }
    let flags = u16::from_be_bytes([m[2], m[3]]);
    let opcode = (flags >> 11) & 0x0f;
    let qdcount = u16::from_be_bytes([m[4], m[5]]);
    if flags & 0x0040 != 0 || !matches!(opcode, 0 | 4 | 5) || qdcount != 1 {
        return false;
    }
    let mut at = HEADER;
    let mut name_len = 0usize;
    loop {
        let Some(&len) = m.get(at) else {
            return false;
        };
        let len = usize::from(len);
        if len == 0 {
            break;
        }
        if len > 63 {
            return false; // a pointer or a reserved label type
        }
        name_len += len + 1;
        if name_len > MAX_NAME {
            return false;
        }
        at += 1 + len;
    }
    // The root label, then type and class.
    m.len() >= at + 1 + 4
}

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    if flow.server_port != PORT {
        return Answer::No;
    }
    let m = match flow.transport {
        Transport::Udp => p,
        Transport::Tcp => match p.get(2..) {
            Some(m) if usize::from(u16::from_be_bytes([p[0], p[1]])) >= m.len() => m,
            _ => return Answer::No,
        },
    };
    if message(m) {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::dns_query;

    fn flow(transport: Transport, port: u16) -> Flow {
        Flow {
            transport,
            client_port: 50000,
            server_port: port,
            server: "198.51.100.53".parse().unwrap(),
        }
    }

    fn tcp(m: &[u8]) -> Vec<u8> {
        let mut p = (m.len() as u16).to_be_bytes().to_vec();
        p.extend_from_slice(m);
        p
    }

    #[test]
    fn queries_and_answers_to_port_53_are_dns() {
        let q = dns_query("www.example.com");
        assert_eq!(detect(&flow(Transport::Udp, 53), &q), Answer::Yes);
        assert_eq!(detect(&flow(Transport::Tcp, 53), &tcp(&q)), Answer::Yes);
        // A response (QR set) with an answer after the question.
        let mut r = q.clone();
        r[2] |= 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert_eq!(detect(&flow(Transport::Udp, 53), &r), Answer::Yes);
        // The root name.
        assert_eq!(
            detect(&flow(Transport::Udp, 53), &dns_query("")),
            Answer::Yes
        );
    }

    #[test]
    fn near_misses_are_not_dns() {
        let q = dns_query("www.example.com");
        let f = flow(Transport::Udp, 53);
        // Not port 53 (mDNS has the same layout); two questions; the Z bit; opcode 3; a
        // compression pointer in the question; the type and class cut off; a header only.
        assert_eq!(detect(&flow(Transport::Udp, 5353), &q), Answer::No);
        let mut two = q.clone();
        two[5] = 2;
        let mut z = q.clone();
        z[3] |= 0x40;
        let mut op3 = q.clone();
        op3[2] |= 3 << 3;
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        for bad in [
            two,
            z,
            op3,
            pointer,
            q[..q.len() - 1].to_vec(),
            q[..HEADER].to_vec(),
        ] {
            assert_eq!(detect(&f, &bad), Answer::No, "{bad:?}");
        }
        // A name longer than 255 bytes.
        let long = vec!["a".repeat(63); 5].join(".");
        assert_eq!(detect(&f, &dns_query(&long)), Answer::No);
        // Over TCP, a length prefix shorter than the message.
        let mut short = tcp(&q);
        short[1] = 5;
        assert_eq!(detect(&flow(Transport::Tcp, 53), &short), Answer::No);
        assert_eq!(detect(&flow(Transport::Tcp, 53), &[0]), Answer::No);
    }
}
