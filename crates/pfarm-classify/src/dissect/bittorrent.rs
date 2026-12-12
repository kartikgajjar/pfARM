//! BitTorrent, on any port:
//! - over TCP, the peer handshake (BEP 3): the byte 19 and the string `BitTorrent protocol`;
//! - over UDP, a uTP connection request (BEP 29): a 20-byte header with type ST_SYN (4) and
//!   version 1 in the first byte, and a chain of extensions that ends exactly at the end of the
//!   datagram (a SYN carries no data);
//! - over UDP, a DHT message (BEP 5): one bencoded dictionary (BEP 3) filling the datagram,
//!   with a `t` (transaction ID) string and a `y` of `q` (query), `r` (response) or `e` (error).
//!
//! The capture keeps only the first 20 bytes of a peer handshake (no info hash or peer ID) and
//! the first 12 of a DHT query, [`DHT_QUERY_PREFIX`] (no node ID): exactly those 12 bytes are
//! read as a DHT query.
//!
//! Encrypted peer connections (message stream encryption) show no fixed bytes and are not
//! found. Piece data is never read: only the first payloads of a flow are.

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "BitTorrent",
    transport: &[Transport::Tcp, Transport::Udp],
    detect,
};

pub const HANDSHAKE: &[u8; 20] = b"\x13BitTorrent protocol";
/// uTP: type ST_SYN in the high nibble, version 1 in the low one.
pub const UTP_SYN: u8 = 0x41;
const UTP_HEADER: usize = 20;
/// Most uTP extensions followed in one header.
const MAX_EXTENSIONS: usize = 8;
/// Deepest bencoded nesting read.
const MAX_DEPTH: usize = 16;

/// A uTP SYN filling the whole of `p`.
pub fn is_utp_syn(p: &[u8]) -> bool {
    if p.len() < UTP_HEADER || p[0] != UTP_SYN {
        return false;
    }
    let mut kind = p[1];
    let mut at = UTP_HEADER;
    for _ in 0..MAX_EXTENSIONS {
        if kind == 0 {
            return at == p.len();
        }
        let (Some(&next), Some(&len)) = (p.get(at), p.get(at + 1)) else {
            return false;
        };
        kind = next;
        at += 2 + usize::from(len);
    }
    false
}

/// The end of the bencoded string (`<length>:<bytes>`) at `at`.
fn string(p: &[u8], at: usize) -> Option<usize> {
    let digits = p
        .get(at..)?
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits == 0 || digits > 5 || p.get(at + digits) != Some(&b':') {
        return None;
    }
    let len: usize = std::str::from_utf8(&p[at..at + digits])
        .ok()?
        .parse()
        .ok()?;
    let end = at + digits + 1 + len;
    (end <= p.len()).then_some(end)
}

/// The end of the bencoded value at `at`.
fn value(p: &[u8], at: usize, depth: usize) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    match *p.get(at)? {
        b'i' => {
            let mut i = at + 1;
            if p.get(i) == Some(&b'-') {
                i += 1;
            }
            let digits = p
                .get(i..)?
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            (digits > 0 && p.get(i + digits) == Some(&b'e')).then_some(i + digits + 1)
        }
        b'l' => {
            let mut i = at + 1;
            while *p.get(i)? != b'e' {
                i = value(p, i, depth + 1)?;
            }
            Some(i + 1)
        }
        b'd' => dict(p, at, depth, |_, _| {}),
        _ => string(p, at),
    }
}

/// The end of the bencoded dictionary at `at`; `entry` sees each key and the bytes of its
/// value.
fn dict(p: &[u8], at: usize, depth: usize, mut entry: impl FnMut(&[u8], &[u8])) -> Option<usize> {
    if p.get(at) != Some(&b'd') {
        return None;
    }
    let mut i = at + 1;
    while *p.get(i)? != b'e' {
        let key_end = string(p, i)?;
        let key = &p[i..key_end];
        let value_end = value(p, key_end, depth + 1)?;
        entry(key, &p[key_end..value_end]);
        i = value_end;
    }
    Some(i + 1)
}

/// A DHT message filling the whole of `p`.
pub fn is_dht(p: &[u8]) -> bool {
    let (mut kind, mut transaction) = (false, false);
    let end = dict(p, 0, 0, |key, v| match key {
        b"1:y" => kind = matches!(v, b"1:q" | b"1:r" | b"1:e"),
        b"1:t" => transaction = v.first().is_some_and(u8::is_ascii_digit),
        _ => {}
    });
    end == Some(p.len()) && kind && transaction
}

/// What the capture keeps of a DHT query (pfarm-helper, `capture.rs`): the bytes before the
/// querying node's ID. Every BEP 5 query starts with it (the arguments dictionary `a` comes
/// first and its first key is `id`, a 20-byte string).
pub const DHT_QUERY_PREFIX: &[u8; 12] = b"d1:ad2:id20:";

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    match flow.transport {
        Transport::Tcp => prefix(p, HANDSHAKE),
        Transport::Udp if is_utp_syn(p) || is_dht(p) || p == DHT_QUERY_PREFIX => Answer::Yes,
        Transport::Udp => Answer::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{bt_handshake, utp_syn, DHT_PING, DHT_PONG};

    fn flow(transport: Transport) -> Flow {
        Flow {
            transport,
            client_port: 50000,
            server_port: 51413,
            server: "203.0.113.40".parse().unwrap(),
        }
    }

    #[test]
    fn handshake_utp_syn_and_dht_are_bittorrent() {
        let tcp = flow(Transport::Tcp);
        let udp = flow(Transport::Udp);
        assert_eq!(detect(&tcp, &bt_handshake()), Answer::Yes);
        assert_eq!(detect(&tcp, &bt_handshake()[..20]), Answer::Yes);
        assert_eq!(detect(&tcp, &bt_handshake()[..7]), Answer::More);
        assert_eq!(detect(&udp, &utp_syn()), Answer::Yes);
        // A SYN with a selective-ACK extension of 4 bytes.
        let mut sack = utp_syn();
        sack[1] = 1;
        sack.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
        assert_eq!(detect(&udp, &sack), Answer::Yes);
        assert_eq!(detect(&udp, DHT_PING), Answer::Yes);
        assert_eq!(detect(&udp, DHT_PONG), Answer::Yes);
        let error = b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee";
        assert_eq!(detect(&udp, error), Answer::Yes);
    }

    #[test]
    fn the_trimmed_handshake_and_dht_query_are_bittorrent() {
        let tcp = flow(Transport::Tcp);
        let udp = flow(Transport::Udp);
        // What the capture keeps: 20 bytes of the handshake, 12 of a DHT query.
        let hs = bt_handshake();
        assert_eq!(detect(&tcp, &hs[..20]), Answer::Yes);
        assert!(!hs[..20].windows(7).any(|w| w == b"example"));
        assert_eq!(&DHT_PING[..12], DHT_QUERY_PREFIX);
        assert_eq!(detect(&udp, &DHT_PING[..12]), Answer::Yes);
        // Any other cut of a DHT message is not.
        for cut in [11, 13, 20] {
            assert_eq!(detect(&udp, &DHT_PING[..cut]), Answer::No, "{cut}");
        }
        assert_eq!(detect(&udp, &DHT_PONG[..12]), Answer::No);
        assert_eq!(detect(&tcp, DHT_QUERY_PREFIX), Answer::No);
    }

    #[test]
    fn near_misses_are_not_bittorrent() {
        let tcp = flow(Transport::Tcp);
        let udp = flow(Transport::Udp);
        // A different protocol string, a wrong length byte, a piece message mid-stream.
        let mut other = bt_handshake();
        other[1] = b'b';
        let mut len = bt_handshake();
        len[0] = 18;
        let mut piece = vec![0, 0, 0x40, 9, 7, 0, 0, 0, 1, 0, 0, 0, 0];
        piece.extend_from_slice(&[0x5a; 200]);
        for bad in [other, len, piece] {
            assert_eq!(detect(&tcp, &bad), Answer::No, "{bad:?}");
        }
        // uTP data (type 0), a SYN of version 2, a SYN with data after it, an extension past
        // the end; a DHT message with another `y`, without `t`, with trailing bytes, cut off.
        let mut data = utp_syn();
        data[0] = 0x01;
        let mut v2 = utp_syn();
        v2[0] = 0x42;
        let mut with_data = utp_syn();
        with_data.push(0);
        let mut ext = utp_syn();
        ext[1] = 1;
        ext.extend_from_slice(&[0, 4, 0]);
        for bad in [
            data,
            v2,
            with_data,
            ext,
            b"d1:t2:aa1:y1:xe".to_vec(),
            b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:y1:qe".to_vec(),
            [DHT_PING, b"x"].concat(),
            DHT_PING[..DHT_PING.len() - 1].to_vec(),
            bt_handshake(),
        ] {
            assert_eq!(detect(&udp, &bad), Answer::No, "{bad:?}");
        }
        // Deep nesting is refused, not followed.
        let deep = [&b"d1:t2:aa1:y1:q1:x"[..], &[b'l'; 40], &[b'e'; 41]].concat();
        assert!(!is_dht(&deep));
    }
}
