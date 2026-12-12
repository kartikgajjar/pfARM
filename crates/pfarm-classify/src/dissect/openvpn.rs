//! OpenVPN: the hard reset that opens a session, over UDP and over TCP (the OpenVPN protocol
//! documentation, "Protocol" in the OpenVPN manual and its security overview): a packet starts
//! with one byte holding the opcode (high 5 bits) and the key ID (low 3 bits), then the
//! sender's 8-byte session ID. The hard reset opcodes are 1 and 7 (client, v1 and v2), 2 and 8
//! (server, v1 and v2) and 10 (client, v3); a new session uses key ID 0. Over TCP every packet
//! carries a 2-byte length prefix.
//!
//! What follows the session ID depends on the options (an HMAC with tls-auth, encryption with
//! tls-crypt), so only the fixed part is read: opcode, key ID 0, a non-zero session ID, a size
//! from 14 bytes (the smallest reset: opcode, session ID, an empty ACK list and a packet ID) to
//! 1024, and over TCP a length prefix that matches the payload exactly.

use super::{Answer, Dissector};
use crate::engine::{Flow, Side, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "OpenVPN",
    transport: &[Transport::Udp, Transport::Tcp],
    detect,
};

pub const CLIENT_V1: u8 = 1;
pub const SERVER_V1: u8 = 2;
pub const CLIENT_V2: u8 = 7;
pub const SERVER_V2: u8 = 8;
pub const CLIENT_V3: u8 = 10;
/// Smallest hard reset: opcode, session ID, ACK count 0, packet ID.
pub const MIN_RESET: usize = 1 + 8 + 1 + 4;
/// Largest hard reset read (a tls-crypt-v2 reset carries the wrapped client key).
pub const MAX_RESET: usize = 1024;

/// The side that sends a hard reset with this first byte.
fn reset_side(first: u8) -> Option<Side> {
    if first & 0x07 != 0 {
        return None; // key ID 0 only
    }
    match first >> 3 {
        CLIENT_V1 | CLIENT_V2 | CLIENT_V3 => Some(Side::Client),
        SERVER_V1 | SERVER_V2 => Some(Side::Server),
        _ => None,
    }
}

/// A hard reset packet (without the TCP length prefix).
fn reset(p: &[u8]) -> Option<Side> {
    if !(MIN_RESET..=MAX_RESET).contains(&p.len()) || p[1..9] == [0; 8] {
        return None;
    }
    reset_side(p[0])
}

/// The packet inside a TCP payload: its 2-byte length must match the rest exactly.
fn framed(p: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_be_bytes([*p.first()?, *p.get(1)?]));
    (p.len() == len + 2).then(|| &p[2..])
}

/// The side that sent a hard reset.
pub fn side(transport: Transport, p: &[u8]) -> Option<Side> {
    match transport {
        Transport::Udp => reset(p),
        Transport::Tcp => reset(framed(p)?),
    }
}

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    if flow.transport == Transport::Tcp && p.len() < 3 {
        return Answer::More; // the length prefix and opcode are not all there yet
    }
    if side(flow.transport, p).is_some() {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(transport: Transport) -> Flow {
        Flow {
            transport,
            client_port: 50000,
            server_port: 1194,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    /// A plain hard reset: opcode and key ID, session ID, no ACKs, packet ID 0.
    fn reset_packet(opcode: u8) -> Vec<u8> {
        let mut p = vec![opcode << 3];
        p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        p.push(0);
        p.extend_from_slice(&[0, 0, 0, 0]);
        p
    }

    fn tcp(packet: &[u8]) -> Vec<u8> {
        let mut p = (packet.len() as u16).to_be_bytes().to_vec();
        p.extend_from_slice(packet);
        p
    }

    #[test]
    fn hard_resets_are_openvpn() {
        let udp = flow(Transport::Udp);
        let tcp_flow = flow(Transport::Tcp);
        for op in [CLIENT_V1, CLIENT_V2, CLIENT_V3, SERVER_V1, SERVER_V2] {
            assert_eq!(detect(&udp, &reset_packet(op)), Answer::Yes, "{op}");
            assert_eq!(
                detect(&tcp_flow, &tcp(&reset_packet(op))),
                Answer::Yes,
                "{op}"
            );
        }
        // With a tls-auth HMAC (SHA-256) and replay fields after the session ID.
        let mut auth = reset_packet(CLIENT_V2);
        auth.splice(9..9, [0x33; 40]);
        assert_eq!(detect(&udp, &auth), Answer::Yes);
        assert_eq!(
            side(Transport::Udp, &reset_packet(CLIENT_V2)),
            Some(Side::Client)
        );
        assert_eq!(
            side(Transport::Udp, &reset_packet(SERVER_V2)),
            Some(Side::Server)
        );
        assert_eq!(
            side(Transport::Tcp, &tcp(&reset_packet(SERVER_V2))),
            Some(Side::Server)
        );
        assert_eq!(detect(&tcp_flow, &[0, 14]), Answer::More);
    }

    #[test]
    fn near_misses_are_not_openvpn() {
        let udp = flow(Transport::Udp);
        let tcp_flow = flow(Transport::Tcp);
        // Data (P_DATA_V2 = 9), a soft reset (3), a control packet (4), key ID 1, a zero
        // session ID, too short, too long.
        let mut key1 = reset_packet(CLIENT_V2);
        key1[0] |= 1;
        let mut zero_session = reset_packet(CLIENT_V2);
        zero_session[1..9].copy_from_slice(&[0; 8]);
        let mut long = reset_packet(CLIENT_V2);
        long.resize(MAX_RESET + 1, 0);
        for bad in [
            reset_packet(9),
            reset_packet(3),
            reset_packet(4),
            key1,
            zero_session,
            reset_packet(CLIENT_V2)[..MIN_RESET - 1].to_vec(),
            long,
        ] {
            assert_eq!(detect(&udp, &bad), Answer::No, "{bad:?}");
            assert_eq!(detect(&tcp_flow, &tcp(&bad)), Answer::No, "{bad:?}");
        }
        // Over TCP, the length prefix must match: one more, one less, or missing.
        let good = tcp(&reset_packet(CLIENT_V2));
        let mut more = good.clone();
        more[1] += 1;
        let mut less = good.clone();
        less[1] -= 1;
        for bad in [more, less, reset_packet(CLIENT_V2)] {
            assert_eq!(detect(&tcp_flow, &bad), Answer::No, "{bad:?}");
        }
    }
}
