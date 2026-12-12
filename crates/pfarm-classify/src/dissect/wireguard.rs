//! WireGuard: the handshake messages, by type and exact size (the WireGuard whitepaper, section
//! 5.4): a message starts with its type byte and three reserved zero bytes; a handshake
//! initiation (type 1) is 148 bytes and a handshake response (type 2) is 92 bytes. Cookie replies
//! (type 3) and transport data (type 4) are not read: the first payloads of a flow are its
//! handshake.

use super::{Answer, Dissector};
use crate::engine::{Flow, Side, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "WireGuard",
    transport: &[Transport::Udp],
    detect,
};

pub const INITIATION: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;

/// The side that sends this handshake message: the initiator (the client) or the responder.
pub fn side(p: &[u8]) -> Option<Side> {
    if p.len() < 4 || p[1..4] != [0, 0, 0] {
        return None;
    }
    match (p[0], p.len()) {
        (INITIATION, INITIATION_LEN) => Some(Side::Client),
        (RESPONSE, RESPONSE_LEN) => Some(Side::Server),
        _ => None,
    }
}

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    if side(p).is_some() {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 50000,
            server_port: 51820,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    fn message(kind: u8, len: usize) -> Vec<u8> {
        let mut p = vec![kind, 0, 0, 0];
        p.resize(len, 0x5a);
        p
    }

    #[test]
    fn handshake_messages_are_wireguard() {
        assert_eq!(detect(&flow(), &message(1, 148)), Answer::Yes);
        assert_eq!(detect(&flow(), &message(2, 92)), Answer::Yes);
        assert_eq!(side(&message(1, 148)), Some(Side::Client));
        assert_eq!(side(&message(2, 92)), Some(Side::Server));
    }

    #[test]
    fn near_misses_are_not_wireguard() {
        let mut reserved = message(1, 148);
        reserved[2] = 1;
        for bad in [
            // One byte off in size, the sizes swapped, a cookie reply, transport data, a
            // reserved byte set.
            message(1, 147),
            message(1, 149),
            message(2, 148),
            message(1, 92),
            message(3, 64),
            message(4, 148),
            message(4, 92),
            reserved,
            Vec::new(),
        ] {
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
    }
}
