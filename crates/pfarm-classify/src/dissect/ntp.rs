//! NTP: a packet to or from UDP port 123 (RFC 5905 section 7.3). Port 123 alone only gives a
//! guess; this dissector confirms it when a payload is there: at least the 48-byte header, a
//! version from 1 to 4 and a mode from 1 to 5 (symmetric, client, server, broadcast). Control
//! (6) and private (7) messages are not read.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "NTP",
    transport: &[Transport::Udp],
    detect,
};

pub const PORT: u16 = 123;
const HEADER: usize = 48;
/// Largest packet read (header, extension fields and a MAC).
const MAX_PACKET: usize = 1024;

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    if flow.server_port != PORT || !(HEADER..=MAX_PACKET).contains(&p.len()) {
        return Answer::No;
    }
    let version = (p[0] >> 3) & 0x07;
    let mode = p[0] & 0x07;
    if (1..=4).contains(&version) && (1..=5).contains(&mode) {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(port: u16) -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 50000,
            server_port: port,
            server: "198.51.100.123".parse().unwrap(),
        }
    }

    fn packet(first: u8) -> Vec<u8> {
        let mut p = vec![first];
        p.resize(HEADER, 0);
        p
    }

    #[test]
    fn client_and_server_packets_are_ntp() {
        // Version 4 client (0x23), version 4 server (0x24), version 3 client (0x1b).
        for first in [0x23, 0x24, 0x1b] {
            assert_eq!(
                detect(&flow(123), &packet(first)),
                Answer::Yes,
                "{first:#x}"
            );
        }
        let mut with_mac = packet(0x23);
        with_mac.resize(HEADER + 20, 1);
        assert_eq!(detect(&flow(123), &with_mac), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_ntp() {
        // Another port; version 0 and 5; control (mode 6) and private (mode 7); mode 0; short.
        assert_eq!(detect(&flow(124), &packet(0x23)), Answer::No);
        for first in [0x03, 0x2b, 0x26, 0x27, 0x20] {
            assert_eq!(detect(&flow(123), &packet(first)), Answer::No, "{first:#x}");
        }
        assert_eq!(detect(&flow(123), &packet(0x23)[..47]), Answer::No);
        assert_eq!(detect(&flow(123), &vec![0x23; MAX_PACKET + 1]), Answer::No);
    }
}
