//! SSDP (UPnP Device Architecture 1.1, sections 1.2.2 and 1.3.2): HTTP-over-UDP requests on UDP
//! port 1900, a search (`M-SEARCH * HTTP/1.1`) or an announcement (`NOTIFY * HTTP/1.1`).
//! The answers to a search are unicast HTTP responses and are not read.
//!
//! Seen by the router only, like mDNS and DHCP (see `mdns`): announcements and searches
//! between two LAN devices never pass through the router's forwarding path; pfArm counts SSDP
//! only when the router itself sends or receives it.

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "SSDP",
    transport: &[Transport::Udp],
    detect,
};

pub const PORT: u16 = 1900;
const REQUEST_LINES: [&[u8]; 2] = [b"M-SEARCH * HTTP/1.1\r\n", b"NOTIFY * HTTP/1.1\r\n"];

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    if flow.server_port != PORT {
        return Answer::No;
    }
    // A UDP datagram is whole: a prefix of a request line is not one.
    if REQUEST_LINES
        .iter()
        .any(|line| prefix(p, line) == Answer::Yes)
    {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{SSDP_NOTIFY, SSDP_SEARCH};

    fn flow(port: u16) -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 50000,
            server_port: port,
            server: "239.255.255.250".parse().unwrap(),
        }
    }

    #[test]
    fn searches_and_announcements_on_1900_are_ssdp() {
        assert_eq!(detect(&flow(1900), SSDP_SEARCH), Answer::Yes);
        assert_eq!(detect(&flow(1900), SSDP_NOTIFY), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_ssdp() {
        // Another port; a response; a lower-case method; a real path instead of `*`; HTTP/1.0;
        // a request line cut off.
        assert_eq!(detect(&flow(1901), SSDP_SEARCH), Answer::No);
        for bad in [
            &b"HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n"[..],
            b"m-search * HTTP/1.1\r\n\r\n",
            b"NOTIFY /dev HTTP/1.1\r\n\r\n",
            b"M-SEARCH * HTTP/1.0\r\n\r\n",
            &SSDP_SEARCH[..10],
            b"",
        ] {
            assert_eq!(detect(&flow(1900), bad), Answer::No, "{bad:?}");
        }
    }
}
