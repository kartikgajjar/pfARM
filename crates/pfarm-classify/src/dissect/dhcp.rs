//! DHCP (RFC 2131 section 2): a BOOTP message between UDP ports 67 and 68: op 1 (request) or 2
//! (reply), a hardware address length of at most 16, only the broadcast bit in the flags, the
//! fixed 236 bytes (addresses, client hardware address, server name, boot file), then the
//! magic cookie 99.130.83.99 (RFC 2131 section 3, RFC 2132 section 2) that starts the options.
//! DHCPv6 (UDP 546 and 547) is a different protocol and is not read here.
//!
//! Seen by the router only, like mDNS and SSDP (see `mdns`): a DHCP exchange between a LAN
//! device and another DHCP server on the LAN does not cross the router; pfArm counts DHCP only
//! when the router itself takes part (its own DHCP server or client).

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "DHCP",
    transport: &[Transport::Udp],
    detect,
};

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
const FIXED: usize = 236;
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// A BOOTP message carrying the DHCP magic cookie.
pub fn is_message(m: &[u8]) -> bool {
    m.len() >= FIXED + 4
        && matches!(m[0], 1 | 2)
        && m[2] <= 16
        && u16::from_be_bytes([m[10], m[11]]) & 0x7fff == 0
        && m[FIXED..FIXED + 4] == MAGIC_COOKIE
}

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    let ports = [SERVER_PORT, CLIENT_PORT];
    if ports.contains(&flow.server_port) && ports.contains(&flow.client_port) && is_message(p) {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::dhcp_discover;

    fn flow(client_port: u16, server_port: u16) -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port,
            server_port,
            server: "255.255.255.255".parse().unwrap(),
        }
    }

    #[test]
    fn bootp_with_the_cookie_between_67_and_68_is_dhcp() {
        let m = dhcp_discover();
        assert_eq!(detect(&flow(68, 67), &m), Answer::Yes);
        // A reply (op 2) without the broadcast bit; a relay between two port 67s.
        let mut reply = m.clone();
        reply[0] = 2;
        reply[10] = 0;
        assert_eq!(detect(&flow(68, 67), &reply), Answer::Yes);
        assert_eq!(detect(&flow(67, 67), &m), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_dhcp() {
        let m = dhcp_discover();
        // Another port on either side; plain BOOTP (no cookie); op 3; a hardware address
        // length of 17; a reserved flag bit; cut before the cookie ends.
        assert_eq!(detect(&flow(68, 69), &m), Answer::No);
        assert_eq!(detect(&flow(50000, 67), &m), Answer::No);
        let mut bootp = m.clone();
        bootp[FIXED] = 0;
        let mut op = m.clone();
        op[0] = 3;
        let mut hlen = m.clone();
        hlen[2] = 17;
        let mut flag = m.clone();
        flag[11] = 1;
        for bad in [bootp, op, hlen, flag, m[..FIXED + 3].to_vec()] {
            assert_eq!(detect(&flow(68, 67), &bad), Answer::No, "{bad:?}");
        }
    }
}
