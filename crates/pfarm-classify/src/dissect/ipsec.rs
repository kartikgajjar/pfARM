//! IPsec: the IKEv2 header (RFC 7296 section 3.1) on UDP port 500, and on UDP port 4500 behind
//! the 4-byte non-ESP marker (RFC 3948 section 2.2, RFC 7296 section 2.23). ESP (IP protocol
//! 50) and AH (51) have no ports; conntrack names them by their IP protocol number
//! ([`crate::engine::by_ip_protocol`]).
//!
//! The IKE header is 28 bytes: initiator SPI (8, never zero), responder SPI (8), next payload
//! (0 or a payload type from 33), version (major 2 in the high nibble; the minor version is
//! ignored, section 3.1), exchange type (IKE_SA_INIT 34, IKE_AUTH 35, CREATE_CHILD_SA 36,
//! INFORMATIONAL 37), flags (only Initiator 0x08, Version 0x10 and Response 0x20 may be set),
//! message ID (4) and the length of the whole message (4), which over UDP is the datagram.
//! On port 4500 a datagram that starts with four zero bytes is IKE; any other is ESP in UDP.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "IPsec",
    transport: &[Transport::Udp],
    detect,
};

pub const IKE_PORT: u16 = 500;
pub const NAT_T_PORT: u16 = 4500;
/// IP protocol numbers of ESP and AH.
pub const ESP: u8 = 50;
pub const AH: u8 = 51;
const HEADER: usize = 28;
/// The non-ESP marker in front of IKE on port 4500.
const NON_ESP: [u8; 4] = [0; 4];
/// Flags that may be set: Initiator, Version, Response.
const FLAGS: u8 = 0x08 | 0x10 | 0x20;

/// One IKEv2 message filling the whole of `m`.
pub fn is_ike(m: &[u8]) -> bool {
    if m.len() < HEADER || m[..8] == [0; 8] {
        return false;
    }
    let next = m[16];
    let length = u32::from_be_bytes([m[24], m[25], m[26], m[27]]);
    (next == 0 || (33..128).contains(&next))
        && m[17] >> 4 == 2
        && (34..=37).contains(&m[18])
        && m[19] & !FLAGS == 0
        && usize::try_from(length).is_ok_and(|l| l == m.len())
}

pub fn detect(flow: &Flow, p: &[u8]) -> Answer {
    let ike = match flow.server_port {
        IKE_PORT => is_ike(p),
        NAT_T_PORT => p.len() >= 4 && p[..4] == NON_ESP && is_ike(&p[4..]),
        _ => false,
    };
    if ike {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{ike_sa_init as sa_init, non_esp as natt};

    fn flow(port: u16) -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: port,
            server_port: port,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    #[test]
    fn ikev2_on_500_and_behind_the_marker_on_4500_is_ipsec() {
        let m = sa_init();
        assert_eq!(detect(&flow(500), &m), Answer::Yes);
        assert_eq!(detect(&flow(4500), &natt(&m)), Answer::Yes);
        // An IKE_AUTH response with an encrypted payload (SK, 46), minor version 1.
        let mut auth = m.clone();
        auth[8..16].copy_from_slice(&[9; 8]);
        auth[16] = 46;
        auth[17] = 0x21;
        auth[18] = 35;
        auth[19] = 0x20;
        auth[23] = 1;
        assert_eq!(detect(&flow(4500), &natt(&auth)), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_ipsec() {
        let m = sa_init();
        // IKEv1 (version 1.0), an unknown exchange type, a reserved flag, a zero initiator
        // SPI, a length that does not match, a reserved payload type, cut short.
        let mut v1 = m.clone();
        v1[17] = 0x10;
        let mut exchange = m.clone();
        exchange[18] = 33;
        let mut flag = m.clone();
        flag[19] |= 0x01;
        let mut spi = m.clone();
        spi[..8].copy_from_slice(&[0; 8]);
        let mut length = m.clone();
        length[27] += 1;
        let mut next = m.clone();
        next[16] = 1;
        for bad in [
            v1,
            exchange,
            flag,
            spi,
            length,
            next,
            m[..HEADER - 1].to_vec(),
        ] {
            assert_eq!(detect(&flow(500), &bad), Answer::No, "{bad:?}");
            assert_eq!(detect(&flow(4500), &natt(&bad)), Answer::No, "{bad:?}");
        }
        // On 4500 without the marker it is ESP in UDP, not IKE; on another port it is not
        // read; a NAT keepalive (one 0xff byte) is not IKE.
        assert_eq!(detect(&flow(4500), &m), Answer::No);
        assert_eq!(detect(&flow(501), &m), Answer::No);
        assert_eq!(detect(&flow(500), &natt(&m)), Answer::No);
        assert_eq!(detect(&flow(4500), &[0xff]), Answer::No);
    }
}
