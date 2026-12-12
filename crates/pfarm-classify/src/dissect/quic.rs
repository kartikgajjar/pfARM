//! QUIC: a long-header packet with a version this crate knows, on any UDP port (RFC 9000
//! section 17.2, RFC 8999 for the invariant layout, RFC 9369 for version 2): header form and
//! fixed bit set, version 1 or 2, a destination connection ID of at most 20 bytes.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};
use crate::quic::{V1, V2};

pub const DISSECTOR: Dissector = Dissector {
    name: crate::engine::QUIC,
    transport: &[Transport::Udp],
    detect,
};

/// Longest connection ID (RFC 9000 section 17.2).
const MAX_CID: usize = 20;

/// A UDP datagram is whole, so a short one is a no, never "need more".
pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    if p.len() < 7 || p[0] & 0xc0 != 0xc0 {
        return Answer::No;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    if version != V1 && version != V2 {
        return Answer::No;
    }
    let dcid = usize::from(p[5]);
    // The source connection ID length byte follows the destination ID.
    if dcid > MAX_CID || p.len() < 6 + dcid + 1 || usize::from(p[6 + dcid]) > MAX_CID {
        return Answer::No;
    }
    Answer::Yes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::unhex;
    use crate::rfc_vectors::{V1_CLIENT_INITIAL, V2_CLIENT_INITIAL};

    fn flow() -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 50000,
            server_port: 4433,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    #[test]
    fn rfc_initials_are_quic() {
        for v in [V1_CLIENT_INITIAL, V2_CLIENT_INITIAL] {
            assert_eq!(detect(&flow(), &unhex(v)), Answer::Yes);
        }
    }

    #[test]
    fn near_misses_are_not_quic() {
        let good = unhex(V1_CLIENT_INITIAL);
        // A short header, version negotiation (version 0), an unknown version, a 21-byte DCID.
        let mut short = good.clone();
        short[0] = 0x43;
        let mut negotiation = good.clone();
        negotiation[1..5].copy_from_slice(&[0, 0, 0, 0]);
        let mut unknown = good.clone();
        unknown[1..5].copy_from_slice(&[0x0a, 0x1a, 0x2a, 0x3a]);
        let mut long_cid = good.clone();
        long_cid[5] = 21;
        let mut no_fixed_bit = good.clone();
        no_fixed_bit[0] = 0x83;
        for bad in [short, negotiation, unknown, long_cid, no_fixed_bit] {
            assert_eq!(detect(&flow(), &bad), Answer::No);
        }
        assert_eq!(detect(&flow(), &good[..6]), Answer::No);
    }
}
