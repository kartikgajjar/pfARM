//! RDP: the client's connection request (MS-RDPBCGR 2.2.1.1), on any TCP port. A TPKT header
//! (version 3, a reserved zero byte, the 16-bit length of the whole packet), then an X.224
//! connection request: its length indicator (the bytes after it), the code 0xE0 (CR, credit 0),
//! a zero destination reference, a source reference and class option 0. What follows is empty,
//! a `Cookie: ` line (a user hint or a routing token), or the 8-byte RDP negotiation request
//! (type 1, length 8). Other protocols that use TPKT and X.224 (ISO transport on port 102)
//! carry other parameters there and are not RDP.
//!
//! The capture keeps only the TPKT header and the X.224 fixed part of a request (pfarm-helper,
//! `capture.rs`: the cookie is a user name). Exactly those 11 bytes, with a TPKT length longer
//! than them and valid fixed fields, are read as RDP; the part after them is not checked then.

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "RDP",
    transport: &[Transport::Tcp],
    detect,
};

/// TPKT header and the fixed part of the X.224 connection request.
const FIXED: usize = 4 + 7;
const CONNECTION_REQUEST: u8 = 0xe0;
const COOKIE: &[u8] = b"Cookie: ";
const NEG_REQUEST: usize = 8;

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    // TPKT version 3, reserved 0: until those bytes are there, a short payload may still be.
    match prefix(p, &[3, 0]) {
        Answer::Yes => {}
        other => return other,
    }
    if p.len() < 4 {
        return Answer::More;
    }
    let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if len < FIXED {
        return Answer::No;
    }
    if p.len() < FIXED {
        return Answer::More; // the rest is in the next segment
    }
    let fixed_ok = usize::from(p[4]) == len - 5
        && p[5] == CONNECTION_REQUEST
        && p[6..8] == [0, 0]
        && p[10] == 0;
    if p.len() == FIXED && len > FIXED {
        // The capture's trimmed form: the helper keeps only the fixed part (no cookie).
        return if fixed_ok { Answer::Yes } else { Answer::No };
    }
    if p.len() < len {
        return Answer::More; // the rest is in the next segment
    }
    if p.len() != len || !fixed_ok {
        return Answer::No;
    }
    let rest = &p[FIXED..];
    let neg = rest.len() == NEG_REQUEST && rest[0] == 1 && rest[2..4] == [8, 0];
    if rest.is_empty() || rest.starts_with(COOKIE) || neg {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::rdp_request;

    fn flow() -> Flow {
        Flow {
            transport: Transport::Tcp,
            client_port: 50000,
            server_port: 3389,
            server: "192.0.2.50".parse().unwrap(),
        }
    }

    #[test]
    fn connection_requests_are_rdp() {
        assert_eq!(detect(&flow(), &rdp_request(true)), Answer::Yes);
        assert_eq!(detect(&flow(), &rdp_request(false)), Answer::Yes);
        // No negotiation request at all (an old client).
        assert_eq!(
            detect(&flow(), &[3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 0, 0]),
            Answer::Yes
        );
        // Split across segments.
        assert_eq!(detect(&flow(), &rdp_request(true)[..1]), Answer::More);
        assert_eq!(detect(&flow(), &rdp_request(true)[..20]), Answer::More);
    }

    #[test]
    fn the_trimmed_request_is_rdp() {
        // What the capture keeps: TPKT and the X.224 fixed part, without the cookie.
        for cookie in [true, false] {
            let full = rdp_request(cookie);
            let trimmed = &full[..FIXED];
            assert!(!trimmed.windows(8).any(|w| w == b"mstshash"));
            assert_eq!(detect(&flow(), trimmed), Answer::Yes, "{cookie}");
        }
        // The same checks on the fixed part still hold.
        let good = rdp_request(true);
        for (at, v) in [(4, good[4] - 1), (5, 0xd0), (7, 1), (10, 0x20)] {
            let mut bad = good[..FIXED].to_vec();
            bad[at] = v;
            assert_eq!(detect(&flow(), &bad), Answer::No, "{at}");
        }
        // Shorter than the fixed part, or longer but cut: another segment is needed.
        assert_eq!(detect(&flow(), &good[..FIXED - 1]), Answer::More);
        assert_eq!(detect(&flow(), &good[..FIXED + 1]), Answer::More);
    }

    #[test]
    fn near_misses_are_not_rdp() {
        let good = rdp_request(true);
        // TPKT version 2; a connection confirm (0xD0) and a data TPDU (0xF0); a wrong length
        // indicator; a non-zero destination reference; class 2; a TPKT length shorter than the
        // payload; an ISO transport parameter (0xC1, calling TSAP) where RDP has its cookie.
        let mut version = good.clone();
        version[0] = 2;
        let mut confirm = good.clone();
        confirm[5] = 0xd0;
        let mut data = good.clone();
        data[5] = 0xf0;
        let mut li = good.clone();
        li[4] -= 1;
        let mut dst = good.clone();
        dst[7] = 1;
        let mut class = good.clone();
        class[10] = 0x20;
        let mut long = good.clone();
        long.push(0);
        let tsap = [3, 0, 0, 15, 10, 0xe0, 0, 0, 0, 1, 0, 0xc1, 2, 1, 0];
        for bad in [
            version,
            confirm,
            data,
            li,
            dst,
            class,
            long,
            tsap.to_vec(),
            vec![3, 0, 0, 5, 0],
        ] {
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
    }
}
