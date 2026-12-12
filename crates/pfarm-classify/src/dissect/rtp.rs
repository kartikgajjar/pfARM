//! RTP (RFC 3550 section 5.1): a 12-byte fixed header with version 2, then CSRC identifiers,
//! an optional header extension (section 5.3.1) and optional padding (its count in the last
//! byte). The payload type must be a static audio or video type (RFC 3551, 0 to 34) or a
//! dynamic one (96 to 127); 72 to 76 are kept apart for RTCP (RFC 5761 section 4).
//!
//! One header proves little: any datagram whose first byte is 0x80 to 0xbf has a chance to
//! look like one. So this dissector never says yes alone; it says "need another payload" for a
//! valid header and no otherwise, and the engine decides:
//! - two headers of the same stream (same SSRC and payload type, the second a little later in
//!   sequence, [`follows`]) on one flow detect RTP without any signalling (no SIP is read);
//! - RTP after STUN on one flow makes a WebRTC call (see `stun`);
//! - a flow with only lone RTP-looking headers is RTP as a guess (`How::Shape`).

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "RTP",
    transport: &[Transport::Udp],
    detect,
};

const FIXED: usize = 12;
/// Largest step in sequence number between two headers of one stream that still counts as
/// "a little later" (the capture keeps about one packet in 256 of a stream).
pub const SEQ_WINDOW: u16 = 4096;

/// What the engine keeps of an RTP header: no payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ssrc: u32,
    pub seq: u16,
    pub payload_type: u8,
}

/// A payload type in use for media.
pub fn media_type(pt: u8) -> bool {
    pt <= 34 || (96..=127).contains(&pt)
}

/// The RTP header at the start of `p`, if its fields fit the packet.
pub fn header(p: &[u8]) -> Option<Header> {
    if p.len() < FIXED || p[0] >> 6 != 2 {
        return None;
    }
    let payload_type = p[1] & 0x7f;
    if !media_type(payload_type) {
        return None;
    }
    let mut end = FIXED + 4 * usize::from(p[0] & 0x0f);
    if p[0] & 0x10 != 0 {
        let ext = p.get(end..end + 4)?;
        end += 4 + 4 * usize::from(u16::from_be_bytes([ext[2], ext[3]]));
    }
    if end > p.len() {
        return None;
    }
    if p[0] & 0x20 != 0 {
        let pad = usize::from(p[p.len() - 1]);
        if pad == 0 || end + pad > p.len() {
            return None;
        }
    }
    Some(Header {
        ssrc: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        seq: u16::from_be_bytes([p[2], p[3]]),
        payload_type,
    })
}

/// `next` is a later packet of the stream `first` started: same SSRC and payload type, 1 to
/// `SEQ_WINDOW` sequence numbers on (modulo 2^16).
pub fn follows(first: &Header, next: &Header) -> bool {
    let step = next.seq.wrapping_sub(first.seq);
    first.ssrc == next.ssrc
        && first.payload_type == next.payload_type
        && (1..=SEQ_WINDOW).contains(&step)
}

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    if header(p).is_some() {
        Answer::More
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{classify, How, Known};
    use crate::fixtures::rtp;

    fn flow() -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 40000,
            server_port: 40002,
            server: "198.51.100.30".parse().unwrap(),
        }
    }

    #[test]
    fn two_packets_of_one_stream_are_rtp() {
        let k = Known::default();
        let f = flow();
        for (a, b) in [(100u16, 101u16), (65535, 0), (0, 256), (7, 7 + SEQ_WINDOW)] {
            let (p1, p2) = (rtp(0xcafe_f00d, a, 0), rtp(0xcafe_f00d, b, 0));
            let v = classify(&f, &[&p1, &p2], None, &k).unwrap();
            assert_eq!((v.protocol, v.how), ("RTP", How::Payload), "{a} {b}");
        }
        // Dynamic payload type, with a CSRC, an extension and padding.
        let mut p = vec![0x80 | 0x20 | 0x10 | 1, 96, 0, 9, 0, 0, 0, 0, 0, 0, 0, 5];
        p.extend_from_slice(&[0, 0, 0, 1]); // CSRC
        p.extend_from_slice(&[0xbe, 0xde, 0, 1, 1, 2, 3, 4]); // one extension word
        p.extend_from_slice(&[9; 20]);
        p.extend_from_slice(&[0, 0, 3]); // 3 bytes of padding
        let h = header(&p).unwrap();
        assert_eq!((h.ssrc, h.seq, h.payload_type), (5, 9, 96));
        assert_eq!(detect(&f, &p), Answer::More);
    }

    #[test]
    fn lone_or_unrelated_headers_are_a_guess_or_nothing() {
        let k = Known::default();
        let f = flow();
        // One header: RTP, but a guess.
        let one = rtp(1, 10, 8);
        let v = classify(&f, &[&one], None, &k).unwrap();
        assert_eq!((v.protocol, v.how), ("RTP", How::Shape));
        assert!(v.is_guess());
        // Another SSRC, another payload type, the same or an earlier sequence number, too far
        // on: still only a guess.
        for other in [rtp(2, 11, 8), rtp(1, 11, 0), rtp(1, 10, 8), rtp(1, 9, 8)] {
            let v = classify(&f, &[&one, &other], None, &k).unwrap();
            assert_eq!(v.how, How::Shape, "{other:?}");
        }
        let far = rtp(1, 10 + SEQ_WINDOW + 1, 8);
        assert_eq!(
            classify(&f, &[&one, &far], None, &k).unwrap().how,
            How::Shape
        );
        // A payload that is not RTP afterwards ends the guess.
        assert_eq!(classify(&f, &[&one, &[0; 40]], None, &k), None);
    }

    #[test]
    fn near_misses_are_not_rtp_headers() {
        let good = rtp(1, 1, 0);
        // Version 1 and 3, the RTCP types (200 is 72 with the marker bit), an unassigned
        // type, too short, CSRCs past the end, an extension past the end, zero or too much
        // padding.
        let mut v1 = good.clone();
        v1[0] = 0x40;
        let mut v3 = good.clone();
        v3[0] = 0xc0;
        let mut rtcp = good.clone();
        rtcp[1] = 200;
        let mut unassigned = good.clone();
        unassigned[1] = 50;
        let mut csrc = good[..20].to_vec();
        csrc[0] |= 3;
        let mut ext = good[..14].to_vec();
        ext[0] |= 0x10;
        let mut zero_pad = good.clone();
        zero_pad[0] |= 0x20;
        *zero_pad.last_mut().unwrap() = 0;
        let mut big_pad = good.clone();
        big_pad[0] |= 0x20;
        *big_pad.last_mut().unwrap() = 255;
        for bad in [
            v1,
            v3,
            rtcp,
            unassigned,
            good[..FIXED - 1].to_vec(),
            csrc,
            ext,
            zero_pad,
            big_pad,
        ] {
            assert_eq!(header(&bad), None, "{bad:?}");
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
        for pt in [0, 34, 96, 127] {
            assert!(media_type(pt));
        }
        for pt in [35, 72, 76, 95] {
            assert!(!media_type(pt));
        }
    }
}
