//! STUN (RFC 8489 section 5) and WebRTC calls. A STUN message starts with a 20-byte header:
//! two zero bits, a 14-bit message type, the 16-bit length of what follows (a multiple of 4),
//! the magic cookie 0x2112A442 and a 96-bit transaction ID. Over UDP a datagram is one
//! message, so header and length fill it exactly. STUN is found on any port.
//!
//! WebRTC: ICE (RFC 8445) checks a path with STUN Binding requests on the same 5-tuple that the
//! call's media then uses, and RFC 7983 section 7 tells the packets on that 5-tuple apart by
//! their first byte: 0 to 3 STUN, 20 to 63 DTLS, 128 to 191 RTP and RTCP. After a STUN yes the
//! engine keeps reading the flow (skipping more STUN and the DTLS handshake): RTP or RTCP on it
//! ([`is_media`]) makes the flow a WebRTC call; anything else leaves it STUN.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "STUN",
    transport: &[Transport::Udp],
    detect,
};

pub const MAGIC_COOKIE: u32 = 0x2112_a442;
const HEADER: usize = 20;
/// Shortest RTP or SRTCP packet (RFC 3550 fixed header; RFC 3711 index and tag).
const MIN_MEDIA: usize = 12;

/// One STUN message filling the whole of `p`.
pub fn is_message(p: &[u8]) -> bool {
    if p.len() < HEADER || p[0] & 0xc0 != 0 {
        return false;
    }
    let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
    u32::from_be_bytes([p[4], p[5], p[6], p[7]]) == MAGIC_COOKIE
        && len % 4 == 0
        && HEADER + len == p.len()
}

/// A DTLS record by its first byte (RFC 7983: 20 to 63).
pub fn is_dtls(p: &[u8]) -> bool {
    matches!(p.first(), Some(20..=63))
}

/// RTP or RTCP by its first byte (RFC 7983: 128 to 191, that is RTP version 2), at least a
/// fixed RTP header long.
pub fn is_media(p: &[u8]) -> bool {
    p.len() >= MIN_MEDIA && (128..=191).contains(&p[0])
}

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    if is_message(p) {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{classify, Known};
    use crate::fixtures::{dtls_hello, rtp, stun_binding};

    fn flow() -> Flow {
        Flow {
            transport: Transport::Udp,
            client_port: 50000,
            server_port: 3478,
            server: "203.0.113.9".parse().unwrap(),
        }
    }

    #[test]
    fn binding_messages_are_stun() {
        let m = stun_binding();
        assert_eq!(detect(&flow(), &m), Answer::Yes);
        // A success response (class bits 0x0100) with no attributes, on another port.
        let mut resp = m[..HEADER].to_vec();
        resp[0] = 0x01;
        resp[3] = 0;
        let other = Flow {
            server_port: 50001,
            ..flow()
        };
        assert_eq!(detect(&other, &resp), Answer::Yes);
    }

    #[test]
    fn near_misses_are_not_stun() {
        let m = stun_binding();
        // The classic (RFC 3489) cookie-less form, a top bit set, a length that is not a
        // multiple of 4, a length that does not fill the datagram, cut short.
        let mut cookie = m.clone();
        cookie[4] = 0;
        let mut top = m.clone();
        top[0] |= 0x80;
        let mut odd = m.clone();
        odd[3] = 0x0b;
        odd.pop();
        let mut extra = m.clone();
        extra.extend_from_slice(&[0; 4]);
        for bad in [cookie, top, odd, extra, m[..HEADER - 1].to_vec()] {
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
    }

    #[test]
    fn stun_then_media_is_a_webrtc_call() {
        let k = Known::default();
        let f = flow();
        let stun = stun_binding();
        let dtls = dtls_hello();
        let media = rtp(0x1234_5678, 100, 111);
        let name = |payloads: &[&[u8]]| classify(&f, payloads, None, &k).map(|v| v.protocol);
        assert_eq!(name(&[&stun]), Some("STUN"));
        // More STUN checks and the DTLS handshake are skipped; the media decides.
        assert_eq!(
            name(&[&stun, &stun, &stun, &dtls, &dtls, &stun, &media]),
            Some("WebRTC")
        );
        let v = classify(&f, &[&stun, &media], None, &k).unwrap();
        assert!(!v.is_guess());
        // Something else after STUN leaves it STUN; so does media that never comes.
        assert_eq!(name(&[&stun, &[0x50; 40], &media]), Some("STUN"));
        assert_eq!(name(&[&stun, &dtls, &dtls]), Some("STUN"));
        // Media first, STUN later: not a call by this rule.
        assert_ne!(name(&[&media, &stun]), Some("WebRTC"));
        assert!(is_media(&media) && !is_media(&media[..11]));
        assert!(is_dtls(&dtls) && !is_dtls(&stun) && !is_dtls(&media));
    }
}
