//! MQTT: the client's CONNECT packet (MQTT 3.1.1 section 3.1, MQTT 5.0 section 3.1), on any
//! TCP port. The fixed header is the byte 0x10 (packet type 1, flags 0) and the remaining
//! length (a variable byte integer of 1 to 4 bytes, section 2.2.3 and 1.5.5); the variable
//! header starts with the protocol name (a 2-byte length, 4, and `MQTT`), the protocol level
//! (4 for 3.1.1, 5 for 5.0) and the connect flags, whose bit 0 is reserved and zero. MQTT 3.1
//! (`MQIsdp`, level 3) is not read. MQTT over TLS (port 8883) is TLS.

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "MQTT",
    transport: &[Transport::Tcp],
    detect,
};

pub const CONNECT: u8 = 0x10;
const PROTOCOL_NAME: &[u8] = b"\x00\x04MQTT";
/// Protocol name, level, flags and keep alive: the smallest remaining length.
const MIN_REMAINING: usize = PROTOCOL_NAME.len() + 1 + 1 + 2;

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    let Some(&first) = p.first() else {
        return Answer::More;
    };
    if first != CONNECT {
        return Answer::No;
    }
    // The remaining length: 7 bits per byte, low bits first, at most 4 bytes.
    let mut remaining = 0usize;
    let mut at = 1;
    loop {
        let Some(&b) = p.get(at) else {
            return Answer::More;
        };
        remaining |= usize::from(b & 0x7f) << (7 * (at - 1));
        at += 1;
        if b & 0x80 == 0 {
            break;
        }
        if at > 4 {
            return Answer::No;
        }
    }
    if remaining < MIN_REMAINING {
        return Answer::No;
    }
    let rest = &p[at..];
    match prefix(rest, PROTOCOL_NAME) {
        Answer::Yes => {}
        other => return other,
    }
    match (rest.get(6), rest.get(7)) {
        (Some(4 | 5), Some(flags)) if flags & 1 == 0 => Answer::Yes,
        (Some(4 | 5), None) => Answer::More,
        (None, _) => Answer::More,
        _ => Answer::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::mqtt_connect;

    fn flow() -> Flow {
        Flow {
            transport: Transport::Tcp,
            client_port: 50000,
            server_port: 1883,
            server: "192.0.2.70".parse().unwrap(),
        }
    }

    #[test]
    fn connect_packets_are_mqtt() {
        assert_eq!(detect(&flow(), &mqtt_connect(4)), Answer::Yes);
        assert_eq!(detect(&flow(), &mqtt_connect(5)), Answer::Yes);
        // A two-byte remaining length (200 bytes: 0xC8 0x01).
        let mut long = vec![0x10, 0xc8, 0x01];
        long.extend_from_slice(&mqtt_connect(4)[2..]);
        long.resize(3 + 200, 0);
        assert_eq!(detect(&flow(), &long), Answer::Yes);
        // Split across segments.
        assert_eq!(detect(&flow(), &mqtt_connect(4)[..5]), Answer::More);
        assert_eq!(detect(&flow(), &mqtt_connect(4)[..9]), Answer::More);
    }

    #[test]
    fn the_trimmed_connect_is_mqtt() {
        // What the capture keeps: the fixed header, the protocol name, the level and the
        // connect flags; the keep alive, client ID, user name and password are not there.
        for level in [4, 5] {
            let full = mqtt_connect(level);
            assert_eq!(detect(&flow(), &full[..10]), Answer::Yes, "{level}");
        }
        let mut long = vec![0x10, 0xc8, 0x01];
        long.extend_from_slice(&mqtt_connect(4)[2..]);
        long.resize(3 + 200, 0);
        assert_eq!(detect(&flow(), &long[..11]), Answer::Yes);
        // The reserved flag is still checked in the trimmed form.
        let mut reserved = mqtt_connect(4)[..10].to_vec();
        reserved[9] |= 1;
        assert_eq!(detect(&flow(), &reserved), Answer::No);
    }

    #[test]
    fn near_misses_are_not_mqtt() {
        let good = mqtt_connect(4);
        // CONNACK (0x20); CONNECT with flags in the fixed header; MQTT 3.1 (MQIsdp); level 3
        // and 6; the reserved connect flag; a remaining length too small; a remaining length
        // of five bytes.
        let mut connack = good.clone();
        connack[0] = 0x20;
        let mut flagged = good.clone();
        flagged[0] = 0x12;
        let mut v31 = vec![0x10, 16, 0, 6];
        v31.extend_from_slice(b"MQIsdp");
        v31.extend_from_slice(&[3, 2, 0, 60, 0, 0]);
        let mut level3 = good.clone();
        level3[8] = 3;
        let mut level6 = good.clone();
        level6[8] = 6;
        let mut reserved = good.clone();
        reserved[9] |= 1;
        let mut small = good.clone();
        small[1] = 9;
        let five = vec![0x10, 0x80, 0x80, 0x80, 0x80, 0x01];
        for bad in [connack, flagged, v31, level3, level6, reserved, small, five] {
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
    }
}
