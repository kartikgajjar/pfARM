//! TLS: a ClientHello at the start of a TCP stream, on any port (RFC 8446 sections 5.1 and 4.1.2):
//! a handshake record (content type 22, legacy version 3.x, a length of 1 to 2^14 + 2048) whose
//! first message is a ClientHello (handshake type 1). The server name is read separately
//! (`crate::tls::server_name`).

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};
use crate::tls::{CLIENT_HELLO, HANDSHAKE_RECORD};

pub const DISSECTOR: Dissector = Dissector {
    name: crate::engine::TLS,
    transport: &[Transport::Tcp],
    detect,
};

/// Longest record fragment (2^14 plus the expansion TLS allows).
const MAX_RECORD: u16 = 16384 + 2048;

/// A check of the first `.0` bytes.
type Check = (usize, fn(&[u8]) -> bool);

/// The record and handshake header, as far as `p` goes.
fn head(p: &[u8]) -> Answer {
    let checks: [Check; 4] = [
        (1, |p| p[0] == HANDSHAKE_RECORD),
        (3, |p| p[1] == 3 && p[2] <= 4),
        (5, |p| {
            let len = u16::from_be_bytes([p[3], p[4]]);
            (4..=MAX_RECORD).contains(&len)
        }),
        (6, |p| p[5] == CLIENT_HELLO),
    ];
    for (need, ok) in checks {
        if p.len() < need {
            return Answer::More;
        }
        if !ok(p) {
            return Answer::No;
        }
    }
    Answer::Yes
}

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    head(p)
}

/// The payload starts with a whole ClientHello record header.
pub fn is_client_hello(p: &[u8]) -> bool {
    head(p) == Answer::Yes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{hello, record, Hello};

    fn flow() -> Flow {
        Flow {
            transport: Transport::Tcp,
            client_port: 50000,
            server_port: 8443,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    #[test]
    fn client_hello_is_tls() {
        let rec = record(&hello(&Hello::named("www.example.com")));
        assert_eq!(detect(&flow(), &rec), Answer::Yes);
        // The header alone is enough.
        assert_eq!(detect(&flow(), &rec[..6]), Answer::Yes);
        // Shorter than the header: need more.
        for cut in 0..6 {
            assert_eq!(detect(&flow(), &rec[..cut]), Answer::More, "{cut}");
        }
    }

    #[test]
    fn near_misses_are_not_tls() {
        let rec = record(&hello(&Hello::named("www.example.com")));
        // A ServerHello (type 2), application data (23), an SSL 2 style version, a zero length.
        let mut server_hello = rec.clone();
        server_hello[5] = 2;
        let mut app_data = rec.clone();
        app_data[0] = 23;
        let mut v2 = rec.clone();
        v2[1] = 2;
        let mut empty = rec.clone();
        empty[3] = 0;
        empty[4] = 0;
        for bad in [server_hello, app_data, v2, empty] {
            assert_eq!(detect(&flow(), &bad), Answer::No);
            assert!(!is_client_hello(&bad));
        }
        assert_eq!(detect(&flow(), b"GET / HTTP/1.1\r\n"), Answer::No);
    }
}
