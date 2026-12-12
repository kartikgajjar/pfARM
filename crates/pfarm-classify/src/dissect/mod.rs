//! Dissectors: one module per protocol, each a pure function that looks at one payload of a flow
//! (the bytes after the TCP or UDP header) and answers yes, no or "need another payload".
//! Written clean-room from the public specs cited in each module; no code or tables from any
//! other classifier.
//!
//! Adding a protocol: a new module here with a `DISSECTOR`, one line in `DISSECTORS` and an
//! entry in `protocols.toml`.

use crate::engine::{Flow, Side, Transport};

pub mod dns;
pub mod http;
pub mod ntp;
pub mod openvpn;
pub mod quic;
pub mod ssh;
pub mod tls;
pub mod wireguard;

/// A dissector's answer for one payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// The payload stops before the dissector could decide (a prefix of its message).
    More,
}

/// One protocol's dissector.
pub struct Dissector {
    /// The protocol's name in `protocols.toml`.
    pub name: &'static str,
    /// Transports it runs on.
    pub transport: &'static [Transport],
    pub detect: fn(&Flow, &[u8]) -> Answer,
}

/// Every dissector, in the order they are asked (at most 32: the engine keeps one bit each).
pub const DISSECTORS: &[Dissector] = &[
    tls::DISSECTOR,
    quic::DISSECTOR,
    http::DISSECTOR,
    ssh::DISSECTOR,
    wireguard::DISSECTOR,
    dns::DISSECTOR,
    ntp::DISSECTOR,
    openvpn::DISSECTOR,
];

/// The side that sent `payload`, when the message says so.
pub fn sender(transport: Transport, payload: &[u8]) -> Option<Side> {
    match transport {
        Transport::Tcp => {
            if tls::is_client_hello(payload) || http::is_request(payload) {
                Some(Side::Client)
            } else {
                openvpn::side(transport, payload)
            }
        }
        Transport::Udp => wireguard::side(payload).or_else(|| openvpn::side(transport, payload)),
    }
}

/// Checks a payload against a fixed prefix: Yes when it starts with all of it, More when it is
/// a shorter prefix of it, No otherwise.
pub(crate) fn prefix(payload: &[u8], want: &[u8]) -> Answer {
    if payload.starts_with(want) {
        Answer::Yes
    } else if want.starts_with(payload) {
        Answer::More
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        assert_eq!(prefix(b"SSH-2.0", b"SSH-"), Answer::Yes);
        assert_eq!(prefix(b"SS", b"SSH-"), Answer::More);
        assert_eq!(prefix(b"", b"SSH-"), Answer::More);
        assert_eq!(prefix(b"SSX", b"SSH-"), Answer::No);
    }

    #[test]
    fn dissector_names_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for d in DISSECTORS {
            assert!(seen.insert(d.name), "{}", d.name);
            assert!(!d.transport.is_empty());
        }
    }
}
