//! pfarm-classify: pure parsers for untrusted packet bytes. No I/O and no unsafe code: every
//! function takes bytes and returns a value or an error, and no input makes it panic (the
//! `no_panic` tests feed random and mutated packets to every entry point).
//!
//! Written clean-room from the public specs: RFC 8446 (TLS 1.3 ClientHello), RFC 6066 (server
//! name), RFC 9000 and RFC 9001 (QUIC v1 Initial packets), RFC 9369 (QUIC v2).
//!
//! The protocol engine ([`engine`]) and its dissectors ([`dissect`]) follow RFC 9112 (HTTP/1.1
//! request line), RFC 4253 (SSH identification string), the WireGuard whitepaper (handshake
//! messages), the OpenVPN protocol documentation (hard reset opcodes, TCP length prefix),
//! RFC 1035 (DNS), RFC 5905 (NTP), RFC 7858 (DoT) and RFC 8484 (DoH); and RFC 7296 and RFC 3948
//! (IKEv2, UDP encapsulation), RFC 8489, RFC 8445 and RFC 7983 (STUN, ICE, demultiplexing),
//! RFC 3550, RFC 3551 and RFC 5761 (RTP), RFC 6762 (mDNS), UPnP Device Architecture 1.1
//! (SSDP), RFC 2131 and RFC 2132 (DHCP), BEP 3, BEP 5 and BEP 29 (BitTorrent, DHT, uTP),
//! MS-RDPBCGR (TPKT, X.224 connection request), MS-SMB2 (SMB2 and the SMB1 magic) and MQTT
//! 3.1.1 and 5.0 (CONNECT).
//!
//! Entry points: [`tls::server_name`] (a TCP payload), [`tls::client_hello`] (one handshake
//! message), [`quic::server_name`] (a UDP payload), [`quic::crypto_name`] (decrypted Initial
//! frames), [`packet::inspect`] and [`packet::split`] (a whole IP packet),
//! [`engine::classify`], [`engine::FlowState::feed`] and [`engine::sender`] (a flow's payloads),
//! [`engine::by_ip_protocol`] (a flow's IP protocol number), and the public helpers of the
//! dissectors (for example [`dissect::ipsec::is_ike`], [`dissect::rtp::header`]).
//! pfARM comes with ABSOLUTELY NO WARRANTY.

#![forbid(unsafe_code)]

pub mod dissect;
pub mod engine;
pub mod packet;
pub mod quic;
pub mod tls;

/// Packet builders and RFC vectors for tests (here, and in pfarm through the `fixtures` feature).
#[cfg(any(test, feature = "fixtures"))]
#[doc(hidden)]
pub mod fixtures;
#[cfg(test)]
mod no_panic;
#[cfg(any(test, feature = "fixtures"))]
#[doc(hidden)]
pub mod rfc_vectors;

/// Why no name came out of some bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes stop before the part that was needed.
    Truncated,
    /// A length or field does not fit the format.
    Malformed,
    /// Not what this parser reads (not a ClientHello, not a client Initial, not TCP or UDP).
    Other,
    /// A QUIC version this crate does not know.
    UnknownVersion,
    /// The QUIC Initial did not open with the public Initial keys.
    Decrypt,
}

/// The server name a client asked for in its handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerName {
    /// Lower case, without a trailing dot.
    pub name: String,
    /// The hello carries Encrypted Client Hello: `name` is only the outer (public) name, and the
    /// site the client really asked for is hidden.
    pub ech: bool,
}

/// A reader over bytes that may stop early. `end` is the declared end of the part being read
/// (it may lie past the bytes there are): reading past `end` is `Malformed`, reading past the
/// bytes there are (but within `end`) is `Truncated`.
#[derive(Debug, Clone)]
pub(crate) struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cur<'a> {
    /// A reader without a declared end: running out of bytes is `Truncated`.
    pub(crate) fn open(buf: &'a [u8]) -> Cur<'a> {
        Cur {
            buf,
            pos: 0,
            end: usize::MAX,
        }
    }

    /// A reader that starts at `pos` and ends at the declared `end`.
    pub(crate) fn declared(buf: &'a [u8], pos: usize, end: usize) -> Cur<'a> {
        Cur { buf, pos, end }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    /// Bytes that can still be read before the declared end.
    pub(crate) fn avail(&self) -> usize {
        self.buf
            .len()
            .saturating_sub(self.pos)
            .min(self.end.saturating_sub(self.pos))
    }

    /// The declared end is reached.
    pub(crate) fn is_done(&self) -> bool {
        self.pos >= self.end
    }

    fn stop(&self, n: usize) -> Result<usize, Error> {
        match self.pos.checked_add(n) {
            Some(stop) if stop <= self.end => Ok(stop),
            _ => Err(Error::Malformed),
        }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let stop = self.stop(n)?;
        let out = self.buf.get(self.pos..stop).ok_or(Error::Truncated)?;
        self.pos = stop;
        Ok(out)
    }

    /// The next `n` bytes as their own reader (they need not be there yet); this reader moves
    /// past them.
    pub(crate) fn sub(&mut self, n: usize) -> Result<Cur<'a>, Error> {
        let stop = self.stop(n)?;
        let out = Cur::declared(self.buf, self.pos, stop);
        self.pos = stop;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u24(&mut self) -> Result<u32, Error> {
        let b = self.take(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_tells_truncated_from_malformed() {
        let bytes = [1u8, 2, 3];
        let mut c = Cur::declared(&bytes, 0, 5);
        assert_eq!(c.u16(), Ok(0x0102));
        assert_eq!(c.avail(), 1);
        // Within the declared end but past the bytes: truncated.
        assert_eq!(c.u16(), Err(Error::Truncated));
        // Past the declared end: malformed.
        assert_eq!(c.take(4), Err(Error::Malformed));
        let mut s = c.sub(3).unwrap();
        assert!(c.is_done());
        assert_eq!(s.u8(), Ok(3));
        assert_eq!(s.u8(), Err(Error::Truncated));
        // A length that overflows the position is malformed, not a panic.
        let mut o = Cur::open(&bytes);
        o.take(1).unwrap();
        assert_eq!(o.take(usize::MAX), Err(Error::Malformed));
        assert_eq!(Cur::open(&bytes).take(4), Err(Error::Truncated));
    }
}
