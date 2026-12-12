//! The server name (SNI) from a TLS ClientHello (RFC 8446 section 4.1.2, RFC 6066 section 3).
//!
//! The bytes may stop early (a capture holds only the first packet of a connection): a name
//! that is complete before the cut is still returned, and a cut before it is `Truncated`.

use crate::{Cur, Error, ServerName};

/// TLS record content type of handshake messages.
pub const HANDSHAKE_RECORD: u8 = 22;
/// Handshake message type of a ClientHello.
pub const CLIENT_HELLO: u8 = 1;
/// Extension type `server_name` (RFC 6066).
pub const EXT_SERVER_NAME: u16 = 0;
/// Extension type `encrypted_client_hello`.
pub const EXT_ECH: u16 = 0xfe0d;
/// Longest record fragment accepted (2^14 plus the expansion TLS allows).
const MAX_RECORD: usize = 16384 + 2048;
/// Most handshake bytes gathered from several records.
pub const MAX_HELLO: usize = 64 * 1024;
/// Longest host name (RFC 1035).
const MAX_NAME: usize = 253;

/// The server name from the start of a client's TLS stream: one or more handshake records that
/// carry a ClientHello. `Ok(None)` is a ClientHello without a server name.
pub fn server_name(stream: &[u8]) -> Result<Option<ServerName>, Error> {
    let mut msg = Vec::new();
    let mut c = Cur::open(stream);
    while c.avail() > 0 && msg.len() < MAX_HELLO {
        if c.avail() < 5 {
            if msg.is_empty() {
                return Err(Error::Truncated);
            }
            break;
        }
        let kind = c.u8()?;
        let major = c.u8()?;
        let _minor = c.u8()?;
        let len = usize::from(c.u16()?);
        if kind != HANDSHAKE_RECORD || major != 3 {
            if msg.is_empty() {
                return Err(Error::Other);
            }
            break;
        }
        if len == 0 || len > MAX_RECORD {
            return Err(Error::Malformed);
        }
        let here = len.min(c.avail());
        msg.extend_from_slice(c.take(here)?);
        if here < len {
            break;
        }
    }
    client_hello(&msg)
}

/// The server name from one handshake message that should be a ClientHello (QUIC carries it in
/// CRYPTO frames, without TLS records). `Ok(None)` is a ClientHello without a server name.
pub fn client_hello(msg: &[u8]) -> Result<Option<ServerName>, Error> {
    let mut m = Cur::open(msg);
    if m.u8()? != CLIENT_HELLO {
        return Err(Error::Other);
    }
    let len = m.u24()? as usize;
    let mut h = Cur::declared(msg, m.pos(), m.pos() + len);
    h.sub(2)?; // legacy_version
    h.sub(32)?; // random
    let session_id = usize::from(h.u8()?);
    if session_id > 32 {
        return Err(Error::Malformed);
    }
    h.sub(session_id)?;
    let suites = usize::from(h.u16()?);
    if suites < 2 || suites % 2 != 0 {
        return Err(Error::Malformed);
    }
    h.sub(suites)?;
    let compression = usize::from(h.u8()?);
    if compression == 0 {
        return Err(Error::Malformed);
    }
    h.sub(compression)?;
    if h.is_done() {
        return Ok(None); // no extensions at all
    }
    let ext_len = usize::from(h.u16()?);
    let mut ext = h.sub(ext_len)?;
    if !h.is_done() {
        return Err(Error::Malformed); // bytes after the extensions
    }
    let mut name: Option<String> = None;
    let mut ech = false;
    let mut walk = || -> Result<(), Error> {
        while !ext.is_done() {
            let kind = ext.u16()?;
            let len = usize::from(ext.u16()?);
            let mut data = ext.sub(len)?;
            match kind {
                EXT_SERVER_NAME if name.is_some() => return Err(Error::Malformed),
                EXT_SERVER_NAME => name = Some(host_name(&mut data)?),
                EXT_ECH => ech = true,
                _ => {}
            }
        }
        Ok(())
    };
    match walk() {
        Ok(()) => {}
        // Cut after the name: the name stands (an ECH extension after the cut is not seen).
        Err(Error::Truncated) if name.is_some() => {}
        Err(e) => return Err(e),
    }
    Ok(name.map(|name| ServerName { name, ech }))
}

/// The `host_name` entry of a `server_name` extension.
fn host_name(data: &mut Cur) -> Result<String, Error> {
    let list_len = usize::from(data.u16()?);
    let mut list = data.sub(list_len)?;
    if list_len == 0 || !data.is_done() {
        return Err(Error::Malformed);
    }
    while !list.is_done() {
        let kind = list.u8()?;
        let len = usize::from(list.u16()?);
        let bytes = list.take(len)?;
        if kind == 0 {
            return valid_name(bytes).ok_or(Error::Malformed);
        }
    }
    Err(Error::Malformed)
}

/// A DNS host name in lower case: letters, digits, `-`, `_` and dots between labels.
fn valid_name(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
    if bytes.is_empty() || bytes.len() > MAX_NAME {
        return None;
    }
    let ok_label = |l: &[u8]| {
        !l.is_empty()
            && l.len() <= 63
            && l.iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    };
    if !bytes.split(|b| *b == b'.').all(ok_label) {
        return None;
    }
    Some(String::from_utf8_lossy(bytes).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{hello, record, Hello};

    fn name(n: &str, ech: bool) -> Result<Option<ServerName>, Error> {
        Ok(Some(ServerName {
            name: n.to_string(),
            ech,
        }))
    }

    #[test]
    fn normal_hello_gives_its_server_name() {
        let msg = hello(&Hello::named("www.example.com"));
        assert_eq!(client_hello(&msg), name("www.example.com", false));
        assert_eq!(server_name(&record(&msg)), name("www.example.com", false));
        // Upper case and a trailing dot are normalised.
        let msg = hello(&Hello::named("WWW.Example.COM."));
        assert_eq!(client_hello(&msg), name("www.example.com", false));
    }

    #[test]
    fn hello_without_sni_has_no_name() {
        let msg = hello(&Hello::default());
        assert_eq!(client_hello(&msg), Ok(None));
        assert_eq!(server_name(&record(&msg)), Ok(None));
        // No extensions block at all (an old-style hello).
        let msg = hello(&Hello {
            no_extensions: true,
            ..Hello::default()
        });
        assert_eq!(client_hello(&msg), Ok(None));
    }

    #[test]
    fn ech_gives_the_outer_name_marked() {
        let h = Hello {
            ech: true,
            ..Hello::named("public.example.net")
        };
        assert_eq!(client_hello(&hello(&h)), name("public.example.net", true));
        // ECH before the name in the extension list.
        let h = Hello {
            ech_first: true,
            ..h
        };
        assert_eq!(
            server_name(&record(&hello(&h))),
            name("public.example.net", true)
        );
    }

    #[test]
    fn truncated_hello() {
        let msg = hello(&Hello {
            padding: 600,
            ..Hello::named("www.example.com")
        });
        let full = record(&msg);
        let sni_end = find(&full, b"www.example.com") + "www.example.com".len();
        // Cut before the name ends: truncated, at every cut point.
        for cut in 0..sni_end {
            assert_eq!(
                server_name(&full[..cut]),
                Err(Error::Truncated),
                "cut {cut}"
            );
        }
        // Cut after it (the padding is missing): the name still comes out.
        for cut in [sni_end, sni_end + 1, full.len() - 1] {
            assert_eq!(server_name(&full[..cut]), name("www.example.com", false));
        }
        // A hello split over two records.
        let (a, b) = msg.split_at(60);
        let mut two = record(a);
        two.extend_from_slice(&record(b));
        assert_eq!(server_name(&two), name("www.example.com", false));
    }

    fn find(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len()).position(|w| w == needle).unwrap()
    }

    #[test]
    fn malformed_lengths_are_refused() {
        let msg = hello(&Hello::named("www.example.com"));
        let at = find(&msg, b"www.example.com");
        // The name's own length (2 bytes before it) longer than its list.
        let mut bad = msg.clone();
        bad[at - 1] = 0xff;
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // The server-name list length (5 bytes before the name) shorter than the entry.
        let mut bad = msg.clone();
        bad[at - 4] = 2;
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // The extensions length larger than the hello.
        let ext_at = 4 + 2 + 32 + 1 + 32 + 2 + 6 + 1 + 1;
        let mut bad = msg.clone();
        bad[ext_at] = 0xff;
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // A session id longer than 32 bytes.
        let mut bad = msg.clone();
        bad[4 + 2 + 32] = 33;
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // Odd cipher-suite length.
        let mut bad = msg.clone();
        bad[4 + 2 + 32 + 1 + 32 + 1] = 5;
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // Hello length shorter than its extensions.
        let mut bad = msg.clone();
        bad[3] = bad[3].wrapping_sub(1);
        assert_eq!(client_hello(&bad), Err(Error::Malformed));
        // Record length zero or too large.
        let mut rec = record(&msg);
        rec[3] = 0;
        rec[4] = 0;
        assert_eq!(server_name(&rec), Err(Error::Malformed));
        rec[3] = 0xff;
        assert_eq!(server_name(&rec), Err(Error::Malformed));
        // A name with bytes no host name has, and two server_name extensions.
        let msg = hello(&Hello::named("bad name.example.com"));
        assert_eq!(client_hello(&msg), Err(Error::Malformed));
        let msg = hello(&Hello {
            twice: true,
            ..Hello::named("www.example.com")
        });
        assert_eq!(client_hello(&msg), Err(Error::Malformed));
    }

    #[test]
    fn other_messages_are_not_hellos() {
        let msg = hello(&Hello::named("www.example.com"));
        let mut server_hello = msg.clone();
        server_hello[0] = 2;
        assert_eq!(client_hello(&server_hello), Err(Error::Other));
        let mut alert = record(&msg);
        alert[0] = 21;
        assert_eq!(server_name(&alert), Err(Error::Other));
        assert_eq!(server_name(b"GET / HTTP/1.1\r\n"), Err(Error::Other));
        assert_eq!(server_name(&[]), Err(Error::Truncated));
        assert_eq!(client_hello(&[]), Err(Error::Truncated));
    }
}
