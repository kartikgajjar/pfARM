//! The server name from a QUIC client Initial packet.
//!
//! Initial packets are protected with keys anyone can derive from the client's Destination
//! Connection ID (RFC 9001 section 5.2; RFC 9369 section 3.3 for QUIC v2): HKDF-SHA256 gives
//! the key, IV and header-protection key, AES gives the header-protection mask and AES-128-GCM
//! opens the payload. The ClientHello inside is gathered from the CRYPTO frames of that one
//! packet by offset; a hello whose start is in another packet gives `Truncated`.

use crate::{tls, Cur, Error, ServerName};
use ring::aead::{self, quic::HeaderProtectionKey, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

/// QUIC version 1 (RFC 9000).
pub const V1: u32 = 1;
/// QUIC version 2 (RFC 9369).
pub const V2: u32 = 0x6b33_43cf;
/// Longest connection ID (RFC 9000 section 17.2).
const MAX_CID: usize = 20;
/// Most CRYPTO frames read from one packet.
const MAX_CRYPTO_FRAMES: usize = 64;
/// Most ACK ranges read from one ACK frame.
const MAX_ACK_RANGES: u64 = 256;

/// What differs between the versions for Initial packets.
struct Params {
    salt: [u8; 20],
    key: &'static [u8],
    iv: &'static [u8],
    hp: &'static [u8],
    /// The two Type bits of an Initial in the first byte.
    initial_type: u8,
}

/// RFC 9001 section 5.2.
const V1_PARAMS: Params = Params {
    salt: [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    key: b"quic key",
    iv: b"quic iv",
    hp: b"quic hp",
    initial_type: 0,
};

/// RFC 9369 sections 3.2 and 3.3.
const V2_PARAMS: Params = Params {
    salt: [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    key: b"quicv2 key",
    iv: b"quicv2 iv",
    hp: b"quicv2 hp",
    initial_type: 1,
};

fn params(version: u32) -> Result<&'static Params, Error> {
    match version {
        V1 => Ok(&V1_PARAMS),
        V2 => Ok(&V2_PARAMS),
        0 => Err(Error::Other), // version negotiation
        _ => Err(Error::UnknownVersion),
    }
}

/// The client's Initial keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context.
fn expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut info = Vec::with_capacity(10 + label.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let info = [info.as_slice()];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| Error::Decrypt)
}

/// The client Initial keys for `version` and the client's Destination Connection ID.
pub fn client_keys(version: u32, dcid: &[u8]) -> Result<Keys, Error> {
    let p = params(version)?;
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &p.salt).extract(dcid);
    let mut secret = [0u8; 32];
    expand_label(&initial, b"client in", &mut secret)?;
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
    let mut keys = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&client, p.key, &mut keys.key)?;
    expand_label(&client, p.iv, &mut keys.iv)?;
    expand_label(&client, p.hp, &mut keys.hp)?;
    Ok(keys)
}

/// A variable-length integer (RFC 9000 section 16).
pub(crate) fn varint(c: &mut Cur) -> Result<u64, Error> {
    let first = c.u8()?;
    let more = (1usize << (first >> 6)) - 1;
    let mut v = u64::from(first & 0x3f);
    for b in c.take(more)? {
        v = (v << 8) | u64::from(*b);
    }
    Ok(v)
}

fn to_usize(v: u64) -> Result<usize, Error> {
    usize::try_from(v).map_err(|_| Error::Malformed)
}

/// Removes the protection of the first packet in `datagram`, a client Initial, and returns its
/// frames. Coalesced packets after it are ignored.
pub fn decrypt_initial(datagram: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = Cur::open(datagram);
    let first = c.u8()?;
    if first & 0x80 == 0 {
        return Err(Error::Other); // short header
    }
    let version = c.u32()?;
    let p = params(version)?;
    if (first >> 4) & 0x03 != p.initial_type {
        return Err(Error::Other); // 0-RTT, Handshake or Retry
    }
    let dcid_len = usize::from(c.u8()?);
    if dcid_len > MAX_CID {
        return Err(Error::Malformed);
    }
    let dcid = c.take(dcid_len)?;
    let scid_len = usize::from(c.u8()?);
    if scid_len > MAX_CID {
        return Err(Error::Malformed);
    }
    c.take(scid_len)?;
    let token = to_usize(varint(&mut c)?)?;
    c.take(token)?;
    let length = to_usize(varint(&mut c)?)?;
    let pn_off = c.pos();
    // At least a 4-byte sample after the longest packet number, and the 16-byte tag.
    if length < 20 {
        return Err(Error::Malformed);
    }
    let end = pn_off.checked_add(length).ok_or(Error::Malformed)?;
    let mut pkt = datagram.get(..end).ok_or(Error::Truncated)?.to_vec();
    let keys = client_keys(version, dcid)?;
    let hp =
        HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).map_err(|_| Error::Decrypt)?;
    let mask = hp
        .new_mask(&pkt[pn_off + 4..pn_off + 20])
        .map_err(|_| Error::Decrypt)?;
    pkt[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(pkt[0] & 0x03) + 1;
    let mut pn = 0u64;
    for i in 0..pn_len {
        pkt[pn_off + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(pkt[pn_off + i]);
    }
    let mut nonce = keys.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let key = UnboundKey::new(&aead::AES_128_GCM, &keys.key).map_err(|_| Error::Decrypt)?;
    let (header, body) = pkt.split_at_mut(pn_off + pn_len);
    let plain = LessSafeKey::new(key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&*header),
            body,
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(plain.to_vec())
}

/// The server name from the frames of a decrypted client Initial: the CRYPTO frames are put in
/// order by offset and read as one ClientHello from offset 0.
pub fn crypto_name(frames: &[u8]) -> Result<Option<ServerName>, Error> {
    let mut c = Cur::open(frames);
    let mut chunks: Vec<(u64, &[u8])> = Vec::new();
    while c.avail() > 0 {
        match varint(&mut c)? {
            0x00 | 0x01 => {} // PADDING, PING
            kind @ (0x02 | 0x03) => {
                // ACK: largest, delay, range count, first range, then the ranges.
                varint(&mut c)?;
                varint(&mut c)?;
                let ranges = varint(&mut c)?;
                if ranges > MAX_ACK_RANGES {
                    return Err(Error::Malformed);
                }
                varint(&mut c)?;
                for _ in 0..ranges * 2 {
                    varint(&mut c)?;
                }
                if kind == 0x03 {
                    for _ in 0..3 {
                        varint(&mut c)?; // ECN counts
                    }
                }
            }
            0x06 => {
                let offset = varint(&mut c)?;
                let len = to_usize(varint(&mut c)?)?;
                let data = c.take(len)?;
                if chunks.len() == MAX_CRYPTO_FRAMES {
                    return Err(Error::Malformed);
                }
                chunks.push((offset, data));
            }
            0x1c => break, // CONNECTION_CLOSE: nothing more to read
            _ => return Err(Error::Malformed), // not allowed in an Initial
        }
    }
    chunks.sort_by_key(|(offset, _)| *offset);
    let mut hello: Vec<u8> = Vec::new();
    for (offset, data) in chunks {
        let have = hello.len() as u64;
        if offset > have {
            break; // a gap: the rest is in another packet
        }
        let skip = to_usize(have - offset)?;
        if let Some(new) = data.get(skip..) {
            let room = tls::MAX_HELLO.saturating_sub(hello.len());
            hello.extend_from_slice(&new[..new.len().min(room)]);
        }
    }
    tls::client_hello(&hello)
}

/// The server name from a UDP payload that starts with a QUIC v1 or v2 client Initial.
pub fn server_name(datagram: &[u8]) -> Result<Option<ServerName>, Error> {
    crypto_name(&decrypt_initial(datagram)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{crypto, hello, seal_initial, unhex, Hello};
    use crate::rfc_vectors::{CRYPTO_FRAME, V1_CLIENT_INITIAL, V2_CLIENT_INITIAL};

    const DCID: &str = "8394c8f03e515708";

    fn example() -> Result<Option<ServerName>, Error> {
        Ok(Some(ServerName {
            name: "example.com".to_string(),
            ech: false,
        }))
    }

    #[test]
    fn rfc9001_appendix_a_keys_and_client_initial() {
        let keys = client_keys(V1, &unhex(DCID)).unwrap();
        assert_eq!(keys.key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
        let packet = unhex(V1_CLIENT_INITIAL);
        assert_eq!(packet.len(), 1200);
        let frames = decrypt_initial(&packet).unwrap();
        // The CRYPTO frame, then PADDING to 1162 bytes.
        let crypto_frame = unhex(CRYPTO_FRAME);
        assert_eq!(frames.len(), 1162);
        assert_eq!(&frames[..crypto_frame.len()], &crypto_frame[..]);
        assert!(frames[crypto_frame.len()..].iter().all(|b| *b == 0));
        assert_eq!(server_name(&packet), example());
    }

    #[test]
    fn rfc9369_appendix_a_keys_and_client_initial() {
        let keys = client_keys(V2, &unhex(DCID)).unwrap();
        assert_eq!(keys.key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(keys.iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
        assert_eq!(keys.hp.to_vec(), unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
        let packet = unhex(V2_CLIENT_INITIAL);
        let frames = decrypt_initial(&packet).unwrap();
        assert_eq!(frames.len(), 1162);
        assert_eq!(&frames[..245], &unhex(CRYPTO_FRAME)[..]);
        assert_eq!(server_name(&packet), example());
    }

    #[test]
    fn changed_or_cut_vectors_are_refused() {
        let packet = unhex(V1_CLIENT_INITIAL);
        // One flipped byte in the payload: the tag does not match.
        let mut bad = packet.clone();
        bad[600] ^= 1;
        assert_eq!(server_name(&bad), Err(Error::Decrypt));
        // Cut short (a capture limit): truncated, never a wrong name.
        assert_eq!(server_name(&packet[..1000]), Err(Error::Truncated));
        // The v1 packet labelled as v2 is a Handshake packet there (type bits 00): not read.
        let mut v2 = packet.clone();
        v2[1..5].copy_from_slice(&V2.to_be_bytes());
        assert_eq!(server_name(&v2), Err(Error::Other));
        let mut unknown = packet.clone();
        unknown[1..5].copy_from_slice(&0xff00_001du32.to_be_bytes());
        assert_eq!(server_name(&unknown), Err(Error::UnknownVersion));
        let mut short = packet.clone();
        short[0] = 0x40;
        assert_eq!(server_name(&short), Err(Error::Other));
        let mut long_cid = packet;
        long_cid[5] = 21;
        assert_eq!(server_name(&long_cid), Err(Error::Malformed));
    }

    #[test]
    fn hello_in_several_crypto_frames_is_reassembled() {
        let msg = hello(&Hello {
            padding: 300,
            ..Hello::named("video.example.org")
        });
        let a = &msg[..40];
        let c = &msg[140..];
        // Out of order, with an overlap, PING and an ACK in between.
        let mut frames = crypto(140, c);
        frames.push(0x01);
        frames.extend_from_slice(&[0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00]);
        frames.extend(crypto(0, a));
        frames.extend(crypto(30, &msg[30..140]));
        for version in [V1, V2] {
            let pkt = seal_initial(version, &[0x11; 8], 0, &frames, 1162);
            assert_eq!(
                server_name(&pkt),
                Ok(Some(ServerName {
                    name: "video.example.org".to_string(),
                    ech: false
                })),
                "{version:x}"
            );
        }
    }

    #[test]
    fn hello_start_in_another_packet_is_truncated() {
        let msg = hello(&Hello::named("video.example.org"));
        // Only the second half: no bytes at offset 0.
        let frames = crypto(100, &msg[100..]);
        let pkt = seal_initial(V1, &[0x22; 8], 1, &frames, 1162);
        assert_eq!(server_name(&pkt), Err(Error::Truncated));
        // Only the first part, cut before the name: truncated too.
        let frames = crypto(0, &msg[..60]);
        let pkt = seal_initial(V1, &[0x22; 8], 2, &frames, 1162);
        assert_eq!(server_name(&pkt), Err(Error::Truncated));
    }

    #[test]
    fn frames_not_allowed_in_an_initial_are_refused() {
        // STREAM frame (0x08).
        assert_eq!(crypto_name(&[0x08, 0, 0]), Err(Error::Malformed));
        assert_eq!(
            crypto_name(&[0x02, 0x05, 0x00, 0x7f]),
            Err(Error::Truncated)
        );
        // A huge ACK range count.
        assert_eq!(
            crypto_name(&[0x02, 0x05, 0x00, 0x80, 0xff, 0xff, 0xff]),
            Err(Error::Malformed)
        );
        // Only padding: no hello.
        assert_eq!(crypto_name(&[0; 50]), Err(Error::Truncated));
    }
}
