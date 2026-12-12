//! Test fixtures built in code: ClientHellos, TLS records, IP packets and protected QUIC
//! Initials. Addresses are documentation addresses and names are example names only.

use crate::quic;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

/// What goes into a fixture ClientHello.
#[derive(Debug, Clone, Default)]
pub struct Hello {
    pub sni: Option<String>,
    /// An `encrypted_client_hello` extension after the name.
    pub ech: bool,
    /// The `encrypted_client_hello` extension before the name instead.
    pub ech_first: bool,
    /// No extensions block at all.
    pub no_extensions: bool,
    /// Bytes of a padding extension at the end.
    pub padding: usize,
    /// Two `server_name` extensions.
    pub twice: bool,
}

impl Hello {
    pub fn named(name: &str) -> Hello {
        Hello {
            sni: Some(name.to_string()),
            ..Hello::default()
        }
    }
}

fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn sni_ext(out: &mut Vec<u8>, name: &str) {
    let mut entry = vec![0u8];
    entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
    entry.extend_from_slice(name.as_bytes());
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    ext(out, 0, &list);
}

/// A ClientHello handshake message (type, 3-byte length, body).
pub fn hello(h: &Hello) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend((0..32u8).map(|i| i.wrapping_mul(7)));
    body.push(32);
    body.extend((0..32u8).map(|i| i ^ 0x5a));
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    if !h.no_extensions {
        let mut exts = Vec::new();
        ext(&mut exts, 0x002b, &[2, 3, 4]); // supported_versions: TLS 1.3
        if h.ech && h.ech_first {
            ext(&mut exts, 0xfe0d, &[0, 0, 1, 0, 1, 7, 0, 0]);
        }
        if let Some(name) = &h.sni {
            sni_ext(&mut exts, name);
            if h.twice {
                sni_ext(&mut exts, name);
            }
        }
        let mut share = vec![0, 36, 0, 0x1d, 0, 32];
        share.extend([0x42u8; 32]);
        ext(&mut exts, 0x0033, &share); // key_share: x25519
        if h.ech && !h.ech_first {
            ext(&mut exts, 0xfe0d, &[0, 0, 1, 0, 1, 7, 0, 0]);
        }
        if h.padding > 0 {
            ext(&mut exts, 0x0015, &vec![0; h.padding]);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }
    let mut msg = vec![1];
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    msg
}

/// One TLS handshake record around `msg`.
pub fn record(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![22, 3, 1];
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// Bytes from hex; whitespace is skipped.
pub fn unhex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// A QUIC variable-length integer.
pub fn varint(v: u64) -> Vec<u8> {
    match v {
        0..=63 => vec![v as u8],
        64..=16383 => (v as u16 | 0x4000).to_be_bytes().to_vec(),
        16384..=0x3fff_ffff => (v as u32 | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (v | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

/// A CRYPTO frame.
pub fn crypto(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut f = vec![6];
    f.extend(varint(offset));
    f.extend(varint(data.len() as u64));
    f.extend_from_slice(data);
    f
}

/// A client Initial of `version` protected with the public Initial keys of `dcid`, carrying
/// `frames` (padded with PADDING frames to `pad_to` bytes of frames), packet number `pn`.
pub fn seal_initial(version: u32, dcid: &[u8], pn: u32, frames: &[u8], pad_to: usize) -> Vec<u8> {
    let keys = quic::client_keys(version, dcid).unwrap();
    let kind: u8 = if version == quic::V2 { 1 } else { 0 };
    let mut payload = frames.to_vec();
    if payload.len() < pad_to {
        payload.resize(pad_to, 0);
    }
    let mut pkt = vec![0xc0 | (kind << 4) | 3];
    pkt.extend_from_slice(&version.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(0); // no source connection id
    pkt.push(0); // no token
    pkt.extend(varint((4 + payload.len() + 16) as u64));
    let pn_off = pkt.len();
    pkt.extend_from_slice(&pn.to_be_bytes());
    let mut nonce = keys.iv;
    for (i, b) in u64::from(pn).to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let key = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &keys.key).unwrap());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(pkt.clone()),
        &mut payload,
    )
    .unwrap();
    pkt.extend_from_slice(&payload);
    let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).unwrap();
    let mask = hp.new_mask(&pkt[pn_off + 4..pn_off + 20]).unwrap();
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    pkt
}

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// An IPv4 packet (no options, checksums zero) around a TCP or UDP header and `payload`.
pub fn ipv4(
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let l4 = l4(proto, sport, dport, payload);
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&l4);
    p
}

/// An IPv6 packet around a TCP or UDP header and `payload`.
pub fn ipv6(
    proto: u8,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let l4 = l4(proto, sport, dport, payload);
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    p.extend_from_slice(&[proto, 64]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&l4);
    p
}

fn l4(proto: u8, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&sport.to_be_bytes());
    h.extend_from_slice(&dport.to_be_bytes());
    if proto == TCP {
        h.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    } else {
        h.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        h.extend_from_slice(&[0, 0]);
    }
    h.extend_from_slice(payload);
    h
}

/// A DNS query (RFC 1035 section 4.1) for the A record of `name` ("" is the root).
pub fn dns_query(name: &str) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

/// 2001:db8::<last>.
pub fn v6(last: u16) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    a[14..16].copy_from_slice(&last.to_be_bytes());
    a
}

/// A small deterministic random source (xorshift64*), so failures repeat.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}
