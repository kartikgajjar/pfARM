//! Keyed hashes (SipHash-2-4) of identifying values. The hash lets two values be compared
//! without keeping the value. It is not a password hash.

#[derive(Clone)]
pub struct Key([u8; 16]);

impl Key {
    pub fn generate() -> Option<Key> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).ok()?;
        Some(Key(b))
    }

    pub fn from_bytes(b: [u8; 16]) -> Key {
        Key(b)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueKey(pub u64);

impl std::fmt::Debug for ValueKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ValueKey(..)")
    }
}

/// SipHash-2-4 over `kind`, a 0 byte, then `value`.
pub fn value_key(key: &Key, kind: &[u8], value: &[u8]) -> ValueKey {
    let mut msg = Vec::with_capacity(kind.len() + 1 + value.len());
    msg.extend_from_slice(kind);
    msg.push(0);
    msg.extend_from_slice(value);
    ValueKey(siphash24(&key.0, &msg))
}

fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

fn le64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a[..b.len()].copy_from_slice(b);
    u64::from_le_bytes(a)
}

fn siphash24(key: &[u8; 16], msg: &[u8]) -> u64 {
    let k0 = le64(&key[..8]);
    let k1 = le64(&key[8..]);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (blocks, rest) = msg.as_chunks::<8>();
    for c in blocks {
        let m = u64::from_le_bytes(*c);
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let m = le64(rest) | ((msg.len() as u64 & 0xff) << 56);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ref_key() -> [u8; 16] {
        let mut k = [0u8; 16];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    fn msg(n: usize) -> Vec<u8> {
        (0..n as u8).collect()
    }

    fn vector(n: usize) -> u64 {
        siphash24(&ref_key(), &msg(n))
    }

    #[test]
    fn siphash_reference_vectors() {
        // First bytes of the reference vectors (little-endian output), SipHash paper / vectors.h.
        let cases: [(usize, [u8; 8]); 4] = [
            (0, [0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72]),
            (1, [0xfd, 0x67, 0xdc, 0x93, 0xc5, 0x39, 0xf8, 0x74]),
            (7, [0x37, 0xd1, 0x01, 0x8b, 0xf5, 0x00, 0x02, 0xab]),
            (8, [0x62, 0x24, 0x93, 0x9a, 0x79, 0xf5, 0xf5, 0x93]),
        ];
        for (n, want) in cases {
            assert_eq!(vector(n).to_le_bytes(), want, "len {n}");
        }
        // The paper's own example: 15 bytes.
        assert_eq!(vector(15), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn siphash_len_63() {
        assert_eq!(vector(63), VECTOR_63);
    }

    /// Reference vector for 63 bytes (bytes 72 45 06 eb 4c 32 8a 95 in vectors.h).
    const VECTOR_63: u64 = 0x958a_324c_eb06_4572;

    #[test]
    fn value_key_is_keyed_and_kinded() {
        let a = Key::from_bytes([1; 16]);
        let b = Key::from_bytes([2; 16]);
        assert_eq!(value_key(&a, b"k", b"v"), value_key(&a, b"k", b"v"));
        assert_ne!(value_key(&a, b"k", b"v"), value_key(&b, b"k", b"v"));
        assert_ne!(value_key(&a, b"k", b"v"), value_key(&a, b"j", b"v"));
        assert_ne!(value_key(&a, b"k", b"v"), value_key(&a, b"kv", b""));
    }

    #[test]
    fn debug_hides_value() {
        assert_eq!(format!("{:?}", ValueKey(42)), "ValueKey(..)");
    }

    #[test]
    fn generate_gives_distinct_keys() {
        let a = Key::generate().unwrap();
        let b = Key::generate().unwrap();
        assert_ne!(a.0, b.0);
    }
}
