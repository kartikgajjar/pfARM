//! SMB over TCP (MS-SMB2 section 2.1, direct TCP transport, and the NetBIOS session message of
//! RFC 1002 section 4.3.6 on port 139): a 4-byte header, a zero byte and the 24-bit length of
//! the message, then the message's protocol ID: 0xFE `SMB` for SMB2 and SMB3 (MS-SMB2 2.2.1,
//! followed by the header's structure size, 64) or 0xFF `SMB` for SMB1 (its 32-byte header).
//! Found on any port.

use super::{Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "SMB",
    transport: &[Transport::Tcp],
    detect,
};

pub const SMB2_MAGIC: [u8; 4] = [0xfe, b'S', b'M', b'B'];
pub const SMB1_MAGIC: [u8; 4] = [0xff, b'S', b'M', b'B'];
const SMB2_HEADER: usize = 64;
const SMB1_HEADER: usize = 32;

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    let Some(&kind) = p.first() else {
        return Answer::More;
    };
    if kind != 0 {
        return Answer::No;
    }
    if p.len() < 10 {
        // Not all there yet: still possible while what is there matches one of the magics.
        let magic = p.get(4..).unwrap_or(&[]);
        let fits = |m: &[u8; 4]| m.starts_with(&magic[..magic.len().min(4)]);
        return if fits(&SMB2_MAGIC) || fits(&SMB1_MAGIC) {
            Answer::More
        } else {
            Answer::No
        };
    }
    let len = (usize::from(p[1]) << 16) | (usize::from(p[2]) << 8) | usize::from(p[3]);
    let smb2 = p[4..8] == SMB2_MAGIC && p[8..10] == [SMB2_HEADER as u8, 0] && len >= SMB2_HEADER;
    let smb1 = p[4..8] == SMB1_MAGIC && len >= SMB1_HEADER;
    if smb2 || smb1 {
        Answer::Yes
    } else {
        Answer::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{smb1_negotiate, smb2, smb2_negotiate};

    fn flow() -> Flow {
        Flow {
            transport: Transport::Tcp,
            client_port: 50000,
            server_port: 445,
            server: "192.0.2.60".parse().unwrap(),
        }
    }

    #[test]
    fn smb2_and_smb1_messages_are_smb() {
        assert_eq!(detect(&flow(), &smb2_negotiate()), Answer::Yes);
        assert_eq!(detect(&flow(), &smb1_negotiate()), Answer::Yes);
        // Any SMB2 command (a READ, 8), and the first segment of a message.
        assert_eq!(detect(&flow(), &smb2(8, &[0; 48])), Answer::Yes);
        assert_eq!(detect(&flow(), &smb2_negotiate()[..12]), Answer::Yes);
        assert_eq!(detect(&flow(), &smb2_negotiate()[..6]), Answer::More);
        assert_eq!(detect(&flow(), &[]), Answer::More);
    }

    #[test]
    fn near_misses_are_not_smb() {
        let good = smb2_negotiate();
        // A NetBIOS session request (0x81); the encrypted transform header (0xFD); a wrong
        // structure size; a length too small for the header; the magic one byte late.
        let mut request = good.clone();
        request[0] = 0x81;
        let mut transform = good.clone();
        transform[4] = 0xfd;
        let mut size = good.clone();
        size[8] = 65;
        let mut short = good.clone();
        short[1..4].copy_from_slice(&[0, 0, 63]);
        let mut late = vec![0, 0, 0, 100, 0];
        late.extend_from_slice(&SMB2_MAGIC);
        late.extend_from_slice(&[64, 0]);
        let mut smb1_short = smb1_negotiate();
        smb1_short[1..4].copy_from_slice(&[0, 0, 31]);
        for bad in [request, transform, size, short, late, smb1_short] {
            assert_eq!(detect(&flow(), &bad), Answer::No, "{bad:?}");
        }
        assert_eq!(
            detect(
                &flow(),
                &good[..6].iter().map(|b| b ^ 1).collect::<Vec<_>>()
            ),
            Answer::No
        );
    }
}
