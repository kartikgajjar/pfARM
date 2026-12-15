//! MAC address parsing and the bits that say whether an address can name a device.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Exactly six two-digit hex groups separated by `:`, any case. Anything else is None.
    pub fn parse(s: &str) -> Option<Mac> {
        let mut out = [0u8; 6];
        let mut groups = s.split(':');
        for slot in out.iter_mut() {
            let g = groups.next()?;
            if g.len() != 2 || !g.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            *slot = u8::from_str_radix(g, 16).ok()?;
        }
        if groups.next().is_some() {
            return None;
        }
        Some(Mac(out))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacBits {
    Broadcast,
    Invalid,
    Multicast,
    LocalUnicast,
    GlobalUnicast,
}

/// Broadcast first, then all-zero, then bit 0 (multicast), then bit 1 (locally administered).
pub fn classify(mac: &Mac) -> MacBits {
    if mac.0 == [0xff; 6] {
        MacBits::Broadcast
    } else if mac.0 == [0; 6] {
        MacBits::Invalid
    } else if mac.0[0] & 0x01 != 0 {
        MacBits::Multicast
    } else if mac.0[0] & 0x02 != 0 {
        MacBits::LocalUnicast
    } else {
        MacBits::GlobalUnicast
    }
}

/// Only unicast addresses can belong to a device interface.
pub fn is_interface(bits: MacBits) -> bool {
    matches!(bits, MacBits::LocalUnicast | MacBits::GlobalUnicast)
}

pub fn label(bits: MacBits) -> &'static str {
    match bits {
        MacBits::LocalUnicast => "Private MAC",
        MacBits::GlobalUnicast => "Hardware MAC",
        _ => "Not a device address",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A MAC with the given first octet and the documentation tail 00:5e:00:53:01. The first octet
    /// varies on purpose (the bits under test), so this is a special value, not a block MAC.
    fn first(octet: u8) -> Mac {
        Mac([octet, 0x00, 0x5e, 0x00, 0x53, 0x01])
    }

    fn bits(s: &str) -> MacBits {
        classify(&Mac::parse(s).unwrap())
    }

    #[test]
    fn classify_table() {
        let table = [
            ("ff:ff:ff:ff:ff:ff", MacBits::Broadcast),
            ("00:00:00:00:00:00", MacBits::Invalid),
            ("00:00:5e:00:53:00", MacBits::GlobalUnicast),
            ("00:00:5e:00:53:ff", MacBits::GlobalUnicast),
        ];
        for (s, want) in table {
            assert_eq!(bits(s), want, "{s}");
        }
        let by_octet = [
            (0x00, MacBits::GlobalUnicast),
            (0x01, MacBits::Multicast),
            (0x02, MacBits::LocalUnicast),
            (0x03, MacBits::Multicast),
            (0xfc, MacBits::GlobalUnicast),
            (0xfe, MacBits::LocalUnicast),
            (0xff, MacBits::Multicast),
        ];
        for (o, want) in by_octet {
            assert_eq!(classify(&first(o)), want, "octet {o:02x}");
        }
    }

    #[test]
    fn only_unicast_becomes_interface() {
        assert!(!is_interface(MacBits::Broadcast));
        assert!(!is_interface(MacBits::Invalid));
        assert!(!is_interface(MacBits::Multicast));
        assert!(is_interface(MacBits::LocalUnicast));
        assert!(is_interface(MacBits::GlobalUnicast));
        for s in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"] {
            assert!(!is_interface(bits(s)), "{s}");
        }
        for o in [0x01, 0x03, 0xff] {
            assert!(!is_interface(classify(&first(o))), "octet {o:02x}");
        }
    }

    #[test]
    fn labels() {
        assert_eq!(label(MacBits::LocalUnicast), "Private MAC");
        assert_eq!(label(MacBits::GlobalUnicast), "Hardware MAC");
        for b in [
            MacBits::Broadcast,
            MacBits::Invalid,
            MacBits::Multicast,
            MacBits::LocalUnicast,
            MacBits::GlobalUnicast,
        ] {
            assert!(!label(b).to_ascii_lowercase().contains("suspicious"));
        }
        assert_eq!(label(MacBits::Multicast), "Not a device address");
    }

    #[test]
    fn parse_and_display() {
        let m = Mac::parse("00:00:5E:00:53:0A").unwrap();
        assert_eq!(m.to_string(), "00:00:5e:00:53:0a");
        for bad in [
            "",
            "00:00:5e:00:53",
            "00:00:5e:00:53:0a:01",
            "00:00:5e:00:53:0",
            "00:00:5e:00:53:0a0",
            "00-00-5e-00-53-0a",
            "00:00:5e:00:53:zz",
            "00:00:5e:00:53:+a",
            "00:00:5e:00:53:",
        ] {
            assert!(Mac::parse(bad).is_none(), "{bad}");
        }
    }
}
