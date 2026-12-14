//! DHCP leases and the ARP table: the parsers and the small file reads the identity registry and
//! the Inventory page (`inventory.rs`) use.
//!
//! Parsers take file text as input so they are tested with fixture text. Files are read only when
//! the page is requested.

use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::identity::keyed::{value_key, Key, ValueKey};

pub const DEFAULT_LEASES_FILE: &str = "/etc/pihole/dhcp.leases";
pub const DEFAULT_QUERY_LOG: &str = "/var/log/pihole/pihole.log";

/// Small OS files (leases, ARP) are read up to this size.
const MAX_SMALL_FILE: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// Expiry as seconds since the epoch; 0 means the lease never expires.
    pub expiry: u64,
    pub mac: String,
    pub ip: IpAddr,
    pub name: Option<String>,
    /// Keyed hash of the client-id; the id itself is never kept.
    #[cfg_attr(not(test), allow(dead_code))]
    pub client_id: Option<ValueKey>,
}

/// Longest client-id (decoded bytes) that is accepted.
const MAX_CLIENT_ID: usize = 255;

/// Decodes colon-separated hex; None for `*`, empty, odd, non-hex or over-long input.
fn decode_client_id(field: &str) -> Option<Vec<u8>> {
    if field == "*" {
        return None;
    }
    let mut out = Vec::new();
    for g in field.split(':') {
        if g.is_empty() || g.len() > 2 || !g.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if out.len() >= MAX_CLIENT_ID {
            return None;
        }
        out.push(u8::from_str_radix(g, 16).ok()?);
    }
    Some(out)
}

/// Parses dnsmasq lease lines: `expiry mac ip hostname client-id`. A hostname of `*` is unknown.
/// Lines that do not fit (for example IPv6 `duid` lines) are skipped. The client-id is not kept.
pub fn parse_leases(text: &str) -> Vec<Lease> {
    parse_leases_keyed(text, None)
}

/// Like `parse_leases`; with a key the client-id is kept as a keyed hash.
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_leases_keyed(text: &str, key: Option<&Key>) -> Vec<Lease> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let expiry = f.next()?.parse().ok()?;
            let mac = f.next()?.to_ascii_lowercase();
            let ip = f.next()?.parse().ok()?;
            let name = f.next().filter(|n| *n != "*").map(str::to_string);
            let client_id = match (key, f.next().and_then(decode_client_id)) {
                (Some(k), Some(bytes)) => Some(value_key(k, b"client-id", &bytes)),
                _ => None,
            };
            Some(Lease {
                expiry,
                mac,
                ip,
                name,
                client_id,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: IpAddr,
    pub flags: u32,
    pub mac: String,
    pub device: String,
}

impl ArpEntry {
    /// Flag 0x2 (ATF_COM): the entry is complete, so the host answered.
    pub fn complete(&self) -> bool {
        self.flags & 0x2 != 0
    }
}

/// Parses `/proc/net/arp`: `IP  HW type  Flags  HW address  Mask  Device`. The header is skipped.
pub fn parse_arp(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let ip = f.next()?.parse().ok()?;
            let _hw_type = f.next()?;
            let flags = u32::from_str_radix(f.next()?.trim_start_matches("0x"), 16).ok()?;
            let mac = f.next()?.to_ascii_lowercase();
            let _mask = f.next()?;
            let device = f.next()?.to_string();
            Some(ArpEntry {
                ip,
                flags,
                mac,
                device,
            })
        })
        .collect()
}

/// Reads at most `MAX_SMALL_FILE` bytes of a small OS file as text.
pub(crate) fn read_small(path: &Path) -> std::io::Result<String> {
    let mut text = Vec::new();
    File::open(path)?
        .take(MAX_SMALL_FILE)
        .read_to_end(&mut text)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

#[cfg(unix)]
pub(crate) fn read_arp() -> std::io::Result<String> {
    read_small(Path::new("/proc/net/arp"))
}

#[cfg(not(unix))]
pub(crate) fn read_arp() -> std::io::Result<String> {
    Err(std::io::Error::other("unavailable"))
}

#[cfg(unix)]
pub(crate) fn file_ident(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
pub(crate) fn file_ident(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

/// The leases file path, shared by all requests.
#[derive(Clone)]
pub struct DevicesState(Arc<StateInner>);

struct StateInner {
    leases: PathBuf,
}

impl DevicesState {
    pub fn new(leases: PathBuf) -> DevicesState {
        DevicesState(Arc::new(StateInner { leases }))
    }

    /// The current leases (blocking file read); empty when the file cannot be read.
    pub fn leases(&self) -> Vec<Lease> {
        read_small(&self.0.leases)
            .map(|t| parse_leases(&t))
            .unwrap_or_default()
    }
}

/// `YYYY-MM-DD HH:MM UTC` from epoch seconds.
pub(crate) fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEASES: &str = "\
4102444800 00:00:5e:00:53:0a 192.0.2.10 host-a client-a
4102444800 00:00:5E:00:53:0B 192.0.2.9 * *
0 00:00:5e:00:53:0c 192.0.2.20 host-c *
duid 00:00:5e:00:53:aa 2001:db8::5 host-v6 *
garbage
";

    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10       0x1         0x2         00:00:5e:00:53:0a     *        br-lan
192.0.2.9        0x1         0x0         00:00:5e:00:53:0b     *        br-lan
192.0.2.30       0x1         0x2         00:00:5e:00:53:1e     *        br-lan
192.0.2.31       0x1         0x0         00:00:5e:00:53:1f     *        br-lan
";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn leases_parse_with_unknown_hostname() {
        let l = parse_leases(LEASES);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].expiry, 4_102_444_800);
        assert_eq!(l[0].mac, "00:00:5e:00:53:0a");
        assert_eq!(l[0].ip, ip("192.0.2.10"));
        assert_eq!(l[0].name.as_deref(), Some("host-a"));
        assert_eq!(l[1].name, None);
        assert_eq!(l[1].mac, "00:00:5e:00:53:0b");
        assert_eq!(l[2].expiry, 0);
    }

    fn cid(line: &str, key: Option<&Key>) -> Option<ValueKey> {
        parse_leases_keyed(line, key)[0].client_id
    }

    #[test]
    fn client_id_missing_star_and_unkeyed_give_none() {
        let k = Key::from_bytes([7; 16]);
        assert_eq!(cid("0 00:00:5e:00:53:0a 192.0.2.10 host-a", Some(&k)), None);
        assert_eq!(
            cid("0 00:00:5e:00:53:0a 192.0.2.10 host-a *", Some(&k)),
            None
        );
        let valid = "0 00:00:5e:00:53:0a 192.0.2.10 host-a 11:aa:bb:cc";
        assert!(cid(valid, Some(&k)).is_some());
        assert_eq!(cid(valid, None), None);
        assert_eq!(parse_leases(valid)[0].client_id, None);
    }

    #[test]
    fn client_id_bad_forms_give_none() {
        let k = Key::from_bytes([7; 16]);
        for bad in [
            "zz:01", "01:0x", "01::02", "001:02", "01:02:", ":01", "0x01",
        ] {
            let line = format!("0 00:00:5e:00:53:0a 192.0.2.10 host-a {bad}");
            assert_eq!(cid(&line, Some(&k)), None, "{bad}");
        }
        let id = |n: usize| vec!["ab"; n].join(":");
        let line = |n| format!("0 00:00:5e:00:53:0a 192.0.2.10 host-a {}", id(n));
        assert!(cid(&line(255), Some(&k)).is_some());
        assert_eq!(cid(&line(256), Some(&k)), None);
        assert_eq!(cid(&line(1000), Some(&k)), None);
    }

    #[test]
    fn client_id_hash_depends_on_key_and_value() {
        let a = Key::from_bytes([1; 16]);
        let b = Key::from_bytes([2; 16]);
        let l1 = "0 00:00:5e:00:53:0a 192.0.2.10 h 11:aa:bb";
        let l2 = "0 00:00:5e:00:53:0a 192.0.2.10 h 11:aa:bc";
        assert_eq!(cid(l1, Some(&a)), cid(l1, Some(&a)));
        assert_ne!(cid(l1, Some(&a)), cid(l1, Some(&b)));
        assert_ne!(cid(l1, Some(&a)), cid(l2, Some(&a)));
        assert_eq!(
            cid(l1, Some(&a)),
            Some(value_key(&a, b"client-id", &[0x11, 0xaa, 0xbb]))
        );
    }

    #[test]
    fn arp_parses_flags_and_skips_header() {
        let a = parse_arp(ARP);
        assert_eq!(a.len(), 4);
        assert_eq!(a[0].device, "br-lan");
        assert_eq!(a[0].mac, "00:00:5e:00:53:0a");
        assert!(a[0].complete());
        assert!(!a[1].complete());
    }

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(4_102_444_800), "2100-01-01 00:00 UTC");
        assert_eq!(format_utc(1_709_210_096), "2024-02-29 12:34 UTC");
    }
}
