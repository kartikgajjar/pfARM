//! The Devices page: DHCP leases, the ARP table and DNS query counts per client.
//!
//! Parsers take file text as input so they are tested with fixture text. Files are read only when
//! the page is requested; the query log is read incrementally in bounded chunks.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;

use crate::identity::keyed::{value_key, Key, ValueKey};

pub const DEFAULT_LEASES_FILE: &str = "/etc/pihole/dhcp.leases";
pub const DEFAULT_QUERY_LOG: &str = "/var/log/pihole/pihole.log";

/// Largest single read from the query log.
const CHUNK: usize = 64 * 1024;
/// Most bytes of the query log read for one page view.
const VIEW_BUDGET: usize = 4 * 1024 * 1024;
/// Longest log line kept while waiting for its end; longer lines are skipped.
const MAX_LINE: usize = 4096;
/// Recent queries remembered to match a "blocked" line to its client.
const MAX_RECENT: usize = 256;
/// Clients with counts kept.
const MAX_CLIENTS: usize = 4096;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub ip: IpAddr,
    pub name: Option<String>,
    pub mac: String,
    pub online: bool,
    /// Lease expiry (epoch seconds, 0 never); None when there is no lease.
    pub lease: Option<u64>,
}

/// Joins leases and ARP by IP, sorted by IP. Devices only in ARP have no lease.
pub fn merge(leases: &[Lease], arp: &[ArpEntry]) -> Vec<Device> {
    let mut map: HashMap<IpAddr, Device> = HashMap::new();
    for l in leases {
        map.insert(
            l.ip,
            Device {
                ip: l.ip,
                name: l.name.clone(),
                mac: l.mac.clone(),
                online: false,
                lease: Some(l.expiry),
            },
        );
    }
    for a in arp {
        let d = map.entry(a.ip).or_insert_with(|| Device {
            ip: a.ip,
            name: None,
            mac: a.mac.clone(),
            online: false,
            lease: None,
        });
        if a.complete() {
            d.online = true;
        }
    }
    let mut out: Vec<Device> = map.into_values().collect();
    out.sort_by_key(|d| d.ip);
    out
}

/// Queries and blocked queries seen for one client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub queries: u64,
    pub blocked: u64,
}

/// Incremental reader state for the Pi-hole query log.
#[derive(Debug, Default)]
pub struct LogCounter {
    offset: u64,
    ident: Option<u64>,
    /// Start of a line cut at the end of the last read.
    carry: Vec<u8>,
    /// Inside a line that was too long: drop bytes up to the next newline.
    skipping: bool,
    /// domain -> client of recent queries, to attribute "blocked" lines.
    recent: HashMap<String, IpAddr>,
    counts: HashMap<IpAddr, Counts>,
}

impl LogCounter {
    /// Starts counting at `offset` (the log's size when the console started).
    pub fn starting_at(offset: u64, ident: Option<u64>) -> LogCounter {
        LogCounter {
            offset,
            ident,
            ..LogCounter::default()
        }
    }

    pub fn counts(&self, ip: &IpAddr) -> Counts {
        self.counts.get(ip).copied().unwrap_or_default()
    }

    /// Reads what was appended since the last call: at most `CHUNK` bytes per read and
    /// `VIEW_BUDGET` bytes in total. A smaller file or a different identity (rotation) restarts
    /// at offset 0; counts keep accumulating.
    pub fn advance<R: Read + Seek>(
        &mut self,
        src: &mut R,
        len: u64,
        ident: Option<u64>,
    ) -> std::io::Result<()> {
        if len < self.offset || ident != self.ident {
            self.offset = 0;
            self.carry.clear();
            self.skipping = false;
            self.recent.clear();
            self.ident = ident;
        }
        if len == self.offset {
            return Ok(());
        }
        src.seek(SeekFrom::Start(self.offset))?;
        let mut buf = vec![0u8; CHUNK];
        let mut budget = VIEW_BUDGET;
        while budget > 0 {
            let want = CHUNK.min(budget);
            let n = src.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            budget -= n;
            self.offset += n as u64;
            self.feed(&buf[..n]);
        }
        Ok(())
    }

    fn feed(&mut self, mut data: &[u8]) {
        while let Some(pos) = data.iter().position(|b| *b == b'\n') {
            let (head, rest) = data.split_at(pos);
            data = &rest[1..];
            if self.skipping {
                self.skipping = false;
            } else if self.carry.is_empty() {
                self.line(head);
            } else {
                self.carry.extend_from_slice(head);
                let line = std::mem::take(&mut self.carry);
                if line.len() <= MAX_LINE {
                    self.line(&line);
                }
            }
        }
        if !self.skipping {
            if self.carry.len() + data.len() > MAX_LINE {
                self.carry = Vec::new();
                self.skipping = true;
            } else {
                self.carry.extend_from_slice(data);
            }
        }
    }

    fn line(&mut self, bytes: &[u8]) {
        let Ok(line) = std::str::from_utf8(bytes) else {
            return;
        };
        let Some((_, msg)) = line.split_once("]: ") else {
            return;
        };
        let mut words = msg.split_whitespace();
        let Some(first) = words.next() else { return };
        if first.starts_with("query[") {
            let (Some(domain), Some("from"), Some(client)) =
                (words.next(), words.next(), words.next())
            else {
                return;
            };
            let Ok(ip) = client.parse::<IpAddr>() else {
                return;
            };
            if let Some(c) = self.entry(ip) {
                c.queries += 1;
            }
            if self.recent.len() >= MAX_RECENT {
                self.recent.clear();
            }
            self.recent.insert(domain.to_ascii_lowercase(), ip);
            return;
        }
        // "gravity blocked <domain> is ...", "exactly blacklisted <domain> is ...",
        // "regex denied <domain> is ..."
        let tokens: Vec<&str> = msg.split_whitespace().take(4).collect();
        let at = tokens
            .iter()
            .position(|t| matches!(*t, "blocked" | "blacklisted" | "denied"));
        if let Some(i) = at {
            if let Some(domain) = tokens.get(i + 1) {
                if let Some(ip) = self.recent.get(&domain.to_ascii_lowercase()).copied() {
                    if let Some(c) = self.entry(ip) {
                        c.blocked += 1;
                    }
                }
            }
        }
    }

    fn entry(&mut self, ip: IpAddr) -> Option<&mut Counts> {
        if self.counts.len() >= MAX_CLIENTS && !self.counts.contains_key(&ip) {
            return None;
        }
        Some(self.counts.entry(ip).or_default())
    }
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

fn update_log(counter: &mut LogCounter, path: &Path) -> std::io::Result<()> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    counter.advance(&mut file, meta.len(), file_ident(&meta))
}

/// Paths and the running log counter, shared by all requests.
#[derive(Clone)]
pub struct DevicesState(Arc<StateInner>);

struct StateInner {
    leases: PathBuf,
    log: PathBuf,
    counter: Mutex<LogCounter>,
}

impl DevicesState {
    /// Counting starts at the current end of the log, so counts are since the console started.
    pub fn new(leases: PathBuf, log: PathBuf) -> DevicesState {
        let counter = match std::fs::metadata(&log) {
            Ok(meta) => LogCounter::starting_at(meta.len(), file_ident(&meta)),
            Err(_) => LogCounter::default(),
        };
        DevicesState(Arc::new(StateInner {
            leases,
            log,
            counter: Mutex::new(counter),
        }))
    }

    /// Reads the files (blocking) and builds the page.
    pub fn page(&self) -> DevicesPage {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut notes = Vec::new();
        let leases = match read_small(&self.0.leases) {
            Ok(t) => parse_leases(&t),
            Err(_) => {
                notes.push("DHCP leases are unavailable.".to_string());
                Vec::new()
            }
        };
        let arp = match read_arp() {
            Ok(t) => parse_arp(&t),
            Err(_) => {
                notes.push("The ARP table is unavailable.".to_string());
                Vec::new()
            }
        };
        let mut counter = self
            .0
            .counter
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if update_log(&mut counter, &self.0.log).is_err() {
            notes.push("The DNS query log is unavailable.".to_string());
        }
        let rows = merge(&leases, &arp)
            .into_iter()
            .map(|d| {
                let c = counter.counts(&d.ip);
                DeviceRow {
                    name: d.name.unwrap_or_else(|| "-".to_string()),
                    ip: d.ip.to_string(),
                    mac: d.mac,
                    status: if d.online { "online" } else { "offline" },
                    lease: match d.lease {
                        None => "no lease".to_string(),
                        Some(0) => "never expires".to_string(),
                        Some(e) if e <= now => "expired".to_string(),
                        Some(e) => format_utc(e),
                    },
                    queries: c.queries,
                    blocked: c.blocked,
                }
            })
            .collect();
        DevicesPage {
            rows,
            notes,
            csrf: crate::web::Csrf::default(),
        }
    }
}

pub struct DeviceRow {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub status: &'static str,
    pub lease: String,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Template)]
#[template(path = "devices.html")]
pub struct DevicesPage {
    pub rows: Vec<DeviceRow>,
    pub notes: Vec<String>,
    /// Set by `web.rs` when the page is rendered for a session.
    pub csrf: crate::web::Csrf,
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
    use std::io::Cursor;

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
    fn merge_sorts_and_marks_online_and_no_lease() {
        let d = merge(&parse_leases(LEASES), &parse_arp(ARP));
        let ips: Vec<String> = d.iter().map(|d| d.ip.to_string()).collect();
        assert_eq!(
            ips,
            [
                "192.0.2.9",
                "192.0.2.10",
                "192.0.2.20",
                "192.0.2.30",
                "192.0.2.31"
            ]
        );
        let by = |s: &str| d.iter().find(|d| d.ip == ip(s)).unwrap();
        assert!(by("192.0.2.10").online);
        assert!(!by("192.0.2.9").online, "incomplete ARP entry is offline");
        assert!(!by("192.0.2.20").online, "lease without ARP is offline");
        assert_eq!(by("192.0.2.10").lease, Some(4_102_444_800));
        assert!(by("192.0.2.30").online);
        assert_eq!(by("192.0.2.30").lease, None);
        assert_eq!(by("192.0.2.31").lease, None);
        assert_eq!(by("192.0.2.30").mac, "00:00:5e:00:53:1e");
    }

    const LOG: &str = "\
Dec 11 10:00:00 dnsmasq[1]: query[A] ads.example.com from 192.0.2.10
Dec 11 10:00:00 dnsmasq[1]: gravity blocked ads.example.com is 0.0.0.0
Dec 11 10:00:01 dnsmasq[1]: query[AAAA] ok.example.com from 192.0.2.10
Dec 11 10:00:01 dnsmasq[1]: forwarded ok.example.com to 198.51.100.1
Dec 11 10:00:02 dnsmasq[1]: query[A] bad.example.net from 192.0.2.20
Dec 11 10:00:02 dnsmasq[1]: exactly blacklisted bad.example.net is 0.0.0.0
Dec 11 10:00:03 dnsmasq[1]: query[A] rx.example.org from 192.0.2.20
Dec 11 10:00:03 dnsmasq[1]: regex denied rx.example.org is NXDOMAIN
";

    fn run(c: &mut LogCounter, data: &[u8], ident: Option<u64>) {
        c.advance(&mut Cursor::new(data.to_vec()), data.len() as u64, ident)
            .unwrap();
    }

    #[test]
    fn query_log_counts_queries_and_blocks() {
        let mut c = LogCounter::default();
        run(&mut c, LOG.as_bytes(), None);
        assert_eq!(
            c.counts(&ip("192.0.2.10")),
            Counts {
                queries: 2,
                blocked: 1
            }
        );
        assert_eq!(
            c.counts(&ip("192.0.2.20")),
            Counts {
                queries: 2,
                blocked: 2
            }
        );
        assert_eq!(c.counts(&ip("192.0.2.99")), Counts::default());
    }

    #[test]
    fn query_log_is_read_incrementally_and_across_cuts() {
        let mut c = LogCounter::default();
        let bytes = LOG.as_bytes();
        // Cut in the middle of a line.
        let cut = 30;
        c.advance(&mut Cursor::new(bytes[..cut].to_vec()), cut as u64, None)
            .unwrap();
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 0);
        c.advance(&mut Cursor::new(bytes.to_vec()), bytes.len() as u64, None)
            .unwrap();
        assert_eq!(
            c.counts(&ip("192.0.2.10")),
            Counts {
                queries: 2,
                blocked: 1
            }
        );
        // Nothing new: nothing counted twice.
        run(&mut c, bytes, None);
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 2);
    }

    #[test]
    fn query_log_restarts_on_shrink_and_rotation() {
        let one = "Dec 11 10:00:00 dnsmasq[1]: query[A] a.example.com from 192.0.2.10\n";
        let mut c = LogCounter::default();
        run(&mut c, one.repeat(3).as_bytes(), Some(1));
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 3);
        // Shrunk file: start over, counts accumulate.
        run(&mut c, one.as_bytes(), Some(1));
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 4);
        // Rotated to a new, larger file (different identity).
        run(&mut c, one.repeat(5).as_bytes(), Some(2));
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 9);
    }

    #[test]
    fn counting_starts_at_the_given_offset() {
        let mut c = LogCounter::starting_at(LOG.len() as u64, None);
        run(&mut c, LOG.as_bytes(), None);
        assert_eq!(c.counts(&ip("192.0.2.10")), Counts::default());
        let more =
            format!("{LOG}Dec 11 10:00:09 dnsmasq[1]: query[A] n.example.com from 192.0.2.10\n");
        run(&mut c, more.as_bytes(), None);
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 1);
    }

    /// Records the size of every read.
    struct Spy {
        inner: Cursor<Vec<u8>>,
        reads: Vec<usize>,
    }

    impl Read for Spy {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.push(buf.len());
            self.inner.read(buf)
        }
    }

    impl Seek for Spy {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn reads_are_chunked_and_bounded_per_view() {
        let line = "Dec 11 10:00:00 dnsmasq[1]: query[A] a.example.com from 192.0.2.10\n";
        let data = line.repeat(6 * 1024 * 1024 / line.len());
        let len = data.len() as u64;
        let mut spy = Spy {
            inner: Cursor::new(data.into_bytes()),
            reads: Vec::new(),
        };
        let mut c = LogCounter::default();
        c.advance(&mut spy, len, None).unwrap();
        assert!(spy.reads.iter().all(|n| *n <= 64 * 1024));
        assert_eq!(spy.reads.iter().sum::<usize>(), 4 * 1024 * 1024);
        assert_eq!(c.offset, 4 * 1024 * 1024);
        // The next view continues where this one stopped.
        let before = c.counts(&ip("192.0.2.10")).queries;
        c.advance(&mut spy, len, None).unwrap();
        assert!(c.counts(&ip("192.0.2.10")).queries > before);
        assert_eq!(c.offset, len);
    }

    #[test]
    fn overlong_line_is_skipped_without_growing_memory() {
        let mut c = LogCounter::default();
        let mut data = vec![b'x'; 3 * MAX_LINE];
        data.push(b'\n');
        data.extend_from_slice(
            b"Dec 11 10:00:00 dnsmasq[1]: query[A] a.example.com from 192.0.2.10\n",
        );
        run(&mut c, &data, None);
        assert!(c.carry.len() <= MAX_LINE);
        assert_eq!(c.counts(&ip("192.0.2.10")).queries, 1);
    }

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(4_102_444_800), "2100-01-01 00:00 UTC");
        assert_eq!(format_utc(1_709_210_096), "2024-02-29 12:34 UTC");
    }

    #[test]
    fn page_without_files_shows_notes() {
        let s = DevicesState::new(
            PathBuf::from("/nonexistent/leases"),
            PathBuf::from("/nonexistent/log"),
        );
        let page = s.page();
        assert!(page.notes.iter().any(|n| n.contains("leases")));
        assert!(page.notes.iter().any(|n| n.contains("query log")));
        let html = page.render().unwrap();
        assert!(html.contains("<h1>Devices</h1>"));
        assert!(!html.to_lowercase().contains("<script"));
    }

    #[test]
    fn page_lists_devices_from_files() {
        let dir = tempfile::tempdir().unwrap();
        let leases = dir.path().join("dhcp.leases");
        let log = dir.path().join("pihole.log");
        std::fs::write(&leases, LEASES).unwrap();
        std::fs::write(&log, "").unwrap();
        let s = DevicesState::new(leases, log.clone());
        std::fs::write(&log, LOG).unwrap();
        let html = s.page().render().unwrap();
        assert!(html.contains("host-a"));
        assert!(html.contains("192.0.2.10"));
        assert!(html.contains("00:00:5e:00:53:0a"));
        assert!(html.contains("2100-01-01 00:00 UTC"));
        assert!(html.contains("never expires"));
    }
}
