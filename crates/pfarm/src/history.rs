//! Traffic history: fixed-size ring buffers of 1-minute samples for 24 h (per device, app,
//! category, WAN and LAN), per-device domain totals, and the hourly JSON lines file.
//!
//! Memory is bounded: at most `MAX_DEVICES` devices, `MAX_APPS` apps, `MAX_CATEGORIES`
//! categories, `MAX_PROTOCOLS` protocols and `MAX_DOMAINS` (device, domain) pairs; the rest
//! fold into "other". Time is always passed in (seconds since the epoch), so tests use an
//! injected clock.

use std::collections::HashMap;
use std::hash::Hash;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const MINUTE: u64 = 60;
pub const HOUR: u64 = 3600;
pub const DAY: u64 = 86_400;
/// One slot per minute for 24 h.
pub const DAY_MINUTES: usize = 1440;
pub const MAX_DEVICES: usize = 64;
pub const MAX_APPS: usize = 64;
pub const MAX_CATEGORIES: usize = 32;
pub const MAX_DOMAINS: usize = 2048;
/// Protocols with their own ring (the engine knows fewer; the rest fold into "other").
pub const MAX_PROTOCOLS: usize = 24;
/// Devices remembered for names and the outside-DNS mark.
pub const MAX_DEVICE_INFO: usize = 256;
/// History files older than this many days are deleted.
pub const KEEP_DAYS: u64 = 30;
pub const OTHER: &str = "other";
/// Device key of domain entries for devices without their own slot in `Stats::devices`.
pub const OTHER_DEVICE: IpAddr = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// Fixed number of time buckets of `width` seconds; each holds two byte counts.
#[derive(Debug, Clone)]
pub struct Ring {
    slots: Box<[[u64; 2]]>,
    width: u64,
    /// Bucket number (time / width) of the newest slot written.
    head: Option<u64>,
}

impl Ring {
    pub fn new(width: u64, len: usize) -> Ring {
        Ring {
            slots: vec![[0, 0]; len].into_boxed_slice(),
            width,
            head: None,
        }
    }

    pub fn minutes() -> Ring {
        Ring::new(MINUTE, DAY_MINUTES)
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub fn add(&mut self, t: u64, a: u64, b: u64) {
        let len = self.slots.len() as u64;
        let bucket = t / self.width;
        match self.head {
            Some(h) if bucket + len <= h => return, // older than the ring
            Some(h) if bucket > h => {
                for x in (h + 1)..=bucket.min(h + len) {
                    self.slots[(x % len) as usize] = [0, 0];
                }
                // A gap longer than the ring clears all of it.
                if bucket > h + len {
                    self.slots.iter_mut().for_each(|s| *s = [0, 0]);
                }
                self.head = Some(bucket);
            }
            Some(_) => {}
            None => {
                self.head = Some(bucket);
            }
        }
        let s = &mut self.slots[(bucket % len) as usize];
        s[0] = s[0].saturating_add(a);
        s[1] = s[1].saturating_add(b);
    }

    /// Sum of the buckets numbered `from / width` up to, not including, `to / width`.
    pub fn sum_range(&self, from: u64, to: u64) -> [u64; 2] {
        let Some(h) = self.head else {
            return [0, 0];
        };
        let len = self.slots.len() as u64;
        let mut out = [0u64, 0];
        for b in (from / self.width)..(to / self.width) {
            if b <= h && b + len > h {
                let s = self.slots[(b % len) as usize];
                out[0] = out[0].saturating_add(s[0]);
                out[1] = out[1].saturating_add(s[1]);
            }
        }
        out
    }

    /// Sum over the last `span` seconds up to `now` (whole buckets, the current one included).
    pub fn sum(&self, now: u64, span: u64) -> [u64; 2] {
        let end = (now / self.width + 1) * self.width;
        self.sum_range(end.saturating_sub(span), end)
    }

    /// True when nothing in the ring is newer than `now - span`.
    fn idle(&self, now: u64, span: u64) -> bool {
        match self.head {
            Some(h) => (h + 1) * self.width + span <= now,
            None => true,
        }
    }
}

/// Rings by key, at most `cap` keys; more keys fold into one "other" ring.
#[derive(Debug)]
pub struct Series<K> {
    map: HashMap<K, Ring>,
    other: Option<Ring>,
    cap: usize,
}

impl<K: Eq + Hash + Clone> Series<K> {
    pub fn new(cap: usize) -> Series<K> {
        Series {
            map: HashMap::new(),
            other: None,
            cap,
        }
    }

    pub fn add(&mut self, key: &K, t: u64, a: u64, b: u64) {
        if let Some(r) = self.map.get_mut(key) {
            r.add(t, a, b);
        } else if self.map.len() < self.cap {
            let mut r = Ring::minutes();
            r.add(t, a, b);
            self.map.insert(key.clone(), r);
        } else {
            self.other.get_or_insert_with(Ring::minutes).add(t, a, b);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// The ring of `key`, if it has its own (read-only).
    pub fn ring(&self, key: &K) -> Option<&Ring> {
        self.map.get(key)
    }

    /// True when `key` has its own ring (not folded into "other").
    pub fn contains(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// True when some keys are folded into "other".
    pub fn has_other(&self) -> bool {
        self.other.is_some()
    }

    /// Rings in use (keys plus "other"), each of fixed capacity.
    #[cfg(test)]
    pub fn rings(&self) -> impl Iterator<Item = &Ring> {
        self.map.values().chain(self.other.iter())
    }

    /// Keys idle for 24 h are dropped, so new ones get their place.
    fn prune(&mut self, now: u64) {
        self.map.retain(|_, r| !r.idle(now, DAY));
        if self.other.as_ref().is_some_and(|r| r.idle(now, DAY)) {
            self.other = None;
        }
    }

    /// Non-zero totals per key (None is "other"), largest first, with `sum` choosing the time.
    fn totals_by(&self, sum: impl Fn(&Ring) -> [u64; 2]) -> Vec<(Option<&K>, [u64; 2])> {
        let mut out: Vec<(Option<&K>, [u64; 2])> = self
            .map
            .iter()
            .map(|(k, r)| (Some(k), sum(r)))
            .chain(self.other.iter().map(|r| (None, sum(r))))
            .filter(|(_, t)| t[0] > 0 || t[1] > 0)
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(total(a.1)));
        out
    }

    /// Non-zero sums per key (None is "other") of the buckets from `from` up to `to` seconds,
    /// in no order: one pass over the rings, no sort.
    pub fn sums(&self, from: u64, to: u64) -> Vec<(Option<&K>, [u64; 2])> {
        self.map
            .iter()
            .map(|(k, r)| (Some(k), r.sum_range(from, to)))
            .chain(self.other.iter().map(|r| (None, r.sum_range(from, to))))
            .filter(|(_, t)| t[0] > 0 || t[1] > 0)
            .collect()
    }

    /// Totals over the last `span` seconds.
    pub fn totals(&self, now: u64, span: u64) -> Vec<(Option<&K>, [u64; 2])> {
        self.totals_by(|r| r.sum(now, span))
    }
}

pub fn total(t: [u64; 2]) -> u64 {
    t[0].saturating_add(t[1])
}

/// Bytes of one device with one domain: 5-minute buckets for the last hour and hourly buckets
/// for the last 24 h.
#[derive(Debug)]
pub struct DomainEntry {
    pub app: String,
    pub category: String,
    /// The protocol and name source of the latest flow counted here.
    pub mark: OwnedMark,
    hour: Ring,
    day: Ring,
}

impl DomainEntry {
    fn new(app: &str, category: &str) -> DomainEntry {
        DomainEntry {
            app: app.to_string(),
            category: category.to_string(),
            mark: OwnedMark::default(),
            hour: Ring::new(5 * MINUTE, 12),
            day: Ring::new(HOUR, 24),
        }
    }

    /// Download and upload over the last hour (`span <= HOUR`) or the last 24 h.
    pub fn sum(&self, now: u64, span: u64) -> [u64; 2] {
        if span <= HOUR {
            self.hour.sum(now, span)
        } else {
            self.day.sum(now, span)
        }
    }
}

/// Where a website's name came from.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum NameFrom {
    /// The DNS log, reverse DNS or the address itself.
    #[default]
    Other,
    /// The server name in a captured handshake.
    Handshake,
    /// Only the outer (public) name of a handshake that offered ECH.
    EchOuter,
}

/// The protocol of a flow, whether it is a guess, and where its name came from.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowMark<'a> {
    pub protocol: &'a str,
    pub guess: bool,
    pub from: NameFrom,
}

/// `FlowMark` as kept in a domain entry.
#[derive(Debug, Clone, Default)]
pub struct OwnedMark {
    pub protocol: String,
    pub guess: bool,
    pub from: NameFrom,
}

#[derive(Debug, Default, Clone)]
pub struct DeviceInfo {
    pub name: Option<String>,
    /// Last time and destination of DNS traffic that bypassed the router.
    pub outside_dns: Option<(u64, SocketAddr)>,
}

/// Everything the Traffic page shows over time. Device values are [download, upload];
/// WAN and LAN values are [in, out] as the router counts them.
#[derive(Debug)]
pub struct Stats {
    pub devices: Series<IpAddr>,
    /// Key: (app, category).
    pub apps: Series<(String, String)>,
    pub categories: Series<String>,
    /// Bytes per protocol (from pfarm-classify's engine; "Unknown" when it has no answer) and
    /// whether the protocol was only guessed: detected and guessed bytes are kept apart.
    pub protocols: Series<(String, bool)>,
    pub wan: Ring,
    pub lan: Ring,
    pub domains: HashMap<(IpAddr, String), DomainEntry>,
    pub info: HashMap<IpAddr, DeviceInfo>,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            devices: Series::new(MAX_DEVICES),
            apps: Series::new(MAX_APPS),
            categories: Series::new(MAX_CATEGORIES),
            protocols: Series::new(MAX_PROTOCOLS),
            wan: Ring::minutes(),
            lan: Ring::minutes(),
            domains: HashMap::new(),
            info: HashMap::new(),
        }
    }
}

impl Stats {
    /// Counts one flow's growth for a device, without a protocol.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        now: u64,
        device: IpAddr,
        domain: &str,
        app: &str,
        category: &str,
        down: u64,
        up: u64,
    ) {
        self.record_marked(
            now,
            device,
            domain,
            app,
            category,
            down,
            up,
            FlowMark::default(),
        );
    }

    /// Counts one flow's growth for a device, with the flow's protocol and name source.
    #[allow(clippy::too_many_arguments)]
    pub fn record_marked(
        &mut self,
        now: u64,
        device: IpAddr,
        domain: &str,
        app: &str,
        category: &str,
        down: u64,
        up: u64,
        mark: FlowMark<'_>,
    ) {
        self.devices.add(&device, now, down, up);
        self.apps
            .add(&(app.to_string(), category.to_string()), now, down, up);
        self.categories.add(&category.to_string(), now, down, up);
        // Devices folded into "other" share one device key, so the map never holds more than
        // MAX_DOMAINS entries plus one shared (other, other) entry, whatever the number of
        // source addresses (IPv6 privacy addresses change often).
        let owner = if self.devices.contains(&device) {
            device
        } else {
            OTHER_DEVICE
        };
        let key = (owner, domain.to_string());
        let entry = if self.domains.contains_key(&key) || self.domains.len() < MAX_DOMAINS {
            self.domains
                .entry(key)
                .or_insert_with(|| DomainEntry::new(app, category))
        } else {
            self.domains
                .entry((OTHER_DEVICE, OTHER.to_string()))
                .or_insert_with(|| DomainEntry::new("Other", OTHER))
        };
        entry.hour.add(now, down, up);
        entry.day.add(now, down, up);
        entry.mark = OwnedMark {
            protocol: mark.protocol.to_string(),
            guess: mark.guess,
            from: mark.from,
        };
    }

    /// Counts one flow's growth under its protocol; a guess is kept apart from a detection.
    pub fn record_protocol(&mut self, now: u64, protocol: &str, guess: bool, down: u64, up: u64) {
        self.protocols
            .add(&(protocol.to_string(), guess), now, down, up);
    }

    fn info_mut(&mut self, ip: IpAddr) -> Option<&mut DeviceInfo> {
        if !self.info.contains_key(&ip) && self.info.len() >= MAX_DEVICE_INFO {
            return None;
        }
        Some(self.info.entry(ip).or_default())
    }

    pub fn set_name(&mut self, ip: IpAddr, name: Option<String>) {
        if let Some(i) = self.info_mut(ip) {
            i.name = name;
        }
    }

    pub fn mark_outside_dns(&mut self, ip: IpAddr, now: u64, dst: SocketAddr) {
        if let Some(i) = self.info_mut(ip) {
            i.outside_dns = Some((now, dst));
        }
    }

    pub fn name_of(&self, ip: &IpAddr) -> Option<&str> {
        self.info.get(ip).and_then(|i| i.name.as_deref())
    }

    /// The outside DNS destination seen in the last 24 h, if any.
    pub fn outside_dns(&self, ip: &IpAddr, now: u64) -> Option<SocketAddr> {
        match self.info.get(ip)?.outside_dns {
            Some((t, dst)) if t + DAY > now => Some(dst),
            _ => None,
        }
    }

    /// Drops what has been idle for 24 h.
    pub fn prune(&mut self, now: u64) {
        self.devices.prune(now);
        self.apps.prune(now);
        self.categories.prune(now);
        self.protocols.prune(now);
        self.domains.retain(|_, e| !e.day.idle(now, DAY));
        self.info
            .retain(|_, i| i.name.is_some() || i.outside_dns.is_some_and(|(t, _)| t + DAY > now));
    }

    /// Totals of the hour starting at `start` as one JSON line.
    pub fn hour_record(&self, start: u64) -> String {
        let end = start + HOUR;
        let devices: Vec<serde_json::Value> = self
            .devices
            .totals_by(|r| r.sum_range(start, end))
            .into_iter()
            .map(|(k, t)| {
                serde_json::json!({
                    "ip": k.map_or(OTHER.to_string(), |ip| ip.to_string()),
                    "name": k.and_then(|ip| self.name_of(ip)),
                    "down": t[0],
                    "up": t[1],
                })
            })
            .collect();
        let apps: Vec<serde_json::Value> = self
            .apps
            .totals_by(|r| r.sum_range(start, end))
            .into_iter()
            .map(|(k, t)| {
                let (a, c) = k.map_or((OTHER, OTHER), |(a, c)| (a.as_str(), c.as_str()));
                serde_json::json!({"app": a, "category": c, "down": t[0], "up": t[1]})
            })
            .collect();
        let categories: Vec<serde_json::Value> = self
            .categories
            .totals_by(|r| r.sum_range(start, end))
            .into_iter()
            .map(|(k, t)| {
                serde_json::json!({"category": k.map_or(OTHER, |c| c.as_str()), "down": t[0], "up": t[1]})
            })
            .collect();
        let wan = self.wan.sum_range(start, end);
        let lan = self.lan.sum_range(start, end);
        serde_json::json!({
            "hour": format!("{}T{:02}:00Z", date_of(start), start % DAY / HOUR),
            "wan": {"in": wan[0], "out": wan[1]},
            "lan": {"in": lan[0], "out": lan[1]},
            "devices": devices,
            "apps": apps,
            "categories": categories,
        })
        .to_string()
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` (UTC) of epoch seconds.
pub fn date_of(secs: u64) -> String {
    let z = (secs / DAY) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Days since the epoch of a `YYYY-MM-DD.jsonl` file name: exactly four, two and two ASCII
/// digits, so no sign, space, dot or path separator can be part of a name it accepts.
fn day_of_file(name: &str) -> Option<i64> {
    let stem = name.strip_suffix(".jsonl")?;
    let shape = stem.len() == 10
        && stem.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let mut p = stem.splitn(3, '-');
    let y: i64 = p.next()?.parse().ok()?;
    let m: u32 = p.next()?.parse().ok()?;
    let d: u32 = p.next()?.parse().ok()?;
    if stem.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Appends hourly totals to `<dir>/YYYY-MM-DD.jsonl`, at most once an hour.
#[derive(Debug)]
pub struct HistoryFile {
    dir: PathBuf,
    /// The hour (epoch hours) the next record is written after.
    hour: Option<u64>,
}

impl HistoryFile {
    pub fn new(dir: PathBuf) -> HistoryFile {
        HistoryFile { dir, hour: None }
    }

    /// Called after every sample. When a new hour has begun, writes one line with the totals of
    /// the hour that ended and deletes files older than `KEEP_DAYS` days, and returns the line
    /// written (the history cache appends that same line, so the file and the cache agree). The
    /// hour in which the console started is written too (partly filled).
    pub fn tick(&mut self, stats: &Stats, now: u64) -> Result<Option<String>, String> {
        let hour = now / HOUR;
        let Some(last) = self.hour else {
            self.hour = Some(hour);
            return Ok(None);
        };
        if hour <= last {
            return Ok(None);
        }
        self.hour = Some(hour);
        let start = (hour - 1) * HOUR;
        let line = stats.hour_record(start);
        let path = self.dir.join(format!("{}.jsonl", date_of(start)));
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
            })
            .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        prune_files(&self.dir, now);
        Ok(Some(line))
    }
}

/// Deletes `YYYY-MM-DD.jsonl` files more than `KEEP_DAYS` days before the day of `now`.
fn prune_files(dir: &Path, now: u64) {
    let today = (now / DAY) as i64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(day) = name.to_str().and_then(day_of_file) else {
            continue;
        };
        if today - day > KEEP_DAYS as i64 {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// What `delete_day_files` did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Deleted {
    /// History files deleted.
    pub files: usize,
    /// History files found that could not be deleted.
    pub failed: usize,
    /// The history directory was refused (a symbolic link, or not a directory): nothing was
    /// looked at in it.
    pub dir_refused: bool,
}

/// Deletes every regular file named `YYYY-MM-DD.jsonl` (`day_of_file`) directly in `dir`, and
/// nothing else: no name is built from outside input, only names the listing of `dir` gives
/// are taken; each is checked with `symlink_metadata` (no link followed) to be a regular file
/// before that one name is removed; a symbolic link, a directory or any other file stays;
/// nothing is recursive. A `dir` that is itself a symbolic link or not a directory is refused;
/// an absent `dir` has nothing to delete. Blocking.
pub fn delete_day_files(dir: &Path) -> Deleted {
    let mut out = Deleted::default();
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        _ => {
            out.dir_refused = true;
            return out;
        }
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        out.dir_refused = true;
        return out;
    };
    for e in entries {
        let Ok(e) = e else {
            out.failed += 1;
            continue;
        };
        let name = e.file_name();
        let Some(name) = name.to_str().filter(|n| day_of_file(n).is_some()) else {
            continue;
        };
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_file() => match std::fs::remove_file(&path) {
                Ok(()) => out.files += 1,
                Err(_) => out.failed += 1,
            },
            // A link, a directory, a FIFO: not a history file; it stays.
            Ok(_) => {}
            // Gone since the listing.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => out.failed += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-11 00:00:00 UTC.
    const T0: u64 = 1_796_947_200;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn series_ring_is_read_only_access_to_one_key() {
        let mut s: Series<IpAddr> = Series::new(1);
        s.add(&ip("192.0.2.10"), T0, 5, 7);
        s.add(&ip("192.0.2.11"), T0, 1, 1);
        let r = s.ring(&ip("192.0.2.10")).unwrap();
        assert_eq!(r.sum_range(T0, T0 + MINUTE), [5, 7]);
        // Folded into "other": no ring of its own.
        assert!(s.ring(&ip("192.0.2.11")).is_none());
    }

    #[test]
    fn dates() {
        assert_eq!(date_of(T0), "2026-12-11");
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(days_from_civil(2026, 12, 11), (T0 / DAY) as i64);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(day_of_file("2026-12-11.jsonl"), Some((T0 / DAY) as i64));
        assert_eq!(day_of_file("notes.txt"), None);
        assert_eq!(day_of_file("2026-13-01.jsonl"), None);
    }

    /// Only exactly `DDDD-DD-DD.jsonl` names are history files.
    #[test]
    fn day_file_names_are_strict() {
        for bad in [
            "+026-12-11.jsonl",
            "-026-12-11.jsonl",
            " 026-12-11.jsonl",
            "2026-1-011.jsonl",
            "2026-12-1 .jsonl",
            "2026-12-+1.jsonl",
            "2026/12/11.jsonl",
            "2026-12-11.jsonl.bak",
            "2026-12-11.json",
            "x2026-12-11.jsonl",
            "../2026-12-11.jsonl",
            ".jsonl",
            "2026-12-00.jsonl",
            "2026-00-11.jsonl",
            "２026-12-11.jsonl",
        ] {
            assert_eq!(day_of_file(bad), None, "{bad}");
        }
        assert!(day_of_file("1999-01-31.jsonl").is_some());
    }

    /// `delete_day_files` removes the regular day files directly in the directory and nothing
    /// else.
    #[test]
    fn delete_day_files_takes_only_regular_day_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("history");
        std::fs::create_dir(&dir).unwrap();
        for name in ["2026-12-10.jsonl", "2026-12-11.jsonl", "1999-01-01.jsonl"] {
            std::fs::write(dir.join(name), "{}\n").unwrap();
        }
        let kept = [
            "README",
            "notes.jsonl",
            "2026-12-11.jsonl.bak",
            "+026-12-11.jsonl",
        ];
        for name in kept {
            std::fs::write(dir.join(name), "keep\n").unwrap();
        }
        // A directory named like a day file, with a day file inside: neither is touched.
        std::fs::create_dir(dir.join("2026-12-09.jsonl")).unwrap();
        std::fs::write(dir.join("2026-12-09.jsonl").join("2026-12-08.jsonl"), "x").unwrap();
        let d = delete_day_files(&dir);
        assert_eq!(
            d,
            Deleted {
                files: 3,
                failed: 0,
                dir_refused: false
            }
        );
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut want: Vec<String> = kept.iter().map(|s| s.to_string()).collect();
        want.push("2026-12-09.jsonl".into());
        want.sort();
        assert_eq!(left, want);
        assert!(dir
            .join("2026-12-09.jsonl")
            .join("2026-12-08.jsonl")
            .is_file());
        // Again: nothing left to delete. Absent: nothing, and not refused.
        assert_eq!(delete_day_files(&dir), Deleted::default());
        assert_eq!(
            delete_day_files(&root.path().join("absent")),
            Deleted::default()
        );
        // A file in the place of the directory: refused, and it stays.
        let file = root.path().join("plain");
        std::fs::write(&file, "x").unwrap();
        assert!(delete_day_files(&file).dir_refused);
        assert!(file.is_file());
    }

    /// Links: a link named like a day file is removed never, nor its target; a history
    /// directory that is a link is refused.
    #[cfg(unix)]
    #[test]
    fn delete_day_files_leaves_links_and_refuses_a_linked_dir() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("history");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let target = outside.join("2026-12-11.jsonl");
        std::fs::write(&target, "outside\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("2026-12-11.jsonl")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("2026-12-12.jsonl")).unwrap();
        std::os::unix::fs::symlink(root.path().join("gone"), dir.join("2026-12-13.jsonl")).unwrap();
        assert_eq!(delete_day_files(&dir), Deleted::default());
        for name in ["2026-12-11.jsonl", "2026-12-12.jsonl", "2026-12-13.jsonl"] {
            assert!(std::fs::symlink_metadata(dir.join(name))
                .unwrap()
                .file_type()
                .is_symlink());
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "outside\n");
        // The history directory itself a link to a directory of day files: refused.
        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        let d = delete_day_files(&linked);
        assert!(d.dir_refused);
        assert_eq!(d.files, 0);
        assert!(target.is_file());
    }

    #[test]
    fn ring_keeps_24_hours_of_minutes() {
        let mut r = Ring::minutes();
        assert_eq!(r.capacity(), 1440);
        for m in 0..(3 * 1440u64) {
            r.add(T0 + m * MINUTE, 1, 2);
        }
        let now = T0 + (3 * 1440 - 1) * MINUTE;
        assert_eq!(r.sum(now, HOUR), [60, 120]);
        assert_eq!(r.sum(now, DAY), [1440, 2880]);
        assert_eq!(r.capacity(), 1440);
        // Older than the ring: ignored.
        r.add(T0, 100, 100);
        assert_eq!(r.sum(now, DAY), [1440, 2880]);
        // A long gap clears it.
        r.add(now + 3 * DAY, 5, 5);
        assert_eq!(r.sum(now + 3 * DAY, DAY), [5, 5]);
    }

    #[test]
    fn ring_sums_windows() {
        let mut r = Ring::minutes();
        r.add(T0, 10, 1);
        r.add(T0 + 30 * MINUTE, 20, 2);
        r.add(T0 + 2 * HOUR, 40, 4);
        let now = T0 + 2 * HOUR + 30;
        assert_eq!(r.sum(now, HOUR), [40, 4]);
        assert_eq!(r.sum(now, DAY), [70, 7]);
        assert_eq!(r.sum_range(T0, T0 + HOUR), [30, 3]);
        assert_eq!(r.sum_range(T0 + HOUR, T0 + 2 * HOUR), [0, 0]);
    }

    #[test]
    fn caps_hold_and_rest_folds_into_other() {
        let mut s = Stats::default();
        for i in 0..200u32 {
            let dev = IpAddr::V4(std::net::Ipv4Addr::from(0xC000_0200 + i));
            let app = format!("app-{i}");
            let cat = format!("cat-{}", i % 50);
            for d in 0..20 {
                s.record(T0, dev, &format!("d{d}.example.com"), &app, &cat, 10, 1);
            }
            s.set_name(dev, Some(format!("host-{i}")));
            s.mark_outside_dns(dev, T0, "203.0.113.53:443".parse().unwrap());
        }
        assert_eq!(s.devices.len(), MAX_DEVICES);
        assert!(s.devices.has_other());
        assert_eq!(s.apps.len(), MAX_APPS);
        assert!(s.apps.has_other());
        assert_eq!(s.categories.len(), MAX_CATEGORIES);
        assert!(s.domains.len() <= MAX_DOMAINS + 1);
        assert!(s.info.len() <= MAX_DEVICE_INFO);
        for r in s.devices.rings().chain(s.apps.rings()) {
            assert_eq!(r.capacity(), DAY_MINUTES);
        }
        // Nothing is lost: "other" carries the rest.
        let sum: u64 = s
            .devices
            .totals(T0, DAY)
            .iter()
            .map(|(_, t)| total(*t))
            .sum();
        assert_eq!(sum, 200 * 20 * 11);
        // A day later everything idle is dropped, and new keys fit again.
        s.prune(T0 + DAY + HOUR);
        assert_eq!(s.devices.len(), 0);
        assert!(!s.devices.has_other());
        assert!(s.domains.is_empty());
    }

    #[test]
    fn every_map_is_bounded_with_10000_device_addresses() {
        let mut s = Stats::default();
        for i in 0..10_000u128 {
            // IPv6 privacy addresses: a new source address every time.
            let dev = IpAddr::V6(std::net::Ipv6Addr::from(0x2001_0db8_u128 << 96 | (i + 1)));
            for d in 0..3 {
                let domain = format!("d{}.example.com", i * 3 + d);
                let app = format!("app-{}", i % 500);
                let cat = format!("cat-{}", i % 100);
                s.record(T0 + i as u64 % 60, dev, &domain, &app, &cat, 10, 1);
            }
            s.set_name(dev, Some(format!("host-{i}")));
            s.mark_outside_dns(dev, T0, "203.0.113.53:443".parse().unwrap());
        }
        assert_eq!(s.devices.len(), MAX_DEVICES);
        assert_eq!(s.apps.len(), MAX_APPS);
        assert_eq!(s.categories.len(), MAX_CATEGORIES);
        assert_eq!(s.domains.len(), MAX_DOMAINS + 1);
        assert!(s.domains.contains_key(&(OTHER_DEVICE, OTHER.to_string())));
        assert_eq!(s.info.len(), MAX_DEVICE_INFO);
        // Domains of devices without a slot are kept under the shared device key only.
        assert!(s
            .domains
            .keys()
            .all(|(d, _)| *d == OTHER_DEVICE || s.devices.contains(d)));
        let sum: u64 = s.domains.values().map(|e| total(e.sum(T0 + 60, DAY))).sum();
        assert_eq!(sum, 10_000 * 3 * 11);
    }

    #[test]
    fn protocol_totals_are_bounded_and_fold_into_other() {
        let mut s = Stats::default();
        s.record_protocol(T0, "TLS", false, 100, 10);
        s.record_protocol(T0 + 60, "TLS", false, 50, 5);
        s.record_protocol(T0, "WireGuard", false, 7, 3);
        for i in 0..1000 {
            s.record_protocol(T0, &format!("p{i}"), true, 1, 0);
        }
        assert_eq!(s.protocols.len(), MAX_PROTOCOLS);
        assert!(s.protocols.has_other());
        let totals = s.protocols.totals(T0 + 60, DAY);
        let tls = totals
            .iter()
            .find(|(k, _)| *k == Some(&("TLS".to_string(), false)));
        assert_eq!(tls.map(|t| t.1), Some([150, 15]));
        assert_eq!(totals[0], (None, [978, 0]));
        let sum: u64 = totals.iter().map(|(_, t)| total(*t)).sum();
        assert_eq!(sum, 165 + 10 + 1000);
        s.prune(T0 + DAY + HOUR);
        assert_eq!(s.protocols.len(), 0);
        assert!(!s.protocols.has_other());
    }

    #[test]
    fn domain_entries_sum_hour_and_day() {
        let mut s = Stats::default();
        let d = ip("192.0.2.10");
        s.record(T0, d, "www.example.com", "Web", "web", 100, 10);
        s.record(T0 + 3 * HOUR, d, "www.example.com", "Web", "web", 5, 1);
        let e = &s.domains[&(d, "www.example.com".to_string())];
        let now = T0 + 3 * HOUR + 60;
        assert_eq!(e.sum(now, HOUR), [5, 1]);
        assert_eq!(e.sum(now, DAY), [105, 11]);
    }

    #[test]
    fn outside_dns_mark_lasts_a_day() {
        let mut s = Stats::default();
        let d = ip("192.0.2.10");
        let dst: SocketAddr = "203.0.113.53:853".parse().unwrap();
        s.mark_outside_dns(d, T0, dst);
        assert_eq!(s.outside_dns(&d, T0 + HOUR), Some(dst));
        assert_eq!(s.outside_dns(&d, T0 + DAY), None);
    }

    #[test]
    fn history_is_written_once_an_hour_and_old_files_go() {
        let dir = tempfile::tempdir().unwrap();
        let hist = dir.path().join("history");
        std::fs::create_dir_all(&hist).unwrap();
        // Old file (40 days), recent file (10 days), and an unrelated file.
        let old = hist.join(format!("{}.jsonl", date_of(T0 - 40 * DAY)));
        let recent = hist.join(format!("{}.jsonl", date_of(T0 - 10 * DAY)));
        let other = hist.join("README");
        for p in [&old, &recent, &other] {
            std::fs::write(p, "x\n").unwrap();
        }
        let mut s = Stats::default();
        let mut h = HistoryFile::new(hist.clone());
        let d = ip("192.0.2.10");
        s.set_name(d, Some("host-a".into()));
        let start = T0 + 10 * HOUR;
        let mut written = Vec::new();
        // Samples every minute for three hours.
        for m in 0..180u64 {
            let now = start + m * MINUTE + 5;
            s.record(now, d, "www.example.com", "Web", "web", 1000, 100);
            s.wan.add(now, 2000, 200);
            if let Some(line) = h.tick(&s, now).unwrap() {
                written.push(line);
            }
        }
        // Hours 10 and 11 ended; hour 12 is still open.
        assert_eq!(written.len(), 2);
        let text = std::fs::read_to_string(hist.join("2026-12-11.jsonl")).unwrap();
        // The lines returned are the lines written.
        assert_eq!(text, format!("{}\n{}\n", written[0], written[1]));
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["hour"], "2026-12-11T10:00Z");
        assert_eq!(lines[0]["devices"][0]["ip"], "192.0.2.10");
        assert_eq!(lines[0]["devices"][0]["name"], "host-a");
        assert_eq!(lines[0]["devices"][0]["down"], 60_000);
        assert_eq!(lines[0]["wan"]["in"], 120_000);
        assert_eq!(lines[0]["apps"][0]["app"], "Web");
        assert_eq!(lines[1]["hour"], "2026-12-11T11:00Z");
        assert!(!old.exists());
        assert!(recent.exists());
        assert!(other.exists());
    }
}
