//! The collectors of the identity registry: dnsmasq leases, the ARP table and `ip -j neigh show`.
//!
//! Each source gives facts about one MAC (`Observation`); the facts wait in a bounded queue that
//! coalesces per MAC and are applied to the registry in the same tick (design R070-1 section 4).
//! There is no scoring and no linking here. Nothing in this file logs a MAC, an address or a name.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use super::keyed::{value_key, Key, ValueKey};
use super::mac::Mac;
use super::registry::{clean_text, IpSource, MAX_DISPLAY};

/// Most observations waiting at once; a new MAC beyond this is dropped and counted.
pub const QUEUE_CAP: usize = 1024;
/// How long `ip neigh` may run.
#[cfg_attr(not(unix), allow(dead_code))]
pub const NEIGH_TIMEOUT: Duration = Duration::from_secs(5);
/// How much of its output is read; more is refused.
#[cfg_attr(not(unix), allow(dead_code))]
pub const NEIGH_MAX_OUT: usize = 256 * 1024;
/// Entries of the `ip` JSON looked at (the output cap allows fewer than this anyway).
const MAX_NEIGH_ENTRIES: usize = 4096;
/// How often a running child is looked at.
const POLL: Duration = Duration::from_millis(20);

pub const SOURCE_NAMES: [&str; 3] = ["leases", "arp", "neigh"];

/// One fact about one MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub mac: Mac,
    pub ip: Option<(IpAddr, IpSource)>,
    pub client_id: Option<ValueKey>,
    /// The DHCP host name: the key of its lower-case text and the cleaned display text.
    pub host_name: Option<(ValueKey, String)>,
    pub at: u64,
}

/// The host name of a lease line as evidence: `*` and an empty name (also after cleaning) mean
/// none. The key is taken over the lower-case text, so "Host" and "host" are the same value;
/// the display text keeps its case. None without a key (nothing can be compared then).
pub fn host_name_of(name: Option<&str>, key: Option<&Key>) -> Option<(ValueKey, String)> {
    let key = key?;
    let text = clean_text(name?, MAX_DISPLAY);
    if text.is_empty() || text == "*" {
        return None;
    }
    let k = value_key(key, b"host-name", text.to_lowercase().as_bytes());
    Some((k, text))
}

// ---------------------------------------------------------------------------------------------
// The coalescing queue

/// At most `QUEUE_CAP` observations, one per MAC. A newer observation for a queued MAC replaces
/// the older one (keeping its slot; what the newer one lacks is kept from the older); a new MAC
/// when the queue is full is dropped and counted.
#[derive(Debug, Default)]
pub struct ObservationQueue {
    items: Vec<Observation>,
    index: HashMap<Mac, usize>,
    drops: u64,
}

impl ObservationQueue {
    pub fn new() -> ObservationQueue {
        ObservationQueue::default()
    }

    pub fn push(&mut self, obs: Observation) {
        if let Some(&i) = self.index.get(&obs.mac) {
            let old = &mut self.items[i];
            *old = Observation {
                ip: obs.ip.or(old.ip),
                client_id: obs.client_id.or(old.client_id),
                host_name: obs.host_name.or_else(|| old.host_name.take()),
                ..obs
            };
            return;
        }
        if self.items.len() >= QUEUE_CAP {
            self.drops = self.drops.saturating_add(1);
            return;
        }
        self.index.insert(obs.mac, self.items.len());
        self.items.push(obs);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn drops(&self) -> u64 {
        self.drops
    }

    /// Takes everything, in the order the MACs were first queued.
    pub fn drain(&mut self) -> Vec<Observation> {
        self.index.clear();
        std::mem::take(&mut self.items)
    }
}

// ---------------------------------------------------------------------------------------------
// Source status

/// What Health shows about one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceStatus {
    pub name: &'static str,
    pub available: bool,
    pub last_ok: Option<u64>,
    pub failures: u64,
}

impl SourceStatus {
    pub fn new(name: &'static str) -> SourceStatus {
        SourceStatus {
            name,
            available: false,
            last_ok: None,
            failures: 0,
        }
    }

    /// Notes the result of one read. True when the change deserves a log line: a failure after
    /// success (or the first failure), not every failure of a streak.
    pub fn record(&mut self, ok: bool, now: u64) -> bool {
        if ok {
            self.available = true;
            self.last_ok = Some(now);
            return false;
        }
        let log = self.available || self.failures == 0;
        self.available = false;
        self.failures = self.failures.saturating_add(1);
        log
    }
}

// ---------------------------------------------------------------------------------------------
// Change detection

/// (modified time, length) of a file; the leases file is read again only when this changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub mtime: Option<SystemTime>,
    pub len: u64,
}

impl FileStamp {
    pub fn of(path: &Path) -> std::io::Result<FileStamp> {
        let m = std::fs::metadata(path)?;
        Ok(FileStamp {
            mtime: m.modified().ok(),
            len: m.len(),
        })
    }
}

/// (length, 64-bit hash) of a text. `/proc/net/arp` always reports size 0 and has no useful
/// mtime, so its stamp is taken from the text itself: the file is read each tick (it is small)
/// but parsed and turned into observations only when this changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextStamp {
    pub len: usize,
    pub hash: u64,
}

impl TextStamp {
    pub fn of(text: &str) -> TextStamp {
        let mut h = DefaultHasher::new();
        text.hash(&mut h);
        TextStamp {
            len: text.len(),
            hash: h.finish(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ip neigh

/// `ip -j neigh show`: (address, MAC) of every entry that has both. FAILED and INCOMPLETE entries,
/// entries without `lladdr`, PERMANENT and NOARP entries (set by hand or by the kernel, not
/// learned from a device) and entries on the interface `wan_if` (F13) are skipped. Anything that
/// is not the expected JSON gives an empty list.
pub fn parse_ip_neigh_json(text: &str, wan_if: Option<&str>) -> Vec<(IpAddr, Mac)> {
    let filter = NeighFilter {
        wan_if: wan_if.map(str::to_string),
        lan_if: None,
    };
    parse_ip_neigh_filtered(text, &filter)
}

/// Which interfaces neighbours are taken from, for every source (`ip neigh`, ARP, the first-start
/// seed): when `lan_if` is set only neighbours on it are kept; else those on `wan_if` are skipped
/// (F13, G1). With neither set nothing is filtered by interface (Health says so).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NeighFilter {
    pub wan_if: Option<String>,
    pub lan_if: Option<String>,
}

impl NeighFilter {
    /// True when a neighbour seen on `dev` may be used.
    pub fn allows(&self, dev: Option<&str>) -> bool {
        if let Some(lan) = self.lan_if.as_deref() {
            return dev == Some(lan) && dev != self.wan_if.as_deref();
        }
        match (self.wan_if.as_deref(), dev) {
            (Some(wan), Some(d)) => wan != d,
            _ => true,
        }
    }
}

/// The ARP entries that may be used (G1): not ATF_PERM (0x4, static) and on an interface the
/// filter allows. Incomplete entries are left to the caller.
pub fn filter_arp(
    entries: Vec<crate::devices::ArpEntry>,
    f: &NeighFilter,
) -> Vec<crate::devices::ArpEntry> {
    entries
        .into_iter()
        .filter(|a| a.flags & 0x4 == 0 && f.allows(Some(a.device.as_str())))
        .collect()
}

/// `parse_ip_neigh_json` with the full interface filter.
pub fn parse_ip_neigh_filtered(text: &str, filter: &NeighFilter) -> Vec<(IpAddr, Mac)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(entries) = value.as_array() else {
        return Vec::new();
    };
    entries
        .iter()
        .take(MAX_NEIGH_ENTRIES)
        .filter_map(|e| {
            let o = e.as_object()?;
            let ip: IpAddr = o.get("dst")?.as_str()?.parse().ok()?;
            let mac = Mac::parse(o.get("lladdr")?.as_str()?)?;
            let allowed = filter.allows(o.get("dev").and_then(serde_json::Value::as_str));
            let bad_state = o
                .get("state")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|s| {
                    s.iter().any(|v| {
                        matches!(
                            v.as_str(),
                            Some("FAILED" | "INCOMPLETE" | "PERMANENT" | "NOARP")
                        )
                    })
                });
            (!bad_state && allowed).then_some((ip, mac))
        })
        .collect()
}

/// Runs a program (an argument vector, never a shell) with stdin and stderr closed and returns
/// its stdout. At most `max_out` bytes are read: more is an error. A program still running after
/// `timeout` is an error. In every failure the child is killed and waited for.
pub fn run_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_out: usize,
) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {program}: {}", e.kind()))?;
    let Some(mut out) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("no output pipe for {program}"));
    };
    let deadline = Instant::now() + timeout;
    // The reader stops one byte past the cap, so a longer output is seen without being kept.
    let (tx, rx) = mpsc::channel();
    // The reader is never joined: after a timeout kill a grandchild of the program may still hold
    // the pipe open, and a join would then wait for it. The handle is dropped (the thread is
    // detached); it ends when the pipe closes or the cap is reached, and its send goes nowhere.
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let r = out
            .by_ref()
            .take(max_out as u64 + 1)
            .read_to_end(&mut buf)
            .map(|_| buf);
        let _ = tx.send(r);
    });
    let failed = |child: &mut std::process::Child, why: String| {
        let _ = child.kill();
        let _ = child.wait();
        Err(why)
    };
    let buf = match rx.recv_timeout(timeout) {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => return failed(&mut child, format!("cannot read {program}: {}", e.kind())),
        Err(_) => return failed(&mut child, format!("{program} timed out")),
    };
    if buf.len() > max_out {
        return failed(&mut child, format!("{program} printed too much"));
    }
    // The output ended; the program should be gone or going.
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err(format!("{program} failed")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            Ok(None) => return failed(&mut child, format!("{program} timed out")),
            Err(e) => {
                return failed(
                    &mut child,
                    format!("cannot wait for {program}: {}", e.kind()),
                )
            }
        }
    }
    String::from_utf8(buf).map_err(|_| format!("{program} printed bytes that are not text"))
}

/// Where `ip` may be run from, in order (F14): never found through PATH.
pub const IP_BINARIES: [&str; 2] = ["/usr/sbin/ip", "/sbin/ip"];

/// The `ip` program to run: the first of `IP_BINARIES` for which `exists` says yes; None when
/// there is none (the neighbour source is then skipped and Health says so).
pub fn choose_ip_binary(exists: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    IP_BINARIES.into_iter().find(|p| exists(p))
}

/// `choose_ip_binary` against the file system.
pub fn ip_binary() -> Option<&'static str> {
    choose_ip_binary(&|p| std::path::Path::new(p).is_file())
}

/// The neighbour table as `ip` prints it. Only on unix.
#[cfg(unix)]
pub fn read_neigh() -> Result<String, String> {
    let Some(ip) = ip_binary() else {
        return Err("no ip program at /usr/sbin/ip or /sbin/ip".to_string());
    };
    run_bounded(ip, &["-j", "neigh", "show"], NEIGH_TIMEOUT, NEIGH_MAX_OUT)
}

#[cfg(not(unix))]
pub fn read_neigh() -> Result<String, String> {
    Err("not available on this system".to_string())
}

// ---------------------------------------------------------------------------------------------
// The collector

/// Where the facts come from; tests replace the readers.
pub struct Inputs<'a> {
    pub leases_file: &'a Path,
    pub arp: &'a dyn Fn() -> std::io::Result<String>,
    pub neigh: &'a dyn Fn() -> Result<String, String>,
}

/// Most interfaces not yet in the registry that are admitted in one minute (F12).
pub const NEW_INTERFACES_PER_MINUTE: u32 = 16;

/// The rate cap on new interfaces (F12): a fixed window of 60 s that starts with the first new
/// interface; at most `NEW_INTERFACES_PER_MINUTE` are admitted in it, the rest are refused and
/// counted. The clock is passed in. A clock that steps back starts a new window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NewInterfaceLimiter {
    window_start: u64,
    admitted: u32,
    dropped: u64,
    last_drop: Option<u64>,
    /// Test fixtures that load a whole network in one tick switch the cap off; the console never
    /// does.
    off: bool,
}

impl NewInterfaceLimiter {
    /// A limiter that admits everything (for fixtures only).
    pub fn unlimited() -> NewInterfaceLimiter {
        NewInterfaceLimiter {
            off: true,
            ..NewInterfaceLimiter::default()
        }
    }

    /// True when one more new interface may enter the registry at `now`.
    pub fn admit(&mut self, now: u64) -> bool {
        if self.off {
            return true;
        }
        if now < self.window_start || now - self.window_start >= 60 {
            self.window_start = now;
            self.admitted = 0;
        }
        if self.admitted < NEW_INTERFACES_PER_MINUTE {
            self.admitted += 1;
            return true;
        }
        self.dropped = self.dropped.saturating_add(1);
        self.last_drop = Some(now);
        false
    }

    /// Interfaces refused since start.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// True when one was refused within the hour up to `now`.
    pub fn dropped_in_last_hour(&self, now: u64) -> bool {
        self.last_drop.is_some_and(|t| now.saturating_sub(t) < 3600)
    }
}

/// The leases that are current, one per MAC (F16, F17): a lease whose expiry is not 0 and is
/// at or before `now` is left out; when two leases name one MAC the one with the newest expiry is used
/// whole (expiry 0, never, is the newest; the later line wins a tie), so its address, name and
/// client id are never mixed with those of the other. A line with a bad MAC is left out. The
/// order is that of the first line of each MAC.
pub fn current_leases(leases: Vec<crate::devices::Lease>, now: u64) -> Vec<crate::devices::Lease> {
    let rank = |l: &crate::devices::Lease| if l.expiry == 0 { u64::MAX } else { l.expiry };
    let mut out: Vec<crate::devices::Lease> = Vec::new();
    let mut at: HashMap<Mac, usize> = HashMap::new();
    for l in leases {
        // G11: a lease that expires exactly now is expired.
        if l.expiry != 0 && l.expiry <= now {
            continue;
        }
        let Some(mac) = Mac::parse(&l.mac) else {
            continue;
        };
        match at.get(&mac) {
            Some(&i) if rank(&l) >= rank(&out[i]) => out[i] = l,
            Some(_) => {}
            None => {
                at.insert(mac, out.len());
                out.push(l);
            }
        }
    }
    out
}

/// The stamps and the queue; only the tick touches it.
#[derive(Debug, Default)]
pub struct Collector {
    leases_stamp: Option<FileStamp>,
    arp_stamp: Option<TextStamp>,
    pub queue: ObservationQueue,
    /// Which interfaces neighbours are taken from (F13, G1).
    pub filter: NeighFilter,
}

impl Collector {
    pub fn new() -> Collector {
        Collector::default()
    }

    /// Reads the three sources into the queue. The result says, in `SOURCE_NAMES` order, whether
    /// the source could be read (an unchanged source counts as read). A failed source adds
    /// nothing and forgets its stamp, so it is read again when it comes back.
    pub fn collect(&mut self, inp: &Inputs, key: Option<&Key>, now: u64) -> [bool; 3] {
        // Order matters for coalescing: the later source wins a field, the lease last.
        let arp = self.collect_arp(inp, now);
        let neigh = self.collect_neigh(inp, now);
        let leases = self.collect_leases(inp, key, now);
        [leases, arp, neigh]
    }

    fn collect_leases(&mut self, inp: &Inputs, key: Option<&Key>, now: u64) -> bool {
        let Ok(stamp) = FileStamp::of(inp.leases_file) else {
            self.leases_stamp = None;
            return false;
        };
        if self.leases_stamp == Some(stamp) {
            return true;
        }
        let Ok(text) = crate::devices::read_small(inp.leases_file) else {
            self.leases_stamp = None;
            return false;
        };
        self.leases_stamp = Some(stamp);
        let leases = current_leases(crate::devices::parse_leases_keyed(&text, key), now);
        for l in leases {
            if let Some(mac) = Mac::parse(&l.mac) {
                self.queue.push(Observation {
                    mac,
                    ip: Some((l.ip, IpSource::Lease)),
                    client_id: l.client_id,
                    host_name: host_name_of(l.name.as_deref(), key),
                    at: now,
                });
            }
        }
        true
    }

    fn collect_arp(&mut self, inp: &Inputs, now: u64) -> bool {
        let Ok(text) = (inp.arp)() else {
            self.arp_stamp = None;
            return false;
        };
        let stamp = TextStamp::of(&text);
        if self.arp_stamp == Some(stamp) {
            return true;
        }
        self.arp_stamp = Some(stamp);
        for a in filter_arp(crate::devices::parse_arp(&text), &self.filter) {
            if !a.complete() {
                continue;
            }
            if let Some(mac) = Mac::parse(&a.mac) {
                self.queue.push(Observation {
                    mac,
                    ip: Some((a.ip, IpSource::Arp)),
                    client_id: None,
                    host_name: None,
                    at: now,
                });
            }
        }
        true
    }

    fn collect_neigh(&mut self, inp: &Inputs, now: u64) -> bool {
        let Ok(text) = (inp.neigh)() else {
            return false;
        };
        for (ip, mac) in parse_ip_neigh_filtered(&text, &self.filter) {
            self.queue.push(Observation {
                mac,
                ip: Some((ip, IpSource::Neighbour)),
                client_id: None,
                host_name: None,
                at: now,
            });
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test MAC, distinct for every n. For n < 256 it is inside the documentation block
    /// 00:00:5e:00:53:00/24; for larger n it is a locally administered address (first octet 02)
    /// carrying n in its last three octets.
    fn m(n: u32) -> Mac {
        if n < 256 {
            Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n as u8])
        } else {
            Mac([0x02, 0x00, 0x5e, (n >> 16) as u8, (n >> 8) as u8, n as u8])
        }
    }

    fn v4(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    fn obs(n: u32, ip: IpAddr, at: u64) -> Observation {
        Observation {
            mac: m(n),
            ip: Some((ip, IpSource::Lease)),
            client_id: None,
            host_name: None,
            at,
        }
    }

    #[test]
    fn host_name_evidence_ignores_star_empty_and_case_and_needs_a_key() {
        let k = Key::from_bytes([7; 16]);
        assert_eq!(host_name_of(Some("*"), Some(&k)), None);
        assert_eq!(host_name_of(Some(""), Some(&k)), None);
        assert_eq!(host_name_of(Some("\u{202e}\u{7}"), Some(&k)), None);
        assert_eq!(host_name_of(None, Some(&k)), None);
        assert_eq!(host_name_of(Some("host-a"), None), None);
        let a = host_name_of(Some("Host-A"), Some(&k)).unwrap();
        let b = host_name_of(Some("host-a"), Some(&k)).unwrap();
        assert_eq!(a.0, b.0, "keyed over the lower-case text");
        assert_eq!(a.1, "Host-A", "the display text keeps its case");
        let long = "x".repeat(200);
        assert_eq!(
            host_name_of(Some(&long), Some(&k)).unwrap().1.len(),
            MAX_DISPLAY
        );
    }

    #[test]
    fn a_newer_fact_without_a_host_name_keeps_the_older_one() {
        let mut q = ObservationQueue::new();
        q.push(Observation {
            host_name: Some((ValueKey(3), "h".to_string())),
            ..obs(1, v4(10), 100)
        });
        q.push(obs(1, v4(10), 200));
        assert_eq!(q.drain()[0].host_name, Some((ValueKey(3), "h".to_string())));
    }

    // -- queue ---------------------------------------------------------------------------------

    #[test]
    fn a_flood_stays_inside_the_cap_and_counts_what_it_drops() {
        let mut q = ObservationQueue::new();
        for i in 0..5000u32 {
            q.push(obs(i % 2000, v4((i % 250) as u8 + 1), u64::from(i)));
            assert!(q.len() <= QUEUE_CAP);
        }
        assert_eq!(q.len(), QUEUE_CAP);
        // 2000 distinct MACs, 1024 fit; every push of one of the other 976 is a drop (the
        // first 2000 pushes meet each once, the rest 3000 pushes cycle through them again).
        assert!(q.drops() >= 976, "{}", q.drops());
        assert!(q.drops() <= 5000 - QUEUE_CAP as u64);
        let all = q.drain();
        assert_eq!(all.len(), QUEUE_CAP);
        assert_eq!(q.len(), 0);
        let macs: std::collections::HashSet<Mac> = all.iter().map(|o| o.mac).collect();
        assert_eq!(macs.len(), QUEUE_CAP, "one slot per MAC");
    }

    #[test]
    fn a_queued_mac_is_replaced_by_the_newer_fact_in_the_same_slot() {
        let mut q = ObservationQueue::new();
        q.push(obs(1, v4(10), 100));
        q.push(obs(2, v4(11), 100));
        q.push(obs(1, v4(20), 200));
        assert_eq!(q.len(), 2);
        let all = q.drain();
        assert_eq!(all[0].mac, m(1), "keeps its place");
        assert_eq!(
            all[0].ip,
            Some((v4(20), IpSource::Lease)),
            "the newer ip wins"
        );
        assert_eq!(all[0].at, 200);
        assert_eq!(q.drops(), 0);
        // A newer fact without an address or id keeps the older ones.
        let mut q = ObservationQueue::new();
        q.push(Observation {
            client_id: Some(ValueKey(7)),
            ..obs(1, v4(10), 100)
        });
        q.push(Observation {
            ip: None,
            ..obs(1, v4(10), 200)
        });
        let o = q.drain().remove(0);
        assert_eq!(o.ip, Some((v4(10), IpSource::Lease)));
        assert_eq!(o.client_id, Some(ValueKey(7)));
    }

    #[test]
    fn a_full_queue_still_updates_a_queued_mac_and_drops_only_new_ones() {
        let mut q = ObservationQueue::new();
        for i in 0..QUEUE_CAP as u32 {
            q.push(obs(i, v4(1), 1));
        }
        q.push(obs(5000, v4(2), 2));
        assert_eq!((q.len(), q.drops()), (QUEUE_CAP, 1));
        q.push(obs(3, v4(9), 3));
        assert_eq!((q.len(), q.drops()), (QUEUE_CAP, 1));
        let all = q.drain();
        assert_eq!(all[3].ip, Some((v4(9), IpSource::Lease)));
        // After a drain the queue takes new MACs again.
        q.push(obs(5000, v4(2), 4));
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn the_drop_counter_saturates() {
        let mut q = ObservationQueue::new();
        for i in 0..QUEUE_CAP as u32 {
            q.push(obs(i, v4(1), 1));
        }
        q.drops = u64::MAX;
        q.push(obs(9000, v4(1), 1));
        assert_eq!(q.drops(), u64::MAX);
    }

    // -- source status -------------------------------------------------------------------------

    #[test]
    fn a_failure_is_logged_once_per_streak_and_counted_every_time() {
        let mut s = SourceStatus::new("leases");
        assert!(s.record(false, 1), "the first failure");
        assert!(!s.record(false, 2), "the same streak");
        assert!(!s.record(false, 3));
        assert_eq!((s.available, s.failures, s.last_ok), (false, 3, None));
        assert!(!s.record(true, 4));
        assert_eq!((s.available, s.last_ok), (true, Some(4)));
        assert!(s.record(false, 5), "a failure after success");
        s.failures = u64::MAX;
        s.record(false, 6);
        assert_eq!(s.failures, u64::MAX);
    }

    // -- ip neigh ------------------------------------------------------------------------------

    /// A recorded shape of `ip -j neigh show` on a router with a LAN bridge (documentation
    /// addresses only).
    const NEIGH_A: &str = r#"[
{"dst":"192.0.2.10","dev":"br-lan","lladdr":"00:00:5e:00:53:01","state":["REACHABLE"]},
{"dst":"192.0.2.11","dev":"br-lan","lladdr":"00:00:5e:00:53:02","state":["STALE"]},
{"dst":"192.0.2.12","dev":"br-lan","lladdr":"00:00:5e:00:53:03","state":["DELAY"]},
{"dst":"192.0.2.13","dev":"br-lan","state":["FAILED"]},
{"dst":"192.0.2.14","dev":"br-lan","lladdr":"00:00:5e:00:53:04","state":["FAILED"]},
{"dst":"192.0.2.15","dev":"br-lan","lladdr":"00:00:5e:00:53:05","state":["INCOMPLETE"]},
{"dst":"2001:db8::1","dev":"br-lan","lladdr":"00:00:5e:00:53:01","router":true,"state":["REACHABLE"]},
{"dst":"2001:db8::2a","dev":"br-lan","lladdr":"00:00:5e:00:53:06","state":["STALE"]},
{"dst":"fe80::1","dev":"br-lan","lladdr":"00:00:5e:00:53:07","router":true,"state":["DELAY"]},
{"dst":"2001:db8::99","dev":"br-lan","state":["FAILED"]}
]"#;

    /// A second sample: a flags field, a permanent entry, an extra unknown field.
    const NEIGH_B: &str = r#"[{"dst":"198.51.100.7","dev":"eth-wan","lladdr":"00:00:5e:00:53:aa","state":["PERMANENT"]},
{"dst":"192.0.2.20","dev":"br-lan","lladdr":"00:00:5e:00:53:20","flags":["extern_learn"],"state":["NOARP"],"extra":{"a":[1,2]}},
{"dst":"2001:db8:0:1::5","dev":"br-lan","lladdr":"00:00:5E:00:53:21","state":["REACHABLE","PROBE"]}]"#;

    #[test]
    fn the_first_sample_gives_the_entries_with_an_address_that_answered() {
        let got = parse_ip_neigh_json(NEIGH_A, None);
        let mac = |s: &str| Mac::parse(s).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            got,
            vec![
                (ip("192.0.2.10"), mac("00:00:5e:00:53:01")),
                (ip("192.0.2.11"), mac("00:00:5e:00:53:02")),
                (ip("192.0.2.12"), mac("00:00:5e:00:53:03")),
                (ip("2001:db8::1"), mac("00:00:5e:00:53:01")),
                (ip("2001:db8::2a"), mac("00:00:5e:00:53:06")),
                (ip("fe80::1"), mac("00:00:5e:00:53:07")),
            ]
        );
    }

    #[test]
    fn permanent_and_noarp_entries_are_skipped_and_upper_case_macs_read() {
        // F13: of the three entries only the learned one is kept.
        let got = parse_ip_neigh_json(NEIGH_B, None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, Mac::parse("00:00:5e:00:53:21").unwrap());
        assert!(got[0].0.is_ipv6());
    }

    #[test]
    fn entries_on_the_wan_interface_are_skipped() {
        // F13 (made-up interface names).
        let text = r#"[
{"dst":"198.51.100.1","dev":"wan0","lladdr":"00:00:5e:00:53:a1","state":["REACHABLE"]},
{"dst":"192.0.2.10","dev":"lan0","lladdr":"00:00:5e:00:53:a2","state":["REACHABLE"]},
{"dst":"192.0.2.11","lladdr":"00:00:5e:00:53:a3","state":["STALE"]}]"#;
        let macs = |wan: Option<&str>| -> Vec<Mac> {
            parse_ip_neigh_json(text, wan)
                .into_iter()
                .map(|e| e.1)
                .collect()
        };
        assert_eq!(
            macs(None).len(),
            3,
            "no WAN interface known: nothing skipped"
        );
        assert_eq!(
            macs(Some("wan0")),
            vec![
                Mac::parse("00:00:5e:00:53:a2").unwrap(),
                Mac::parse("00:00:5e:00:53:a3").unwrap()
            ]
        );
        assert_eq!(macs(Some("other0")).len(), 3);
        // The collector passes its WAN interface through.
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("none");
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Ok(text.to_string());
        let mut c = Collector::new();
        c.filter.wan_if = Some("wan0".to_string());
        c.collect(&inputs(&none, &arp, &neigh), None, 100);
        assert_eq!(c.queue.drain().len(), 2);
    }

    /// An ARP table with a WAN line, a static (ATF_PERM) line, and two LAN lines on two devices.
    const ARP_WAN: &str =
        "IP address       HW type     Flags       HW address            Mask     Device\n\
        198.51.100.1     0x1         0x2         00:00:5e:00:53:b1     *        wan0\n\
        192.0.2.20       0x1         0x6         00:00:5e:00:53:b2     *        lan0\n\
        192.0.2.21       0x1         0x2         00:00:5e:00:53:b3     *        lan0\n\
        192.0.2.22       0x1         0x2         00:00:5e:00:53:b4     *        vpn0\n";

    #[test]
    fn the_arp_collector_skips_wan_and_static_entries_and_keeps_only_the_lan_when_set() {
        // G1: made-up interface names.
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("none");
        let arp = || Ok(ARP_WAN.to_string());
        let neigh = || Err("none".to_string());
        let macs = |wan: Option<&str>, lan: Option<&str>| -> Vec<Mac> {
            let mut c = Collector::new();
            c.filter = NeighFilter {
                wan_if: wan.map(str::to_string),
                lan_if: lan.map(str::to_string),
            };
            c.collect(&inputs(&none, &arp, &neigh), None, 100);
            c.queue.drain().into_iter().map(|o| o.mac).collect()
        };
        let mac = |s: &str| Mac::parse(s).unwrap();
        // WAN set: the WAN line and the static line are not stored.
        assert_eq!(
            macs(Some("wan0"), None),
            vec![mac("00:00:5e:00:53:b3"), mac("00:00:5e:00:53:b4")]
        );
        // LAN set: only lan0 (the static line still goes).
        assert_eq!(macs(None, Some("lan0")), vec![mac("00:00:5e:00:53:b3")]);
        assert_eq!(
            macs(Some("wan0"), Some("lan0")),
            vec![mac("00:00:5e:00:53:b3")]
        );
        // Neither: only static entries are skipped.
        assert_eq!(macs(None, None).len(), 3);
    }

    #[test]
    fn the_neighbour_filter_with_a_lan_interface_keeps_only_that_interface() {
        let text = r#"[
{"dst":"198.51.100.1","dev":"wan0","lladdr":"00:00:5e:00:53:a1","state":["REACHABLE"]},
{"dst":"192.0.2.10","dev":"lan0","lladdr":"00:00:5e:00:53:a2","state":["REACHABLE"]},
{"dst":"192.0.2.11","dev":"vpn0","lladdr":"00:00:5e:00:53:a3","state":["STALE"]},
{"dst":"192.0.2.12","lladdr":"00:00:5e:00:53:a4","state":["STALE"]}]"#;
        let f = NeighFilter {
            wan_if: None,
            lan_if: Some("lan0".to_string()),
        };
        let got = parse_ip_neigh_filtered(text, &f);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, Mac::parse("00:00:5e:00:53:a2").unwrap());
    }

    #[test]
    fn the_ip_program_is_chosen_from_two_fixed_paths_never_through_path() {
        // F14: the exists-check is a parameter, so this runs on any system.
        let only = |want: &'static str| move |p: &str| p == want;
        assert_eq!(choose_ip_binary(&|_| true), Some("/usr/sbin/ip"));
        assert_eq!(
            choose_ip_binary(&only("/usr/sbin/ip")),
            Some("/usr/sbin/ip")
        );
        assert_eq!(choose_ip_binary(&only("/sbin/ip")), Some("/sbin/ip"));
        assert_eq!(choose_ip_binary(&|_| false), None);
        // A bare "ip" (found through PATH) and other places are never asked about or chosen.
        assert_eq!(choose_ip_binary(&only("ip")), None);
        assert_eq!(choose_ip_binary(&only("/usr/bin/ip")), None);
        assert!(IP_BINARIES.iter().all(|p| p.starts_with('/')));
    }

    // -- the new-interface rate cap (F12) ------------------------------------------------------

    #[test]
    fn a_flood_of_1000_new_macs_in_one_minute_admits_16_and_counts_984() {
        let mut l = NewInterfaceLimiter::default();
        // 1000 distinct MACs spread over the 10 seconds of one tick.
        let admitted = (0..1000u32)
            .filter(|&i| l.admit(1_000_000 + u64::from(i / 100)))
            .count();
        assert_eq!(admitted, 16);
        assert_eq!(l.dropped(), 984);
        assert!(l.dropped_in_last_hour(1_000_100));
        assert!(!l.dropped_in_last_hour(1_000_009 + 3600));
    }

    #[test]
    fn the_limit_starts_again_each_minute_and_after_a_clock_step_back() {
        let mut l = NewInterfaceLimiter::default();
        assert_eq!((0..20).filter(|_| l.admit(5000)).count(), 16);
        assert!(!l.admit(5059));
        assert!(l.admit(5060), "a new window");
        assert_eq!((0..20).filter(|_| l.admit(5060)).count(), 15);
        assert!(l.admit(100), "the clock stepped back");
        assert_eq!(l.dropped(), 4 + 1 + 5);
        l.dropped = u64::MAX;
        l.admitted = NEW_INTERFACES_PER_MINUTE;
        l.window_start = 100;
        assert!(!l.admit(100));
        assert_eq!(l.dropped(), u64::MAX, "saturates");
    }

    // -- leases (F16, F17) ---------------------------------------------------------------------

    fn lease(
        expiry: u64,
        mac: &str,
        ip: u8,
        name: Option<&str>,
        cid: Option<u64>,
    ) -> crate::devices::Lease {
        crate::devices::Lease {
            expiry,
            mac: mac.to_string(),
            ip: v4(ip),
            name: name.map(str::to_string),
            client_id: cid.map(ValueKey),
        }
    }

    #[test]
    fn two_leases_for_one_mac_give_the_fields_of_the_newest_one_whole() {
        let a = "00:00:5e:00:53:01";
        // The older lease has a name and a client id; the newer has neither: nothing is mixed in.
        let got = current_leases(
            vec![
                lease(2000, a, 10, Some("old-name"), Some(1)),
                lease(3000, a, 11, None, None),
            ],
            1000,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ip, v4(11));
        assert_eq!(
            (got[0].name.clone(), got[0].client_id, got[0].expiry),
            (None, None, 3000)
        );
        // The same in the other line order.
        let got = current_leases(
            vec![
                lease(3000, a, 11, None, None),
                lease(2000, a, 10, Some("old-name"), Some(1)),
            ],
            1000,
        );
        assert_eq!((got[0].ip, got[0].name.clone()), (v4(11), None));
        // A tie: the later line. Never-expires (0) is the newest.
        let got = current_leases(
            vec![
                lease(2000, a, 10, Some("x"), None),
                lease(2000, a, 12, Some("y"), None),
            ],
            1000,
        );
        assert_eq!(
            (got[0].ip, got[0].name.clone()),
            (v4(12), Some("y".to_string()))
        );
        let got = current_leases(
            vec![
                lease(0, a, 13, None, None),
                lease(9_000_000_000, a, 14, None, None),
            ],
            1000,
        );
        assert_eq!(got[0].ip, v4(13));
        // Through the collector: one observation with the newest lease's address.
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("dhcp.leases");
        std::fs::write(
            &f,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             4102444900 00:00:5E:00:53:01 192.0.2.11 * *\n",
        )
        .unwrap();
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Err("none".to_string());
        let mut c = Collector::new();
        c.collect(
            &inputs(&f, &arp, &neigh),
            Some(&Key::from_bytes([7; 16])),
            100,
        );
        let all = c.queue.drain();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].ip, Some((v4(11), IpSource::Lease)));
        assert_eq!(all[0].host_name, None);
    }

    #[test]
    fn an_expired_lease_is_not_fed_to_the_registry() {
        let (a, b, c) = (
            "00:00:5e:00:53:01",
            "00:00:5e:00:53:02",
            "00:00:5e:00:53:03",
        );
        let got = current_leases(
            vec![
                lease(999, a, 10, None, None),
                lease(1001, b, 11, None, None),
                lease(0, c, 12, None, None),
                // G11: an expiry equal to now is expired.
                lease(1000, "00:00:5e:00:53:04", 13, None, None),
            ],
            1000,
        );
        let macs: Vec<&str> = got.iter().map(|l| l.mac.as_str()).collect();
        assert_eq!(
            macs,
            vec![b, c],
            "before now and at now are out; after now and never are in"
        );
        // Through the collector.
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("dhcp.leases");
        std::fs::write(
            &f,
            "999 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             0 00:00:5e:00:53:02 192.0.2.11 host-b *\n",
        )
        .unwrap();
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Err("none".to_string());
        let mut col = Collector::new();
        col.collect(&inputs(&f, &arp, &neigh), None, 1000);
        let all = col.queue.drain();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].mac, Mac::parse("00:00:5e:00:53:02").unwrap());
    }

    #[test]
    fn hostile_ip_output_gives_nothing_and_never_panics() {
        for text in [
            "",
            "not json",
            "{}",
            "null",
            "42",
            "\"a\"",
            "[1,2,3]",
            "[null,[],\"x\"]",
            r#"[{"dst":5,"lladdr":"00:00:5e:00:53:01"}]"#,
            r#"[{"dst":"192.0.2.1","lladdr":7}]"#,
            r#"[{"dst":"192.0.2.1","lladdr":"zz"}]"#,
            r#"[{"dst":"not an ip","lladdr":"00:00:5e:00:53:01"}]"#,
            r#"[{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01","state":"FAILED"}]"#,
            "[{\"dst\":",
            "\u{0}\u{ff}",
        ] {
            let got = parse_ip_neigh_json(text, None);
            // The one case with a wrong-typed state still has an address and a MAC.
            assert!(got.len() <= 1, "{text}");
        }
        // Deep nesting is refused by the parser, not recursed into.
        let deep = "[".repeat(100_000);
        assert!(parse_ip_neigh_json(&deep, None).is_empty());
        // A huge array is cut.
        let one = r#"{"dst":"192.0.2.1","lladdr":"00:00:5e:00:53:01"},"#;
        let huge = format!(
            "[{}]",
            one.repeat(MAX_NEIGH_ENTRIES + 500).trim_end_matches(',')
        );
        assert_eq!(parse_ip_neigh_json(&huge, None).len(), MAX_NEIGH_ENTRIES);
    }

    // -- the bounded runner (unix) -------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_program_that_prints_past_the_cap_is_cut_and_refused() {
        let start = Instant::now();
        let r = run_bounded("yes", &[], Duration::from_secs(10), 1000);
        assert!(r.is_err(), "{r:?}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_sleeps_past_the_timeout_is_an_error_within_about_the_timeout() {
        let start = Instant::now();
        let r = run_bounded("sleep", &["30"], Duration::from_millis(300), 1000);
        let took = start.elapsed();
        assert!(r.unwrap_err().contains("timed out"));
        assert!(took >= Duration::from_millis(250), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_program_a_failing_program_and_a_good_one() {
        assert!(run_bounded("pfarm-no-such-program", &[], Duration::from_secs(1), 10).is_err());
        assert!(run_bounded("false", &[], Duration::from_secs(5), 10).is_err());
        assert_eq!(
            run_bounded("echo", &["hello"], Duration::from_secs(5), 100).unwrap(),
            "hello\n"
        );
        // Output exactly at the cap is accepted, one byte more is not.
        assert!(run_bounded("echo", &["hello"], Duration::from_secs(5), 6).is_ok());
        assert!(run_bounded("echo", &["hello"], Duration::from_secs(5), 5).is_err());
    }

    #[test]
    fn a_missing_program_is_an_error_everywhere() {
        assert!(run_bounded("pfarm-no-such-program", &[], Duration::from_secs(1), 10).is_err());
    }

    // -- sources -------------------------------------------------------------------------------

    const ARP_A: &str = "IP address       HW type     Flags       HW address            Mask     Device\n\
                         192.0.2.10       0x1         0x2         00:00:5e:00:53:01     *        br-lan\n\
                         192.0.2.11       0x1         0x0         00:00:5e:00:53:02     *        br-lan\n";

    fn inputs<'a>(
        leases: &'a Path,
        arp: &'a dyn Fn() -> std::io::Result<String>,
        neigh: &'a dyn Fn() -> Result<String, String>,
    ) -> Inputs<'a> {
        Inputs {
            leases_file: leases,
            arp,
            neigh,
        }
    }

    #[test]
    fn a_leases_file_with_the_same_stamp_is_not_read_and_a_changed_one_is() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("dhcp.leases");
        std::fs::write(&f, "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n").unwrap();
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Err("none".to_string());
        let mut c = Collector::new();
        let inp = inputs(&f, &arp, &neigh);
        assert_eq!(c.collect(&inp, None, 100), [true, false, false]);
        let first = c.queue.drain();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].ip, Some((v4(10), IpSource::Lease)));
        // Same stamp: reported as read, no observation.
        assert_eq!(c.collect(&inp, None, 130), [true, false, false]);
        assert_eq!(c.queue.len(), 0, "an unchanged file is not read again");
        // A different length: read again.
        std::fs::write(
            &f,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             4102444800 00:00:5e:00:53:02 192.0.2.11 host-b *\n",
        )
        .unwrap();
        c.collect(&inp, None, 160);
        let again = c.queue.drain();
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].at, 160);
    }

    #[test]
    fn the_same_arp_text_twice_gives_observations_once_and_incomplete_rows_none() {
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("none");
        let arp = || Ok(ARP_A.to_string());
        let neigh = || Err("none".to_string());
        let mut c = Collector::new();
        let inp = inputs(&none, &arp, &neigh);
        assert_eq!(c.collect(&inp, None, 100), [false, true, false]);
        let first = c.queue.drain();
        assert_eq!(first.len(), 1, "the incomplete row is skipped");
        assert_eq!(first[0].ip, Some((v4(10), IpSource::Arp)));
        c.collect(&inp, None, 130);
        assert_eq!(c.queue.len(), 0);
        // Different text: parsed again.
        let arp2 = || Ok(ARP_A.replace("192.0.2.10 ", "192.0.2.12 "));
        let inp2 = inputs(&none, &arp2, &neigh);
        c.collect(&inp2, None, 160);
        assert_eq!(c.queue.len(), 1);
        assert_eq!(TextStamp::of("a"), TextStamp::of("a"));
        assert_ne!(TextStamp::of("a"), TextStamp::of("b"));
    }

    #[test]
    fn neighbours_run_every_tick_and_ipv6_ones_become_neighbour_facts() {
        let t = tempfile::tempdir().unwrap();
        let none = t.path().join("none");
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Ok(NEIGH_A.to_string());
        let mut c = Collector::new();
        let inp = inputs(&none, &arp, &neigh);
        assert_eq!(c.collect(&inp, None, 100), [false, false, true]);
        let first = c.queue.drain();
        // 00:00:5e:00:53:01 has an IPv4 and an IPv6 entry: one slot, the later entry wins.
        assert_eq!(first.len(), 5);
        assert!(first
            .iter()
            .all(|o| matches!(o.ip, Some((_, IpSource::Neighbour)))));
        assert!(first[0].ip.unwrap().0.is_ipv6());
        c.collect(&inp, None, 130);
        assert_eq!(c.queue.len(), 5, "not stamp-gated");
    }

    #[test]
    fn a_failed_source_forgets_its_stamp_and_is_read_when_it_comes_back() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("dhcp.leases");
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Err("none".to_string());
        let mut c = Collector::new();
        let inp = inputs(&f, &arp, &neigh);
        assert_eq!(c.collect(&inp, None, 1), [false, false, false]);
        assert_eq!(c.queue.len(), 0);
        std::fs::write(&f, "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n").unwrap();
        assert!(c.collect(&inp, None, 2)[0]);
        assert_eq!(c.queue.drain().len(), 1);
        std::fs::remove_file(&f).unwrap();
        assert!(!c.collect(&inp, None, 3)[0]);
        std::fs::write(&f, "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n").unwrap();
        assert!(c.collect(&inp, None, 4)[0]);
        assert_eq!(
            c.queue.drain().len(),
            1,
            "the same file is read again after a gap"
        );
    }
}
