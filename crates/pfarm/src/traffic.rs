//! The Traffic page: one sampler every 60 s turns conntrack flows into bytes per device, app,
//! category and domain; the page shows speed now and the last hour and 24 h.
//!
//! The sampler asks the helper for `conntrack` and `handshakes`, reads new DNS answers from the
//! Pi-hole query log, names devices from the DHCP leases and keeps history in fixed-size rings
//! (`history.rs`). A flow is named by the server name in its captured handshake first
//! (`handshakes.rs`), then by the DNS log, then by reverse DNS; a handshake name that is only an
//! ECH outer name ranks after the DNS log. Parsing and counting are pure (`Core`); OS reads happen in `Traffic`, and
//! off Unix they report "unavailable".
//!
//! Limits: counting starts at pfarm's first sample, so bytes that connections already open at
//! start carried before it are not counted. WAN and LAN history (and the WAN/LAN tables) need
//! `wan_if` and `lan_if` in the config; without them only the speed of every interface shows.
//! A conntrack answer the helper cut at 8 MiB is a partial sample (shown on the page).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use askama::Template;
use pfarm_classify::engine::{self, Flow as EngineFlow, Known, Transport};

use crate::apps::{self, Apps};
use crate::conntrack::{self, Flow, FlowTracker};
use crate::daily::Daily;
use crate::dnsclients::{self, DnsClients};
use crate::dnslog::{DnsAnswers, LogTail};
use crate::handshakes::{self, Names};
use crate::history::{self, FlowMark, HistoryFile, NameFrom, Stats, DAY, HOUR, OTHER};
use crate::netdev::{self, IfCounters, Speed};
use crate::rdns::{self, RdnsCache};
use crate::snapshot::{self, Snapshot};

/// Time between two samples.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(60);
/// Rows in the "top" tables.
const TOP: usize = 10;
/// Websites listed per device on the main page.
const TOP_SITES: usize = 5;

/// Where the sampler reads from.
#[derive(Debug, Clone)]
pub struct TrafficConfig {
    pub helper_socket: PathBuf,
    pub leases_file: PathBuf,
    pub query_log: PathBuf,
    /// `<state_dir>/history`.
    pub history_dir: PathBuf,
    pub wan_if: Option<String>,
    pub lan_if: Option<String>,
    pub apps_file: PathBuf,
    /// Time zone of the Trends summary (`display_utc_offset`).
    pub display_utc_offset: crate::config::UtcOffset,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        TrafficConfig {
            helper_socket: PathBuf::from(crate::rules::DEFAULT_HELPER_SOCKET),
            leases_file: PathBuf::from(crate::devices::DEFAULT_LEASES_FILE),
            query_log: PathBuf::from(crate::devices::DEFAULT_QUERY_LOG),
            history_dir: PathBuf::from("/var/lib/pfarm/history"),
            wan_if: None,
            lan_if: None,
            apps_file: PathBuf::from(apps::DEFAULT_OVERRIDE),
            display_utc_offset: crate::config::UtcOffset::UTC,
        }
    }
}

/// The router's own addresses, and the IPv6 prefixes of its LAN side.
#[derive(Debug, Default, Clone)]
pub struct LocalInfo {
    pub addrs: HashSet<IpAddr>,
    pub v6_prefixes: Vec<(Ipv6Addr, u8)>,
}

/// Local IPv4 addresses from /proc/net/fib_trie: a `|-- <addr>` line followed by
/// `/32 host LOCAL`.
pub fn parse_fib_trie(text: &str) -> HashSet<IpAddr> {
    let mut out = HashSet::new();
    let mut last: Option<IpAddr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(a) = t.strip_prefix("|-- ") {
            last = a.trim().parse().ok();
        } else if t.starts_with("/32 host LOCAL") {
            if let Some(a) = last {
                out.insert(a);
            }
        }
    }
    out
}

/// /proc/net/if_inet6: `address ifindex prefixlen scope flags name`. Every address is local;
/// global ones (scope 00) on interfaces other than `lo` and `wan_if` give LAN prefixes.
pub fn parse_if_inet6(text: &str, wan_if: Option<&str>) -> LocalInfo {
    let mut info = LocalInfo::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 32 {
            continue;
        }
        let (Ok(bits), Ok(plen), Ok(scope)) = (
            u128::from_str_radix(f[0], 16),
            u8::from_str_radix(f[2], 16),
            u8::from_str_radix(f[3], 16),
        ) else {
            continue;
        };
        let addr = Ipv6Addr::from(bits);
        info.addrs.insert(IpAddr::V6(addr));
        if scope == 0 && f[5] != "lo" && Some(f[5]) != wan_if && plen <= 128 {
            info.v6_prefixes.push((addr, plen));
        }
    }
    info
}

fn in_prefix(ip: &Ipv6Addr, net: &Ipv6Addr, len: u8) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len.min(128)))
    };
    u128::from(*ip) & mask == u128::from(*net) & mask
}

/// Protocol name of flows the engine has no answer for (or that are not TCP or UDP).
pub const UNKNOWN_PROTOCOL: &str = "Unknown";

/// A counted flow's protocol: from its captured payloads when the capture saw it, else guessed
/// from its server address and port (conntrack's original direction: the source is the
/// client). Returns the name and whether it is only a guess (`How::is_guess`): a port guess is
/// never reported as a detection. ESP and AH flows have no ports: their IP protocol number names
/// them (IPsec). A flow with no answer is "Unknown" and not a guess.
fn protocol_of(f: &Flow, entry: Option<&handshakes::Entry>, known: &Known) -> (&'static str, bool) {
    let verdict = match entry {
        Some(e) => e.verdict(known),
        None if Transport::from_ip(f.proto).is_none() => engine::by_ip_protocol(f.proto),
        None => {
            let flow = Transport::from_ip(f.proto).and_then(|transport| {
                Some(EngineFlow {
                    transport,
                    client_port: f.sport?,
                    server_port: f.dport?,
                    server: f.dst,
                })
            });
            flow.and_then(|flow| engine::guess(&flow, known))
        }
    };
    verdict.map_or((UNKNOWN_PROTOCOL, false), |v| (v.protocol, v.is_guess()))
}

fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            s & 0xfe00 == 0xfc00 || s & 0xffc0 == 0xfe80
        }
    }
}

/// One sample's raw inputs. None (or Err) means unavailable.
#[derive(Debug, Default)]
pub struct SampleInput {
    pub conntrack: Option<Result<String, String>>,
    /// The helper's `handshakes` answer.
    pub handshakes: Option<Result<String, String>>,
    pub leases: Option<Vec<crate::devices::Lease>>,
    pub netdev: Option<Vec<IfCounters>>,
    pub local: Option<LocalInfo>,
}

/// Reverse lookup answers: a name, or None when the address has none.
pub type Lookups = Vec<(IpAddr, Option<String>)>;

/// Work left after the first half of a sample: counted flows and addresses to look up.
pub struct Pending {
    now: u64,
    /// `Core::resets` when the sample was prepared: a reset in between voids its counts.
    resets: u64,
    counted: Vec<(Flow, u64, u64)>,
    /// False for a sample that only set the starting point or had no conntrack answer.
    counts: bool,
    pub ask: Vec<IpAddr>,
}

/// What the last sample found, for the page's notes.
#[derive(Debug, Default)]
struct Status {
    /// Samples that counted bytes (the first one only sets the starting point).
    counted: u64,
    primed: bool,
    accounting_off: bool,
    /// The last conntrack answer was cut by the helper; `partial_samples` counts them all.
    partial: bool,
    partial_samples: u64,
    helper_error: Option<String>,
    log_error: bool,
    local_known: bool,
    history_error: Option<String>,
    /// The last update of the history snapshot failed (kept in `history_error` until the next
    /// update succeeds).
    cache_error: Option<String>,
    /// Handshake capture state from the last answer (`on`, `off`, `failed`).
    capture: Option<String>,
    /// Handshake packets the helper dropped since start.
    handshakes_dropped: u64,
}

/// All counting state. Pure: inputs are passed in, time too.
pub struct Core {
    apps: Apps,
    apps_note: Option<String>,
    wan_if: Option<String>,
    lan_if: Option<String>,
    tracker: FlowTracker,
    tail: LogTail,
    dns: DnsAnswers,
    /// DNS counts per client address (the detail page, U76 and U78).
    clients: DnsClients,
    rdns: RdnsCache,
    names: Names,
    pub stats: Stats,
    history: HistoryFile,
    last_netdev: Option<Vec<IfCounters>>,
    status: Status,
    /// Resets since start (`Core::reset`).
    resets: u64,
}

impl Core {
    pub fn new(cfg: &TrafficConfig) -> Core {
        let (apps, apps_note) = Apps::load(&cfg.apps_file);
        let tail = match std::fs::metadata(&cfg.query_log) {
            Ok(m) => LogTail::near_end(m.len(), crate::devices::file_ident(&m)),
            Err(_) => LogTail::default(),
        };
        Core {
            apps,
            apps_note,
            wan_if: cfg.wan_if.clone(),
            lan_if: cfg.lan_if.clone(),
            tracker: FlowTracker::default(),
            tail,
            dns: DnsAnswers::default(),
            clients: DnsClients::default(),
            rdns: RdnsCache::default(),
            names: Names::default(),
            stats: Stats::default(),
            history: HistoryFile::new(cfg.history_dir.clone()),
            last_netdev: None,
            status: Status::default(),
            resets: 0,
        }
    }

    /// Empties everything learned and counted (Settings, Reset all data): the statistics (links,
    /// devices, apps, categories, protocols, domains, device names), the DNS answers, the DNS
    /// counts per client (queries, blocked, makers), the reverse lookups, the handshake names
    /// and the flow tracker's per-flow starting points.
    ///
    /// Kept, because they are settings or positions, not data: the app list, the interface
    /// names, the query-log position (old lines are not read again), the last interface
    /// counters (the next WAN/LAN figure is the growth since the sample before the reset, not
    /// since boot) and the hour the history file writes next (the hour in progress is written
    /// at its end, with what was counted since the reset).
    ///
    /// With the tracker empty, the next sample is a first sample again (`primed` false): it only
    /// sets every open flow's starting point, so bytes flows carried before the reset are never
    /// counted. `counted` goes back to 0, so the pages say they are collecting. A sample
    /// prepared before the reset and finished after it is not counted (`resets`).
    pub fn reset(&mut self) {
        self.stats = Stats::default();
        self.names = Names::default();
        self.dns = DnsAnswers::default();
        self.clients.clear();
        self.rdns = RdnsCache::default();
        self.tracker = FlowTracker::default();
        self.status.counted = 0;
        self.status.primed = false;
        self.status.partial = false;
        self.status.partial_samples = 0;
        self.status.handshakes_dropped = 0;
        self.status.history_error = None;
        self.status.cache_error = None;
        self.resets += 1;
    }

    /// Counts DNS makers with `table` from now on (tests use a fixed table).
    #[cfg(test)]
    pub fn set_makers(&mut self, table: &'static [(&'static str, &'static str)]) {
        self.clients = DnsClients::with_table(table);
    }

    /// Reads new lines of the query log, read at `now`: the DNS answers and the DNS counts per
    /// client both come from this one reader.
    pub fn feed_log<R: std::io::Read + std::io::Seek>(
        &mut self,
        src: &mut R,
        len: u64,
        ident: Option<u64>,
        now: u64,
    ) -> std::io::Result<()> {
        let dns = &mut self.dns;
        let clients = &mut self.clients;
        self.tail.advance(src, len, ident, &mut |l| {
            dns.line(l);
            clients.line(l, now);
        })
    }

    /// First half of a sample: names, WAN and LAN bytes, outside DNS, and each flow's growth.
    /// Returns the addresses that need a reverse lookup (at most `rdns::MAX_PER_SAMPLE`).
    pub fn prepare(&mut self, now: u64, input: SampleInput) -> Pending {
        let mut pending = Pending {
            now,
            resets: self.resets,
            counted: Vec::new(),
            counts: false,
            ask: Vec::new(),
        };
        let leased: HashSet<IpAddr> = match &input.leases {
            Some(leases) => {
                for l in leases {
                    self.stats.set_name(l.ip, l.name.clone());
                }
                leases.iter().map(|l| l.ip).collect()
            }
            None => HashSet::new(),
        };
        if let Some(now_dev) = input.netdev {
            if let Some(before) = &self.last_netdev {
                for (name, ring) in [
                    (&self.wan_if, &mut self.stats.wan),
                    (&self.lan_if, &mut self.stats.lan),
                ] {
                    let Some(name) = name else { continue };
                    let a = now_dev.iter().find(|c| &c.name == name);
                    let b = before.iter().find(|c| &c.name == name);
                    if let (Some(a), Some(b)) = (a, b) {
                        ring.add(now, netdev::grew(a.rx, b.rx), netdev::grew(a.tx, b.tx));
                    }
                }
            }
            self.last_netdev = Some(now_dev);
        }
        match input.handshakes.as_ref().map(|r| r.as_deref()) {
            Some(Ok(text)) => match handshakes::parse_answer(text) {
                Some(answer) => {
                    self.names.feed(&answer.packets, now);
                    self.status.handshakes_dropped += answer.dropped;
                    self.status.capture = Some(answer.capture);
                }
                None => self.status.capture = None,
            },
            _ => {
                self.names.expire(now);
                self.status.capture = None;
            }
        }
        let text = match input.conntrack {
            Some(Ok(text)) => {
                self.status.helper_error = None;
                text
            }
            Some(Err(e)) => {
                self.status.helper_error = Some(e);
                return pending;
            }
            None => {
                self.status.helper_error = Some("unavailable".to_string());
                return pending;
            }
        };
        let flows = conntrack::parse(&text);
        self.status.partial = conntrack::truncated(&text);
        if self.status.partial {
            self.status.partial_samples += 1;
        }
        self.status.accounting_off = conntrack::accounting_off(&flows);
        self.status.local_known = input.local.is_some();
        let local = input.local.unwrap_or_default();
        let is_local = |ip: &IpAddr| local.addrs.contains(ip);
        let is_device = |ip: &IpAddr| {
            if is_local(ip) {
                return false;
            }
            leased.contains(ip)
                || is_private(ip)
                || match ip {
                    IpAddr::V6(a) => local.v6_prefixes.iter().any(|(n, l)| in_prefix(a, n, *l)),
                    IpAddr::V4(_) => false,
                }
        };
        for f in &flows {
            if !is_device(&f.src) {
                continue;
            }
            let dns_port = matches!(f.dport, Some(53 | 853));
            let outside = (dns_port && self.status.local_known && !is_local(&f.dst))
                || self.apps.is_doh_resolver(&f.dst);
            if outside {
                self.stats.mark_outside_dns(
                    f.src,
                    now,
                    SocketAddr::new(f.dst, f.dport.unwrap_or(0)),
                );
            }
        }
        let growth = self.tracker.growth(&flows, self.status.partial);
        if !self.status.primed {
            // The first sample only sets the starting point of every flow: bytes that flows
            // already open when pfarm starts carried before then are never counted.
            self.status.primed = true;
            return pending;
        }
        pending.counts = true;
        let mut unknown: HashMap<IpAddr, u64> = HashMap::new();
        for (f, up, down) in growth {
            if !is_device(&f.src) || is_local(&f.dst) {
                continue;
            }
            let named = handshakes::key(f.proto, f.src, f.dst, f.sport, f.dport)
                .and_then(|k| self.names.get(&k, now))
                .is_some();
            if !named && self.dns.lookup(&f.dst).is_none() && self.rdns.get(&f.dst).is_none() {
                *unknown.entry(f.dst).or_default() += up + down;
            }
            pending.counted.push((f.clone(), up, down));
        }
        let mut ask: Vec<(IpAddr, u64)> = unknown.into_iter().collect();
        ask.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        pending.ask = ask
            .into_iter()
            .take(rdns::MAX_PER_SAMPLE)
            .map(|(ip, _)| ip)
            .collect();
        pending
    }

    /// Second half: stores the reverse lookups and counts every flow under its domain, app and
    /// category, then keeps the history (pruning and the hourly file). Returns the hourly line
    /// when one was written (the history cache appends it).
    pub fn finish(&mut self, mut pending: Pending, mut answers: Lookups) -> Option<String> {
        let now = pending.now;
        if pending.resets != self.resets {
            // Prepared before a reset: its bytes and lookups belong to the data just emptied.
            pending.counted.clear();
            pending.counts = false;
            answers.clear();
        }
        for (ip, name) in answers {
            self.rdns.insert(ip, name);
        }
        for (f, up, down) in &pending.counted {
            let entry = handshakes::key(f.proto, f.src, f.dst, f.sport, f.dport)
                .and_then(|k| self.names.touch(&k, now));
            let (protocol, guess) = protocol_of(f, entry, self.apps.known());
            self.stats.record_protocol(now, protocol, guess, *down, *up);
            let (sni, outer) = match entry.and_then(handshakes::Entry::name) {
                Some((n, false)) => (Some(n), None),
                Some((n, true)) => (None, Some(n)),
                None => (None, None),
            };
            let dns = self.dns.lookup(&f.dst);
            let (name, from) = if sni.is_some() {
                (sni, NameFrom::Handshake)
            } else if dns.is_some() {
                (dns, NameFrom::Other)
            } else if outer.is_some() {
                (outer, NameFrom::EchOuter)
            } else {
                (self.rdns.get(&f.dst).flatten(), NameFrom::Other)
            };
            let (app, category) = name
                .and_then(|n| self.apps.classify(n))
                .unwrap_or_else(|| apps::port_type(f.proto, f.dport));
            let domain = name.map_or_else(|| f.dst.to_string(), str::to_string);
            self.stats.record_marked(
                now,
                f.src,
                &domain,
                app,
                category,
                *down,
                *up,
                FlowMark {
                    protocol,
                    guess,
                    from,
                },
            );
        }
        if pending.counts {
            self.status.counted += 1;
        }
        self.stats.prune(now);
        let (line, error) = match self.history.tick(&self.stats, now) {
            Ok(line) => (line, None),
            Err(e) => (None, Some(e)),
        };
        self.status.history_error = error.or_else(|| self.status.cache_error.clone());
        line
    }

    /// A whole sample with `lookup` doing the reverse lookups (tests pass a fake).
    #[cfg(test)]
    pub fn sample(
        &mut self,
        now: u64,
        input: SampleInput,
        lookup: &mut dyn FnMut(&[IpAddr]) -> Lookups,
    ) {
        let pending = self.prepare(now, input);
        let answers = if pending.ask.is_empty() {
            Vec::new()
        } else {
            lookup(&pending.ask)
        };
        self.finish(pending, answers);
    }
}

/// Shared by the sampler and the page handler.
#[derive(Clone)]
pub struct Traffic(Arc<Inner>);

/// The sampler's side of the history snapshot.
#[derive(Default)]
struct HistoryState {
    /// The epoch hour of the last update that worked (the start load, a rebuild, a reset).
    last_hour: Option<u64>,
    /// The last update failed: the next one reads the files again, so the hour it missed
    /// comes back from its file without a restart.
    stale: bool,
}

/// A clock step: the hour went back, or forward by more than a day (a board without a clock
/// battery that booted at a wrong time and was then set by NTP). The cache was kept for the
/// other time, so the files are read again.
fn clock_stepped(last: Option<u64>, hour: u64) -> bool {
    last.is_some_and(|last| hour < last || hour > last.saturating_add(DAY / HOUR))
}

/// A test stands in for the build: it may block (to show a request meanwhile) or fail.
#[cfg(test)]
type BuildHook = Box<dyn FnMut() -> Result<(), String> + Send>;

struct Inner {
    cfg: TrafficConfig,
    core: Mutex<Core>,
    speed: Mutex<Speed>,
    /// The published history snapshot for the Trends page. Held only to clone the `Arc` (a
    /// request) or to swap in a new one (the sampler, the reset); never while building.
    snapshot: Mutex<Arc<Snapshot>>,
    /// Taken by the sampler while it updates the snapshot, and by the reset; never by a
    /// request. Lock order: `history`, then `core`, then `snapshot`.
    history: Mutex<HistoryState>,
    /// Reads of the history directory since start.
    reads: AtomicU64,
    /// Snapshots built since start.
    builds: AtomicU64,
    #[cfg(test)]
    build_hook: Mutex<Option<BuildHook>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
fn read_proc(path: &str) -> Option<String> {
    crate::devices::read_small(std::path::Path::new(path)).ok()
}

#[cfg(not(unix))]
fn read_proc(_path: &str) -> Option<String> {
    None
}

impl Traffic {
    pub fn new(cfg: TrafficConfig) -> Traffic {
        let core = Core::new(&cfg);
        Traffic(Arc::new(Inner {
            cfg,
            core: Mutex::new(core),
            speed: Mutex::new(Speed::default()),
            snapshot: Mutex::new(Arc::new(Snapshot::default())),
            history: Mutex::new(HistoryState::default()),
            reads: AtomicU64::new(0),
            builds: AtomicU64::new(0),
            #[cfg(test)]
            build_hook: Mutex::new(None),
        }))
    }

    /// The published snapshot: one `Arc` clone under a lock held for nothing else.
    fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(
            &self
                .0
                .snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Swaps in `s`; the old one is dropped after the lock is released.
    fn publish(&self, s: Snapshot) {
        let new = Arc::new(s);
        let old = std::mem::replace(
            &mut *self
                .0
                .snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            new,
        );
        drop(old);
    }

    fn build(&self, daily: Daily, now: u64) -> Snapshot {
        self.0.builds.fetch_add(1, Ordering::Relaxed);
        snapshot::build(daily, now, self.0.cfg.display_utc_offset)
    }

    /// Reads the history files and publishes a snapshot of them (blocking; the sampler's task):
    /// at the first run, after a clock step and after a failed update. The caller holds
    /// `history`.
    fn load_history(&self, state: &mut HistoryState, now: u64) {
        self.0.reads.fetch_add(1, Ordering::Relaxed);
        let daily = crate::daily::read(&self.0.cfg.history_dir, now);
        state.last_hour = Some(now / HOUR);
        state.stale = false;
        let s = self.build(daily, now);
        self.publish(s);
    }

    /// After a sample, with the core unlocked (blocking; the sampler's task): at the first run,
    /// after a clock step (`clock_stepped`) and after a failed update, reads the files
    /// (`load_history`); otherwise, when a line was written (`line`, by a sample with `resets`
    /// resets) or the hour changed, appends the line to a copy of the cache, drops what has
    /// left the window, builds one snapshot and swaps it in. A request meanwhile gets the
    /// previous one; on a failure the previous one stays, the error is shown as a history note,
    /// and the next sample reads the files again. A line written before a reset that ran in
    /// between is not taken (its file is gone).
    fn update_history(&self, now: u64, line: Option<String>, resets: u64) {
        let mut state = self
            .0
            .history
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = self.snapshot();
        let hour = now / HOUR;
        if !current.loaded || state.stale || clock_stepped(state.last_hour, hour) {
            drop(current);
            self.load_history(&mut state, now);
            self.set_cache_error(None);
            return;
        }
        if line.is_none() && state.last_hour == Some(hour) {
            return;
        }
        let line = line.filter(|_| self.core().resets == resets);
        let mut daily = current.daily.clone();
        drop(current);
        let result = line.map_or(Ok(()), |l| daily.append_line(&l));
        daily.advance(now);
        #[cfg(test)]
        let result = result.and_then(|()| self.run_build_hook());
        let error = match result {
            Ok(()) => {
                let s = self.build(daily, now);
                self.publish(s);
                state.last_hour = Some(hour);
                None
            }
            Err(e) => {
                state.stale = true;
                Some(format!("the Trends history was not updated ({e})"))
            }
        };
        self.set_cache_error(error);
    }

    /// Records the outcome of a snapshot update in the status (a history note while it fails).
    fn set_cache_error(&self, error: Option<String>) {
        let mut core = self.core();
        let st = &mut core.status;
        if error.is_some() || st.history_error == st.cache_error {
            // A file error from this sample's `tick` stays; the old cache error goes.
            st.history_error = error.clone();
        }
        st.cache_error = error;
    }

    /// Runs the start load now, as the sampler's first run does (tests have no sampler).
    #[cfg(test)]
    pub fn load_history_now(&self, now: u64) {
        let mut state = self
            .0
            .history
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.load_history(&mut state, now);
    }

    /// Lets a test block or fail the next builds.
    #[cfg(test)]
    fn set_build_hook(&self, hook: Option<BuildHook>) {
        *self
            .0
            .build_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn run_build_hook(&self) -> Result<(), String> {
        let mut hook = self
            .0
            .build_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        hook.as_mut().map_or(Ok(()), |h| h())
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        self.0.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the counting state (tests seed it this way).
    #[cfg(test)]
    pub fn with_core<T>(&self, f: impl FnOnce(&mut Core) -> T) -> T {
        f(&mut self.core())
    }

    /// The DNS counts of the last 24 hours up to `now` for each of `ips` (in order) and the
    /// possible name over all of them (the device detail page). Locks the counting state only
    /// for the lookup.
    pub fn dns_for(
        &self,
        ips: &[IpAddr],
        now: u64,
    ) -> (Vec<dnsclients::Counts>, Option<dnsclients::Hint>) {
        let core = self.core();
        let counts = ips.iter().map(|ip| core.clients.counts(ip, now)).collect();
        (counts, core.clients.hint(ips, now))
    }

    fn read_local(&self) -> Option<LocalInfo> {
        let v4 = parse_fib_trie(&read_proc("/proc/net/fib_trie")?);
        let mut info = parse_if_inet6(
            &read_proc("/proc/net/if_inet6").unwrap_or_default(),
            self.0.cfg.wan_if.as_deref(),
        );
        info.addrs.extend(v4);
        Some(info)
    }

    /// One sample (blocking: the helper call takes up to 5 s, reverse lookups up to 1 s), then
    /// the history snapshot's update (`update_history`: the read of the files at the first run,
    /// a rebuild once an hour). The counting state is locked only while counting, not while
    /// waiting, reading or building.
    pub fn sample_now(&self) {
        let cfg = &self.0.cfg;
        let input = SampleInput {
            conntrack: Some(crate::helper_client::request(
                &cfg.helper_socket,
                "conntrack",
            )),
            handshakes: Some(crate::helper_client::request(
                &cfg.helper_socket,
                "handshakes",
            )),
            leases: crate::devices::read_small(&cfg.leases_file)
                .ok()
                .map(|t| crate::devices::parse_leases(&t)),
            netdev: read_proc("/proc/net/dev").map(|t| netdev::parse(&t)),
            local: self.read_local(),
        };
        self.sample_at(
            None,
            input,
            &mut |ask| match rdns::RESOLVER.parse::<SocketAddr>() {
                Ok(r) => rdns::resolve(r, ask, rdns::TIMEOUT),
                Err(_) => Vec::new(),
            },
        );
    }

    /// A sample of `input` at `at` (the clock when `None`), then the history update.
    fn sample_at(
        &self,
        at: Option<u64>,
        input: SampleInput,
        lookup: &mut dyn FnMut(&[IpAddr]) -> Lookups,
    ) {
        let cfg = &self.0.cfg;
        let pending = {
            let at = at.unwrap_or_else(now_secs);
            let mut core = self.core();
            let fed = File::open(&cfg.query_log).and_then(|mut f| {
                let meta = f.metadata()?;
                core.feed_log(&mut f, meta.len(), crate::devices::file_ident(&meta), at)
            });
            core.status.log_error = fed.is_err();
            core.prepare(at, input)
        };
        let now = pending.now;
        let answers = if pending.ask.is_empty() {
            Vec::new()
        } else {
            lookup(&pending.ask)
        };
        let (line, resets) = {
            let mut core = self.core();
            let line = core.finish(pending, answers);
            (line, core.resets)
        };
        self.update_history(now, line, resets);
    }

    /// A sample with no input at `now` (the rings as the test left them), then the history
    /// update: what the sampler does each minute.
    #[cfg(test)]
    pub fn sample_empty_at(&self, now: u64) {
        self.sample_at(Some(now), SampleInput::default(), &mut |_| Vec::new());
    }

    /// Reset all data (blocking: deletes files; the handler runs it in `spawn_blocking`). Lock
    /// order: `history` (no snapshot update runs meanwhile, and none starts from data read
    /// before the reset), then the core (no hourly line is written while the files are
    /// deleted), then `snapshot`, only for the swap. Deletes only regular `YYYY-MM-DD.jsonl`
    /// files directly in the configured history directory (`history::delete_day_files`);
    /// empties the counting state (`Core::reset`) and publishes an empty, loaded snapshot (the
    /// files are gone, so there is nothing to read again).
    pub fn reset(&self) -> history::Deleted {
        self.reset_at(now_secs())
    }

    /// `reset` at a given time.
    fn reset_at(&self, now: u64) -> history::Deleted {
        let mut state = self
            .0
            .history
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut core = self.core();
        let deleted = history::delete_day_files(&self.0.cfg.history_dir);
        core.reset();
        state.last_hour = Some(now / HOUR);
        state.stale = false;
        let s = self.build(Daily::empty(now), now);
        self.publish(s);
        deleted
    }

    /// The Trends page for now (blocking only on the core lock; the handler runs it in
    /// `spawn_blocking`).
    pub fn trends(&self, q: &crate::trends::Query) -> crate::trends::TrendsPage {
        self.trends_with(now_secs(), q)
    }

    /// The Trends page for a given time and one device (the other parameters at their defaults).
    #[cfg(test)]
    pub fn trends_at(&self, now: u64, device: Option<IpAddr>) -> crate::trends::TrendsPage {
        self.trends_with(
            now,
            &crate::trends::Query {
                device,
                ..crate::trends::Query::default()
            },
        )
    }

    /// The Trends page for a given time and parameters: the last 24 hours from the rings, the
    /// 30-day section and the summary from the published snapshot. The request clones the
    /// snapshot's `Arc` (the `snapshot` lock is released before the core is locked); it never
    /// reads a file, builds or waits for a build.
    pub fn trends_with(&self, now: u64, q: &crate::trends::Query) -> crate::trends::TrendsPage {
        let snap = self.snapshot();
        let mut page = self.trends_from(&snap, now, q);
        let label = page.chart.as_ref().map(|c| c.heading.as_str());
        page.heat = crate::trends::page_heat(
            &snap,
            q.device,
            page.folded,
            label,
            self.0.cfg.display_utc_offset,
        );
        if !snap.loaded {
            page.notes.push(
                "Reading the history files: the hourly history shows after the first sample."
                    .to_string(),
            );
        }
        page
    }

    /// The page from `snap` (the published snapshot, or one built from a fresh read in a test).
    fn trends_from(
        &self,
        snap: &Snapshot,
        now: u64,
        q: &crate::trends::Query,
    ) -> crate::trends::TrendsPage {
        let wan = self.0.cfg.wan_if.is_some();
        let core = self.core();
        let daily = &snap.daily;
        let mut page = crate::trends::page(&core.stats, wan, q.device);
        page.notes.extend(crate::trends::read_notes(daily));
        let offset = self.0.cfg.display_utc_offset;
        let summary = crate::trends::summary(daily, &core.stats, now, q, offset);
        page.chart = crate::trends::range_chart(&summary, q, daily, &core.stats, now, offset, wan);
        if q.device.is_none() {
            page.devices = Some(crate::trends::DeviceSection::build(
                &summary,
                q,
                daily,
                &core.stats,
                &snap.series,
            ));
        }
        if let Some(ip) = q.device {
            page.drill = Some(crate::trends::drill(snap, &core.stats, &ip, offset));
        }
        page.findings = crate::trends::findings_view(snap, &core.stats, q.device);
        page.updated = crate::trends::updated_text(daily, offset);
        page.refresh = q.href();
        page.summary = Some(summary);
        page
    }

    /// Reads of the history directory since start.
    #[cfg(test)]
    pub fn daily_reads(&self) -> u64 {
        self.0.reads.load(Ordering::Relaxed)
    }

    /// Snapshots built since start.
    #[cfg(test)]
    pub fn builds(&self) -> u64 {
        self.0.builds.load(Ordering::Relaxed)
    }

    /// The page (blocking: reads /proc/net/dev for the speed).
    pub fn page(&self, device: Option<IpAddr>) -> TrafficPage {
        let reading = read_proc("/proc/net/dev").map(|t| netdev::parse(&t));
        self.page_with(now_secs(), Instant::now(), reading, device)
    }

    /// The page from a given interface reading and time.
    pub fn page_with(
        &self,
        now: u64,
        at: Instant,
        reading: Option<Vec<IfCounters>>,
        device: Option<IpAddr>,
    ) -> TrafficPage {
        let cfg = &self.0.cfg;
        let mut notes = Vec::new();
        let speed = match reading {
            Some(r) => self
                .0
                .speed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .update(at, r, cfg.wan_if.as_deref(), cfg.lan_if.as_deref())
                .into_iter()
                .map(|r| SpeedRow {
                    label: if r.label.is_empty() {
                        r.name.clone()
                    } else {
                        format!("{} ({})", r.label, r.name)
                    },
                    in_text: bits(r.in_bps),
                    out_text: bits(r.out_bps),
                    in_bps: r.in_bps as u64,
                    out_bps: r.out_bps as u64,
                    max: 0,
                })
                .collect(),
            None => {
                notes.push("Interface counters are unavailable.".to_string());
                Vec::new()
            }
        };
        let speed = with_speed_max(speed);
        let core = self.core();
        let st = &core.status;
        if let Some(e) = &st.helper_error {
            notes.push(format!("Connection data is unavailable ({e})."));
        }
        if st.partial_samples > 0 {
            notes.push(format!(
                "Partial sample: the connection table was larger than the helper's 8 MiB answer \
                 limit, so some connections were not counted ({} partial sample{} since start{}).",
                st.partial_samples,
                if st.partial_samples == 1 { "" } else { "s" },
                if st.partial {
                    ", including the last one"
                } else {
                    ""
                },
            ));
        }
        if st.capture.as_deref() == Some("failed") {
            notes.push(
                "Handshake capture could not start in the helper, so websites are named from DNS \
                 only."
                    .to_string(),
            );
        }
        if st.handshakes_dropped > 0 {
            notes.push(format!(
                "{} handshake packet{} arrived faster than the helper's 2048-packet buffer between \
                 two samples and {} not used for naming.",
                st.handshakes_dropped,
                if st.handshakes_dropped == 1 { "" } else { "s" },
                if st.handshakes_dropped == 1 {
                    "was"
                } else {
                    "were"
                },
            ));
        }
        if core.names.evicted > 0 {
            notes.push(format!(
                "{} flow name{} pushed out of the full handshake name table before expiring, so \
                 those flows may show an address or a guessed protocol.",
                core.names.evicted,
                if core.names.evicted == 1 {
                    " was"
                } else {
                    "s were"
                },
            ));
        }
        if st.log_error {
            notes.push(
                "The DNS query log is unavailable, so destinations show by address.".to_string(),
            );
        }
        if st.primed && !st.local_known {
            notes.push(
                "The router's own addresses are unavailable, so DNS to other servers on port 53 \
                 or 853 cannot be detected."
                    .to_string(),
            );
        }
        if let Some(n) = &core.apps_note {
            notes.push(n.clone());
        }
        if let Some(e) = &st.history_error {
            notes.push(format!("History: {e}."));
        }
        let outside = outside_rows(&core.stats, now);
        let collecting = st.counted == 0;
        let accounting_off = st.accounting_off;
        let show = !collecting && !accounting_off;
        let links_configured = cfg.wan_if.is_some() || cfg.lan_if.is_some();
        let links_missing = cfg.wan_if.is_none() || cfg.lan_if.is_none();
        let device_view = match device {
            Some(ip) if show => Some(device_view(&core.stats, now, ip)),
            _ => None,
        };
        let windows = if show && device_view.is_none() {
            [("Last hour", HOUR), ("Last 24 hours", DAY)]
                .into_iter()
                .map(|(title, span)| window(&core.stats, now, title, span, links_configured))
                .collect()
        } else {
            Vec::new()
        };
        TrafficPage {
            notes,
            speed,
            collecting,
            accounting_off,
            links_configured,
            links_missing,
            outside,
            windows,
            device: device_view,
            csrf: crate::web::Csrf::default(),
        }
    }
}

/// Runs `f` (blocking) every `period` on the current runtime, the first time at once.
pub async fn every(period: Duration, f: impl Fn() + Send + Sync + Clone + 'static) {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let f = f.clone();
        let _ = tokio::task::spawn_blocking(f).await;
    }
}

/// The one background sampler: every 60 s.
pub async fn run_sampler(traffic: Traffic) {
    every(SAMPLE_EVERY, move || traffic.sample_now()).await;
}

/// The `device` query parameter (`/traffic?device=192.0.2.10`), if it is an address.
pub fn device_param(query: Option<&str>) -> Option<IpAddr> {
    query?
        .split('&')
        .find_map(|kv| kv.strip_prefix("device="))
        .map(|v| v.replace("%3A", ":").replace("%3a", ":"))
        .and_then(|v| v.parse().ok())
}

/// `1.2 MB` style, decimal units.
pub fn bytes(n: u64) -> String {
    if n < 1000 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    for unit in ["kB", "MB", "GB", "TB"] {
        v /= 1000.0;
        if v < 1000.0 {
            return format!("{v:.1} {unit}");
        }
    }
    format!("{:.1} PB", v / 1000.0)
}

/// `12.3 Mbit/s` style.
pub fn bits(bps: f64) -> String {
    if bps < 1000.0 {
        return format!("{} bit/s", bps.round() as u64);
    }
    let mut v = bps;
    for unit in ["kbit/s", "Mbit/s", "Gbit/s"] {
        v /= 1000.0;
        if v < 1000.0 {
            return format!("{v:.1} {unit}");
        }
    }
    format!("{:.1} Tbit/s", v / 1000.0)
}

pub struct SpeedRow {
    pub label: String,
    pub in_text: String,
    pub out_text: String,
    pub in_bps: u64,
    pub out_bps: u64,
    pub max: u64,
}

fn with_speed_max(mut rows: Vec<SpeedRow>) -> Vec<SpeedRow> {
    let max = rows
        .iter()
        .map(|r| r.in_bps.max(r.out_bps))
        .max()
        .unwrap_or(0)
        .max(1);
    rows.iter_mut().for_each(|r| r.max = max);
    rows
}

/// One table row: a label (maybe a link), a detail column, bytes down and up, and a bar.
pub struct Row {
    pub label: String,
    pub detail: String,
    pub link: String,
    pub down: String,
    pub up: String,
    pub value: u64,
    /// Total of the listed rows (the meter's full scale).
    pub max: u64,
    pub flag: String,
    /// Share of the listed rows' total, `12.3%`.
    pub percent: String,
    /// The flow's protocol, `TLS` or `TLS (guess)`; empty where the row has no flow.
    pub protocol: String,
    /// Where a website's name came from, when a handshake gave it.
    pub named: String,
}

struct Item {
    label: String,
    detail: String,
    link: String,
    t: [u64; 2],
    flag: String,
    protocol: String,
    named: String,
}

fn item(label: String, detail: String, t: [u64; 2]) -> Item {
    Item {
        label,
        detail,
        link: String::new(),
        t,
        flag: String::new(),
        protocol: String::new(),
        named: String::new(),
    }
}

/// `12.3%` of `part` in `whole`.
fn percent(part: u64, whole: u64) -> String {
    format!("{:.1}%", part as f64 * 100.0 / whole.max(1) as f64)
}

/// The text of a protocol cell: a guess says so.
fn protocol_text(protocol: &str, guess: bool) -> String {
    if guess {
        format!("{protocol} (guess)")
    } else {
        protocol.to_string()
    }
}

fn rows(items: Vec<Item>) -> Vec<Row> {
    let sum = items
        .iter()
        .map(|i| history::total(i.t))
        .fold(0u64, u64::saturating_add)
        .max(1);
    items
        .into_iter()
        .map(|i| Row {
            label: i.label,
            detail: i.detail,
            link: i.link,
            down: bytes(i.t[0]),
            up: bytes(i.t[1]),
            value: history::total(i.t),
            max: sum,
            flag: i.flag,
            percent: percent(history::total(i.t), sum),
            protocol: i.protocol,
            named: i.named,
        })
        .collect()
}

/// A row of "Traffic by protocol".
pub struct ProtocolRow {
    pub name: String,
    pub category: String,
    pub down: String,
    pub up: String,
    pub value: u64,
    pub max: u64,
    pub percent: String,
    /// `detected`, `guess`, or `-` (unknown or folded).
    pub how: &'static str,
}

fn protocol_rows(stats: &Stats, now: u64, span: u64) -> Vec<ProtocolRow> {
    let totals = stats.protocols.totals(now, span);
    let sum = totals
        .iter()
        .map(|(_, t)| history::total(*t))
        .fold(0u64, u64::saturating_add)
        .max(1);
    totals
        .into_iter()
        .map(|(k, t)| {
            let (name, category, how) = match k {
                Some((n, _)) if n == UNKNOWN_PROTOCOL => (n.as_str(), "", "-"),
                Some((n, guess)) => (
                    n.as_str(),
                    engine::protocol(n).map_or("", |p| p.category.as_str()),
                    if *guess { "guess" } else { "detected" },
                ),
                None => (OTHER, "", "-"),
            };
            ProtocolRow {
                name: name.to_string(),
                category: category.to_string(),
                down: bytes(t[0]),
                up: bytes(t[1]),
                value: history::total(t),
                max: sum,
                percent: percent(history::total(t), sum),
                how,
            }
        })
        .collect()
}

pub struct Sites {
    pub name: String,
    pub ip: String,
    pub link: String,
    pub rows: Vec<Row>,
}

pub struct Window {
    pub title: &'static str,
    /// WAN and LAN: down is "in", up is "out".
    pub links: Vec<Row>,
    pub devices: Vec<Row>,
    pub categories: Vec<Row>,
    pub protocols: Vec<ProtocolRow>,
    pub apps: Vec<Row>,
    pub domains: Vec<Row>,
    pub sites: Vec<Sites>,
}

pub struct DeviceWindow {
    pub title: &'static str,
    pub domains: Vec<Row>,
    pub apps: Vec<Row>,
    pub categories: Vec<Row>,
}

pub struct DeviceView {
    pub name: String,
    pub ip: String,
    pub outside: String,
    pub windows: Vec<DeviceWindow>,
}

#[derive(Template)]
#[template(path = "traffic.html")]
pub struct TrafficPage {
    pub notes: Vec<String>,
    pub speed: Vec<SpeedRow>,
    pub collecting: bool,
    pub accounting_off: bool,
    pub links_configured: bool,
    /// wan_if or lan_if is not set: WAN and LAN history is incomplete (the page says so).
    pub links_missing: bool,
    pub outside: Vec<OutsideRow>,
    pub windows: Vec<Window>,
    pub device: Option<DeviceView>,
    /// Set by `web.rs` when the page is rendered for a session.
    pub csrf: crate::web::Csrf,
}

impl TrafficPage {
    /// Shows the label of a labelled device in place of its name wherever the page names a device
    /// next to its address. Display only: the data stays keyed by address, and the template
    /// escapes the label.
    pub fn apply_labels(&mut self, labels: &crate::identity::IpLabels) {
        if labels.is_empty() {
            return;
        }
        let label_of = |ip: &str| ip.parse::<IpAddr>().ok().and_then(|ip| labels.get(&ip));
        for o in &mut self.outside {
            if let Some(l) = label_of(&o.ip) {
                o.name.clone_from(l);
            }
        }
        if let Some(d) = &mut self.device {
            if let Some(l) = label_of(&d.ip) {
                d.name.clone_from(l);
            }
        }
        for w in &mut self.windows {
            for r in w.devices.iter_mut().filter(|r| !r.link.is_empty()) {
                if let Some(l) = label_of(&r.detail) {
                    r.label.clone_from(l);
                }
            }
            for s in &mut w.sites {
                if let Some(l) = label_of(&s.ip) {
                    s.name.clone_from(l);
                }
            }
        }
    }
}

fn device_link(ip: &IpAddr) -> String {
    format!("/traffic?device={ip}")
}

fn device_name(stats: &Stats, ip: &IpAddr) -> String {
    stats.name_of(ip).unwrap_or("-").to_string()
}

fn outside_flag(stats: &Stats, ip: &IpAddr, now: u64) -> String {
    match stats.outside_dns(ip, now) {
        Some(dst) => format!("uses outside DNS ({dst})"),
        None => String::new(),
    }
}

/// One device that sent DNS past the router in the last 24 h.
pub struct OutsideRow {
    pub name: String,
    pub ip: String,
    pub link: String,
    /// The outside DNS server: address and port (`198.51.100.53:53`, `[2001:db8::53]:853`).
    pub server: String,
}

fn outside_rows(stats: &Stats, now: u64) -> Vec<OutsideRow> {
    let mut found: Vec<(&IpAddr, SocketAddr)> = stats
        .info
        .keys()
        .filter_map(|ip| Some((ip, stats.outside_dns(ip, now)?)))
        .collect();
    found.sort();
    found
        .into_iter()
        .map(|(ip, dst)| OutsideRow {
            name: device_name(stats, ip),
            ip: ip.to_string(),
            link: device_link(ip),
            server: dst.to_string(),
        })
        .collect()
}

/// Domain totals of one device (or all devices), with their app and category.
pub(crate) fn domain_totals<'a>(
    stats: &'a Stats,
    now: u64,
    span: u64,
    device: Option<&IpAddr>,
) -> Vec<DomainTotal<'a>> {
    // Per domain: app, category, bytes, and the mark of the entry with the most bytes.
    type Agg<'a> = (&'a str, &'a str, [u64; 2], u64, FlowMark<'a>);
    let mut agg: HashMap<&str, Agg> = HashMap::new();
    for ((ip, domain), e) in &stats.domains {
        if device.is_some_and(|d| d != ip) {
            continue;
        }
        let t = e.sum(now, span);
        let own = history::total(t);
        if own == 0 {
            continue;
        }
        let mark = FlowMark {
            protocol: e.mark.protocol.as_str(),
            guess: e.mark.guess,
            from: e.mark.from,
        };
        let a = agg.entry(domain.as_str()).or_insert((
            e.app.as_str(),
            e.category.as_str(),
            [0, 0],
            0,
            mark,
        ));
        a.2[0] += t[0];
        a.2[1] += t[1];
        if own > a.3 {
            a.3 = own;
            a.4 = mark;
        }
    }
    let mut out: Vec<_> = agg
        .into_iter()
        .map(|(d, (a, c, t, _, m))| (d, a, c, t, m))
        .collect();
    out.sort_by(|a, b| {
        history::total(b.3)
            .cmp(&history::total(a.3))
            .then(a.0.cmp(b.0))
    });
    out
}

/// A website: name, app, category, [down, up], and the protocol and name source of its flows.
type DomainTotal<'a> = (&'a str, &'a str, &'a str, [u64; 2], FlowMark<'a>);

fn domain_rows(list: &[DomainTotal<'_>], limit: usize) -> Vec<Row> {
    rows(
        list.iter()
            .take(limit)
            .map(|(d, a, c, t, m)| Item {
                protocol: if m.protocol.is_empty() {
                    String::new()
                } else {
                    protocol_text(m.protocol, m.guess)
                },
                named: match m.from {
                    NameFrom::Handshake => "name from handshake".to_string(),
                    NameFrom::EchOuter => "ECH outer name".to_string(),
                    NameFrom::Other => String::new(),
                },
                ..item(d.to_string(), format!("{a} ({c})"), *t)
            })
            .collect(),
    )
}

fn window(stats: &Stats, now: u64, title: &'static str, span: u64, links: bool) -> Window {
    let link_rows = if links {
        rows(vec![
            item("WAN".into(), String::new(), stats.wan.sum(now, span)),
            item("LAN".into(), String::new(), stats.lan.sum(now, span)),
        ])
    } else {
        Vec::new()
    };
    let top_devices = stats.devices.totals(now, span);
    let devices = rows(
        top_devices
            .iter()
            .take(TOP)
            .map(|(k, t)| match k {
                Some(ip) => Item {
                    link: device_link(ip),
                    flag: outside_flag(stats, ip, now),
                    ..item(device_name(stats, ip), ip.to_string(), *t)
                },
                None => item(OTHER.into(), "more devices".into(), *t),
            })
            .collect(),
    );
    let categories = rows(
        stats
            .categories
            .totals(now, span)
            .into_iter()
            .map(|(k, t)| {
                item(
                    k.map_or(OTHER, |c| c.as_str()).to_string(),
                    String::new(),
                    t,
                )
            })
            .collect(),
    );
    let apps = rows(
        stats
            .apps
            .totals(now, span)
            .into_iter()
            .take(TOP)
            .map(|(k, t)| {
                let (a, c) = k.map_or((OTHER, OTHER), |(a, c)| (a.as_str(), c.as_str()));
                item(a.to_string(), c.to_string(), t)
            })
            .collect(),
    );
    let domains = domain_rows(&domain_totals(stats, now, span, None), TOP);
    let sites = top_devices
        .iter()
        .filter_map(|(k, _)| *k)
        .take(TOP)
        .map(|ip| Sites {
            name: device_name(stats, ip),
            ip: ip.to_string(),
            link: device_link(ip),
            rows: domain_rows(&domain_totals(stats, now, span, Some(ip)), TOP_SITES),
        })
        .collect();
    Window {
        title,
        links: link_rows,
        devices,
        categories,
        protocols: protocol_rows(stats, now, span),
        apps,
        domains,
        sites,
    }
}

fn device_view(stats: &Stats, now: u64, ip: IpAddr) -> DeviceView {
    let windows = [("Last hour", HOUR), ("Last 24 hours", DAY)]
        .into_iter()
        .map(|(title, span)| {
            let list = domain_totals(stats, now, span, Some(&ip));
            let mut apps: HashMap<(&str, &str), [u64; 2]> = HashMap::new();
            let mut cats: HashMap<&str, [u64; 2]> = HashMap::new();
            for (_, a, c, t, _) in &list {
                let x = apps.entry((a, c)).or_default();
                x[0] += t[0];
                x[1] += t[1];
                let y = cats.entry(c).or_default();
                y[0] += t[0];
                y[1] += t[1];
            }
            let mut apps: Vec<_> = apps.into_iter().collect();
            apps.sort_by(|a, b| {
                history::total(b.1)
                    .cmp(&history::total(a.1))
                    .then(a.0.cmp(&b.0))
            });
            let mut cats: Vec<_> = cats.into_iter().collect();
            cats.sort_by(|a, b| {
                history::total(b.1)
                    .cmp(&history::total(a.1))
                    .then(a.0.cmp(b.0))
            });
            DeviceWindow {
                title,
                domains: domain_rows(&list, usize::MAX),
                apps: rows(
                    apps.into_iter()
                        .map(|((a, c), t)| item(a.to_string(), c.to_string(), t))
                        .collect(),
                ),
                categories: rows(
                    cats.into_iter()
                        .map(|(c, t)| item(c.to_string(), String::new(), t))
                        .collect(),
                ),
            }
        })
        .collect();
    DeviceView {
        name: device_name(stats, &ip),
        ip: ip.to_string(),
        outside: outside_flag(stats, &ip, now),
        windows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::parse_leases;
    use std::io::Cursor;

    /// 2026-12-11 10:00:00 UTC.
    const T0: u64 = 1_796_983_200;

    const LEASES: &str = "\
4102444800 00:00:5e:00:53:0a 192.0.2.10 host-a *
4102444800 00:00:5e:00:53:0b 192.0.2.11 host-b *
";

    const LOG: &str = "\
Dec 11 10:00:00 dnsmasq[1]: query[A] www.example.com from 192.0.2.10
Dec 11 10:00:00 dnsmasq[1]: reply www.example.com is <CNAME>
Dec 11 10:00:00 dnsmasq[1]: reply edge.cdn.example.net is 203.0.113.5
Dec 11 10:00:01 dnsmasq[1]: query[A] rr1.googlevideo.com from 192.0.2.10
Dec 11 10:00:01 dnsmasq[1]: reply rr1.googlevideo.com is 203.0.113.20
Dec 11 10:00:02 dnsmasq[1]: query[AAAA] video.example.org from 2001:db8::a
Dec 11 10:00:02 dnsmasq[1]: cached video.example.org is 2001:db8:ffff::50
";

    /// Conntrack at the second sample; the first sample has every byte count at 1.
    fn conntrack(k: u64) -> String {
        format!("\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=51000 dport=443 packets=10 bytes={a_up} src=203.0.113.5 dst=198.51.100.2 sport=443 dport=51000 packets=12 bytes={a_down} [ASSURED] mark=0 use=2
ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.10 dst=203.0.113.20 sport=51001 dport=443 packets=10 bytes={k} src=203.0.113.20 dst=198.51.100.2 sport=443 dport=51001 packets=12 bytes={y_down} [ASSURED] mark=0 use=2
ipv4     2 udp      17 29 src=192.0.2.11 dst=198.51.100.53 sport=40000 dport=53 packets=1 bytes={k} src=198.51.100.53 dst=198.51.100.2 sport=53 dport=40000 packets=1 bytes={k} mark=0 use=2
ipv4     2 udp      17 29 src=192.0.2.11 dst=203.0.113.77 sport=40001 dport=51820 packets=1 bytes={k} src=203.0.113.77 dst=198.51.100.2 sport=51820 dport=40001 packets=1 bytes={k} mark=0 use=2
ipv4     2 tcp      6 100 ESTABLISHED src=192.0.2.11 dst=203.0.113.53 sport=40002 dport=443 packets=1 bytes={k} src=203.0.113.53 dst=198.51.100.2 sport=443 dport=40002 packets=1 bytes={k} mark=0 use=2
ipv4     2 udp      17 29 src=192.0.2.10 dst=192.0.2.1 sport=40003 dport=53 packets=1 bytes={k} src=192.0.2.1 dst=192.0.2.10 sport=53 dport=40003 packets=1 bytes={k} mark=0 use=2
ipv4     2 tcp      6 100 ESTABLISHED src=203.0.113.99 dst=198.51.100.2 sport=40004 dport=22 packets=1 bytes={k} src=198.51.100.2 dst=203.0.113.99 sport=22 dport=40004 packets=1 bytes={k} mark=0 use=2
ipv4     2 tcp      6 100 ESTABLISHED src=192.0.2.12 dst=203.0.113.5 sport=40005 dport=443 packets=1 bytes={k} src=203.0.113.5 dst=192.0.2.12 sport=443 dport=40005 packets=1 bytes={k} mark=0 use=2
ipv6     10 tcp      6 300 ESTABLISHED src=2001:0db8:0000:0000:0000:0000:0000:000a dst=2001:0db8:ffff:0000:0000:0000:0000:0050 sport=50000 dport=443 packets=3 bytes={k} src=2001:0db8:ffff:0000:0000:0000:0000:0050 dst=2001:0db8:0000:0000:0000:0000:0000:000a sport=443 dport=50000 packets=4 bytes={v_down} [ASSURED] mark=0 use=2
",
            a_up = k * 1200,
            a_down = k * 15000,
            y_down = k * 900_000,
            v_down = k * 4000,
        )
    }

    const FIB: &str = "\
Main:
  +-- 0.0.0.0/0 3 0 5
     +-- 192.0.2.0/24 2 0 2
        |-- 192.0.2.0
           /24 link UNICAST
        |-- 192.0.2.1
           /32 host LOCAL
     |-- 198.51.100.2
        /32 host LOCAL
Local:
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
";

    const INET6: &str = "\
00000000000000000000000000000001 01 80 10 80 lo
20010db8000000000000000000000001 03 40 00 80 br-lan
fe800000000000000000000000000001 03 40 20 80 br-lan
20010db8eeee00000000000000000002 02 40 00 80 eth0
";

    const DEV0: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
  eth0: 1000000    1000    0    0    0     0          0         0   200000     500    0    0    0     0       0          0
br-lan:  300000     800    0    0    0     0          0         0   900000     900    0    0    0     0       0          0
";

    fn dev1() -> String {
        DEV0.replace("1000000 ", "9000000 ")
            .replace("200000 ", "700000 ")
    }

    fn local() -> LocalInfo {
        let mut l = parse_if_inet6(INET6, Some("eth0"));
        l.addrs.extend(parse_fib_trie(FIB));
        l
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        traffic: Traffic,
        lookups: Vec<Vec<IpAddr>>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let apps_file = dir.path().join("apps.toml");
        std::fs::write(&apps_file, "doh_resolvers = [\"203.0.113.53\"]\n").unwrap();
        let cfg = TrafficConfig {
            helper_socket: dir.path().join("none.sock"),
            leases_file: dir.path().join("leases"),
            query_log: dir.path().join("pihole.log"),
            history_dir: dir.path().join("history"),
            wan_if: Some("eth0".into()),
            lan_if: Some("br-lan".into()),
            apps_file,
            display_utc_offset: Default::default(),
        };
        let traffic = Traffic::new(cfg);
        let mut lookups = Vec::new();
        traffic.with_core(|core| {
            core.feed_log(
                &mut Cursor::new(LOG.as_bytes().to_vec()),
                LOG.len() as u64,
                None,
                0,
            )
            .unwrap();
            let mut fake = |ips: &[IpAddr]| {
                lookups.push(ips.to_vec());
                ips.iter()
                    .map(|i| {
                        let name =
                            (*i == ip("198.51.100.53")).then(|| "resolver.example.net".to_string());
                        (*i, name)
                    })
                    .collect()
            };
            for (k, t, dev) in [(1, T0, DEV0.to_string()), (2, T0 + 60, dev1())] {
                core.sample(
                    t,
                    SampleInput {
                        conntrack: Some(Ok(conntrack(k))),
                        handshakes: None,
                        leases: Some(parse_leases(LEASES)),
                        netdev: Some(netdev::parse(&dev)),
                        local: Some(local()),
                    },
                    &mut fake,
                );
            }
        });
        Fixture {
            _dir: dir,
            traffic,
            lookups,
        }
    }

    #[test]
    fn local_addresses_and_lan_prefixes() {
        let l = local();
        for a in [
            "192.0.2.1",
            "198.51.100.2",
            "127.0.0.1",
            "2001:db8::1",
            "::1",
        ] {
            assert!(l.addrs.contains(&ip(a)), "{a}");
        }
        assert!(!l.addrs.contains(&ip("192.0.2.0")));
        assert_eq!(l.v6_prefixes, vec![("2001:db8::1".parse().unwrap(), 64)]);
        let IpAddr::V6(a) = ip("2001:db8::a") else {
            panic!()
        };
        assert!(in_prefix(&a, &l.v6_prefixes[0].0, 64));
        let IpAddr::V6(b) = ip("2001:db8:ffff::50") else {
            panic!()
        };
        assert!(!in_prefix(&b, &l.v6_prefixes[0].0, 64));
    }

    #[test]
    fn flows_are_attributed_to_devices_with_growth_only() {
        let f = fixture();
        f.traffic.with_core(|core| {
            let s = &core.stats;
            let now = T0 + 60;
            let devices: HashMap<IpAddr, [u64; 2]> = s
                .devices
                .totals(now, HOUR)
                .into_iter()
                .map(|(k, t)| (*k.unwrap(), t))
                .collect();
            // host-a: growth from 1x to 2x of each counter; download = reply bytes.
            // Flow to the router itself (DNS to 192.0.2.1) is not counted.
            assert_eq!(devices[&ip("192.0.2.10")], [15000 + 900_000, 1200 + 1]);
            // host-b: three flows, 1 byte each way of growth.
            assert_eq!(devices[&ip("192.0.2.11")], [3, 3]);
            // IPv6 device in the LAN prefix.
            assert_eq!(devices[&ip("2001:db8::a")], [4000, 1]);
            // Not devices: the WAN host, and an address that is neither leased nor private.
            assert!(!devices.contains_key(&ip("203.0.113.99")));
            assert!(!devices.contains_key(&ip("192.0.2.12")));
            assert_eq!(devices.len(), 3);
            assert_eq!(s.name_of(&ip("192.0.2.10")), Some("host-a"));
            // WAN and LAN bytes from /proc/net/dev.
            assert_eq!(s.wan.sum(now, HOUR), [8_000_000, 500_000]);
            assert_eq!(s.lan.sum(now, HOUR), [0, 0]);
        });
    }

    #[test]
    fn every_flow_gets_an_app_and_category() {
        let f = fixture();
        f.traffic.with_core(|core| {
            let now = T0 + 60;
            let doms = domain_totals(&core.stats, now, HOUR, None);
            let find = |d: &str| *doms.iter().find(|x| x.0 == d).unwrap();
            // Through a CDN the domain is the name the device asked for.
            assert_eq!(find("www.example.com").1, "Web");
            assert_eq!(find("www.example.com").3, [15000, 1200]);
            assert_eq!(find("rr1.googlevideo.com").1, "YouTube");
            assert_eq!(find("rr1.googlevideo.com").2, "streaming");
            assert_eq!(find("video.example.org").2, "web");
            // No DNS answer: reverse lookup name, typed by port.
            assert_eq!(find("resolver.example.net").1, "DNS");
            // No DNS answer and no PTR: the bare address, typed by port.
            assert_eq!(find("203.0.113.77").1, "VPN");
            assert_eq!(find("203.0.113.77").2, "vpn");
            assert_eq!(find("203.0.113.53").1, "Web");
            let cats: HashSet<String> = core
                .stats
                .categories
                .totals(now, HOUR)
                .into_iter()
                .map(|(k, _)| k.unwrap().clone())
                .collect();
            for c in ["web", "streaming", "dns", "vpn"] {
                assert!(cats.contains(c), "{c}");
            }
        });
        // Only addresses without a DNS answer were looked up, once (then cached).
        assert_eq!(f.lookups.len(), 1);
        let mut asked = f.lookups[0].clone();
        asked.sort();
        assert_eq!(
            asked,
            vec![ip("198.51.100.53"), ip("203.0.113.53"), ip("203.0.113.77")]
        );
    }

    #[test]
    fn outside_dns_is_marked() {
        let f = fixture();
        f.traffic.with_core(|core| {
            let now = T0 + 60;
            // host-b queried 198.51.100.53:53 and the DoH resolver 203.0.113.53.
            assert!(core.stats.outside_dns(&ip("192.0.2.11"), now).is_some());
            // host-a only asked the router.
            assert_eq!(core.stats.outside_dns(&ip("192.0.2.10"), now), None);
        });
        // Without the router's addresses, port 53 cannot be judged; DoH still can.
        let mut core = Core::new(&TrafficConfig {
            apps_file: PathBuf::from("/nonexistent/apps.toml"),
            history_dir: PathBuf::from("/nonexistent/history"),
            ..TrafficConfig::default()
        });
        core.sample(
            T0,
            SampleInput {
                conntrack: Some(Ok(conntrack(1))),
                leases: Some(parse_leases(LEASES)),
                ..SampleInput::default()
            },
            &mut |_| Vec::new(),
        );
        assert_eq!(core.stats.outside_dns(&ip("192.0.2.10"), T0), None);
    }

    #[test]
    fn at_most_50_reverse_lookups_per_sample() {
        let mut core = Core::new(&TrafficConfig {
            apps_file: PathBuf::from("/nonexistent/apps.toml"),
            history_dir: PathBuf::from("/nonexistent/history"),
            ..TrafficConfig::default()
        });
        let lines = |k: u64| -> String {
            (0..120u32)
                .map(|i| format!("ipv4 2 tcp 6 100 ESTABLISHED src=192.0.2.10 dst=203.0.113.{} sport={} dport=443 bytes={} src=203.0.113.{} dst=198.51.100.2 sport=443 dport={} bytes={}\n", i % 250, 40000 + i, k, i % 250, 40000 + i, k * (i as u64 + 1)))
                .collect()
        };
        let mut asked = Vec::new();
        for (k, t) in [(1, T0), (2, T0 + 60)] {
            core.sample(
                t,
                SampleInput {
                    conntrack: Some(Ok(lines(k))),
                    leases: Some(parse_leases(LEASES)),
                    ..SampleInput::default()
                },
                &mut |ips| {
                    asked.push(ips.len());
                    ips.iter().map(|i| (*i, None)).collect()
                },
            );
        }
        assert_eq!(asked, vec![50]);
    }

    #[test]
    fn page_says_collecting_then_shows_traffic() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        let html = t
            .page_with(T0, Instant::now(), None, None)
            .render()
            .unwrap();
        assert!(html.contains("collecting"));
        assert!(html.contains("http-equiv=\"refresh\" content=\"5\""));
        let f = fixture();
        let start = Instant::now();
        let p0 = f
            .traffic
            .page_with(T0 + 60, start, Some(netdev::parse(DEV0)), None);
        assert!(p0.speed.is_empty());
        let page = f.traffic.page_with(
            T0 + 65,
            start + Duration::from_secs(5),
            Some(netdev::parse(&dev1())),
            None,
        );
        assert!(!page.collecting);
        let html = page.render().unwrap();
        for text in [
            "<h1>Traffic</h1>",
            "WAN (eth0)",
            "12.8 Mbit/s", // 8 MB in 5 s
            "Last hour",
            "Last 24 hours",
            "host-a",
            "192.0.2.10",
            "href=\"/traffic?device=192.0.2.10\"",
            "Traffic by category",
            "streaming",
            "YouTube",
            "rr1.googlevideo.com",
            "www.example.com",
            "uses outside DNS (",
            "<th>Outside DNS server</th>",
            "<td>203.0.113.53:443</td>",
            "<meter",
            "915.0 kB",
        ] {
            assert!(html.contains(text), "missing {text}");
        }
        assert!(!html.to_lowercase().contains("<script"));
        assert!(!html.contains("style="));
    }

    fn input(k: u64, dev: &str) -> SampleInput {
        SampleInput {
            conntrack: Some(Ok(conntrack(k))),
            handshakes: None,
            leases: Some(parse_leases(LEASES)),
            netdev: Some(netdev::parse(dev)),
            local: Some(local()),
        }
    }

    fn device_totals(stats: &Stats, now: u64) -> HashMap<IpAddr, [u64; 2]> {
        stats
            .devices
            .totals(now, HOUR)
            .into_iter()
            .map(|(k, t)| (*k.unwrap(), t))
            .collect()
    }

    /// The reset empties the statistics, names, lookups and history files; the first sample
    /// after it shows no spike (devices: only a starting point; WAN: the growth since the
    /// sample before the reset), and the next hourly line holds only what was counted after
    /// the reset.
    #[test]
    fn reset_then_first_sample_has_no_spike_and_next_hour_is_written() {
        let f = fixture();
        let dir = f._dir.path().join("history");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("2026-12-10.jsonl"), "{\"hour\":\"past\"}\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "kept\n").unwrap();
        // Before: counted, named, looked up.
        f.traffic.with_core(|core| {
            assert!(!device_totals(&core.stats, T0 + 60).is_empty());
            assert!(core.dns.lookup(&ip("203.0.113.5")).is_some());
            assert!(core.rdns.get(&ip("198.51.100.53")).is_some());
            assert_eq!(core.status.counted, 1);
        });

        let d = f.traffic.reset();
        assert_eq!((d.files, d.failed, d.dir_refused), (1, 0, false));
        assert!(!dir.join("2026-12-10.jsonl").exists());
        assert!(dir.join("notes.txt").is_file());
        f.traffic.with_core(|core| {
            let s = &core.stats;
            assert!(device_totals(s, T0 + 60).is_empty());
            assert_eq!(s.wan.sum(T0 + 60, HOUR), [0, 0]);
            assert_eq!(s.lan.sum(T0 + 60, HOUR), [0, 0]);
            assert!(s.apps.totals(T0 + 60, HOUR).is_empty());
            assert!(s.categories.totals(T0 + 60, HOUR).is_empty());
            assert!(domain_totals(s, T0 + 60, HOUR, None).is_empty());
            assert_eq!(s.name_of(&ip("192.0.2.10")), None);
            assert!(core.dns.lookup(&ip("203.0.113.5")).is_none());
            assert!(core.rdns.get(&ip("198.51.100.53")).is_none());
            assert_eq!(core.names.len(), 0);
            assert_eq!(core.status.counted, 0);
            assert!(!core.status.primed);
            // Kept: the last interface counters and the app list.
            assert!(core.last_netdev.is_some());
            assert!(core.apps.is_doh_resolver(&ip("203.0.113.53")));
        });

        // First sample after the reset: every flow counter is 100 times its first value, as
        // after a long time; WAN in grew 500 kB since the last sample before the reset.
        let dev2 = dev1().replace("9000000 ", "9500000 ");
        let dev3 = dev1().replace("9000000 ", "9600000 ");
        let mut no_lookup = |ips: &[IpAddr]| ips.iter().map(|i| (*i, None)).collect();
        f.traffic.with_core(|core| {
            core.sample(T0 + 120, input(100, &dev2), &mut no_lookup);
            assert!(device_totals(&core.stats, T0 + 120).is_empty());
            assert_eq!(core.stats.wan.sum(T0 + 120, HOUR), [500_000, 0]);
            assert_eq!(core.status.counted, 0);
            // The next sample counts one step of growth, like any other.
            core.sample(T0 + 180, input(101, &dev3), &mut no_lookup);
            let devices = device_totals(&core.stats, T0 + 180);
            assert_eq!(devices[&ip("192.0.2.10")], [15000 + 900_000, 1200 + 1]);
            assert_eq!(core.stats.wan.sum(T0 + 180, HOUR), [600_000, 0]);
            assert_eq!(core.status.counted, 1);
            // 11:00: the hour of the reset is written, with what was counted since.
            core.sample(T0 + HOUR, input(102, &dev3), &mut no_lookup);
        });
        let today = std::fs::read_to_string(dir.join("2026-12-11.jsonl")).unwrap();
        let lines: Vec<&str> = today.lines().collect();
        assert_eq!(lines.len(), 1, "{today}");
        let rec: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(rec["hour"], "2026-12-11T10:00Z");
        assert_eq!(rec["wan"]["in"], 600_000);
        let host_a = rec["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["ip"] == "192.0.2.10")
            .unwrap();
        assert_eq!(host_a["down"], 915_000);
        assert_eq!(host_a["up"], 1201);
        // No line for the deleted past.
        assert!(!dir.join("2026-12-10.jsonl").exists());
    }

    /// A sample prepared before a reset and finished after it counts nothing and stores none
    /// of its lookups.
    #[test]
    fn a_sample_prepared_before_a_reset_is_not_counted() {
        let f = fixture();
        f.traffic.with_core(|core| {
            let pending = core.prepare(T0 + 120, input(3, &dev1()));
            assert!(pending.counts && !pending.counted.is_empty());
            core.reset();
            core.finish(
                pending,
                vec![(ip("203.0.113.77"), Some("late.example.net".to_string()))],
            );
            assert!(device_totals(&core.stats, T0 + 120).is_empty());
            assert!(core.rdns.get(&ip("203.0.113.77")).is_none());
            assert_eq!(core.status.counted, 0);
        });
    }

    /// Right after a reset both pages render and say they are collecting; the 30-day view has
    /// no file to read.
    #[test]
    fn pages_say_collecting_after_a_reset() {
        let f = fixture();
        f.traffic.reset();
        let page = f.traffic.page_with(T0 + 61, Instant::now(), None, None);
        assert!(page.collecting);
        assert!(page.render().unwrap().contains("collecting"));
        let trends = f.traffic.trends_at(T0 + 61, None).render().unwrap();
        // The chart under the summary has no data but the live hour; no device has traffic.
        assert!(trends.contains("class=\"bar no-data\""), "{trends}");
        assert!(trends.contains("No device traffic in the last 24 hours yet"));
        assert!(trends.contains("Last updated "), "{trends}");
    }

    /// Writes yesterday's history file (two hours) under the fixture's history directory.
    fn yesterday_file(t: &Traffic) {
        day_file(t, 1);
    }

    /// The same two hours in the file of the day `back` days before T0.
    fn day_file(t: &Traffic, back: u64) {
        let dir = &t.0.cfg.history_dir;
        std::fs::create_dir_all(dir).unwrap();
        let day = history::date_of(T0 - back * DAY);
        let text: String = [(5, 7_000_000u64), (6, 900)]
            .iter()
            .map(|(h, b)| {
                format!(
                    "{{\"hour\":\"{day}T{h:02}:00Z\",\"wan\":{{\"in\":{b},\"out\":{}}},\"devices\":[{{\"ip\":\"192.0.2.10\",\"name\":\"host-a\",\"down\":{b},\"up\":3}},{{\"ip\":\"2001:db8::a\",\"down\":5,\"up\":5}}]}}\n",
                    b / 10
                )
            })
            .collect();
        std::fs::write(dir.join(format!("{day}.jsonl")), text).unwrap();
    }

    fn error(t: &Traffic) -> Option<String> {
        t.with_core(|c| c.status.history_error.clone())
    }

    /// Bar 1: the files are read once, at the sampler's first run; each hour's line is
    /// appended and one snapshot built; a page request reads no file and builds nothing.
    #[test]
    fn a_request_after_the_hour_reads_no_file_and_starts_no_build() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        // Before the first run: an empty snapshot, and the page says the files are being read.
        let page = t.trends_at(T0 + 90, None);
        assert!(page.notes.iter().any(|n| n.starts_with("Reading")));
        assert_eq!((t.daily_reads(), t.builds()), (0, 0));
        t.sample_empty_at(T0 + 120);
        assert_eq!((t.daily_reads(), t.builds()), (1, 1));
        let first = t.snapshot();
        assert!(first.loaded);
        assert_eq!(first.daily.hours.len(), 2);
        assert_eq!(first.built_at, T0 + 120);
        // The same hour, no line: nothing to do.
        t.sample_empty_at(T0 + 180);
        assert_eq!((t.daily_reads(), t.builds()), (1, 1));
        // The next hour: hour 10's line is written, appended and one snapshot built.
        t.sample_empty_at(T0 + HOUR + 60);
        assert_eq!((t.daily_reads(), t.builds()), (1, 2));
        let snap = t.snapshot();
        assert_eq!(snap.daily.hours.last().unwrap().hour, T0 / HOUR);
        assert_eq!(snap.daily.hours.len(), 3);
        assert_eq!(snap.today, (T0 / DAY) as i64);
        assert_eq!(snap.days.last().unwrap().present, 1);
        // Requests after the hour: no read, no build; they see the hour just added.
        for k in 0..5 {
            let page = t.trends_at(T0 + HOUR + 70 + k, None);
            assert!(page.notes.iter().all(|n| !n.starts_with("Reading")));
            page.render().unwrap();
        }
        let q = crate::trends::Query {
            range: crate::trends::Range::D30,
            ..crate::trends::Query::default()
        };
        t.trends_with(T0 + HOUR + 90, &q).render().unwrap();
        assert_eq!((t.daily_reads(), t.builds()), (1, 2));
        // The files may go: a request still answers from the snapshot.
        std::fs::remove_dir_all(&t.0.cfg.history_dir).unwrap();
        // The heatmap is built from the snapshot on top of the page `trends_from` makes.
        let mut after = t.trends_with(T0 + HOUR + 95, &q);
        after.heat = None;
        let after = after.render().unwrap();
        let before = t.trends_from(&snap, T0 + HOUR + 95, &q).render().unwrap();
        assert_eq!(after, before);
        assert_eq!((t.daily_reads(), t.builds()), (1, 2));
    }

    /// Bar 2: a build that fails, or one still running, leaves the previous snapshot served.
    #[test]
    fn a_blocked_or_failed_build_serves_the_previous_snapshot() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        t.load_history_now(T0 + 120);
        let first = t.snapshot();
        // Failed: the previous snapshot stays, the error shows as the history note.
        t.set_build_hook(Some(Box::new(|| Err("test failure".to_string()))));
        t.sample_empty_at(T0 + HOUR + 60);
        assert!(Arc::ptr_eq(&first, &t.snapshot()));
        assert_eq!(t.builds(), 1);
        let e = error(t).unwrap();
        assert!(e.contains("test failure"), "{e}");
        let html = t
            .page_with(T0 + HOUR + 70, Instant::now(), None, None)
            .render()
            .unwrap();
        assert!(html.contains("test failure"), "{html}");
        // The next sample reads the files again: the hour the failed update missed is back
        // from its file, without a restart, and the note is gone.
        t.sample_empty_at(T0 + HOUR + 120);
        assert_eq!((t.daily_reads(), t.builds()), (2, 2));
        assert_eq!(error(t), None);
        let first = t.snapshot();
        assert_eq!(first.daily.hours.last().unwrap().hour, T0 / HOUR);
        // Blocked: a request while the build waits gets the previous snapshot at once.
        let (started_tx, started) = std::sync::mpsc::channel::<()>();
        let (go, go_rx) = std::sync::mpsc::channel::<()>();
        let go_rx = Mutex::new(go_rx);
        t.set_build_hook(Some(Box::new(move || {
            started_tx.send(()).unwrap();
            go_rx.lock().unwrap().recv().unwrap();
            Ok(())
        })));
        let sampler = {
            let t = t.clone();
            std::thread::spawn(move || t.sample_empty_at(T0 + 2 * HOUR + 60))
        };
        started.recv().unwrap();
        let during = t.trends_at(T0 + 2 * HOUR + 61, None);
        assert!(Arc::ptr_eq(&first, &t.snapshot()));
        assert_eq!(t.builds(), 2);
        assert!(during.notes.iter().all(|n| !n.starts_with("Reading")));
        go.send(()).unwrap();
        sampler.join().unwrap();
        // Done: the new snapshot has the hour written now; the note is gone.
        let snap = t.snapshot();
        assert!(!Arc::ptr_eq(&first, &snap));
        assert_eq!((t.daily_reads(), t.builds()), (2, 3));
        assert_eq!(snap.daily.hours.last().unwrap().hour, T0 / HOUR + 1);
        assert_eq!(error(t), None);
    }

    /// Bar 4: the page from the snapshot, kept current hour by hour, is the page a fresh read
    /// of the files gives (summary, chart and device section).
    #[test]
    fn the_page_from_the_snapshot_is_the_page_from_the_files() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        t.sample_empty_at(T0 + 120);
        for k in 1..=5 {
            t.sample_empty_at(T0 + k * HOUR + 60);
        }
        assert_eq!(t.snapshot().daily.hours.len(), 2 + 5);
        let now = T0 + 5 * HOUR + 90;
        let fresh = snapshot::build(
            crate::daily::read(&t.0.cfg.history_dir, now),
            now,
            t.0.cfg.display_utc_offset,
        );
        let mut queries = Vec::new();
        for range in crate::trends::Range::ALL {
            for device in [None, Some(ip("192.0.2.10")), Some(ip("2001:db8::a"))] {
                queries.push(crate::trends::Query {
                    range,
                    device,
                    ..crate::trends::Query::default()
                });
            }
        }
        for q in &queries {
            let snap = t.snapshot();
            let a = t.trends_from(&snap, now, q).render().unwrap();
            let mut b = t.trends_with(now, q);
            b.heat = None;
            let b = b.render().unwrap();
            let c = t.trends_from(&fresh, now, q).render().unwrap();
            assert_eq!(a, b);
            assert_eq!(b, c, "{q:?}");
        }
        assert_eq!(t.daily_reads(), 1);
    }

    /// A reset publishes an empty, loaded snapshot, and a line written before it is not taken.
    #[test]
    fn a_reset_empties_the_snapshot_and_drops_a_line_from_before_it() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        t.load_history_now(T0 + 120);
        let resets = t.with_core(|c| c.resets);
        t.reset_at(T0 + 130);
        let snap = t.snapshot();
        assert!(snap.loaded && snap.daily.hours.is_empty());
        let line = "{\"hour\":\"2026-12-11T09:00Z\",\"wan\":{\"in\":1,\"out\":1},\"devices\":[]}";
        t.update_history(T0 + HOUR, Some(line.to_string()), resets);
        assert!(t.snapshot().daily.hours.is_empty());
        // A line from after the reset is taken.
        t.update_history(T0 + 2 * HOUR, Some(line.to_string()), resets + 1);
        assert_eq!(t.snapshot().daily.hours.len(), 1);
        assert_eq!(t.daily_reads(), 1);
    }

    /// A Traffic with no samples yet (the board just started).
    fn fresh(dir: &tempfile::TempDir) -> Traffic {
        Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            query_log: dir.path().join("pihole.log"),
            helper_socket: dir.path().join("none.sock"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        })
    }

    /// A board without a clock battery starts in 1970, then NTP sets the clock: the history of
    /// the last 30 days appears at the next sample, without a restart, read once.
    #[test]
    fn a_clock_set_after_start_reads_the_history_again() {
        let dir = tempfile::tempdir().unwrap();
        let t = fresh(&dir);
        yesterday_file(&t);
        day_file(&t, 20);
        t.sample_empty_at(1_000);
        let early = t.snapshot();
        assert!(early.loaded && early.daily.hours.is_empty());
        assert_eq!(t.daily_reads(), 1);
        // Later the same 1970 hour: nothing read.
        t.sample_empty_at(1_060);
        assert_eq!(t.daily_reads(), 1);
        // NTP: the clock jumps to the real time.
        t.sample_empty_at(T0 + 60);
        assert_eq!(t.daily_reads(), 2);
        let snap = t.snapshot();
        // The four hours of the two files (and the hour the sample just wrote).
        let old = snap.daily.hours.iter().filter(|h| h.hour < T0 / DAY * 24);
        assert_eq!(old.count(), 4);
        assert_eq!(
            snap.daily.hours.first().unwrap().hour,
            (T0 - 20 * DAY) / DAY * 24 + 5
        );
        assert_eq!(snap.today, (T0 / DAY) as i64);
        // One read per step: the next samples append as usual.
        t.sample_empty_at(T0 + 120);
        t.sample_empty_at(T0 + HOUR + 60);
        assert_eq!(t.daily_reads(), 2);
        // A wait of up to a day is no step; past a day is.
        assert!(!clock_stepped(Some(10), 10 + 24));
        assert!(clock_stepped(Some(10), 10 + 25));
        assert!(clock_stepped(Some(10), 9));
        assert!(!clock_stepped(None, 0));
    }

    /// The clock steps back a day: the files are read again for the earlier time; nothing
    /// panics, and the page renders.
    #[test]
    fn a_clock_stepped_back_reads_the_history_again() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        day_file(t, 2);
        t.sample_empty_at(T0 + 120);
        t.sample_empty_at(T0 + HOUR + 60);
        assert_eq!((t.daily_reads(), t.snapshot().daily.hours.len()), (1, 5));
        let back = T0 - DAY + 60;
        t.sample_empty_at(back);
        assert_eq!(t.daily_reads(), 2);
        let snap = t.snapshot();
        assert_eq!(snap.today, (T0 / DAY) as i64 - 1);
        let fresh = crate::daily::read(&t.0.cfg.history_dir, back);
        assert_eq!(snap.daily.hours, fresh.hours);
        assert!(snap.daily.hours.iter().all(|h| h.hour <= back / HOUR));
        t.trends_at(back + 10, None).render().unwrap();
        // The same hour again: no further read.
        t.sample_empty_at(back + 60);
        assert_eq!(t.daily_reads(), 2);
    }

    /// A line that cannot be appended: the previous snapshot stays with the note, and the
    /// next sample reads the files again, so the hour shows from its file.
    #[test]
    fn a_failed_append_brings_the_hour_back_from_its_file() {
        let f = fixture();
        let t = &f.traffic;
        yesterday_file(t);
        t.load_history_now(T0 + 120);
        let first = t.snapshot();
        // Hour 9 of today is in its file.
        let dir = &t.0.cfg.history_dir;
        let today = history::date_of(T0);
        std::fs::write(
            dir.join(format!("{today}.jsonl")),
            format!(
                "{{\"hour\":\"{today}T09:00Z\",\"wan\":{{\"in\":4,\"out\":4}},\"devices\":[]}}\n"
            ),
        )
        .unwrap();
        let resets = t.with_core(|c| c.resets);
        t.update_history(T0 + HOUR + 60, Some("not json".to_string()), resets);
        assert!(Arc::ptr_eq(&first, &t.snapshot()));
        assert!(error(t).unwrap().contains("not updated"));
        t.update_history(T0 + HOUR + 120, None, resets);
        assert_eq!(t.daily_reads(), 2);
        assert_eq!(error(t), None);
        let snap = t.snapshot();
        assert_eq!(snap.daily.hours.last().unwrap().hour, T0 / HOUR - 1);
        assert_eq!(snap.daily.hours.last().unwrap().wan, [4, 4]);
    }

    #[test]
    fn device_page_lists_its_domains_apps_and_categories() {
        let f = fixture();
        let page = f
            .traffic
            .page_with(T0 + 60, Instant::now(), None, Some(ip("192.0.2.11")));
        let d = page.device.as_ref().unwrap();
        assert_eq!(d.name, "host-b");
        assert!(d.outside.starts_with("uses outside DNS"));
        let html = page.render().unwrap();
        for text in [
            "host-b",
            "resolver.example.net",
            "203.0.113.77",
            "VPN",
            "vpn",
            "dns",
            "Websites",
        ] {
            assert!(html.contains(text), "missing {text}");
        }
        assert!(!html.contains("rr1.googlevideo.com"));
    }

    #[test]
    fn byte_counting_off_is_said_instead_of_zeros() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        let no_bytes = "ipv4 2 tcp 6 100 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=1 dport=443 src=203.0.113.5 dst=198.51.100.2 sport=443 dport=1 mark=0 use=2\n";
        t.with_core(|core| {
            for now in [T0, T0 + 60] {
                core.sample(
                    now,
                    SampleInput {
                        conntrack: Some(Ok(no_bytes.to_string())),
                        ..SampleInput::default()
                    },
                    &mut |_| Vec::new(),
                );
            }
        });
        let page = t.page_with(T0 + 60, Instant::now(), None, None);
        assert!(page.accounting_off);
        assert!(page.windows.is_empty());
        let html = page.render().unwrap();
        assert!(html.contains("net.netfilter.nf_conntrack_acct=0"));
        assert!(!html.contains("0 B"));
    }

    #[test]
    fn cut_answer_counts_as_a_partial_sample() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        t.with_core(|core| {
            for (k, now) in [(1, T0), (2, T0 + 60)] {
                let text = format!("{}{}\n", conntrack(k), conntrack::TRUNCATED_MARKER);
                core.sample(
                    now,
                    SampleInput {
                        conntrack: Some(Ok(text)),
                        leases: Some(parse_leases(LEASES)),
                        ..SampleInput::default()
                    },
                    &mut |_| Vec::new(),
                );
            }
            // The flows in the cut answer are still counted.
            assert!(!core.stats.devices.totals(T0 + 60, HOUR).is_empty());
        });
        let html = t
            .page_with(T0 + 60, Instant::now(), None, None)
            .render()
            .unwrap();
        assert!(html.contains("Partial sample"));
        assert!(html.contains("(2 partial samples since start, including the last one)"));
        assert!(html.contains("connections already open then"));
        assert!(html.contains("needs wan_if and lan_if"));
    }

    #[test]
    fn helper_failure_is_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        t.with_core(|core| {
            core.sample(
                T0,
                SampleInput {
                    conntrack: Some(Err("helper: command failed".into())),
                    ..SampleInput::default()
                },
                &mut |_| Vec::new(),
            )
        });
        let html = t
            .page_with(T0, Instant::now(), None, None)
            .render()
            .unwrap();
        assert!(html.contains("Connection data is unavailable (helper: command failed)."));
        assert!(html.contains("collecting"));
    }

    #[test]
    fn page_with_many_devices_renders_quickly_and_memory_stays_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        // 200 devices in the LAN prefix 2001:db8::/64 (so they count without leases), 30
        // domains each in 2001:db8:ffff::/48, with DNS answers for half the destinations.
        let mut log = String::new();
        for d in 0..3000u32 {
            log.push_str(&format!(
                "Dec 11 10:00:00 dnsmasq[1]: reply site{d}.example.com is 2001:db8:ffff::{d:x}\n"
            ));
        }
        let ct = |k: u64| -> String {
            let mut s = String::new();
            for dev in 0..200u32 {
                for j in 0..30u32 {
                    let d = (dev * 30 + j) % 6000;
                    s.push_str(&format!(
                        "ipv6 10 tcp 6 100 ESTABLISHED src=2001:db8::{:x} dst=2001:db8:ffff::{d:x} sport={} dport=443 bytes={} src=2001:db8:ffff::{d:x} dst=2001:db8::{:x} sport=443 dport={} bytes={}\n",
                        0x100 + dev, 1024 + j, k * 10, 0x100 + dev, 1024 + j, k * 1000
                    ));
                }
            }
            s
        };
        t.with_core(|core| {
            core.feed_log(
                &mut Cursor::new(log.clone().into_bytes()),
                log.len() as u64,
                None,
                0,
            )
            .unwrap();
            for (k, now) in [(1, T0), (2, T0 + 60), (3, T0 + 120)] {
                core.sample(
                    now,
                    SampleInput {
                        conntrack: Some(Ok(ct(k))),
                        local: Some(local()),
                        ..SampleInput::default()
                    },
                    &mut |ips| ips.iter().map(|i| (*i, None)).collect(),
                );
            }
            let s = &core.stats;
            assert_eq!(s.devices.len(), history::MAX_DEVICES);
            assert!(s.devices.has_other());
            assert!(s.apps.len() <= history::MAX_APPS);
            assert!(s.domains.len() <= history::MAX_DOMAINS + 1);
            for r in s
                .devices
                .rings()
                .chain(s.apps.rings())
                .chain(s.categories.rings())
            {
                assert_eq!(r.capacity(), history::DAY_MINUTES);
            }
            assert!(core.dns.len() <= crate::dnslog::MAX_ANSWERS);
            assert!(core.rdns.len() <= rdns::MAX_CACHE);
            assert!(core.tracker.len() <= conntrack::MAX_FLOWS);
        });
        let start = Instant::now();
        let html = t
            .page_with(T0 + 120, Instant::now(), None, None)
            .render()
            .unwrap();
        let detail = t
            .page_with(T0 + 120, Instant::now(), None, Some(ip("2001:db8::100")))
            .render()
            .unwrap();
        let took = start.elapsed();
        assert!(took < Duration::from_millis(300), "took {took:?}");
        assert!(html.contains("href=\"/traffic?device=2001:db8::"));
        assert!(html.contains("more devices"));
        assert!(detail.contains("2001:db8::100"));
        assert!(detail.contains("Websites"));
    }

    #[test]
    fn device_parameter() {
        assert_eq!(
            device_param(Some("device=192.0.2.10")),
            Some(ip("192.0.2.10"))
        );
        assert_eq!(
            device_param(Some("x=1&device=2001%3Adb8%3A%3Aa")),
            Some(ip("2001:db8::a"))
        );
        assert_eq!(
            device_param(Some("device=2001:db8::a")),
            Some(ip("2001:db8::a"))
        );
        assert_eq!(device_param(Some("device=../etc")), None);
        assert_eq!(device_param(Some("device=<b>")), None);
        assert_eq!(device_param(None), None);
    }

    #[test]
    fn units() {
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_500), "1.5 kB");
        assert_eq!(bytes(2_000_000), "2.0 MB");
        assert_eq!(bytes(3_210_000_000), "3.2 GB");
        assert_eq!(bits(500.0), "500 bit/s");
        assert_eq!(bits(12_800_000.0), "12.8 Mbit/s");
        assert_eq!(bits(2.5e9), "2.5 Gbit/s");
    }

    #[tokio::test]
    async fn sampler_runs_at_once_and_then_every_period() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = count.clone();
        let run = every(Duration::from_millis(30), move || {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let _ = tokio::time::timeout(Duration::from_millis(200), run).await;
        let n = count.load(std::sync::atomic::Ordering::SeqCst);
        assert!(n >= 2, "ran {n} times");
        assert_eq!(SAMPLE_EVERY, Duration::from_secs(60));
    }

    /// Conntrack lines for host-b (192.0.2.11), which asks an outside resolver.
    fn host_b_flows(k: u64) -> String {
        let line = |proto: &str, num: u8, dst: &str, sport: u16, dport: u16| {
            format!(
                "ipv4 2 {proto} {num} 100 ESTABLISHED src=192.0.2.11 dst={dst} sport={sport} \
                 dport={dport} packets=1 bytes={k} src={dst} dst=198.51.100.2 sport={dport} \
                 dport={sport} packets=1 bytes={} mark=0 use=2\n",
                k * 1000
            )
        };
        [
            line("udp", 17, "198.51.100.53", 40000, 53),
            line("tcp", 6, "203.0.113.80", 40010, 443),
            line("udp", 17, "203.0.113.81", 40011, 443),
            line("tcp", 6, "203.0.113.5", 40012, 443),
            line("tcp", 6, "203.0.113.5", 40013, 443),
            line("tcp", 6, "203.0.113.90", 40014, 443),
            line("tcp", 6, "203.0.113.91", 40015, 443),
        ]
        .concat()
    }

    /// The `handshakes` answer for host-b's flows: TLS hellos, an ECH hello and the RFC 9001
    /// QUIC Initial (server name example.com).
    fn host_b_handshakes() -> String {
        use pfarm_classify::fixtures::{self as fx, Hello};
        let tls = |dst: [u8; 4], sport: u16, hello: Hello| {
            fx::ipv4(
                fx::TCP,
                [192, 0, 2, 11],
                dst,
                sport,
                443,
                &fx::record(&fx::hello(&hello)),
            )
        };
        let ech = || Hello {
            ech: true,
            ..Hello::named("public.example.net")
        };
        let quic = fx::unhex(pfarm_classify::rfc_vectors::V1_CLIENT_INITIAL);
        let packets = [
            tls([203, 0, 113, 80], 40010, Hello::named("video.example.com")),
            fx::ipv4(
                fx::UDP,
                [192, 0, 2, 11],
                [203, 0, 113, 81],
                40011,
                443,
                &quic,
            ),
            tls([203, 0, 113, 5], 40012, Hello::named("app.example.org")),
            tls([203, 0, 113, 5], 40013, ech()),
            tls([203, 0, 113, 90], 40014, ech()),
        ];
        let mut out = format!(
            "handshakes capture=on packets={} dropped=0\n",
            packets.len()
        );
        for p in packets {
            for b in p {
                out.push_str(&format!("{b:02x}"));
            }
            out.push('\n');
        }
        out
    }

    /// Two samples of host-b's flows; returns the core and the reverse lookups asked.
    fn host_b_core(handshakes: Option<String>) -> (Core, Vec<IpAddr>) {
        let mut core = Core::new(&TrafficConfig {
            apps_file: PathBuf::from("/nonexistent/apps.toml"),
            history_dir: PathBuf::from("/nonexistent/history"),
            ..TrafficConfig::default()
        });
        core.feed_log(
            &mut Cursor::new(LOG.as_bytes().to_vec()),
            LOG.len() as u64,
            None,
            0,
        )
        .unwrap();
        let mut asked = Vec::new();
        for (k, t, shakes) in [(1, T0, handshakes), (2, T0 + 60, None)] {
            core.sample(
                t,
                SampleInput {
                    conntrack: Some(Ok(host_b_flows(k))),
                    handshakes: shakes.map(Ok),
                    leases: Some(parse_leases(LEASES)),
                    local: Some(local()),
                    ..SampleInput::default()
                },
                &mut |ips| {
                    asked.extend_from_slice(ips);
                    ips.iter()
                        .map(|i| {
                            (
                                *i,
                                Some(format!(
                                    "rdns-{}.example.net",
                                    i.to_string().replace('.', "-")
                                )),
                            )
                        })
                        .collect()
                },
            );
        }
        asked.sort();
        (core, asked)
    }

    #[test]
    fn device_with_outside_dns_gets_websites_named_from_handshakes() {
        let host_b = ip("192.0.2.11");
        let now = T0 + 60;
        let (core, asked) = host_b_core(Some(host_b_handshakes()));
        assert!(core.stats.outside_dns(&host_b, now).is_some());
        let doms: Vec<&str> = domain_totals(&core.stats, now, HOUR, Some(&host_b))
            .into_iter()
            .map(|d| d.0)
            .collect();
        for name in [
            // Named by its TLS ClientHello and its QUIC Initial: the DNS log knows neither.
            "video.example.com",
            "example.com",
            // Handshake name first, even where the DNS log has another name for the address.
            "app.example.org",
            // An ECH outer name ranks after the DNS log...
            "www.example.com",
            // ...and before reverse DNS.
            "public.example.net",
            // No handshake, no DNS log: reverse DNS.
            "rdns-203-0-113-91.example.net",
            "rdns-198-51-100-53.example.net",
        ] {
            assert!(doms.contains(&name), "{name} not in {doms:?}");
        }
        assert_eq!(doms.len(), 7, "{doms:?}");
        // Flows named by a handshake are not looked up.
        assert_eq!(asked, vec![ip("198.51.100.53"), ip("203.0.113.91")]);

        // Without captured handshakes the same device's websites are only reverse DNS names.
        let (core, asked) = host_b_core(None);
        let doms: Vec<&str> = domain_totals(&core.stats, now, HOUR, Some(&host_b))
            .into_iter()
            .map(|d| d.0)
            .collect();
        for name in [
            "video.example.com",
            "example.com",
            "app.example.org",
            "public.example.net",
        ] {
            assert!(!doms.contains(&name), "{name}");
        }
        assert!(doms.contains(&"rdns-203-0-113-80.example.net"));
        assert_eq!(asked.len(), 5);
    }

    #[test]
    fn bytes_are_totalled_per_protocol() {
        let now = T0 + 60;
        let totals = |core: &Core| -> HashMap<(String, bool), [u64; 2]> {
            core.stats
                .protocols
                .totals(now, HOUR)
                .into_iter()
                .map(|(k, t)| (k.cloned().unwrap_or((OTHER.to_string(), true)), t))
                .collect()
        };
        let key = |n: &str, guess: bool| (n.to_string(), guess);
        // Four TLS hellos and a QUIC Initial were captured; the fifth TLS flow (port 443) and
        // the DNS flow (port 53) are guessed from their ports, and kept apart from the
        // detections. Each flow grew 1000 down, 1 up.
        let (core, _) = host_b_core(Some(host_b_handshakes()));
        let t = totals(&core);
        assert_eq!(t.get(&key("TLS", false)), Some(&[4000, 4]), "{t:?}");
        assert_eq!(t.get(&key("TLS", true)), Some(&[1000, 1]), "{t:?}");
        assert_eq!(t.get(&key("QUIC", false)), Some(&[1000, 1]), "{t:?}");
        assert_eq!(t.get(&key("DNS", true)), Some(&[1000, 1]), "{t:?}");
        assert_eq!(t.len(), 4, "{t:?}");
        // Without a capture every flow is a port guess.
        let (core, _) = host_b_core(None);
        let g = totals(&core);
        assert_eq!(g.get(&key("TLS", true)), Some(&[5000, 5]), "{g:?}");
        assert_eq!(g.get(&key("QUIC", true)), Some(&[1000, 1]), "{g:?}");
        assert_eq!(g.get(&key("DNS", true)), Some(&[1000, 1]), "{g:?}");
        assert_eq!(g.len(), 3, "{g:?}");
        // A flow the engine knows nothing of, and one without ports, are "Unknown".
        let known = Known::default();
        let flow = |proto: u8, dport: Option<u16>| Flow {
            proto,
            src: ip("192.0.2.11"),
            dst: ip("203.0.113.5"),
            sport: dport.map(|_| 40000),
            dport,
            orig_bytes: Some(1),
            reply_bytes: Some(1),
        };
        let of = |f: Flow| protocol_of(&f, None, &known);
        assert_eq!(of(flow(6, Some(9999))), (UNKNOWN_PROTOCOL, false));
        assert_eq!(of(flow(1, None)), (UNKNOWN_PROTOCOL, false));
        // ESP and AH (IP protocols 50 and 51) are IPsec, by conntrack's protocol number: named
        // by the protocol number, so not a guess.
        assert_eq!(of(flow(50, None)), ("IPsec", false));
        assert_eq!(of(flow(51, None)), ("IPsec", false));
        // Port guesses are marked as guesses.
        assert_eq!(of(flow(17, Some(4500))), ("IPsec", true));
        assert_eq!(of(flow(17, Some(123))), ("NTP", true));
        assert_eq!(of(flow(6, Some(22))), ("SSH", true));
    }

    #[test]
    fn handshake_names_expire_when_the_flow_is_idle() {
        let (mut core, _) = host_b_core(Some(host_b_handshakes()));
        let k = (6, ip("192.0.2.11"), ip("203.0.113.80"), 40010, 443);
        // Seen in the counted sample at T0 + 60.
        assert!(core
            .names
            .get(&k, T0 + 60 + handshakes::NAME_TTL - 1)
            .is_some());
        core.sample(
            T0 + 60 + handshakes::NAME_TTL,
            SampleInput::default(),
            &mut |_| Vec::new(),
        );
        assert_eq!(core.names.len(), 0);
    }

    /// A Traffic with host-b's two samples loaded (handshakes captured or not).
    fn host_b_traffic(handshakes: Option<String>) -> Traffic {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        let (core, _) = host_b_core(handshakes);
        t.with_core(|c| {
            c.stats = core.stats;
            c.status = core.status;
            c.names = core.names;
        });
        t
    }

    #[test]
    fn page_shows_protocols_guesses_and_handshake_names() {
        let t = host_b_traffic(Some(host_b_handshakes()));
        let html = t
            .page_with(T0 + 60, Instant::now(), None, None)
            .render()
            .unwrap();
        for text in [
            "<h3>Traffic by protocol</h3>",
            "<th>Detected or guess</th>",
            "<th>Protocol</th>",
            "<td>QUIC</td><td>",
            "<td>detected</td>",
            "<td>guess</td>",
            // Share is a percentage, with a meter.
            "%",
            "<meter",
            // The page explains detected and guessed.
            "Protocols marked \"detected\"",
            "\"guess\" come only from the usual port",
            "name from handshake",
            // Without wan_if and lan_if the page says so.
            "needs wan_if and lan_if",
        ] {
            assert!(html.contains(text), "missing {text}");
        }
        // The DNS flow is never captured: a guess, never a detection.
        let dns = html.split("<td>DNS</td>").nth(1).unwrap();
        assert!(dns
            .split("</tr>")
            .next()
            .unwrap()
            .contains("<td>guess</td>"));
        // Raw byte counts are not in the Share cell.
        assert!(!html.contains("<td>0</td>"));
        // A device that uses outside DNS shows its websites with protocol and name source.
        let page = t.page_with(T0 + 60, Instant::now(), None, Some(ip("192.0.2.11")));
        let html = page.render().unwrap();
        for text in [
            "video.example.com",
            "app.example.org",
            "(name from handshake)",
            "(ECH outer name)",
            "public.example.net",
            "QUIC",
            "TLS (guess)",
            "uses outside DNS",
        ] {
            assert!(html.contains(text), "missing {text}");
        }
        assert!(!html.to_lowercase().contains("<script"));
        assert!(!html.contains("style="));
    }

    #[test]
    fn speed_header_is_not_duplicated_and_wan_note_depends_on_config() {
        let f = fixture();
        let start = Instant::now();
        f.traffic
            .page_with(T0 + 60, start, Some(netdev::parse(DEV0)), None);
        let html = f
            .traffic
            .page_with(
                T0 + 65,
                start + Duration::from_secs(5),
                Some(netdev::parse(&dev1())),
                None,
            )
            .render()
            .unwrap();
        assert!(html.contains("<th>In bar</th><th>Out bar</th>"));
        assert!(!html.contains("<th>In</th><th>Out</th><th>In</th><th>Out</th>"));
        // wan_if and lan_if are both set: no note.
        assert!(!html.contains("needs wan_if and lan_if"));
        assert!(html.contains("Share"));
    }

    #[test]
    fn page_notes_count_dropped_handshakes_and_evicted_names() {
        let t = host_b_traffic(Some(host_b_handshakes()));
        let notes = |t: &Traffic| t.page_with(T0 + 60, Instant::now(), None, None).notes;
        let n = notes(&t);
        assert!(!n.iter().any(|n| n.contains("handshake")), "{n:?}");
        t.with_core(|c| {
            c.status.handshakes_dropped = 7;
            c.names.evicted = 1;
        });
        let n = notes(&t);
        assert!(
            n.iter()
                .any(|n| n.starts_with("7 handshake packets arrived")),
            "{n:?}"
        );
        assert!(
            n.iter()
                .any(|n| n.starts_with("1 flow name was pushed out")),
            "{n:?}"
        );
        t.with_core(|c| c.names.evicted = 4);
        assert!(notes(&t)
            .iter()
            .any(|n| n.starts_with("4 flow names were pushed out")));
    }

    /// Debug builds are several times slower than release ones: 50 ms is the release bound,
    /// debug gets a generous one.
    #[test]
    fn page_with_64_devices_and_64_apps_renders_quickly() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            wan_if: Some("eth0".into()),
            lan_if: Some("br-lan".into()),
            ..TrafficConfig::default()
        });
        let now = T0 + 120;
        t.with_core(|core| {
            core.status.counted = 3;
            core.status.primed = true;
            for d in 0..64u32 {
                let dev = ip(&format!("192.0.2.{}", d + 10));
                core.stats.set_name(dev, Some(format!("host-{d}")));
                for a in 0..64u32 {
                    let mark = FlowMark {
                        protocol: if a % 2 == 0 { "TLS" } else { "QUIC" },
                        guess: a % 3 == 0,
                        from: if a % 5 == 0 {
                            NameFrom::Handshake
                        } else {
                            NameFrom::Other
                        },
                    };
                    core.stats.record_marked(
                        now,
                        dev,
                        &format!("site{a}.example.com"),
                        &format!("App{a}"),
                        &format!("cat{}", a % 8),
                        1000 + u64::from(a),
                        10,
                        mark,
                    );
                    core.stats
                        .record_protocol(now, mark.protocol, mark.guess, 1000, 10);
                }
            }
            assert_eq!(core.stats.devices.len(), history::MAX_DEVICES);
            assert_eq!(core.stats.apps.len(), history::MAX_APPS);
        });
        let bound = if cfg!(debug_assertions) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(50)
        };
        let start = Instant::now();
        let html = t
            .page_with(now, Instant::now(), None, None)
            .render()
            .unwrap();
        let took = start.elapsed();
        assert!(took < bound, "took {took:?}");
        assert!(html.contains("Traffic by protocol"));
        assert!(html.contains("TLS (guess)"));
    }

    #[test]
    fn page_notes_capture_failure_and_dropped_packets() {
        let dir = tempfile::tempdir().unwrap();
        let t = Traffic::new(TrafficConfig {
            apps_file: dir.path().join("apps.toml"),
            history_dir: dir.path().join("history"),
            ..TrafficConfig::default()
        });
        let notes = |t: &Traffic| t.page_with(T0, Instant::now(), None, None).notes;
        assert!(!notes(&t).iter().any(|n| n.contains("andshake")));
        t.with_core(|core| {
            core.sample(
                T0,
                SampleInput {
                    handshakes: Some(Ok("handshakes capture=failed packets=0 dropped=3\n".into())),
                    ..SampleInput::default()
                },
                &mut |_| Vec::new(),
            )
        });
        let n = notes(&t);
        assert!(
            n.iter()
                .any(|n| n.starts_with("Handshake capture could not start")),
            "{n:?}"
        );
        assert!(
            n.iter()
                .any(|n| n.starts_with("3 handshake packets arrived")),
            "{n:?}"
        );
    }
}
