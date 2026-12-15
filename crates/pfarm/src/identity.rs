//! Device identity: MAC address bits, keyed hashes of identifying values, and the registry of
//! devices and interfaces with its files.
//!
//! The collectors (`collect`) tick the registry every 30 s; an interface that appears without a
//! device is correlated once by the engine (`correlate`). The Detail page (`device_page`) shows
//! one device and runs the admin actions (`actions`) through `act` and `revert`.
#![cfg_attr(not(test), allow(dead_code))]

pub mod actions;
pub mod collect;
pub mod correlate;
pub mod keyed;
pub mod mac;
pub mod registry;
pub mod store;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use actions::Action;
use collect::{Collector, Inputs, NeighFilter, NewInterfaceLimiter, SourceStatus, SOURCE_NAMES};
use keyed::Key;
use registry::{Decision, DeviceId, EvidenceKind, Registry};
use store::{Cleared, LoadOutcome, SaveThrottle};

/// How often the collectors run.
pub const IDENTITY_TICK: std::time::Duration = std::time::Duration::from_secs(30);

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The registry in memory with its directory, shared by the console and (later) the collectors.
#[derive(Clone)]
pub struct IdentityState(Arc<Inner>);

struct Inner {
    dir: PathBuf,
    registry: Mutex<Registry>,
    throttle: Mutex<SaveThrottle>,
    outcome: LoadOutcome,
    /// Keyed hashes of client ids; None when the key file could not be used.
    key: Option<Key>,
    /// Stamps and the queue: held by the tick for its whole run (the I/O is in it).
    collector: Mutex<Collector>,
    /// What Health reads: kept apart so a page never waits for a source.
    stats: Mutex<Stats>,
    /// The lowest decision id still free after a decision whose save failed (its line stays in
    /// decisions.jsonl, marked failed, while the registry keeps its old counter).
    id_floor: Mutex<u64>,
    /// Ids of decisions whose save failed in this run (newest last, `MAX_FAILED_IDS` at most):
    /// kept in memory because the failed mark in the file may itself fail to be written (H3).
    /// Memory only: after a restart a failed decision whose mark was not written can show a
    /// Revert button again; that revert then fails and the page shows the error.
    failed_ids: Mutex<Vec<u64>>,
}

/// How many failed decision ids are remembered.
const MAX_FAILED_IDS: usize = 256;

#[derive(Debug, Clone)]
struct Stats {
    sources: [SourceStatus; 3],
    queue_drops: u64,
    write_errors: u64,
    write_failing: bool,
    /// F12: the cap on interfaces new to the registry.
    limiter: NewInterfaceLimiter,
    /// G1: no WAN interface is configured, so WAN neighbours are not filtered out.
    wan_unset: bool,
}

impl Stats {
    fn new() -> Stats {
        Stats {
            sources: SOURCE_NAMES.map(SourceStatus::new),
            queue_drops: 0,
            write_errors: 0,
            write_failing: false,
            limiter: NewInterfaceLimiter::default(),
            wan_unset: true,
        }
    }
}

/// What the Health page shows: counts and states, never an address or a name.
#[derive(Debug, Clone)]
pub struct IdentitySnapshot {
    pub outcome: LoadOutcome,
    pub devices: usize,
    pub interfaces: usize,
    pub sources: Vec<SourceStatus>,
    pub queue_drops: u64,
    pub write_errors: u64,
    pub evicted_devices: u64,
    pub evicted_interfaces: u64,
    pub refused_devices: u64,
    pub refused_interfaces: u64,
    pub history_dropped: u64,
    /// New interfaces refused by the rate cap since start (F12), and whether any in the last hour.
    pub rate_drops: u64,
    pub rate_drops_last_hour: bool,
    /// No `ip` program at its fixed paths: the neighbour source is skipped (F14).
    pub ip_missing: bool,
    /// No WAN interface is configured: WAN neighbours are not filtered (G1).
    pub wan_unset: bool,
    /// Interfaces the engine linked into an approved or verified device (F11, U77).
    pub joined_automatically: usize,
}

/// Device labels by address, for display next to an address (labelled devices only).
pub type IpLabels = std::collections::HashMap<std::net::IpAddr, String>;

/// See `IdentityState::ip_labels`.
pub fn ip_labels_of(r: &Registry) -> IpLabels {
    let labelled: std::collections::HashMap<&DeviceId, &String> = r
        .devices
        .iter()
        .filter_map(|d| Some((&d.id, d.label.as_ref()?)))
        .collect();
    // I2: every device takes part, labelled or not; an unlabelled device holding the newest span
    // of an address leaves that address without a label (not the label of its former holder).
    let mut best: std::collections::HashMap<std::net::IpAddr, (u64, Option<&String>)> =
        std::collections::HashMap::new();
    for i in &r.interfaces {
        let label = labelled.get(&i.device).copied();
        let Some(span) = i.ip_history.iter().max_by_key(|s| (s.to, s.from)) else {
            continue;
        };
        let newer = best.get(&span.ip).is_none_or(|(to, _)| span.to > *to);
        if newer {
            best.insert(span.ip, (span.to, label));
        }
    }
    best.into_iter()
        .filter_map(|(ip, (_, l))| Some((ip, l?.clone())))
        .collect()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl IdentityState {
    pub fn new(dir: PathBuf, registry: Registry, outcome: LoadOutcome) -> IdentityState {
        IdentityState::build(dir, registry, outcome, None, NewInterfaceLimiter::default())
    }

    /// For fixtures that load a whole network in one tick: no cap on new interfaces (F12).
    /// The console starts through `open_with`, which always has the cap.
    #[cfg(test)]
    fn with_key(
        dir: PathBuf,
        registry: Registry,
        outcome: LoadOutcome,
        key: Option<Key>,
    ) -> IdentityState {
        IdentityState::build(
            dir,
            registry,
            outcome,
            key,
            NewInterfaceLimiter::unlimited(),
        )
    }

    fn build(
        dir: PathBuf,
        registry: Registry,
        outcome: LoadOutcome,
        key: Option<Key>,
        limiter: NewInterfaceLimiter,
    ) -> IdentityState {
        let mut stats = Stats::new();
        stats.limiter = limiter;
        IdentityState(Arc::new(Inner {
            dir,
            registry: Mutex::new(registry),
            throttle: Mutex::new(SaveThrottle::default()),
            outcome,
            key,
            collector: Mutex::new(Collector::new()),
            stats: Mutex::new(stats),
            id_floor: Mutex::new(0),
            failed_ids: Mutex::new(Vec::new()),
        }))
    }

    /// Start-up: loads the registry from `dir`; on a first start seeds it from the current
    /// leases and neighbour table and saves once; applies retention. Never fails: what cannot
    /// be read is logged (fixed text, no addresses) and the registry starts empty.
    pub fn open(
        dir: PathBuf,
        leases_file: &Path,
        keep_days: u32,
        history_days: u32,
        now: u64,
        filter: &NeighFilter,
    ) -> IdentityState {
        IdentityState::open_with(
            dir,
            leases_file,
            keep_days,
            history_days,
            now,
            filter,
            &crate::devices::read_arp,
        )
    }

    /// `open` with the ARP table given (tests pass a fixture instead of the host's table).
    pub fn open_with(
        dir: PathBuf,
        leases_file: &Path,
        keep_days: u32,
        history_days: u32,
        now: u64,
        filter: &NeighFilter,
        read_arp: &dyn Fn() -> std::io::Result<String>,
    ) -> IdentityState {
        let key = match store::load_or_create_key(&dir) {
            Ok(k) => Some(k),
            Err(e) => {
                eprintln!("{e}");
                None
            }
        };
        let (loaded, outcome) = store::load(&dir);
        let fresh = outcome == LoadOutcome::Fresh;
        let mut reg = match loaded {
            Some(r) => r,
            None if fresh => {
                let leases = crate::devices::read_small(leases_file)
                    .map(|t| {
                        collect::current_leases(
                            crate::devices::parse_leases_keyed(&t, key.as_ref()),
                            now,
                        )
                    })
                    .unwrap_or_default();
                let arp = read_arp()
                    .map(|t| collect::filter_arp(crate::devices::parse_arp(&t), filter))
                    .unwrap_or_default();
                Registry::seed(&leases, &arp, now)
            }
            None => Registry::new(),
        };
        reg.retain(now, keep_days, history_days);
        // A decision whose save failed is in the file, and its id must not be used again.
        reg.next_decision_id = reg
            .next_decision_id
            .max(store::max_decision_id(&dir).saturating_add(1));
        let state = IdentityState::build(dir, reg, outcome, key, NewInterfaceLimiter::default());
        state.set_filter(filter.clone());
        if fresh {
            if let Err(e) = state.save_if_due(now) {
                eprintln!("{e}");
            }
        }
        let (devices, interfaces) = state.with_registry(|r| (r.devices.len(), r.interfaces.len()));
        eprintln!(
            "pfarm: identity registry {}; {devices} devices, {interfaces} interfaces",
            outcome.as_str()
        );
        state
    }

    pub fn outcome(&self) -> LoadOutcome {
        self.0.outcome
    }

    pub fn dir(&self) -> &Path {
        &self.0.dir
    }

    pub fn with_registry<R>(&self, f: impl FnOnce(&mut Registry) -> R) -> R {
        f(&mut lock(&self.0.registry))
    }

    /// Ids of decisions whose save failed in this run (memory only; see `failed_ids` in Inner).
    pub fn failed_ids(&self) -> Vec<u64> {
        lock(&self.0.failed_ids).clone()
    }

    /// Writes the registry when a write is due (at most once a minute); a failed write is
    /// returned and tried again at the next call.
    pub fn save_if_due(&self, now: u64) -> Result<bool, String> {
        let reg = lock(&self.0.registry);
        lock(&self.0.throttle).save_if_due(&self.0.dir, &reg, now)
    }

    /// Which interfaces neighbours are taken from in every source (F13, G1). Set once at start.
    pub fn set_filter(&self, filter: NeighFilter) {
        lock(&self.0.stats).wan_unset = filter.wan_if.is_none();
        lock(&self.0.collector).filter = filter;
    }

    /// One collector run: reads the leases file, the ARP table and the neighbour table, coalesces
    /// the facts, applies them to the registry and saves it when a save is due. A source that
    /// fails adds nothing (devices stay as they are) and is shown as not available; a failed
    /// save is counted and tried again at the next tick. Meant to run on a blocking thread.
    pub fn tick(&self, leases_file: &Path, now: u64) {
        let arp = crate::devices::read_arp;
        let neigh = collect::read_neigh;
        self.tick_with(
            &Inputs {
                leases_file,
                arp: &arp,
                neigh: &neigh,
            },
            now,
        );
    }

    /// `tick` with the readers given.
    pub fn tick_with(&self, inputs: &Inputs, now: u64) {
        let mut collector = lock(&self.0.collector);
        let ok = collector.collect(inputs, self.0.key.as_ref(), now);
        let mut observations = collector.queue.drain();
        // G3: a MAC with a current lease is offered to the rate cap before an ARP-only or
        // neighbour-only one (stable: the order within each group is kept).
        observations.sort_by_key(|o| !matches!(o.ip, Some((_, registry::IpSource::Lease))));
        let drops = collector.queue.drops();
        drop(collector);
        let mut limiter = {
            let mut stats = lock(&self.0.stats);
            stats.queue_drops = drops;
            for (status, ok) in stats.sources.iter_mut().zip(ok) {
                let was_down = !status.available && status.failures > 0;
                if status.record(ok, now) {
                    eprintln!("pfarm: identity source {} is not available", status.name);
                } else if ok && was_down {
                    eprintln!("pfarm: identity source {} is available again", status.name);
                }
            }
            stats.limiter
        };
        let floor = *lock(&self.0.id_floor);
        let decisions = self.with_registry(|reg| {
            reg.next_decision_id = reg.next_decision_id.max(floor);
            let mut decisions = Vec::new();
            for o in &observations {
                // Only an interface that had no device is correlated, once, after its evidence
                // (client-id, host name) is in; a known interface is not looked at again.
                let is_new = reg.interface(&o.mac).is_none();
                // F12: at most 16 new interfaces a minute; the rest are not observed (and are
                // counted). A known interface is never limited.
                if is_new && !limiter.admit(now) {
                    continue;
                }
                let Some(id) = reg.observe(o.mac, o.ip, o.at) else {
                    continue;
                };
                if let Some(key) = o.client_id {
                    reg.add_evidence(&id, EvidenceKind::ClientId, key, None, o.at);
                }
                if let Some((key, text)) = &o.host_name {
                    let generic = correlate::is_generic_name(text);
                    reg.add_evidence_generic(
                        &id,
                        EvidenceKind::HostName,
                        *key,
                        Some(text),
                        generic,
                        o.at,
                    );
                }
                if is_new {
                    decisions.extend(correlate::correlate(reg, o.mac, o.at));
                }
            }
            decisions
        });
        self.write_decisions(&decisions);
        let saved = self.save_if_due(now);
        let mut stats = lock(&self.0.stats);
        stats.limiter = limiter;
        match saved {
            Ok(_) => stats.write_failing = false,
            Err(_) => {
                stats.write_errors = stats.write_errors.saturating_add(1);
                if !stats.write_failing {
                    // Fixed text: the error itself may name a path.
                    eprintln!("pfarm: identity registry could not be written; trying again");
                }
                stats.write_failing = true;
            }
        }
    }

    /// Appends the decisions to decisions.jsonl. A failed write is counted and logged in fixed
    /// words (the error may name a path); the link itself stays, and Health shows the count.
    fn write_decisions(&self, decisions: &[Decision]) {
        for d in decisions {
            match store::append_decision(&self.0.dir, d) {
                Ok(()) => eprintln!("pfarm: identity made automatic link, decision {}", d.id),
                Err(_) => {
                    let mut stats = lock(&self.0.stats);
                    stats.write_errors = stats.write_errors.saturating_add(1);
                    eprintln!("pfarm: identity decision {} could not be written", d.id);
                }
            }
        }
    }

    /// Runs the engine once for an interface, on request (a re-check). Returns the Decision when
    /// it linked the interface automatically; a suggestion or possible matches are stored in
    /// the registry.
    pub fn correlate_now(&self, mac: mac::Mac, now: u64) -> Option<Decision> {
        let d = self.with_registry(|reg| correlate::correlate(reg, mac, now));
        self.write_decisions(d.as_slice());
        d
    }

    /// Reverts a Decision by its id. An automatic link of the engine goes back to a device of its
    /// own and the pair is not offered again; an admin action is undone from its record (F19).
    /// Appends the revert Decision and marks the original as reverted.
    pub fn revert(&self, decision_id: u64, now: u64) -> Result<Decision, String> {
        // H1: one lock for the check, the change and the mark, so two reverts of one decision
        // cannot both pass the check.
        let mut reg = lock(&self.0.registry);
        let original = store::load_decisions(&self.0.dir)
            .into_iter()
            .find(|d| d.id == decision_id)
            .ok_or_else(|| "no such decision".to_string())?;
        if original.reverted_by.is_some() {
            return Err("this change was already reverted".to_string());
        }
        if original.failed || lock(&self.0.failed_ids).contains(&decision_id) {
            return Err("that change did not happen".to_string());
        }
        let floor = *lock(&self.0.id_floor);
        if original.actor == registry::Actor::Admin {
            let mut work = reg.clone();
            work.next_decision_id = work.next_decision_id.max(floor);
            let done = actions::revert(&mut work, &original, now)?;
            self.commit(&mut reg, work, &done, now)?;
            self.mark_reverted(original.id, done.id)?;
            return Ok(done);
        }
        reg.next_decision_id = reg.next_decision_id.max(floor);
        let done = correlate::revert(&mut reg, &original, now)?;
        store::append_decision(&self.0.dir, &done)
            .map_err(|_| "reverted, but the record could not be written".to_string())?;
        self.mark_reverted(original.id, done.id)?;
        Ok(done)
    }

    /// Marks `id` as reverted by `by`. An error, or no line to mark, is an error for the caller
    /// (H1): the history must not show a change as open that was undone.
    fn mark_reverted(&self, id: u64, by: u64) -> Result<(), String> {
        match store::mark_reverted(&self.0.dir, id, by) {
            Ok(true) => Ok(()),
            _ => Err("reverted, but the old record could not be marked".to_string()),
        }
    }

    /// One admin action on a device (design R080-1 section 5). The action is done on a copy of the
    /// registry; its Decision (actor Admin) is appended to decisions.jsonl first, then the copy is
    /// saved (the atomic write) and only then replaces the registry in memory. When the save
    /// fails the registry stays as it was and the Decision is marked failed: never a half-applied
    /// state. Logs the decision id and the action name, never a label.
    pub fn act(&self, device: &DeviceId, action: Action, now: u64) -> Result<Decision, String> {
        let mut reg = lock(&self.0.registry);
        let mut work = reg.clone();
        work.next_decision_id = work.next_decision_id.max(*lock(&self.0.id_floor));
        let done = actions::apply(&mut work, device, &action, now)?;
        self.commit(&mut reg, work, &done, now)?;
        Ok(done)
    }

    /// Appends the Decision, saves `work`, then makes it the registry. On a failed save the
    /// Decision is marked failed and `reg` is left alone.
    fn commit(
        &self,
        reg: &mut Registry,
        work: Registry,
        done: &Decision,
        now: u64,
    ) -> Result<(), String> {
        store::append_decision(&self.0.dir, done)
            .map_err(|_| "the decision could not be recorded; nothing was changed".to_string())?;
        if store::save(&self.0.dir, &work).is_err() {
            let mut floor = lock(&self.0.id_floor);
            *floor = (*floor).max(done.id.saturating_add(1));
            drop(floor);
            {
                let mut ids = lock(&self.0.failed_ids);
                if ids.len() >= MAX_FAILED_IDS {
                    ids.remove(0);
                }
                ids.push(done.id);
            }
            // H3: the mark is best effort; when it fails the id alone is logged and counted.
            let marked = store::mark_failed(&self.0.dir, done.id);
            let mut stats = lock(&self.0.stats);
            stats.write_errors = stats.write_errors.saturating_add(1);
            if marked.is_err() {
                stats.write_errors = stats.write_errors.saturating_add(1);
                eprintln!(
                    "pfarm: identity decision {} could not be marked failed",
                    done.id
                );
            }
            drop(stats);
            eprintln!(
                "pfarm: identity decision {} failed, registry not written",
                done.id
            );
            return Err("the change could not be saved; nothing was changed".to_string());
        }
        *reg = work;
        lock(&self.0.throttle).saved(now);
        eprintln!("{}", actions::log_line(done));
        Ok(())
    }

    /// Counts and states for the Health page.
    pub fn snapshot(&self) -> IdentitySnapshot {
        let stats = lock(&self.0.stats).clone();
        self.with_registry(|r| IdentitySnapshot {
            outcome: self.0.outcome,
            devices: r.devices.len(),
            interfaces: r.interfaces.len(),
            sources: stats.sources.to_vec(),
            queue_drops: stats.queue_drops,
            write_errors: stats.write_errors,
            evicted_devices: r.evicted_devices,
            evicted_interfaces: r.evicted_interfaces,
            refused_devices: r.refused_devices,
            refused_interfaces: r.refused_interfaces,
            history_dropped: r.history_dropped,
            rate_drops: stats.limiter.dropped(),
            rate_drops_last_hour: stats.limiter.dropped_in_last_hour(now_secs()),
            ip_missing: cfg!(unix) && collect::ip_binary().is_none(),
            wan_unset: stats.wan_unset,
            joined_automatically: correlate::joined_automatically_count(r),
        })
    }

    /// The address-to-label map the Traffic and Trends pages read: the newest address of each
    /// interface of a labelled device. Read-only; apart from `snapshot`, which stays free of
    /// addresses and names (it feeds Health). When two devices claim one address the one seen
    /// last wins.
    pub fn ip_labels(&self) -> IpLabels {
        self.with_registry(|r| ip_labels_of(r))
    }

    /// Reset data: deletes the identity files (not the key) and empties the registry in memory.
    pub fn reset(&self) -> Cleared {
        let mut reg = lock(&self.0.registry);
        let cleared = store::clear(&self.0.dir);
        *reg = Registry::new();
        *lock(&self.0.throttle) = SaveThrottle::default();
        cleared
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    const ARP_FIXTURE: &str =
        "IP address       HW type     Flags       HW address            Mask     Device\n\
         192.0.2.50       0x1         0x2         00:00:5e:00:53:50     *        br-lan\n";

    /// `open` with a fixed ARP table: a test never reads the host's.
    fn open_fixture(dir: PathBuf, leases: &Path, now: u64) -> IdentityState {
        let arp = || Ok(ARP_FIXTURE.to_string());
        IdentityState::open_with(dir, leases, 90, 30, now, &NeighFilter::default(), &arp)
    }

    fn doc(n: u8) -> mac::Mac {
        mac::Mac([0, 0, 0x5e, 0, 0x53, n])
    }

    fn no_arp() -> io::Result<String> {
        Err(io::Error::other("none"))
    }

    fn no_neigh() -> Result<String, String> {
        Err("none".to_string())
    }

    #[test]
    fn ip_labels_map_the_newest_address_of_each_interface_of_labelled_devices_only() {
        use registry::IpSource::Lease;
        let state =
            IdentityState::new(PathBuf::from("unused"), Registry::new(), LoadOutcome::Fresh);
        let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        let (a, b) = state.with_registry(|r| {
            let a = r
                .observe(doc(1), Some((ip("192.0.2.1"), Lease)), 1000)
                .unwrap();
            // The interface moved: the newest address counts, the old one is not labelled.
            r.observe(doc(1), Some((ip("192.0.2.2"), Lease)), 2000);
            r.attach(&a, doc(2), registry::Link::Admin, 1500);
            r.observe(doc(2), Some((ip("2001:db8::2"), Lease)), 1600);
            let b = r
                .observe(doc(3), Some((ip("192.0.2.3"), Lease)), 1000)
                .unwrap();
            assert!(r.set_label(&a, Some("Device A")));
            (a, b)
        });
        let labels = state.ip_labels();
        assert_eq!(labels.len(), 2, "{labels:?}");
        assert_eq!(labels[&ip("192.0.2.2")], "Device A");
        assert_eq!(labels[&ip("2001:db8::2")], "Device A");
        assert!(!labels.contains_key(&ip("192.0.2.1")));
        assert!(!labels.contains_key(&ip("192.0.2.3")), "no label");
        // Health's snapshot carries no address and no name.
        let shown = format!("{:?}", state.snapshot());
        for text in ["Device A", "192.0.2", "2001:db8"] {
            assert!(!shown.contains(text), "{text}");
        }
        // Clearing the label drops the entries.
        state.with_registry(|r| r.set_label(&a, None));
        state.with_registry(|r| r.set_label(&b, Some("Device B")));
        let labels = state.ip_labels();
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[&ip("192.0.2.3")], "Device B");
    }

    #[test]
    fn i2_an_unlabelled_device_taking_an_address_drops_the_old_label() {
        use registry::IpSource::Lease;
        let state =
            IdentityState::new(PathBuf::from("unused"), Registry::new(), LoadOutcome::Fresh);
        let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        state.with_registry(|r| {
            let a = r.observe(doc(1), Some((ip, Lease)), 1000).unwrap();
            assert!(r.set_label(&a, Some("Device A")));
        });
        assert_eq!(state.ip_labels()[&ip], "Device A");
        // Unlabelled B takes the address later: no label for it, not A's.
        state.with_registry(|r| {
            r.observe(doc(2), Some((ip, Lease)), 2000).unwrap();
        });
        assert!(!state.ip_labels().contains_key(&ip), "A's label is gone");
    }

    #[test]
    fn first_start_seeds_from_the_leases_and_saves_once_then_loads() {
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             4102444800 00:00:5e:00:53:02 192.0.2.11 host-b *\n",
        )
        .unwrap();
        let dir = t.path().join("state/identity");
        let s = open_fixture(dir.clone(), &leases, 5000);
        assert_eq!(s.outcome(), LoadOutcome::Fresh);
        assert_eq!(s.dir(), dir.as_path());
        // The two leased devices and the one of the ARP fixture.
        let n = s.with_registry(|r| r.devices.len());
        assert_eq!(n, 3);
        assert!(dir.join(store::REGISTRY).exists());
        assert!(dir.join(store::KEY).exists());
        // The second start loads and does not seed again.
        std::fs::write(&leases, "").unwrap();
        let s2 = open_fixture(dir.clone(), &leases, 5001);
        assert_eq!(s2.outcome(), LoadOutcome::Loaded);
        assert_eq!(s2.with_registry(|r| r.devices.len()), n);
    }

    #[test]
    fn reset_empties_memory_and_files_and_keeps_the_key() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let leases = t.path().join("none");
        let s = open_fixture(dir.clone(), &leases, 5000);
        s.with_registry(|r| {
            r.observe(mac::Mac([0, 0, 0x5e, 0, 0x53, 7]), None, 5000);
        });
        assert_eq!(s.save_if_due(5100), Ok(true));
        assert_eq!(s.save_if_due(5101), Ok(false));
        let c = s.reset();
        assert!(c.files >= 1 && c.failed == 0);
        assert_eq!(s.with_registry(|r| r.devices.len()), 0);
        assert!(!dir.join(store::REGISTRY).exists());
        assert!(dir.join(store::KEY).exists());
        assert_eq!(s.save_if_due(5102), Ok(true), "the throttle starts over");
    }

    #[test]
    fn a_failing_save_leaves_the_registry_and_marks_the_decision_failed() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let mut reg = Registry::new();
        let id = reg.observe(doc(1), None, 100).unwrap();
        let s = IdentityState::new(dir.clone(), reg, LoadOutcome::Fresh);
        // A directory where the registry's tmp file goes: the save fails, the append does not.
        std::fs::create_dir_all(dir.join(store::TMP)).unwrap();
        let before = s.with_registry(|r| serde_json::to_string(r).unwrap());
        let act = Action::Rename {
            label: "Kitchen".to_string(),
        };
        let e = s.act(&id, act.clone(), 500).unwrap_err();
        assert!(e.contains("could not be saved"), "{e}");
        assert!(!e.contains("Kitchen"));
        assert_eq!(
            s.with_registry(|r| serde_json::to_string(r).unwrap()),
            before
        );
        let ds = store::load_decisions(&dir);
        assert_eq!(ds.len(), 1, "the decision was appended before the save");
        assert!(ds[0].failed && ds[0].actor == registry::Actor::Admin);
        assert!(
            s.revert(ds[0].id, 600).is_err(),
            "a failed decision is not reverted"
        );
        // Once the save works the next action succeeds with a fresh id.
        std::fs::remove_dir(dir.join(store::TMP)).unwrap();
        let d = s.act(&id, act, 700).unwrap();
        assert_ne!(d.id, ds[0].id);
        assert_eq!(
            s.with_registry(|r| r.device(&id).unwrap().label.clone()),
            Some("Kitchen".to_string())
        );
        assert!(dir.join(store::REGISTRY).exists());
        let all = store::load_decisions(&dir);
        assert_eq!(all.len(), 2);
        assert!(!all[1].failed);
        let rev = s.revert(d.id, 800).unwrap();
        assert_eq!(
            s.with_registry(|r| r.device(&id).unwrap().label.clone()),
            None
        );
        assert_eq!(store::load_decisions(&dir)[1].reverted_by, Some(rev.id));
        // The revert is a Decision and can be reverted.
        s.revert(rev.id, 900).unwrap();
        assert_eq!(
            s.with_registry(|r| r.device(&id).unwrap().label.clone()),
            Some("Kitchen".to_string())
        );
    }

    fn state_with_device() -> (tempfile::TempDir, PathBuf, IdentityState, DeviceId) {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let mut reg = Registry::new();
        let id = reg.observe(doc(1), None, 100).unwrap();
        let s = IdentityState::new(dir.clone(), reg, LoadOutcome::Fresh);
        (t, dir, s, id)
    }

    fn label_of(s: &IdentityState, id: &DeviceId) -> Option<String> {
        s.with_registry(|r| r.device(id).unwrap().label.clone())
    }

    fn rename(s: &IdentityState, id: &DeviceId, label: &str, at: u64) -> Decision {
        let act = Action::Rename {
            label: label.to_string(),
        };
        s.act(id, act, at).unwrap()
    }

    #[test]
    fn h1_a_second_revert_of_the_same_decision_is_refused_and_writes_nothing() {
        let (_t, dir, s, id) = state_with_device();
        let d = rename(&s, &id, "Kitchen", 500);
        s.revert(d.id, 600).unwrap();
        let lines = store::load_decisions(&dir).len();
        let e = s.revert(d.id, 610).unwrap_err();
        assert_eq!(e, "this change was already reverted");
        assert_eq!(store::load_decisions(&dir).len(), lines, "no second revert");
        assert_eq!(label_of(&s, &id), None);
    }

    #[test]
    fn h1_two_reverts_at_once_let_exactly_one_through() {
        let (_t, dir, s, id) = state_with_device();
        let d = rename(&s, &id, "Kitchen", 500);
        let results: Vec<Result<Decision, String>> = (0..4)
            .map(|n| {
                let s = s.clone();
                std::thread::spawn(move || s.revert(d.id, 600 + n))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        let reverts = store::load_decisions(&dir)
            .iter()
            .filter(|x| x.action == "revert")
            .count();
        assert_eq!(reverts, 1);
    }

    #[test]
    fn h1_a_mark_that_finds_no_line_is_an_error_for_the_caller() {
        let (_t, dir, s, id) = state_with_device();
        let d = rename(&s, &id, "Kitchen", 500);
        assert!(s.mark_reverted(9999, 1).is_err(), "no such line");
        assert!(s.mark_reverted(d.id, 1).is_ok());
        assert!(s.mark_reverted(d.id, 2).is_err(), "marked already");
        // A mark that cannot be written is an error of the revert.
        let d2 = rename(&s, &id, "Garage", 510);
        std::fs::create_dir_all(dir.join(store::DECISIONS_TMP)).unwrap();
        let e = s.revert(d2.id, 600).unwrap_err();
        assert!(e.contains("could not be marked"), "{e}");
    }

    #[test]
    fn h3_a_failed_mark_is_counted_and_the_decision_cannot_be_reverted() {
        let (_t, dir, s, id) = state_with_device();
        // Both the registry write and the failed mark need a tmp file: both fail.
        std::fs::create_dir_all(dir.join(store::TMP)).unwrap();
        std::fs::create_dir_all(dir.join(store::DECISIONS_TMP)).unwrap();
        let act = Action::Rename {
            label: "Kitchen".to_string(),
        };
        assert!(s.act(&id, act, 500).is_err());
        assert_eq!(s.snapshot().write_errors, 2, "the save and the mark");
        let ds = store::load_decisions(&dir);
        assert_eq!(ds.len(), 1);
        assert!(!ds[0].failed, "the mark could not be written");
        let e = s.revert(ds[0].id, 600).unwrap_err();
        assert!(e.contains("did not happen"), "{e}");
        assert_eq!(label_of(&s, &id), None);
    }

    #[test]
    fn an_engine_revert_after_a_failed_admin_save_reuses_no_decision_id() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let mut reg = Registry::new();
        let a = reg.observe(doc(1), None, 100).unwrap();
        assert!(reg.attach(
            &a,
            doc(2),
            registry::Link::Auto {
                score: 90,
                decision: 7
            },
            110
        ));
        let s = IdentityState::new(dir.clone(), reg, LoadOutcome::Fresh);
        let auto = registry::Decision {
            id: 7,
            at: 105,
            actor: registry::Actor::Engine,
            action: "auto_link".to_string(),
            before: "b".to_string(),
            after: "a".to_string(),
            reverted_by: None,
            failed: false,
            undo: None,
        };
        store::append_decision(&dir, &auto).unwrap();
        std::fs::create_dir_all(dir.join(store::TMP)).unwrap();
        let act = Action::Rename {
            label: "Kitchen".to_string(),
        };
        assert!(s.act(&a, act, 500).is_err());
        let rev = s.revert(7, 600).unwrap();
        let ids: Vec<u64> = store::load_decisions(&dir).iter().map(|d| d.id).collect();
        assert_eq!(ids.len(), 3);
        let mut uniq = ids.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), ids.len(), "duplicate ids: {ids:?}");
        assert!(ids.contains(&rev.id));
    }

    #[test]
    fn retention_applies_at_start() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("identity");
        let leases = t.path().join("none");
        let s = open_fixture(dir.clone(), &leases, 5000);
        s.with_registry(|r| {
            r.observe(mac::Mac([0, 0, 0x5e, 0, 0x53, 7]), None, 5000);
        });
        s.save_if_due(5100).unwrap();
        let later = 5000 + 100 * 86_400;
        let s2 = open_fixture(dir, &leases, later);
        assert_eq!(s2.with_registry(|r| r.devices.len()), 0);
    }

    #[test]
    fn a_tick_applies_leases_arp_and_neighbours_and_the_client_id_becomes_evidence() {
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a 01:00:00:5e:00:53:01\n",
        )
        .unwrap();
        let s = open_fixture(t.path().join("identity"), &leases, 5000);
        let arp = || Ok(ARP_FIXTURE.to_string());
        let neigh = || {
            Ok(
                r#"[{"dst":"2001:db8::7","lladdr":"00:00:5e:00:53:07","state":["STALE"]},
{"dst":"192.0.2.10","lladdr":"00:00:5e:00:53:01","state":["REACHABLE"]}]"#
                    .to_string(),
            )
        };
        s.tick_with(
            &Inputs {
                leases_file: &leases,
                arp: &arp,
                neigh: &neigh,
            },
            6000,
        );
        s.with_registry(|r| {
            assert_eq!(
                r.devices.len(),
                3,
                "the lease, the ARP row, the IPv6 neighbour"
            );
            let i = r.interface(&doc(7)).unwrap();
            assert_eq!(
                i.ip_history.back().unwrap().src,
                registry::IpSource::Neighbour
            );
            assert!(i.ip_history.back().unwrap().ip.is_ipv6());
            let one = r.interface(&doc(1)).unwrap();
            assert_eq!(one.last_seen, 6000);
            let d = r.device(&one.device).unwrap();
            // The client-id and the host name of the lease.
            assert_eq!(d.evidence.len(), 2);
            assert_eq!(d.evidence[0].kind, EvidenceKind::ClientId);
            assert_eq!(d.evidence[1].kind, EvidenceKind::HostName);
            assert_eq!(d.evidence[1].display.as_deref(), Some("host-a"));
            assert!(r.interface(&doc(0x50)).is_some());
        });
        let snap = s.snapshot();
        assert!(snap.sources.iter().all(|x| x.available && x.failures == 0));
        assert_eq!(snap.queue_drops, 0);
    }

    #[test]
    fn a_flood_of_1000_new_macs_admits_16_and_counts_984_known_ones_are_never_limited() {
        // F12. 1000 distinct locally administered MACs (02:00:5e + a counter) in one tick.
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("none");
        let s = IdentityState::new(
            t.path().join("identity"),
            Registry::new(),
            LoadOutcome::Fresh,
        );
        let entries: Vec<String> = (0..1000u32)
            .map(|n| {
                format!(
                    r#"{{"dst":"192.0.2.1","dev":"lan0","lladdr":"02:00:5e:{:02x}:{:02x}:{:02x}","state":["REACHABLE"]}}"#,
                    n >> 16,
                    (n >> 8) & 0xff,
                    n & 0xff
                )
            })
            .collect();
        let text = format!("[{}]", entries.join(","));
        let neigh = || Ok(text.clone());
        let inputs = Inputs {
            leases_file: &leases,
            arp: &no_arp,
            neigh: &neigh,
        };
        s.tick_with(&inputs, 10_000);
        let snap = s.snapshot();
        assert_eq!(snap.interfaces, 16);
        assert_eq!(snap.rate_drops, 984);
        // The same table a few seconds later: the 16 are known (never limited, nothing counted
        // for them); the other 984 are still new and still over the cap in this minute.
        s.tick_with(&inputs, 10_030);
        let snap = s.snapshot();
        assert_eq!(snap.interfaces, 16);
        assert_eq!(snap.rate_drops, 984 * 2);
        // A minute on, 16 more are admitted.
        s.tick_with(&inputs, 10_100);
        let snap = s.snapshot();
        assert_eq!(snap.interfaces, 32);
        assert_eq!(snap.rate_drops, 984 * 2 + 968);
    }

    #[test]
    fn a_leased_new_mac_is_offered_to_the_rate_cap_before_a_flood_of_arp_only_macs() {
        // G3: 100 ARP-only MACs come first in the table, the one leased MAC is last.
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:ff 192.0.2.10 host-a *\n",
        )
        .unwrap();
        let s = IdentityState::new(
            t.path().join("identity"),
            Registry::new(),
            LoadOutcome::Fresh,
        );
        let mut arp_text = String::from("IP address HW type Flags HW address Mask Device\n");
        for n in 0..100u32 {
            arp_text.push_str(&format!(
                "192.0.2.{} 0x1 0x2 00:00:5e:00:53:{n:02x} * lan0\n",
                n + 100
            ));
        }
        let arp = || Ok(arp_text.clone());
        s.tick_with(
            &Inputs {
                leases_file: &leases,
                arp: &arp,
                neigh: &no_neigh,
            },
            10_000,
        );
        let snap = s.snapshot();
        assert_eq!(snap.interfaces, 16, "the cap holds");
        assert_eq!(snap.rate_drops, 85);
        assert!(s.with_registry(|r| r.interface(&doc(0xff)).is_some()));
    }

    #[test]
    fn the_first_start_seed_skips_wan_and_static_arp_entries_and_keeps_only_the_lan() {
        // G1: made-up interface names.
        let arp_text = "IP address HW type Flags HW address Mask Device\n\
            198.51.100.1 0x1 0x2 00:00:5e:00:53:b1 * wan0\n\
            192.0.2.20 0x1 0x6 00:00:5e:00:53:b2 * lan0\n\
            192.0.2.21 0x1 0x2 00:00:5e:00:53:b3 * lan0\n\
            192.0.2.22 0x1 0x2 00:00:5e:00:53:b4 * vpn0\n";
        let seeded = |filter: NeighFilter| -> Vec<u8> {
            let t = tempfile::tempdir().unwrap();
            let arp = || Ok(arp_text.to_string());
            let s = IdentityState::open_with(
                t.path().join("identity"),
                &t.path().join("none"),
                90,
                30,
                5000,
                &filter,
                &arp,
            );
            (0xb1..=0xb4u8)
                .filter(|n| s.with_registry(|r| r.interface(&doc(*n)).is_some()))
                .collect()
        };
        let f = |wan: Option<&str>, lan: Option<&str>| NeighFilter {
            wan_if: wan.map(str::to_string),
            lan_if: lan.map(str::to_string),
        };
        assert_eq!(seeded(f(Some("wan0"), None)), vec![0xb3, 0xb4]);
        assert_eq!(seeded(f(None, Some("lan0"))), vec![0xb3]);
        assert_eq!(seeded(f(None, None)), vec![0xb1, 0xb3, 0xb4]);
    }

    #[test]
    fn health_says_when_wan_neighbours_are_not_filtered() {
        let t = tempfile::tempdir().unwrap();
        let s = IdentityState::new(
            t.path().join("identity"),
            Registry::new(),
            LoadOutcome::Fresh,
        );
        assert!(s.snapshot().wan_unset);
        s.set_filter(NeighFilter {
            wan_if: Some("wan0".to_string()),
            lan_if: None,
        });
        assert!(!s.snapshot().wan_unset);
        s.set_filter(NeighFilter::default());
        assert!(s.snapshot().wan_unset);
    }

    #[test]
    fn scenario_g_failed_sources_are_not_available_devices_stay_and_nothing_is_decided() {
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n\
             4102444800 00:00:5e:00:53:02 192.0.2.11 host-b *\n",
        )
        .unwrap();
        let dir = t.path().join("identity");
        let s = open_fixture(dir.clone(), &leases, 5000);
        let before = s.with_registry(|r| (r.devices.len(), r.interfaces.len()));
        assert_eq!(before.0, 3);
        // The leases file goes away and ip fails; the ARP table is still readable.
        std::fs::remove_file(&leases).unwrap();
        let arp = || Ok(ARP_FIXTURE.to_string());
        let neigh = no_neigh;
        let down = Inputs {
            leases_file: &leases,
            arp: &arp,
            neigh: &neigh,
        };
        s.tick_with(&down, 6000);
        s.tick_with(&down, 6030);
        let snap = s.snapshot();
        let by_name = |n: &str| snap.sources.iter().find(|x| x.name == n).copied().unwrap();
        assert!(!by_name("leases").available);
        assert!(!by_name("neigh").available);
        assert!(by_name("arp").available);
        assert_eq!(
            (by_name("leases").failures, by_name("neigh").failures),
            (2, 2)
        );
        assert_eq!(by_name("arp").failures, 0);
        assert_eq!(
            s.with_registry(|r| (r.devices.len(), r.interfaces.len())),
            before,
            "no device or interface came from the failed sources, none was lost"
        );
        assert!(
            !dir.join(store::DECISIONS).exists(),
            "no decision was written"
        );
        assert!(store::load_decisions(&dir).is_empty());
        // Everything fails: still the same devices.
        let arp_down = no_arp;
        let all_down = Inputs {
            leases_file: &leases,
            arp: &arp_down,
            neigh: &neigh,
        };
        s.tick_with(&all_down, 6060);
        assert!(s.snapshot().sources.iter().all(|x| !x.available));
        assert_eq!(s.with_registry(|r| r.devices.len()), before.0);
        // The sources come back.
        std::fs::write(
            &leases,
            "4102444800 00:00:5e:00:53:01 192.0.2.10 host-a *\n",
        )
        .unwrap();
        let neigh_up = || Ok("[]".to_string());
        let up = Inputs {
            leases_file: &leases,
            arp: &arp,
            neigh: &neigh_up,
        };
        s.tick_with(&up, 6090);
        let snap = s.snapshot();
        assert!(snap.sources.iter().all(|x| x.available), "{snap:?}");
        let leases_now = snap.sources.iter().find(|x| x.name == "leases").unwrap();
        assert_eq!(leases_now.failures, 3, "the count of the outage is kept");
        assert_eq!(leases_now.last_ok, Some(6090));
        assert_eq!(s.with_registry(|r| r.devices.len()), before.0);
    }

    #[test]
    fn a_failed_save_is_counted_and_tried_again_at_the_next_tick() {
        let t = tempfile::tempdir().unwrap();
        // A file where the directory should be: every save fails.
        let dir = t.path().join("identity");
        std::fs::write(&dir, b"in the way").unwrap();
        let s = IdentityState::new(dir.clone(), Registry::new(), LoadOutcome::Fresh);
        let leases = t.path().join("none");
        let (arp, neigh) = (no_arp, no_neigh);
        let inp = Inputs {
            leases_file: &leases,
            arp: &arp,
            neigh: &neigh,
        };
        s.tick_with(&inp, 1000);
        s.tick_with(&inp, 1030);
        assert_eq!(
            s.snapshot().write_errors,
            2,
            "not throttled after a failure"
        );
        std::fs::remove_file(&dir).unwrap();
        s.tick_with(&inp, 1060);
        assert!(dir.join(store::REGISTRY).exists());
        assert_eq!(s.snapshot().write_errors, 2);
        // Within a minute of the good save no further write is tried.
        s.tick_with(&inp, 1070);
        assert_eq!(s.snapshot().write_errors, 2);
    }

    #[test]
    fn sixty_devices_from_three_sources_apply_quickly() {
        let t = tempfile::tempdir().unwrap();
        let leases = t.path().join("dhcp.leases");
        let mut text = String::new();
        let mut arp_text = String::from("IP address HW type Flags HW address Mask Device\n");
        let mut neigh_items = Vec::new();
        for n in 1..=60u32 {
            text.push_str(&format!(
                "4102444800 00:00:5e:00:53:{n:02x} 192.0.2.{n} h{n} *\n"
            ));
            arp_text.push_str(&format!(
                "192.0.2.{n} 0x1 0x2 00:00:5e:00:53:{n:02x} * br-lan\n"
            ));
            neigh_items.push(format!(
                r#"{{"dst":"2001:db8::{n:x}","lladdr":"00:00:5e:00:53:{n:02x}","state":["REACHABLE"]}}"#
            ));
        }
        let neigh_text = format!("[{}]", neigh_items.join(","));
        std::fs::write(&leases, text).unwrap();
        let s = IdentityState::with_key(
            t.path().join("identity"),
            Registry::new(),
            LoadOutcome::Fresh,
            None,
        );
        assert_eq!(
            s.save_if_due(1000),
            Ok(true),
            "so the tick below does not write"
        );
        let (arp, neigh) = (|| Ok(arp_text.clone()), || Ok(neigh_text.clone()));
        let start = std::time::Instant::now();
        s.tick_with(
            &Inputs {
                leases_file: &leases,
                arp: &arp,
                neigh: &neigh,
            },
            1001,
        );
        let took = start.elapsed();
        assert_eq!(s.with_registry(|r| r.devices.len()), 60);
        // Not a benchmark (R4 owns the 5 ms one): a bound that a debug build on a loaded
        // machine still meets.
        eprintln!("collect and apply, 60 devices, 3 sources: {took:?}");
        assert!(took < std::time::Duration::from_millis(50), "{took:?}");
    }
}
