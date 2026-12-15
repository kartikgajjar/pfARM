//! The correlation engine (design R070-1 section 6): when an interface appears that no device
//! owns, it finds the devices that may be the same machine, scores them and decides between an
//! automatic link, a suggestion and a device of its own with possible matches.
//!
//! Pure functions over `&Registry` / `&mut Registry` and the clock value passed in. No I/O: the
//! caller (`IdentityState`) writes the Decisions this file returns. Nothing here logs, and no text
//! made here holds a MAC, an address or a name: Decisions carry device ids and scores only.
//!
//! The engine never sets `Identity::Verified` and never touches `Approval`: only the admin
//! verifies, and no allow is ever inferred from a link.
//!
//! What the tick feeds in Phase 1: client-id, DHCP host name and timing. The traffic pattern
//! (weight 2) has no input in the identity tick yet: it stays in the weight table and in
//! `Signals::traffic`, fed as None. Service UUID, mDNS name, model and the fingerprints are scored
//! when evidence of that kind is present (tests feed them directly) but no collector makes them yet.

use std::collections::{HashMap, HashSet, VecDeque};

use super::keyed::ValueKey;
use super::mac::Mac;
use super::registry::{
    Actor, Approval, Decision, Device, DeviceId, Evidence, EvidenceKind, Identity, Link, Registry,
    Suggestion, MAX_TIME, OFFLINE_SECS,
};

/// An interface that appears within this long after a device went quiet gets the timing signal.
pub const TIMING_WINDOW: u64 = 600;
/// Devices kept in the "recently seen" list that the timing candidates come from.
pub const RECENT_CAP: usize = 64;
/// The fingerprint group never counts more than this.
pub const FINGERPRINT_CAP: f64 = 25.0;
/// A generic name counts this much of its weight.
pub const GENERIC_FACTOR: f64 = 0.2;
pub const CLIENT_ID_CONFLICT: f64 = 50.0;
pub const SERVICE_UUID_CONFLICT: f64 = 60.0;
/// Possible matches kept for one interface.
pub const MAX_POSSIBLE_PER_INTERFACE: usize = 3;

// ---------------------------------------------------------------------------------------------
// Signals, weights, groups

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    UniqueId,
    Name,
    Fingerprint,
    Behaviour,
}

/// The ten scored signals of design section 6 (the admin's approved link, weight 100, is a
/// decision and not a score).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    ServiceUuid,
    ClientId,
    MdnsName,
    HostName,
    ServiceFingerprint,
    Model,
    DhcpFingerprint,
    Os,
    Timing,
    Traffic,
}

impl Signal {
    pub const ALL: [Signal; 10] = [
        Signal::ServiceUuid,
        Signal::ClientId,
        Signal::MdnsName,
        Signal::HostName,
        Signal::ServiceFingerprint,
        Signal::Model,
        Signal::DhcpFingerprint,
        Signal::Os,
        Signal::Timing,
        Signal::Traffic,
    ];

    pub fn weight(self) -> u8 {
        match self {
            Signal::ServiceUuid => 60,
            Signal::ClientId => 50,
            Signal::MdnsName => 35,
            Signal::HostName => 30,
            Signal::ServiceFingerprint => 15,
            Signal::Model | Signal::DhcpFingerprint => 10,
            Signal::Os | Signal::Timing => 5,
            Signal::Traffic => 2,
        }
    }

    pub fn group(self) -> Group {
        match self {
            Signal::ServiceUuid | Signal::ClientId => Group::UniqueId,
            Signal::MdnsName | Signal::HostName => Group::Name,
            Signal::ServiceFingerprint | Signal::Model | Signal::DhcpFingerprint | Signal::Os => {
                Group::Fingerprint
            }
            Signal::Timing | Signal::Traffic => Group::Behaviour,
        }
    }

    /// The evidence kind the signal is compared on (timing and traffic have none).
    pub fn kind(self) -> Option<EvidenceKind> {
        match self {
            Signal::ServiceUuid => Some(EvidenceKind::ServiceUuid),
            Signal::ClientId => Some(EvidenceKind::ClientId),
            Signal::MdnsName => Some(EvidenceKind::MdnsName),
            Signal::HostName => Some(EvidenceKind::HostName),
            Signal::ServiceFingerprint => Some(EvidenceKind::ServiceFingerprint),
            Signal::Model => Some(EvidenceKind::Model),
            Signal::DhcpFingerprint => Some(EvidenceKind::DhcpFingerprint),
            Signal::Os => Some(EvidenceKind::Os),
            Signal::Timing | Signal::Traffic => None,
        }
    }

    fn is_name(self) -> bool {
        self.group() == Group::Name
    }

    pub fn label(self) -> &'static str {
        match self {
            Signal::ServiceUuid => "service_uuid",
            Signal::ClientId => "client_id",
            Signal::MdnsName => "mdns_name",
            Signal::HostName => "host_name",
            Signal::ServiceFingerprint => "service_fingerprint",
            Signal::Model => "model",
            Signal::DhcpFingerprint => "dhcp_fingerprint",
            Signal::Os => "os",
            Signal::Timing => "timing",
            Signal::Traffic => "traffic",
        }
    }
}

/// Names that say little about a device. Matched on the lower-case display text, at the time the
/// name is seen (only its key is kept afterwards): a phone's default (`iphone`, `ipad`, `ipod`,
/// `android`, prefix `android-`, prefix `galaxy`), an empty name, `localhost`, and some vendor
/// and image defaults (`unknown`, `openwrt`, `raspberrypi`, `espressif`, `wlan0`, `dhcppc`, `lwip`,
/// `ubuntu`, `debian`, prefix `esp-`, `esp32-`, `esp8266-`). A name held by two or more active
/// devices is generic too, but that is decided when scoring (from the index).
const GENERIC_EXACT: [&str; 15] = [
    "iphone",
    "ipad",
    "ipod",
    "android",
    "localhost",
    "localhost.localdomain",
    "unknown",
    "openwrt",
    "raspberrypi",
    "espressif",
    "wlan0",
    "dhcppc",
    "lwip",
    "ubuntu",
    "debian",
];
const GENERIC_PREFIX: [&str; 5] = ["android-", "galaxy", "esp-", "esp32-", "esp8266-"];

pub fn is_generic_name(name: &str) -> bool {
    let n = name.trim().to_lowercase();
    n.is_empty()
        || GENERIC_EXACT.contains(&n.as_str())
        || GENERIC_PREFIX.iter().any(|p| n.starts_with(p))
}

fn is_active(last_seen: u64, now: u64) -> bool {
    now.saturating_sub(last_seen) <= OFFLINE_SECS
}

// ---------------------------------------------------------------------------------------------
// Confidence

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

impl Confidence {
    /// High >= 85, Medium 60..=84, Low 30..=59, Unknown < 30. (Verified is not a score: only
    /// the admin sets `Identity::Verified`.)
    pub fn from_score(score: u8) -> Confidence {
        match score {
            85.. => Confidence::High,
            60..=84 => Confidence::Medium,
            30..=59 => Confidence::Low,
            _ => Confidence::Unknown,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The evidence index

/// `(evidence kind, value key) -> devices` plus a short list of recently seen devices, so that
/// the candidates for a new interface cost what the matches cost, not the number of devices.
///
/// It is derived data: never written, rebuilt from the devices when `dirty` (after a load, after
/// retention, when evidence left a ring) and updated in place when evidence is added or a device
/// goes. Bounded by the evidence caps (at most 1408 entries; a stale one is dropped by the next
/// rebuild and filtered when the candidates are made).
#[derive(Debug, Clone)]
pub struct EvidenceIndex {
    map: HashMap<(EvidenceKind, ValueKey), Vec<DeviceId>>,
    /// (device, last time one of its interfaces was seen), at most `RECENT_CAP`.
    recent: VecDeque<(DeviceId, u64)>,
    pub(super) dirty: bool,
    looked_at: u64,
}

impl Default for EvidenceIndex {
    fn default() -> EvidenceIndex {
        EvidenceIndex {
            map: HashMap::new(),
            recent: VecDeque::new(),
            // A registry that was just loaded has evidence and an empty index.
            dirty: true,
            looked_at: 0,
        }
    }
}

/// The index is derived: two registries with the same data are equal whatever their index says.
impl PartialEq for EvidenceIndex {
    fn eq(&self, _: &EvidenceIndex) -> bool {
        true
    }
}

impl Eq for EvidenceIndex {}

impl EvidenceIndex {
    pub(super) fn insert(&mut self, kind: EvidenceKind, key: ValueKey, device: DeviceId) {
        if self.dirty {
            return;
        }
        let v = self.map.entry((kind, key)).or_default();
        if !v.contains(&device) {
            v.push(device);
        }
    }

    pub(super) fn remove_device(&mut self, d: &Device) {
        self.recent.retain(|(x, _)| *x != d.id);
        if self.dirty {
            return;
        }
        for e in &d.evidence {
            let k = (e.kind, e.value_key);
            let empty = self.map.get_mut(&k).is_some_and(|v| {
                v.retain(|x| *x != d.id);
                v.is_empty()
            });
            if empty {
                self.map.remove(&k);
            }
        }
    }

    pub(super) fn rebuild(&mut self, devices: &[Device]) {
        self.map.clear();
        self.dirty = false;
        for d in devices {
            for e in &d.evidence {
                self.insert(e.kind, e.value_key, d.id);
            }
        }
    }

    /// A device had an interface seen at `now`.
    pub(super) fn note_seen(&mut self, device: DeviceId, now: u64) {
        if let Some(p) = self.recent.iter().position(|(d, _)| *d == device) {
            self.recent.remove(p);
        }
        self.recent.push_back((device, now));
        while self.recent.len() > RECENT_CAP {
            self.recent.pop_front();
        }
    }

    pub fn holders(&self, kind: EvidenceKind, key: ValueKey) -> &[DeviceId] {
        self.map.get(&(kind, key)).map_or(&[], Vec::as_slice)
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Candidates looked at since the start (tests read it to see that a run costs what the
    /// matches cost).
    pub fn looked_at(&self) -> u64 {
        self.looked_at
    }

    /// Entries in the map (devices over all keys); bounded by the evidence caps.
    pub fn entries(&self) -> usize {
        self.map.values().map(Vec::len).sum()
    }
}

// ---------------------------------------------------------------------------------------------
// Signals of the new interface

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigEv {
    pub kind: EvidenceKind,
    pub key: ValueKey,
    pub generic: bool,
}

/// What is known about the interface to place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signals {
    pub interface: Mac,
    /// The device the interface is on now (never a candidate).
    pub own: DeviceId,
    pub appeared: u64,
    pub evidence: Vec<SigEv>,
    /// Traffic pattern: no input in Phase 1, always None.
    pub traffic: Option<u64>,
}

impl Signals {
    /// The interface and the evidence of its device. None when the interface is unknown.
    pub fn of(reg: &Registry, mac: &Mac) -> Option<Signals> {
        let iface = reg.interface(mac)?;
        let own = reg.device(&iface.device)?;
        Some(Signals {
            interface: *mac,
            own: own.id,
            appeared: iface.first_seen,
            evidence: own
                .evidence
                .iter()
                .map(|e| SigEv {
                    kind: e.kind,
                    key: e.value_key,
                    generic: e.generic,
                })
                .collect(),
            traffic: None,
        })
    }
}

/// The devices that may be the same machine: those sharing at least one (kind, key) with the
/// interface, from the index, plus those that went quiet within 10 minutes before it appeared
/// (the short recently-seen list; devices that are still active are not timing candidates).
/// Rejected pairs are dropped here. The count goes into the index's looked-at counter.
pub fn candidates(reg: &mut Registry, sig: &Signals) -> Vec<DeviceId> {
    reg.ensure_index();
    let mut seen: HashSet<DeviceId> = HashSet::new();
    let mut out = Vec::new();
    for e in &sig.evidence {
        for d in reg.index.holders(e.kind, e.key) {
            if *d != sig.own && seen.insert(*d) {
                out.push(*d);
            }
        }
    }
    for (d, last) in &reg.index.recent {
        let gap = sig.appeared.saturating_sub(*last);
        if *d != sig.own
            && *last <= sig.appeared
            && gap > OFFLINE_SECS
            && gap <= TIMING_WINDOW
            && seen.insert(*d)
        {
            out.push(*d);
        }
    }
    out.retain(|d| {
        reg.device(d).is_some()
            && !reg
                .rejected
                .iter()
                .any(|p| p.device == *d && p.interface == sig.interface)
    });
    reg.index.looked_at = reg.index.looked_at.saturating_add(out.len() as u64);
    out
}

// ---------------------------------------------------------------------------------------------
// Scoring

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Part {
    pub signal: Signal,
    /// Points before the group rule (after the generic factor).
    pub points: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scored {
    pub device: DeviceId,
    pub score: u8,
    /// Both sides carry a client-id (or a service UUID) and they differ.
    pub conflict: bool,
    /// The candidate has an interface in use now: this is a second interface, not a new MAC.
    pub concurrent: bool,
    pub parts: Vec<Part>,
}

/// The candidate's traffic pattern: nothing stores one in Phase 1.
fn candidate_traffic(_dev: &Device) -> Option<u64> {
    None
}

/// Active devices other than `own` that hold the value, from the index (a scan of the devices
/// only when the index is stale: `candidates` makes it current first).
fn held_by_active(
    reg: &Registry,
    kind: EvidenceKind,
    key: ValueKey,
    own: DeviceId,
    now: u64,
) -> usize {
    let active = |d: &Device| d.id != own && is_active(d.last_seen, now);
    if reg.index.is_dirty() {
        reg.devices
            .iter()
            .filter(|d| {
                active(d)
                    && d.evidence
                        .iter()
                        .any(|e| e.kind == kind && e.value_key == key)
            })
            .count()
    } else {
        reg.index
            .holders(kind, key)
            .iter()
            .filter_map(|id| reg.device(id))
            .filter(|d| active(d))
            .count()
    }
}

/// The score of `candidate` for the interface in `sig`: weights and groups of design section 6.
/// Within a group the largest weight counts in full and a quarter of the rest; the fingerprint
/// group counts at most 25. A generic name (flagged, or held by two or more active devices)
/// counts 0.2 of its weight. A client-id on both sides that differ takes 50 off, a service UUID
/// 60. The sum is clamped to 0..=100 and rounded.
pub fn score(reg: &Registry, sig: &Signals, candidate: &DeviceId, now: u64) -> Scored {
    let Some(dev) = reg.device(candidate) else {
        return Scored {
            device: *candidate,
            score: 0,
            conflict: false,
            concurrent: false,
            parts: Vec::new(),
        };
    };
    let mut parts: Vec<Part> = Vec::new();
    let mut penalty = 0.0;
    let mut conflict = false;
    for signal in Signal::ALL {
        let Some(kind) = signal.kind() else { continue };
        let mine: Vec<&SigEv> = sig.evidence.iter().filter(|e| e.kind == kind).collect();
        let theirs: Vec<&Evidence> = dev.evidence.iter().filter(|e| e.kind == kind).collect();
        if mine.is_empty() || theirs.is_empty() {
            continue;
        }
        let hit = mine.iter().find_map(|m| {
            theirs
                .iter()
                .find(|t| t.value_key == m.key)
                .map(|t| (**m, *t))
        });
        match hit {
            Some((m, t)) => {
                let mut points = f64::from(signal.weight());
                if signal.is_name()
                    && (m.generic
                        || t.generic
                        || held_by_active(reg, kind, m.key, sig.own, now) >= 2)
                {
                    points *= GENERIC_FACTOR;
                }
                parts.push(Part { signal, points });
            }
            None => match signal {
                Signal::ClientId => {
                    penalty += CLIENT_ID_CONFLICT;
                    conflict = true;
                }
                Signal::ServiceUuid => {
                    penalty += SERVICE_UUID_CONFLICT;
                    conflict = true;
                }
                _ => {}
            },
        }
    }
    let concurrent = is_active(dev.last_seen, now);
    if !concurrent && dev.last_seen <= sig.appeared && sig.appeared - dev.last_seen <= TIMING_WINDOW
    {
        parts.push(Part {
            signal: Signal::Timing,
            points: f64::from(Signal::Timing.weight()),
        });
    }
    if sig.traffic.is_some() && sig.traffic == candidate_traffic(dev) {
        parts.push(Part {
            signal: Signal::Traffic,
            points: f64::from(Signal::Traffic.weight()),
        });
    }
    let mut total = 0.0;
    for g in [
        Group::UniqueId,
        Group::Name,
        Group::Fingerprint,
        Group::Behaviour,
    ] {
        let mut pts: Vec<f64> = parts
            .iter()
            .filter(|p| p.signal.group() == g)
            .map(|p| p.points)
            .collect();
        if pts.is_empty() {
            continue;
        }
        pts.sort_by(|a, b| b.total_cmp(a));
        let rest: f64 = pts[1..].iter().sum();
        let mut s = pts[0] + rest / 4.0;
        if g == Group::Fingerprint {
            s = s.min(FINGERPRINT_CAP);
        }
        total += s;
    }
    let score = (total - penalty).clamp(0.0, 100.0).round() as u8;
    Scored {
        device: *candidate,
        score,
        conflict,
        concurrent,
        parts,
    }
}

// ---------------------------------------------------------------------------------------------
// The decision

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Auto {
        device: DeviceId,
        score: u8,
    },
    Suggest {
        device: DeviceId,
        score: u8,
        second_interface: bool,
    },
    Provisional {
        possible: Vec<(DeviceId, u8)>,
    },
}

/// Chooses over the scored candidates (rejected pairs are already out).
/// - Auto: High, no conflict, not concurrent, a lead of 20 points over the next candidate.
/// - Suggest: at least Medium and a lead of 10; for a concurrent candidate (a second interface)
///   this is all it can be, with `second_interface` set.
/// - Otherwise the interface keeps its own Provisional device and up to 3 candidates with a
///   score of 30 or more are listed as possible matches.
pub fn decide(scored: &[Scored]) -> Outcome {
    let mut v: Vec<&Scored> = scored.iter().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.score));
    let Some(best) = v.first() else {
        return Outcome::Provisional {
            possible: Vec::new(),
        };
    };
    let lead = best.score.saturating_sub(v.get(1).map_or(0, |s| s.score));
    let conf = Confidence::from_score(best.score);
    let at_least_medium = matches!(conf, Confidence::High | Confidence::Medium);
    if best.concurrent {
        if at_least_medium && lead >= 10 {
            return Outcome::Suggest {
                device: best.device,
                score: best.score,
                second_interface: true,
            };
        }
    } else if conf == Confidence::High && !best.conflict && lead >= 20 {
        return Outcome::Auto {
            device: best.device,
            score: best.score,
        };
    } else if at_least_medium && lead >= 10 {
        return Outcome::Suggest {
            device: best.device,
            score: best.score,
            second_interface: false,
        };
    }
    Outcome::Provisional {
        possible: v
            .iter()
            .filter(|s| s.score >= 30)
            .take(MAX_POSSIBLE_PER_INTERFACE)
            .map(|s| (s.device, s.score))
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Applying an outcome, reverting

/// Puts the outcome into the registry. Auto moves the interface from its own Provisional device
/// to the matched one (link Auto with the Decision id, MAC recorded in the matched device's
/// history, the evidence of the old device merged in, the old device removed when it is empty)
/// and returns the Decision for the caller to append. Suggest stores a Suggestion (no MAC
/// history entry: a second interface is not a rotation). Provisional stores the possible matches.
pub fn apply(reg: &mut Registry, mac: Mac, outcome: Outcome, now: u64) -> Option<Decision> {
    let now = now.min(MAX_TIME);
    match outcome {
        Outcome::Auto { device, score } => auto_link(reg, mac, device, score, now),
        Outcome::Suggest {
            device,
            score,
            second_interface,
        } => {
            reg.clear_open(&mac);
            reg.set_suggestion(Suggestion {
                interface: mac,
                device,
                score,
                second_interface,
                at: now,
            });
            None
        }
        Outcome::Provisional { possible } => {
            reg.clear_open(&mac);
            reg.set_possible(mac, &possible);
            None
        }
    }
}

fn auto_link(
    reg: &mut Registry,
    mac: Mac,
    target: DeviceId,
    score: u8,
    now: u64,
) -> Option<Decision> {
    let own = reg.interface(&mac)?.device;
    if own == target || reg.device(&target).is_none() {
        return None;
    }
    let evidence: Vec<Evidence> = reg.device(&own)?.evidence.iter().cloned().collect();
    for e in &evidence {
        reg.add_evidence_generic(
            &target,
            e.kind,
            e.value_key,
            e.display.as_deref(),
            e.generic,
            now,
        );
    }
    let id = reg.next_decision();
    let mut seen = now;
    if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == mac) {
        i.device = target;
        i.link = Link::Auto {
            score,
            decision: id,
        };
        seen = i.last_seen;
    }
    if let Some(d) = reg.devices.iter_mut().find(|d| d.id == target) {
        d.last_seen = d.last_seen.max(seen);
    }
    reg.record_mac(&target, mac, seen);
    reg.remove_empty_device(&own);
    reg.clear_open(&mac);
    Some(Decision {
        id,
        at: now,
        actor: Actor::Engine,
        action: "auto_link".to_string(),
        before: format!("interface on device {own}"),
        after: format!("interface on device {target}, score {score}"),
        reverted_by: None,
        failed: false,
        undo: None,
    })
}

/// Undoes an Auto link: the interface goes back to a Provisional device of its own (new id; the
/// evidence touched when the link was made is copied to it), the matched device forgets the MAC
/// in its history, a RejectedPair keeps the engine from offering the pair again, and the revert
/// Decision (actor Admin) is returned. The caller appends it and marks `decision.reverted_by`
/// in decisions.jsonl (`store::mark_reverted`). Errors: not an Auto link of the engine, already
/// reverted, the link no longer in place, no room for a device.
pub fn revert(reg: &mut Registry, decision: &Decision, now: u64) -> Result<Decision, String> {
    let now = now.min(MAX_TIME);
    if decision.actor == Actor::Admin {
        return super::actions::revert(reg, decision, now);
    }
    if decision.action != "auto_link" {
        return Err("not an automatic link".to_string());
    }
    if decision.reverted_by.is_some() {
        return Err("already reverted".to_string());
    }
    let find = |reg: &Registry| {
        reg.interfaces
            .iter()
            .find(|i| matches!(i.link, Link::Auto { decision: d, .. } if d == decision.id))
            .map(|i| (i.mac, i.device, i.last_seen))
    };
    if find(reg).is_none() {
        return Err("the link is no longer in place".to_string());
    }
    let new = reg
        .new_device(now)
        .ok_or_else(|| "no room for a device".to_string())?;
    let Some((mac, target, seen)) = find(reg) else {
        reg.remove_empty_device(&new);
        return Err("the link is no longer in place".to_string());
    };
    let back: Vec<Evidence> = reg
        .device(&target)
        .map(|t| {
            t.evidence
                .iter()
                .filter(|e| e.last_seen >= decision.at)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for e in &back {
        reg.add_evidence_generic(
            &new,
            e.kind,
            e.value_key,
            e.display.as_deref(),
            e.generic,
            now,
        );
    }
    if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == mac) {
        i.device = new;
        i.link = Link::Auto {
            score: 100,
            decision: 0,
        };
    }
    if let Some(t) = reg.devices.iter_mut().find(|d| d.id == target) {
        t.mac_history.retain(|s| s.mac != mac);
    }
    if let Some(d) = reg.devices.iter_mut().find(|d| d.id == new) {
        d.last_seen = d.last_seen.max(seen);
    }
    reg.record_mac(&new, mac, seen);
    reg.add_rejected(target, mac);
    reg.clear_open(&mac);
    let id = reg.next_decision();
    Ok(Decision {
        id,
        at: now,
        actor: Actor::Admin,
        action: "revert".to_string(),
        before: format!("interface on device {target}"),
        // An automatic link keeps no list of the keys it moved: the evidence goes back by time.
        after: format!("interface on device {new}, approximate revert"),
        reverted_by: None,
        failed: false,
        undo: None,
    })
}

/// F11 (U77): an interface the engine placed (not the device made for it when it first appeared)
/// on a device the admin approved or verified. The engine keeps linking; the pages show this as
/// "joined automatically" so the admin can confirm or revert the link.
pub fn joined_automatically(reg: &Registry, mac: &Mac) -> bool {
    let Some(i) = reg.interface(mac) else {
        return false;
    };
    matches!(i.link, Link::Auto { decision, .. } if decision != 0)
        && reg
            .device(&i.device)
            .is_some_and(|d| d.approval == Approval::Approved || d.identity == Identity::Verified)
}

/// How many interfaces `joined_automatically` is true for.
pub fn joined_automatically_count(reg: &Registry) -> usize {
    reg.interfaces
        .iter()
        .filter(|i| joined_automatically(reg, &i.mac))
        .count()
}

/// Runs the engine once for an interface: signals, candidates from the index, scores, decision,
/// apply. Returns the Decision of an Auto link. An interface the admin placed or split out
/// (`Admin`, `AdminSplit`) is left alone.
pub fn correlate(reg: &mut Registry, mac: Mac, now: u64) -> Option<Decision> {
    if matches!(reg.interface(&mac)?.link, Link::Admin | Link::AdminSplit) {
        return None;
    }
    let sig = Signals::of(reg, &mac)?;
    let cands = candidates(reg, &sig);
    let scored: Vec<Scored> = cands.iter().map(|d| score(reg, &sig, d, now)).collect();
    apply(reg, mac, decide(&scored), now)
}

// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::collect::Inputs;
    use super::super::keyed::Key;
    use super::super::registry::{Approval, Identity};
    use super::super::store::{self, LoadOutcome};
    use super::super::IdentityState;
    use super::*;
    use std::path::PathBuf;

    fn doc(n: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n])
    }

    /// A locally administered MAC (private address, VM): the local bit of the first octet is what
    /// these tests check, so it is not in the documentation block (whose first octet is 00).
    fn private(n: u8) -> Mac {
        Mac([0x02, 0x00, 0x5e, 0x00, 0x53, n])
    }

    // -- helpers over the registry --------------------------------------------------------------

    /// A device with one interface seen at `t` and the evidence given (kind, value, generic).
    fn dev(r: &mut Registry, mac: Mac, t: u64, ev: &[(EvidenceKind, u64, bool)]) -> DeviceId {
        let id = r.observe(mac, None, t).unwrap();
        for (k, v, g) in ev {
            r.add_evidence_generic(&id, *k, ValueKey(*v), None, *g, t);
        }
        id
    }

    fn scored_for(r: &mut Registry, mac: Mac, cand: &DeviceId, now: u64) -> Scored {
        r.ensure_index();
        let sig = Signals::of(r, &mac).unwrap();
        score(r, &sig, cand, now)
    }

    use EvidenceKind as K;

    fn s(score: u8, conflict: bool, concurrent: bool) -> Scored {
        Scored {
            device: DeviceId::generate().unwrap(),
            score,
            conflict,
            concurrent,
            parts: Vec::new(),
        }
    }

    // -- confidence, weights ----------------------------------------------------------------------

    #[test]
    fn confidence_boundaries() {
        use Confidence::*;
        for (score, want) in [
            (0, Unknown),
            (29, Unknown),
            (30, Low),
            (59, Low),
            (60, Medium),
            (84, Medium),
            (85, High),
            (100, High),
        ] {
            assert_eq!(Confidence::from_score(score), want, "{score}");
        }
    }

    #[test]
    fn the_weight_table_is_the_design_table() {
        let w: Vec<(&str, u8)> = Signal::ALL
            .iter()
            .map(|s| (s.label(), s.weight()))
            .collect();
        assert_eq!(
            w,
            vec![
                ("service_uuid", 60),
                ("client_id", 50),
                ("mdns_name", 35),
                ("host_name", 30),
                ("service_fingerprint", 15),
                ("model", 10),
                ("dhcp_fingerprint", 10),
                ("os", 5),
                ("timing", 5),
                ("traffic", 2),
            ]
        );
    }

    #[test]
    fn phase_1_maximum() {
        // The four signals the tick feeds, at their weights: 50 + 30 + 5 + 2 = 87.
        let phase1 = [
            Signal::ClientId,
            Signal::HostName,
            Signal::Timing,
            Signal::Traffic,
        ];
        let sum: u32 = phase1.iter().map(|s| u32::from(s.weight())).sum();
        assert_eq!(sum, 87);
        // Through the group rule the behaviour group gives 5 + 2/4, so a full score with the
        // traffic pattern is 85.5, shown as 86; the tick feeds no traffic pattern, so what a
        // device can reach today is 85 (still High).
        let mut r = Registry::new();
        let old = dev(
            &mut r,
            doc(1),
            0,
            &[(K::ClientId, 1, false), (K::HostName, 2, false)],
        );
        let new = dev(
            &mut r,
            doc(2),
            300,
            &[(K::ClientId, 1, false), (K::HostName, 2, false)],
        );
        let _ = new;
        let sc = scored_for(&mut r, doc(2), &old, 300);
        assert_eq!(sc.score, 85);
        assert_eq!(Confidence::from_score(sc.score), Confidence::High);
        r.ensure_index();
        let mut sig = Signals::of(&r, &doc(2)).unwrap();
        sig.traffic = Some(7);
        // No candidate carries a traffic pattern in Phase 1: still 85.
        assert_eq!(score(&r, &sig, &old, 300).score, 85);
    }

    #[test]
    fn generic_names() {
        for n in [
            "iPhone",
            "  IPAD ",
            "android-1a2b",
            "Galaxy-S21",
            "GalaxyNote",
            "localhost",
            "",
            "   ",
            "OpenWrt",
            "esp32-abc",
        ] {
            assert!(is_generic_name(n), "{n:?}");
        }
        for n in [
            "alice-laptop",
            "hostbox",
            "printer-3",
            "iphone-of-alice",
            "androidtv",
        ] {
            assert!(!is_generic_name(n), "{n:?}");
        }
    }

    // -- scoring ------------------------------------------------------------------------------------

    #[test]
    fn single_signals_score_their_weight() {
        for (kind, w) in [
            (K::ServiceUuid, 60),
            (K::ClientId, 50),
            (K::MdnsName, 35),
            (K::HostName, 30),
            (K::ServiceFingerprint, 15),
            (K::Model, 10),
            (K::DhcpFingerprint, 10),
            (K::Os, 5),
        ] {
            let mut r = Registry::new();
            let old = dev(&mut r, doc(1), 0, &[(kind, 1, false)]);
            dev(&mut r, doc(2), 100_000, &[(kind, 1, false)]);
            let sc = scored_for(&mut r, doc(2), &old, 100_000);
            assert_eq!(sc.score, w, "{kind:?}");
            assert!(!sc.conflict && !sc.concurrent);
        }
    }

    #[test]
    fn a_group_counts_the_largest_plus_a_quarter_of_the_rest() {
        let mut r = Registry::new();
        // Unique id: 60 + 50/4 = 72.5; names: 35 + 30/4 = 42.5.
        let uniq = [(K::ServiceUuid, 1, false), (K::ClientId, 2, false)];
        let names = [(K::MdnsName, 3, false), (K::HostName, 4, false)];
        let a = dev(&mut r, doc(1), 0, &uniq);
        dev(&mut r, doc(2), 100_000, &uniq);
        assert_eq!(scored_for(&mut r, doc(2), &a, 100_000).score, 73);
        let b = dev(&mut r, doc(3), 0, &names);
        dev(&mut r, doc(4), 100_000, &names);
        assert_eq!(scored_for(&mut r, doc(4), &b, 100_000).score, 43);
        // Fingerprints: 15 + (10 + 10 + 5)/4 = 21.25, under the cap of 25.
        let fp = [
            (K::ServiceFingerprint, 5, false),
            (K::Model, 6, false),
            (K::DhcpFingerprint, 7, false),
            (K::Os, 8, false),
        ];
        let c = dev(&mut r, doc(5), 0, &fp);
        dev(&mut r, doc(6), 100_000, &fp);
        let sc = scored_for(&mut r, doc(6), &c, 100_000);
        assert_eq!(sc.score, 21);
        assert!(sc.score as f64 <= FINGERPRINT_CAP);
    }

    #[test]
    fn a_generic_name_counts_a_fifth() {
        let mut r = Registry::new();
        let a = dev(&mut r, doc(1), 0, &[(K::HostName, 1, true)]);
        dev(&mut r, doc(2), 100_000, &[(K::HostName, 1, true)]);
        assert_eq!(scored_for(&mut r, doc(2), &a, 100_000).score, 6);
        // Generic on one side is enough.
        let b = dev(&mut r, doc(3), 0, &[(K::MdnsName, 9, false)]);
        dev(&mut r, doc(4), 100_000, &[(K::MdnsName, 9, true)]);
        assert_eq!(scored_for(&mut r, doc(4), &b, 100_000).score, 7);
    }

    #[test]
    fn a_name_held_by_two_active_devices_is_generic() {
        let mut r = Registry::new();
        let now = 100_000;
        // One active holder: the name counts in full.
        let a = dev(&mut r, doc(1), now, &[(K::HostName, 1, false)]);
        dev(&mut r, doc(2), now, &[(K::HostName, 1, false)]);
        assert_eq!(scored_for(&mut r, doc(2), &a, now).score, 30);
        // A second active holder: both count a fifth.
        dev(&mut r, doc(3), now, &[(K::HostName, 1, false)]);
        assert_eq!(scored_for(&mut r, doc(2), &a, now).score, 6);
        // An offline holder does not count.
        let mut r = Registry::new();
        let a = dev(&mut r, doc(1), now, &[(K::HostName, 1, false)]);
        dev(&mut r, doc(3), 0, &[(K::HostName, 1, false)]);
        dev(&mut r, doc(2), now, &[(K::HostName, 1, false)]);
        assert_eq!(scored_for(&mut r, doc(2), &a, now).score, 30);
    }

    #[test]
    fn a_different_client_id_takes_50_off_and_a_different_service_uuid_60() {
        let mut r = Registry::new();
        let old = [(K::ServiceUuid, 1, false), (K::ClientId, 2, false)];
        let a = dev(&mut r, doc(1), 0, &old);
        // Same service UUID, no client-id on the new side: 60.
        dev(&mut r, doc(2), 100_000, &[(K::ServiceUuid, 1, false)]);
        assert_eq!(scored_for(&mut r, doc(2), &a, 100_000).score, 60);
        // The same with a different client-id: 60 - 50.
        dev(
            &mut r,
            doc(3),
            100_000,
            &[(K::ServiceUuid, 1, false), (K::ClientId, 99, false)],
        );
        let sc = scored_for(&mut r, doc(3), &a, 100_000);
        assert_eq!(sc.score, 10);
        assert!(sc.conflict);
        // A different service UUID with the same client-id: 50 - 60, clamped at 0.
        dev(
            &mut r,
            doc(4),
            100_000,
            &[(K::ServiceUuid, 77, false), (K::ClientId, 2, false)],
        );
        let sc = scored_for(&mut r, doc(4), &a, 100_000);
        assert_eq!(sc.score, 0);
        assert!(sc.conflict);
        // A client-id conflict wipes a name match.
        let b = dev(
            &mut r,
            doc(5),
            0,
            &[(K::ClientId, 1, false), (K::HostName, 2, false)],
        );
        dev(
            &mut r,
            doc(6),
            100_000,
            &[(K::ClientId, 8, false), (K::HostName, 2, false)],
        );
        assert_eq!(scored_for(&mut r, doc(6), &b, 100_000).score, 0);
    }

    #[test]
    fn timing_counts_for_a_device_that_went_quiet_within_ten_minutes() {
        let mut r = Registry::new();
        let a = dev(&mut r, doc(1), 1000, &[(K::HostName, 1, false)]);
        // 300 s later and quiet: 30 + 5.
        dev(&mut r, doc(2), 1300, &[(K::HostName, 1, false)]);
        let sc = scored_for(&mut r, doc(2), &a, 1300);
        assert_eq!(sc.score, 35);
        assert!(sc
            .parts
            .iter()
            .any(|p| p.signal == Signal::Timing && p.points == 5.0));
        // 11 minutes later: no timing.
        dev(&mut r, doc(3), 1000 + 660, &[(K::HostName, 1, false)]);
        assert_eq!(scored_for(&mut r, doc(3), &a, 1660).score, 30);
    }

    #[test]
    fn the_score_is_clamped_to_100() {
        let mut r = Registry::new();
        let all = [
            (K::ServiceUuid, 1, false),
            (K::ClientId, 2, false),
            (K::MdnsName, 3, false),
            (K::HostName, 4, false),
            (K::ServiceFingerprint, 5, false),
            (K::Model, 6, false),
            (K::DhcpFingerprint, 7, false),
            (K::Os, 8, false),
        ];
        let a = dev(&mut r, doc(1), 0, &all);
        dev(&mut r, doc(2), 300, &all);
        // 72.5 + 42.5 + 21.25 + 5 = 141.25.
        assert_eq!(scored_for(&mut r, doc(2), &a, 300).score, 100);
    }

    // -- the decision --------------------------------------------------------------------------------

    #[test]
    fn auto_needs_high_no_conflict_and_a_lead_of_20() {
        let a = s(90, false, false);
        assert!(matches!(
            decide(std::slice::from_ref(&a)),
            Outcome::Auto { score: 90, .. }
        ));
        // 90 and 80: the lead is 10, so a suggestion, not Auto.
        let out = decide(&[s(90, false, false), s(80, false, false)]);
        assert!(
            matches!(
                out,
                Outcome::Suggest {
                    score: 90,
                    second_interface: false,
                    ..
                }
            ),
            "{out:?}"
        );
        // 90 and 70: the lead is 20.
        assert!(matches!(
            decide(&[s(90, false, false), s(70, false, false)]),
            Outcome::Auto { .. }
        ));
        // 85 and 66: the lead is 19.
        assert!(!matches!(
            decide(&[s(85, false, false), s(66, false, false)]),
            Outcome::Auto { .. }
        ));
        // A conflict stops Auto.
        assert!(!matches!(
            decide(&[s(95, true, false)]),
            Outcome::Auto { .. }
        ));
        // 84 is Medium: a suggestion, never Auto.
        assert!(matches!(
            decide(&[s(84, false, false)]),
            Outcome::Suggest { .. }
        ));
    }

    #[test]
    fn a_suggestion_needs_medium_and_a_lead_of_10() {
        assert!(matches!(
            decide(&[s(60, false, false)]),
            Outcome::Suggest { score: 60, .. }
        ));
        // Low is never a suggestion: it is a possible match.
        let out = decide(&[s(59, false, false)]);
        assert!(matches!(&out, Outcome::Provisional { possible } if possible.len() == 1));
        // Two Medium candidates 5 apart: no suggestion, both possible.
        let out = decide(&[s(70, false, false), s(65, false, false)]);
        assert!(matches!(&out, Outcome::Provisional { possible } if possible.len() == 2));
    }

    #[test]
    fn a_concurrent_candidate_only_gives_a_second_interface_suggestion() {
        let out = decide(&[s(95, false, true)]);
        assert!(
            matches!(
                out,
                Outcome::Suggest {
                    score: 95,
                    second_interface: true,
                    ..
                }
            ),
            "{out:?}"
        );
        let out = decide(&[s(70, false, true)]);
        assert!(matches!(
            out,
            Outcome::Suggest {
                second_interface: true,
                ..
            }
        ));
        let out = decide(&[s(50, false, true)]);
        assert!(matches!(out, Outcome::Provisional { .. }));
    }

    #[test]
    fn possible_matches_are_the_best_three_with_30_or_more() {
        let out = decide(&[
            s(20, false, false),
            s(55, false, false),
            s(31, false, false),
            s(30, false, false),
            s(45, false, false),
        ]);
        let Outcome::Provisional { possible } = out else {
            panic!("{out:?}");
        };
        let scores: Vec<u8> = possible.iter().map(|p| p.1).collect();
        assert_eq!(scores, vec![55, 45, 31]);
        assert!(matches!(decide(&[]), Outcome::Provisional { possible } if possible.is_empty()));
    }

    // -- the index (Bar 1) ---------------------------------------------------------------------------

    #[test]
    fn candidates_come_from_the_index_not_from_a_scan_of_all_devices() {
        let mut r = Registry::new();
        // 60 devices, long quiet, each with a key of its own; two of them also share a client-id.
        for n in 0..60u8 {
            let mut ev = vec![(K::HostName, 1000 + u64::from(n), false)];
            if n == 7 || n == 41 {
                ev.push((K::ClientId, 5, false));
            }
            dev(&mut r, doc(n + 1), 0, &ev);
        }
        let now = 100_000;
        dev(&mut r, doc(100), now, &[(K::ClientId, 5, false)]);
        assert_eq!(r.index.looked_at(), 0);
        r.ensure_index();
        let sig = Signals::of(&r, &doc(100)).unwrap();
        let c = candidates(&mut r, &sig);
        assert_eq!(c.len(), 2);
        assert_eq!(
            r.index.looked_at(),
            2,
            "two candidates looked at, of 61 devices"
        );
        // The whole run adds the same again.
        correlate(&mut r, doc(100), now);
        assert_eq!(r.index.looked_at(), 4);
    }

    #[test]
    fn devices_that_went_quiet_within_ten_minutes_are_timing_candidates() {
        let mut r = Registry::new();
        let quiet = dev(&mut r, doc(1), 1000, &[]);
        let _active = dev(&mut r, doc(2), 1290, &[]);
        let _old = dev(&mut r, doc(3), 100, &[]);
        dev(&mut r, doc(4), 1300, &[(K::HostName, 1, false)]);
        r.ensure_index();
        let sig = Signals::of(&r, &doc(4)).unwrap();
        let c = candidates(&mut r, &sig);
        assert_eq!(
            c,
            vec![quiet],
            "not the active one, not the one quiet for 20 minutes"
        );
    }

    #[test]
    fn the_index_follows_added_evidence_removed_devices_and_a_reload() {
        let mut r = Registry::new();
        let a = dev(&mut r, doc(1), 0, &[(K::ClientId, 1, false)]);
        r.ensure_index();
        assert_eq!(r.index.holders(K::ClientId, ValueKey(1)), &[a]);
        let b = dev(&mut r, doc(2), 0, &[(K::ClientId, 1, false)]);
        assert_eq!(r.index.holders(K::ClientId, ValueKey(1)).len(), 2);
        r.interfaces.retain(|i| i.device != b);
        assert!(r.remove_empty_device(&b));
        assert_eq!(r.index.holders(K::ClientId, ValueKey(1)), &[a]);
        // A registry from a file has an index that is not built yet; it is built on first use.
        let json = serde_json::to_string(&r).unwrap();
        let mut back: Registry = serde_json::from_str(&json).unwrap();
        assert!(back.index.is_dirty());
        back.ensure_index();
        assert_eq!(back.index.holders(K::ClientId, ValueKey(1)), &[a]);
        assert_eq!(back, r, "the index is not part of the data");
        assert!(r.index.entries() <= Registry::EVIDENCE_TOTAL);
    }

    #[test]
    fn a_registry_file_from_before_the_engine_still_loads() {
        let id = "11111111-2222-4333-8444-555555555555";
        let json = format!(
            r#"{{"v":1,"devices":[{{"id":"{id}","label":null,"created":1,"last_seen":1,
"identity":"provisional","approval":"unreviewed","archived":false,"mac_history":[],
"evidence":[{{"kind":"client_id","value_key":5,"display":null,"first_seen":1,"last_seen":1,"count":1}}]}}],
"interfaces":[{{"mac":"00:00:5e:00:53:01","device":"{id}","kind":"global_unicast","first_seen":1,
"last_seen":1,"link":{{"auto":{{"score":90}}}},"ip_history":[]}}],"rejected":[],"next_decision_id":4}}"#
        );
        let mut r: Registry = serde_json::from_str(&json).unwrap();
        r.sanitize();
        assert_eq!(r.devices.len(), 1);
        assert!(!r.devices[0].evidence[0].generic);
        assert_eq!(
            r.interfaces[0].link,
            Link::Auto {
                score: 90,
                decision: 0
            }
        );
        assert!(r.suggestions.is_empty() && r.possible.is_empty());
        assert_eq!(r.next_decision_id, 4);
    }

    // -- the scenarios, through the tick ------------------------------------------------------------

    /// A temp directory, an identity state with a key, and a leases file the tests rewrite.
    struct Lab {
        _t: tempfile::TempDir,
        s: IdentityState,
        leases: PathBuf,
        dir: PathBuf,
        n: usize,
    }

    impl Lab {
        fn new() -> Lab {
            let t = tempfile::tempdir().unwrap();
            let dir = t.path().join("identity");
            let s = IdentityState::with_key(
                dir.clone(),
                Registry::new(),
                LoadOutcome::Fresh,
                Some(Key::from_bytes([9; 16])),
            );
            Lab {
                leases: t.path().join("dhcp.leases"),
                _t: t,
                s,
                dir,
                n: 0,
            }
        }

        /// One tick with the given lease lines; the ARP table and `ip` give nothing.
        fn tick(&mut self, lines: &[String], now: u64) {
            self.n += 1;
            // The file changes in length every time, so its stamp always differs.
            let text = format!("{}\n# {}\n", lines.join("\n"), "x".repeat(self.n));
            std::fs::write(&self.leases, text).unwrap();
            self.run(now);
        }

        fn run(&self, now: u64) {
            let arp = || Err(std::io::Error::other("none"));
            let neigh = || Err("none".to_string());
            self.s.tick_with(
                &Inputs {
                    leases_file: &self.leases,
                    arp: &arp,
                    neigh: &neigh,
                },
                now,
            );
        }

        fn decisions(&self) -> Vec<Decision> {
            store::load_decisions(&self.dir)
        }

        fn devices(&self) -> usize {
            self.s.with_registry(|r| r.devices.len())
        }
    }

    fn lease(mac: Mac, name: &str, client: Option<u8>) -> String {
        let cid = client.map_or("*".to_string(), |c| format!("01:00:00:5e:00:53:{c:02x}"));
        format!("4102444800 {mac} 192.0.2.10 {name} {cid}")
    }

    #[test]
    fn scenario_a_a_stable_private_mac_stays_one_device_without_decisions() {
        let mut lab = Lab::new();
        let line = lease(private(1), "iPhone", Some(1));
        for k in 0..6 {
            lab.tick(std::slice::from_ref(&line), 1000 + k * 30);
        }
        lab.s.with_registry(|r| {
            assert_eq!(r.devices.len(), 1);
            assert_eq!(r.interfaces.len(), 1);
            let i = &r.interfaces[0];
            assert_eq!(
                i.kind,
                super::super::mac::MacBits::LocalUnicast,
                "private MAC"
            );
            assert_eq!(i.device, r.devices[0].id);
            assert!(r.suggestions.is_empty() && r.possible.is_empty());
            assert_eq!(r.devices[0].identity, Identity::Provisional);
        });
        assert!(lab.decisions().is_empty());
        assert!(!lab.dir.join(store::DECISIONS).exists());
    }

    #[test]
    fn scenario_b1_the_same_client_id_and_name_links_automatically_and_revert_works() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "alice-laptop", Some(1))], 1000);
        let old_dev = lab.s.with_registry(|r| r.interfaces[0].device);
        // The old interface goes quiet; 5 minutes later a new MAC shows the same client-id and name.
        lab.tick(&[lease(doc(2), "alice-laptop", Some(1))], 1300);
        let ds = lab.decisions();
        assert_eq!(ds.len(), 1, "exactly one Decision");
        assert_eq!(ds[0].actor, Actor::Engine);
        assert_eq!(ds[0].action, "auto_link");
        assert_eq!(ds[0].reverted_by, None);
        lab.s.with_registry(|r| {
            assert_eq!(r.devices.len(), 1, "the Provisional device is gone");
            assert_eq!(r.interfaces.len(), 2);
            assert_eq!(r.interface(&doc(2)).unwrap().device, old_dev);
            assert_eq!(
                r.interface(&doc(2)).unwrap().link,
                Link::Auto {
                    score: 85,
                    decision: ds[0].id
                }
            );
            let macs: Vec<Mac> = r.devices[0].mac_history.iter().map(|s| s.mac).collect();
            assert_eq!(macs, vec![doc(1), doc(2)], "the rotation is recorded");
            assert!(r.devices.iter().all(|d| d.identity != Identity::Verified));
            assert!(r.devices.iter().all(|d| d.approval == Approval::Unreviewed));
        });
        // The Decision text holds ids and a score, never a MAC, an address or a name.
        let text = format!("{} {} {}", ds[0].action, ds[0].before, ds[0].after);
        assert!(!text.contains("00:00:5e") && !text.contains("192.0.2") && !text.contains("alice"));
        let raw = std::fs::read_to_string(lab.dir.join(store::DECISIONS)).unwrap();
        assert_eq!(raw.lines().count(), 1);
        assert!(!raw.contains("00:00:5e") && !raw.contains("alice"));

        // Revert.
        let rev = lab.s.revert(ds[0].id, 1400).unwrap();
        assert_eq!(rev.actor, Actor::Admin);
        assert_eq!(rev.action, "revert");
        lab.s.with_registry(|r| {
            assert_eq!(
                r.devices.len(),
                2,
                "the interface is on its own device again"
            );
            let i = r.interface(&doc(2)).unwrap();
            assert_ne!(i.device, old_dev);
            assert_eq!(r.interface(&doc(1)).unwrap().device, old_dev);
            assert_eq!(
                r.rejected.iter().copied().collect::<Vec<_>>(),
                vec![registry_pair(old_dev, doc(2))]
            );
            let old = r.device(&old_dev).unwrap();
            assert!(old.mac_history.iter().all(|s| s.mac != doc(2)));
            let own = r.device(&i.device).unwrap();
            assert_eq!(own.evidence.len(), 2, "its evidence went with it");
        });
        let ds2 = lab.decisions();
        assert_eq!(ds2.len(), 2);
        assert_eq!(ds2[0].reverted_by, Some(rev.id), "the original is marked");
        assert_eq!(ds2[1].id, rev.id);
        // A second revert is refused.
        assert!(lab.s.revert(ds[0].id, 1500).is_err());
        assert!(lab.s.revert(9999, 1500).is_err());
        // The engine does not link the pair again, when asked.
        assert!(lab.s.correlate_now(doc(2), 1600).is_none());
        assert_eq!(lab.devices(), 2);
        // Without the rejected pair it would: the pair is what holds it back.
        lab.s.with_registry(|r| r.rejected.clear());
        let again = lab.s.correlate_now(doc(2), 1700);
        assert!(again.is_some(), "the evidence still matches");
        assert_eq!(lab.devices(), 1);
        assert_eq!(lab.decisions().len(), 3);
    }

    #[test]
    fn f11_a_spoofed_client_id_and_name_joins_an_approved_device_and_is_flagged() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "alice-laptop", Some(1))], 1000);
        let old_dev = lab.s.with_registry(|r| r.interfaces[0].device);
        lab.s
            .act(&old_dev, super::super::actions::Action::Approve, 1100)
            .unwrap();
        // Another machine shows the same client-id and name 5 minutes after the old one went quiet.
        lab.tick(&[lease(doc(2), "alice-laptop", Some(1))], 1300);
        let auto = lab
            .decisions()
            .into_iter()
            .find(|d| d.action == "auto_link");
        let auto = auto.expect("the engine keeps linking (U77)");
        lab.s.with_registry(|r| {
            assert_eq!(r.interface(&doc(2)).unwrap().device, old_dev);
            assert!(joined_automatically(r, &doc(2)));
            assert!(!joined_automatically(r, &doc(1)), "its own first interface");
            assert_eq!(joined_automatically_count(r), 1);
        });
        assert_eq!(lab.s.snapshot().joined_automatically, 1);
        // Confirm: the link becomes Admin and the flag goes.
        let confirm = lab
            .s
            .act(
                &old_dev,
                super::super::actions::Action::Confirm { interface: doc(2) },
                1400,
            )
            .unwrap();
        lab.s.with_registry(|r| {
            assert_eq!(r.interface(&doc(2)).unwrap().link, Link::Admin);
            assert!(!joined_automatically(r, &doc(2)));
        });
        // Revert of the confirm: Auto again, flagged again.
        lab.s.revert(confirm.id, 1500).unwrap();
        lab.s.with_registry(|r| {
            assert!(matches!(
                r.interface(&doc(2)).unwrap().link,
                Link::Auto { decision, .. } if decision == auto.id
            ));
            assert!(joined_automatically(r, &doc(2)));
        });
        // Revert of the automatic link works as before; the old kind of record says approximate.
        let rev = lab.s.revert(auto.id, 1600).unwrap();
        assert!(rev.after.contains("approximate revert"), "{}", rev.after);
        lab.s.with_registry(|r| {
            assert_ne!(r.interface(&doc(2)).unwrap().device, old_dev);
            assert_eq!(joined_automatically_count(r), 0);
        });
    }

    #[test]
    fn correlate_never_relinks_an_admin_or_admin_split_interface() {
        let build = || {
            let mut r = Registry::new();
            let ev = [(K::ClientId, 1, false), (K::HostName, 2, false)];
            dev(&mut r, doc(1), 0, &ev);
            dev(&mut r, doc(2), 300, &ev);
            r
        };
        let mut control = build();
        assert!(
            correlate(&mut control, doc(2), 300).is_some(),
            "it would link"
        );
        for link in [Link::Admin, Link::AdminSplit] {
            let mut r = build();
            r.interfaces
                .iter_mut()
                .find(|i| i.mac == doc(2))
                .unwrap()
                .link = link;
            let before = serde_json::to_string(&r).unwrap();
            assert!(correlate(&mut r, doc(2), 300).is_none(), "{link:?}");
            assert_eq!(serde_json::to_string(&r).unwrap(), before);
            assert_eq!(r.devices.len(), 2);
        }
    }

    #[test]
    fn files_written_by_v0_8_0_still_load() {
        assert_eq!(
            serde_json::to_string(&Link::AdminSplit).unwrap(),
            "\"admin_split\""
        );
        assert_eq!(
            serde_json::from_str::<Link>("\"admin\"").unwrap(),
            Link::Admin
        );
        let t = tempfile::tempdir().unwrap();
        let line = r#"{"id":3,"at":10,"actor":"engine","action":"auto_link","before":"b","after":"a","reverted_by":null}"#;
        std::fs::write(t.path().join(store::DECISIONS), format!("{line}\n")).unwrap();
        let ds = store::load_decisions(t.path());
        assert_eq!(ds.len(), 1);
        assert!(ds[0].undo.is_none() && !ds[0].failed);
        assert_eq!(store::max_decision_id(t.path()), 3);
        assert_eq!(store::mark_failed(t.path(), 3), Ok(true));
        assert!(store::load_decisions(t.path())[0].failed);
    }

    fn registry_pair(device: DeviceId, interface: Mac) -> super::super::registry::RejectedPair {
        super::super::registry::RejectedPair { device, interface }
    }

    #[test]
    fn scenario_b2_names_only_give_a_suggestion_not_a_link() {
        let mut r = Registry::new();
        let fp = [
            (K::HostName, 1, false),
            (K::MdnsName, 2, false),
            (K::Model, 3, false),
            (K::DhcpFingerprint, 4, false),
        ];
        let old = dev(&mut r, doc(1), 1000, &fp);
        let new_mac = doc(2);
        dev(&mut r, new_mac, 1300, &fp);
        // Names 35 + 30/4 = 42.5, fingerprints 10 + 10/4 = 12.5, timing 5: exactly 60.
        let sc = scored_for(&mut r, new_mac, &old, 1300);
        assert_eq!(sc.score, 60);
        assert!(
            correlate(&mut r, new_mac, 1300).is_none(),
            "no Decision for a suggestion"
        );
        assert_eq!(r.devices.len(), 2, "not linked");
        assert_eq!(r.suggestions.len(), 1);
        let sg = r.suggestions[0];
        assert_eq!((sg.interface, sg.device, sg.score), (new_mac, old, 60));
        assert!(!sg.second_interface);
        assert_eq!(
            r.device(&old).unwrap().mac_history.len(),
            1,
            "no rotation recorded for a suggestion"
        );
        assert_eq!(r.interface(&new_mac).unwrap().device, r.devices[1].id);
        assert_eq!(r.next_decision_id, 1, "no Decision id was taken");
    }

    #[test]
    fn scenario_c_two_identical_iphones_are_never_linked() {
        let mut lab = Lab::new();
        lab.tick(&[lease(private(1), "iPhone", Some(1))], 1000);
        // The second phone: same default name, its own client-id, while the first is still on.
        lab.tick(
            &[
                lease(private(1), "iPhone", Some(1)),
                lease(private(2), "iPhone", Some(2)),
            ],
            1030,
        );
        assert_eq!(lab.devices(), 2);
        assert!(lab.decisions().is_empty());
        lab.s.with_registry(|r| {
            assert!(r.possible.len() <= 1, "at most a possible match");
            assert!(r.suggestions.is_empty());
            assert_ne!(
                r.interface(&private(1)).unwrap().device,
                r.interface(&private(2)).unwrap().device
            );
        });
        // Without client-ids (the name alone, a fifth of 30) and the first one quiet: still two.
        let mut lab = Lab::new();
        lab.tick(&[lease(private(1), "iPhone", None)], 1000);
        lab.tick(&[lease(private(2), "iPhone", None)], 1300);
        assert_eq!(lab.devices(), 2);
        assert!(lab.decisions().is_empty());
        lab.s.with_registry(|r| {
            assert!(r.suggestions.is_empty());
            // 6 for the name and 5 for the timing: below 30.
            assert!(r.possible.is_empty());
        });
    }

    #[test]
    fn scenario_e_wifi_and_ethernet_at_once_give_a_second_interface_suggestion() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "laptop-x", Some(1))], 1000);
        lab.tick(
            &[
                lease(doc(1), "laptop-x", Some(1)),
                lease(doc(2), "laptop-x", Some(1)),
            ],
            1030,
        );
        assert!(lab.decisions().is_empty(), "never Auto");
        lab.s.with_registry(|r| {
            assert_eq!(r.devices.len(), 2);
            assert_eq!(r.suggestions.len(), 1);
            let sg = r.suggestions[0];
            assert!(sg.second_interface);
            assert_eq!(sg.interface, doc(2));
            assert_eq!(sg.score, 80);
            let first = r.interface(&doc(1)).unwrap().device;
            assert_eq!(sg.device, first);
            assert_eq!(
                r.device(&first).unwrap().mac_history.len(),
                1,
                "no rotation recorded"
            );
        });
    }

    #[test]
    fn scenario_f_a_vm_with_the_hosts_name_alone_is_not_linked_to_the_host() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "hostbox", Some(1))], 1000);
        // The VM: a local MAC, the host's name, no client-id; the host is quiet (the worst case).
        lab.tick(&[lease(private(2), "hostbox", None)], 1300);
        assert_eq!(lab.devices(), 2);
        assert!(lab.decisions().is_empty(), "not Auto");
        lab.s.with_registry(|r| {
            let vm = r.interface(&private(2)).unwrap();
            assert_eq!(vm.kind, super::super::mac::MacBits::LocalUnicast);
            assert!(r.suggestions.is_empty(), "a name alone is below Medium");
            let host = r.interface(&doc(1)).unwrap().device;
            assert_eq!(r.possible.len(), 1);
            assert_eq!(r.possible[0].device, host);
            assert_eq!(r.possible[0].score, 35, "30 for the name, 5 for the timing");
        });
    }

    #[test]
    fn scenario_g_a_failed_source_gives_no_correlation_and_no_decision() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "alice-laptop", Some(1))], 1000);
        let before = lab
            .s
            .with_registry(|r| (r.devices.len(), r.index.looked_at()));
        // The leases file goes away; ARP and ip fail too.
        std::fs::remove_file(&lab.leases).unwrap();
        lab.run(1300);
        lab.run(1330);
        assert!(lab.s.snapshot().sources.iter().all(|x| !x.available));
        let after = lab
            .s
            .with_registry(|r| (r.devices.len(), r.index.looked_at()));
        assert_eq!(after, before, "nothing was correlated");
        assert!(lab.decisions().is_empty());
        lab.s.with_registry(|r| {
            assert!(r.suggestions.is_empty() && r.possible.is_empty());
        });
    }

    #[test]
    fn a_known_interface_is_not_correlated_again() {
        let mut lab = Lab::new();
        lab.tick(&[lease(doc(1), "alice-laptop", Some(1))], 1000);
        let looked = lab.s.with_registry(|r| r.index.looked_at());
        for k in 1..5 {
            lab.tick(&[lease(doc(1), "alice-laptop", Some(1))], 1000 + k * 30);
        }
        assert_eq!(lab.s.with_registry(|r| r.index.looked_at()), looked);
    }

    // -- performance (Bar 4) ---------------------------------------------------------------------------

    #[test]
    fn a_tick_with_sixty_devices_and_five_new_interfaces_is_fast() {
        let mut lab = Lab::new();
        let mut lines: Vec<String> = (1..=60u8)
            .map(|n| lease(doc(n), &format!("host-{n}"), Some(n)))
            .collect();
        lab.tick(&lines, 1000);
        assert_eq!(lab.devices(), 60);
        // The next tick: the same 60 and 5 new MACs that carry the names and client-ids of
        // five of them (second interfaces, so each has candidates to score).
        for n in 1..=5u8 {
            lines.push(lease(doc(100 + n), &format!("host-{n}"), Some(n)));
        }
        lab.n += 1;
        let text = format!("{}\n# {}\n", lines.join("\n"), "x".repeat(lab.n));
        std::fs::write(&lab.leases, text).unwrap();
        let start = std::time::Instant::now();
        lab.run(1030);
        let took = start.elapsed();
        assert_eq!(lab.s.with_registry(|r| r.interfaces.len()), 65);
        assert_eq!(lab.s.with_registry(|r| r.suggestions.len()), 5);
        // The bound is for an optimized build (as the router runs); a debug build on a busy
        // machine gets a looser one. The lab figure is U73.
        let (bound, which) = if cfg!(debug_assertions) {
            (50, "debug")
        } else {
            (5, "release")
        };
        eprintln!("tick, 60 devices, 60 observations, 5 new interfaces: {took:?} ({which} bound {bound} ms)");
        assert!(
            took < std::time::Duration::from_millis(bound),
            "{took:?} over the {which} bound of {bound} ms"
        );
    }
}
