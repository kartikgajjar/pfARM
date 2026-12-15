//! The identity registry: devices, their interfaces (MACs), histories, evidence, rejected pairs.
//!
//! Pure data and operations on it; no file access (`store.rs` has the files). Caps, rings and
//! registry-wide budgets keep the serialized registry under 1 MiB (compile-time assert below).
//! Eviction and retention follow design R070-1 section 5: only unreviewed, offline, unlabelled
//! entries are evicted, oldest first; approved or labelled devices never.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use super::actions::Undo;
use super::correlate::EvidenceIndex;
use super::keyed::ValueKey;
use super::mac::{classify, is_interface, Mac, MacBits};
use crate::devices::{ArpEntry, Lease};

/// The `"v"` of registry.json.
pub const VERSION: u32 = 1;
/// Times are seconds; larger values are clamped (ten digits, year 2286), which bounds the file.
pub const MAX_TIME: u64 = 9_999_999_999;
/// An entry not seen for longer than this (one tick and a margin) is offline.
pub const OFFLINE_SECS: u64 = 120;
pub const MAX_LABEL: usize = 64;
pub const MAX_DISPLAY: usize = 63;
pub const MAX_ACTION: usize = 32;
pub const MAX_DECISION_TEXT: usize = 256;

// ---------------------------------------------------------------------------------------------
// Ids and small types

/// 128 random bits, shown as a lower-case UUID (version 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub [u8; 16]);

impl DeviceId {
    /// None when the system has no random source: never a fixed or time-based id.
    pub fn generate() -> Option<DeviceId> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).ok()?;
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Some(DeviceId(b))
    }

    /// The 8-4-4-4-12 text, any case.
    pub fn parse(s: &str) -> Option<DeviceId> {
        let t = s.as_bytes();
        if t.len() != 36 {
            return None;
        }
        let mut out = [0u8; 16];
        let mut n = 0;
        let mut i = 0;
        while i < 36 {
            if matches!(i, 8 | 13 | 18 | 23) {
                if t[i] != b'-' {
                    return None;
                }
                i += 1;
                continue;
            }
            let pair = std::str::from_utf8(&t[i..i + 2]).ok()?;
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out[n] = u8::from_str_radix(pair, 16).ok()?;
            n += 1;
            i += 2;
        }
        Some(DeviceId(out))
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<DeviceId, D::Error> {
        let t = String::deserialize(d)?;
        DeviceId::parse(&t).ok_or_else(|| de::Error::custom("bad device id"))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Mac, D::Error> {
        let t = String::deserialize(d)?;
        Mac::parse(&t).ok_or_else(|| de::Error::custom("bad mac"))
    }
}

fn bits_name(b: MacBits) -> &'static str {
    match b {
        MacBits::Broadcast => "broadcast",
        MacBits::Invalid => "invalid",
        MacBits::Multicast => "multicast",
        MacBits::LocalUnicast => "local_unicast",
        MacBits::GlobalUnicast => "global_unicast",
    }
}

impl Serialize for MacBits {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(bits_name(*self))
    }
}

impl<'de> Deserialize<'de> for MacBits {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<MacBits, D::Error> {
        let t = String::deserialize(d)?;
        [
            MacBits::Broadcast,
            MacBits::Invalid,
            MacBits::Multicast,
            MacBits::LocalUnicast,
            MacBits::GlobalUnicast,
        ]
        .into_iter()
        .find(|b| bits_name(*b) == t)
        .ok_or_else(|| de::Error::custom("bad mac kind"))
    }
}

/// A keyed hash is stored as its number: compared, never shown.
impl Serialize for ValueKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for ValueKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<ValueKey, D::Error> {
        Ok(ValueKey(u64::deserialize(d)?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    Unknown,
    Provisional,
    Identified,
    /// Only the admin sets this.
    Verified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    Unreviewed,
    Approved,
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpSource {
    Lease,
    Arp,
    Neighbour,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    ClientId,
    ServiceUuid,
    HostName,
    MdnsName,
    Model,
    /// Fed by Phase 2 collectors; scored when present, nothing produces them yet.
    ServiceFingerprint,
    DhcpFingerprint,
    Os,
}

/// How an interface belongs to its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    /// The engine's own placement: `decision` is the id of the Decision that linked the
    /// interface to this device, 0 for the device made for the interface when it first appeared.
    Auto {
        score: u8,
        #[serde(default)]
        decision: u64,
    },
    Suggested {
        score: u8,
    },
    Admin,
    /// The admin split the interface out of another device: the engine never links it again.
    AdminSplit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Admin,
    Engine,
}

/// One MAC a device used, from the first to the last time it was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacSpan {
    pub mac: Mac,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpSpan {
    pub ip: IpAddr,
    pub from: u64,
    pub to: u64,
    pub src: IpSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub value_key: ValueKey,
    /// Names only, cleaned and cut to 63 bytes.
    pub display: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub count: u32,
    /// A generic name (a phone's default, "localhost", ...): it counts little when scored.
    /// Decided when the name was seen, because only its key is kept.
    #[serde(default)]
    pub generic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub label: Option<String>,
    pub created: u64,
    pub last_seen: u64,
    pub identity: Identity,
    pub approval: Approval,
    pub archived: bool,
    pub mac_history: VecDeque<MacSpan>,
    pub evidence: VecDeque<Evidence>,
}

impl Device {
    fn new(id: DeviceId, now: u64) -> Device {
        Device {
            id,
            label: None,
            created: now,
            last_seen: now,
            identity: Identity::Provisional,
            approval: Approval::Unreviewed,
            archived: false,
            mac_history: VecDeque::new(),
            evidence: VecDeque::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub mac: Mac,
    pub device: DeviceId,
    pub kind: MacBits,
    pub first_seen: u64,
    pub last_seen: u64,
    pub link: Link,
    pub ip_history: VecDeque<IpSpan>,
}

/// One change, kept in decisions.jsonl (not in registry.json).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub id: u64,
    pub at: u64,
    pub actor: Actor,
    pub action: String,
    pub before: String,
    pub after: String,
    pub reverted_by: Option<u64>,
    /// The change was logged but the registry could not be saved: it did not happen.
    #[serde(default)]
    pub failed: bool,
    /// What a revert needs (admin actions); decisions written before v0.9.0 have none.
    #[serde(default)]
    pub undo: Option<Undo>,
}

impl Decision {
    /// The same decision with every text cleaned and cut to its limit.
    pub fn cleaned(&self) -> Decision {
        Decision {
            action: clean_text(&self.action, MAX_ACTION),
            before: clean_text(&self.before, MAX_DECISION_TEXT),
            after: clean_text(&self.after, MAX_DECISION_TEXT),
            at: self.at.min(MAX_TIME),
            ..self.clone()
        }
    }
}

/// A rejected suggestion: not offered again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedPair {
    pub device: DeviceId,
    pub interface: Mac,
}

/// "This interface may belong to that device": the engine found a Medium score and did not link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    pub interface: Mac,
    pub device: DeviceId,
    pub score: u8,
    /// The device is in use at the same time: a second interface, not a changed MAC.
    pub second_interface: bool,
    pub at: u64,
}

/// A possible match shown on the detail page of the interface's device (score 30 or more).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PossibleMatch {
    pub interface: Mac,
    pub device: DeviceId,
    pub score: u8,
}

// ---------------------------------------------------------------------------------------------
// Text

pub(super) fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Control and bidi characters removed, ends trimmed, cut to `max` bytes at a char boundary.
pub fn clean_text(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_control() || is_bidi(c) {
            continue;
        }
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

// ---------------------------------------------------------------------------------------------
// Worst-case size (U73): per-entry maxima in JSON bytes, commas included; the history rings are
// counted by the registry-wide totals. Strings count 2 bytes per byte where escaping can double
// them.

const DEVICE_BASE: usize = 328;
const INTERFACE_BASE: usize = 228;
const MAC_SPAN_MAX: usize = 64;
const IP_SPAN_MAX: usize = 104;
const EVIDENCE_MAX: usize = 286;
const REJECTED_MAX: usize = 84;
const SUGGESTION_MAX: usize = 140;
const POSSIBLE_MAX: usize = 98;
const ENVELOPE: usize = 1024;

/// Largest registry.json the caps and budgets allow.
pub const MAX_JSON_BYTES: usize = Registry::MAX_DEVICES * DEVICE_BASE
    + Registry::MAX_INTERFACES * INTERFACE_BASE
    + Registry::MAC_HISTORY_TOTAL * MAC_SPAN_MAX
    + Registry::IP_HISTORY_TOTAL * IP_SPAN_MAX
    + Registry::EVIDENCE_TOTAL * EVIDENCE_MAX
    + Registry::MAX_REJECTED * REJECTED_MAX
    + Registry::MAX_SUGGESTIONS * SUGGESTION_MAX
    + Registry::MAX_POSSIBLE * POSSIBLE_MAX
    + ENVELOPE;

const _: () = assert!(MAX_JSON_BYTES < 1024 * 1024);

// ---------------------------------------------------------------------------------------------
// The registry

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Registry {
    pub v: u32,
    pub devices: Vec<Device>,
    pub interfaces: Vec<Interface>,
    pub rejected: VecDeque<RejectedPair>,
    pub next_decision_id: u64,
    pub evicted_devices: u64,
    pub evicted_interfaces: u64,
    /// New devices or interfaces refused because a cap was full and nothing could be evicted.
    pub refused_devices: u64,
    pub refused_interfaces: u64,
    /// History and evidence entries dropped to keep a registry-wide budget.
    pub history_dropped: u64,
    /// Open suggestions (at most 64, the oldest goes and is counted). A registry file written
    /// before the engine existed has none.
    pub suggestions: Vec<Suggestion>,
    pub suggestions_dropped: u64,
    /// Possible matches of interfaces that stayed on their own device (at most 64).
    pub possible: Vec<PossibleMatch>,
    /// Derived from the evidence, never written: see `correlate::EvidenceIndex`.
    #[serde(skip)]
    pub index: EvidenceIndex,
}

impl Default for Registry {
    fn default() -> Registry {
        Registry {
            v: VERSION,
            devices: Vec::new(),
            interfaces: Vec::new(),
            rejected: VecDeque::new(),
            next_decision_id: 1,
            evicted_devices: 0,
            evicted_interfaces: 0,
            refused_devices: 0,
            refused_interfaces: 0,
            history_dropped: 0,
            suggestions: Vec::new(),
            suggestions_dropped: 0,
            possible: Vec::new(),
            index: EvidenceIndex::default(),
        }
    }
}

fn offline(last_seen: u64, now: u64) -> bool {
    now.saturating_sub(last_seen) > OFFLINE_SECS
}

/// Only unreviewed, offline, unlabelled devices may be evicted.
fn can_evict(d: &Device, now: u64) -> bool {
    d.approval == Approval::Unreviewed && d.label.is_none() && offline(d.last_seen, now)
}

/// Drops the entry with the smallest `key` over all rings until `cap` entries are left; returns
/// how many were dropped.
fn trim_total<'a, T: 'a>(
    rings: impl Iterator<Item = &'a mut VecDeque<T>>,
    cap: usize,
    key: impl Fn(&T) -> u64,
) -> u64 {
    let mut rings: Vec<&mut VecDeque<T>> = rings.collect();
    let mut total: usize = rings.iter().map(|r| r.len()).sum();
    let mut dropped = 0;
    while total > cap {
        let mut best: Option<(usize, usize, u64)> = None;
        for (ri, r) in rings.iter().enumerate() {
            for (ei, e) in r.iter().enumerate() {
                let k = key(e);
                if best.is_none_or(|b| k < b.2) {
                    best = Some((ri, ei, k));
                }
            }
        }
        let Some((ri, ei, _)) = best else { break };
        rings[ri].remove(ei);
        total -= 1;
        dropped += 1;
    }
    dropped
}

fn cap_ring<T>(r: &mut VecDeque<T>, cap: usize) {
    while r.len() > cap {
        r.pop_front();
    }
}

impl Registry {
    pub const MAX_DEVICES: usize = 256;
    pub const MAX_INTERFACES: usize = 1024;
    pub const MAC_HISTORY: usize = 64;
    pub const IP_HISTORY: usize = 32;
    pub const EVIDENCE: usize = 32;
    pub const MAC_HISTORY_TOTAL: usize = 1024;
    pub const IP_HISTORY_TOTAL: usize = 2048;
    /// Evidence entries over all devices: at most 1408, which keeps the worst-case registry file
    /// under 1 MiB with the generic flag and the Decision id each entry carries (the scale-60
    /// target needs far fewer). One device keeps at most `EVIDENCE` (32).
    pub const EVIDENCE_TOTAL: usize = 1408;
    pub const MAX_REJECTED: usize = 256;
    pub const MAX_SUGGESTIONS: usize = 64;
    pub const MAX_POSSIBLE: usize = 64;

    pub fn new() -> Registry {
        Registry::default()
    }

    /// One Provisional, Unreviewed device per distinct unicast MAC in the leases and the
    /// neighbour table; other addresses (broadcast, multicast, zero) are skipped.
    pub fn seed(leases: &[Lease], arp: &[ArpEntry], now: u64) -> Registry {
        let mut r = Registry::new();
        for l in leases {
            let Some(mac) = Mac::parse(&l.mac) else {
                continue;
            };
            let id = r.observe(mac, Some((l.ip, IpSource::Lease)), now);
            if let (Some(id), Some(key)) = (id, l.client_id) {
                r.add_evidence(&id, EvidenceKind::ClientId, key, None, now);
            }
        }
        for a in arp {
            if let Some(mac) = Mac::parse(&a.mac) {
                r.observe(mac, Some((a.ip, IpSource::Arp)), now);
            }
        }
        r
    }

    pub fn device(&self, id: &DeviceId) -> Option<&Device> {
        self.devices.iter().find(|d| d.id == *id)
    }

    pub fn interface(&self, mac: &Mac) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.mac == *mac)
    }

    pub(super) fn device_pos(&self, id: &DeviceId) -> Option<usize> {
        self.devices.iter().position(|d| d.id == *id)
    }

    /// Takes the next decision id.
    pub fn next_decision(&mut self) -> u64 {
        let id = self.next_decision_id;
        self.next_decision_id = id.saturating_add(1);
        id
    }

    /// A MAC was seen, with an optional address. A known MAC is updated; a new unicast MAC gets
    /// its own Provisional device. None for a non-unicast MAC, or when a cap is full and nothing
    /// may be evicted (counted in refused_*), or when no random id can be made.
    pub fn observe(
        &mut self,
        mac: Mac,
        ip: Option<(IpAddr, IpSource)>,
        now: u64,
    ) -> Option<DeviceId> {
        if !is_interface(classify(&mac)) {
            return None;
        }
        let now = now.min(MAX_TIME);
        let known = self.interface(&mac).map(|i| i.device);
        let dev = match known {
            Some(dev) => dev,
            None => {
                let Some(id) = DeviceId::generate() else {
                    self.refused_devices = self.refused_devices.saturating_add(1);
                    return None;
                };
                if !self.make_room_device(now) {
                    self.refused_devices = self.refused_devices.saturating_add(1);
                    return None;
                }
                self.devices.push(Device::new(id, now));
                let own = Link::Auto {
                    score: 100,
                    decision: 0,
                };
                if !self.add_interface(id, mac, own, now) {
                    // No room for its interface: the device made for it goes again, and the
                    // new entry counts as refused (an eviction for it may already have happened).
                    self.devices.pop();
                    self.refused_devices = self.refused_devices.saturating_add(1);
                    return None;
                }
                id
            }
        };
        self.touch(&mac, now);
        if let Some((ip, src)) = ip {
            self.push_ip(&mac, ip, src, now);
        }
        Some(dev)
    }

    /// Adds `mac` as a further interface of an existing device. False when the device is
    /// unknown, the MAC is not unicast or already known, or the interface cap is full and
    /// nothing may be evicted.
    pub fn attach(&mut self, device: &DeviceId, mac: Mac, link: Link, now: u64) -> bool {
        if !is_interface(classify(&mac)) || self.interface(&mac).is_some() {
            return false;
        }
        let now = now.min(MAX_TIME);
        if self.device_pos(device).is_none() || !self.add_interface(*device, mac, link, now) {
            return false;
        }
        self.touch(&mac, now);
        true
    }

    /// Records a MAC in the device's MacHistory (also a MAC without an interface).
    pub fn record_mac(&mut self, device: &DeviceId, mac: Mac, now: u64) {
        let now = now.min(MAX_TIME);
        let Some(p) = self.device_pos(device) else {
            return;
        };
        let h = &mut self.devices[p].mac_history;
        if matches!(h.back(), Some(s) if s.mac == mac) {
            if let Some(s) = h.back_mut() {
                s.to = s.to.max(now);
            }
            return;
        }
        h.push_back(MacSpan {
            mac,
            from: now,
            to: now,
        });
        cap_ring(h, Self::MAC_HISTORY);
        let n = trim_total(
            self.devices.iter_mut().map(|d| &mut d.mac_history),
            Self::MAC_HISTORY_TOTAL,
            |s| s.to,
        );
        self.history_dropped = self.history_dropped.saturating_add(n);
    }

    /// Evidence for a device: the same kind and value key is counted again, a new one is added
    /// (the oldest of the device goes at 32; the oldest anywhere at the registry-wide total).
    pub fn add_evidence(
        &mut self,
        device: &DeviceId,
        kind: EvidenceKind,
        key: ValueKey,
        display: Option<&str>,
        now: u64,
    ) -> bool {
        self.add_evidence_generic(device, kind, key, display, false, now)
    }

    /// `add_evidence` with the generic flag of a name (once generic, it stays generic).
    pub fn add_evidence_generic(
        &mut self,
        device: &DeviceId,
        kind: EvidenceKind,
        key: ValueKey,
        display: Option<&str>,
        generic: bool,
        now: u64,
    ) -> bool {
        let now = now.min(MAX_TIME);
        let Some(p) = self.device_pos(device) else {
            return false;
        };
        let display = display.map(|d| clean_text(d, MAX_DISPLAY));
        let ring = &mut self.devices[p].evidence;
        if let Some(e) = ring
            .iter_mut()
            .find(|e| e.kind == kind && e.value_key == key)
        {
            e.last_seen = e.last_seen.max(now);
            e.count = e.count.saturating_add(1);
            e.generic |= generic;
            if display.is_some() {
                e.display = display;
            }
        } else {
            ring.push_back(Evidence {
                kind,
                value_key: key,
                display,
                first_seen: now,
                last_seen: now,
                count: 1,
                generic,
            });
            if ring.len() > Self::EVIDENCE {
                // An entry left the ring: the index may name it still.
                self.index.dirty = true;
            }
            cap_ring(ring, Self::EVIDENCE);
        }
        self.index.insert(kind, key, *device);
        let n = trim_total(
            self.devices.iter_mut().map(|d| &mut d.evidence),
            Self::EVIDENCE_TOTAL,
            |e| e.last_seen,
        );
        if n > 0 {
            self.index.dirty = true;
        }
        self.history_dropped = self.history_dropped.saturating_add(n);
        true
    }

    /// A new Provisional device without an interface (the caller gives it one at once). None when
    /// no random id is available or a cap is full and nothing may be evicted (counted).
    pub fn new_device(&mut self, now: u64) -> Option<DeviceId> {
        let now = now.min(MAX_TIME);
        let Some(id) = DeviceId::generate() else {
            self.refused_devices = self.refused_devices.saturating_add(1);
            return None;
        };
        if !self.make_room_device(now) {
            self.refused_devices = self.refused_devices.saturating_add(1);
            return None;
        }
        self.devices.push(Device::new(id, now));
        Some(id)
    }

    /// Adds an empty device with a given id (an action replayed); false when the id is in use or
    /// the device cap is full. Never evicts.
    pub(super) fn insert_device(&mut self, id: DeviceId, created: u64) -> bool {
        if self.device_pos(&id).is_some() || self.devices.len() >= Self::MAX_DEVICES {
            return false;
        }
        self.devices.push(Device::new(id, created.min(MAX_TIME)));
        true
    }

    /// Removes a device that has no interface left, with what names it (suggestions, possible
    /// matches, rejected pairs); false when it is unknown or still has an interface.
    pub fn remove_empty_device(&mut self, id: &DeviceId) -> bool {
        if self.interfaces.iter().any(|i| i.device == *id) {
            return false;
        }
        let Some(p) = self.device_pos(id) else {
            return false;
        };
        let d = self.devices.remove(p);
        self.index.remove_device(&d);
        self.drop_dangling();
        true
    }

    /// Remembers a suggestion for the interface (one per interface; the oldest of 64 goes and
    /// is counted).
    pub fn set_suggestion(&mut self, s: Suggestion) {
        self.suggestions.retain(|x| x.interface != s.interface);
        self.suggestions.push(s);
        while self.suggestions.len() > Self::MAX_SUGGESTIONS {
            self.suggestions.remove(0);
            self.suggestions_dropped = self.suggestions_dropped.saturating_add(1);
        }
    }

    /// Replaces the possible matches of the interface (at most 64 kept; the oldest goes).
    pub fn set_possible(&mut self, interface: Mac, list: &[(DeviceId, u8)]) {
        self.possible.retain(|x| x.interface != interface);
        for (device, score) in list {
            self.possible.push(PossibleMatch {
                interface,
                device: *device,
                score: *score,
            });
        }
        let extra = self.possible.len().saturating_sub(Self::MAX_POSSIBLE);
        self.possible.drain(..extra);
    }

    /// The interface was placed: what was open about it is closed.
    pub fn clear_open(&mut self, interface: &Mac) {
        self.suggestions.retain(|x| x.interface != *interface);
        self.possible.retain(|x| x.interface != *interface);
    }

    /// Makes the derived index current (a scan of the evidence, only after it was invalidated).
    pub fn ensure_index(&mut self) {
        if self.index.dirty {
            self.index.rebuild(&self.devices);
        }
    }

    /// Sets or clears the label (cleaned, 64 bytes at most; empty clears).
    pub fn set_label(&mut self, device: &DeviceId, label: Option<&str>) -> bool {
        let Some(p) = self.device_pos(device) else {
            return false;
        };
        self.devices[p].label = label
            .map(|l| clean_text(l, MAX_LABEL))
            .filter(|l| !l.is_empty());
        true
    }

    /// Remembers a rejected suggestion (once); the oldest of 256 goes.
    pub fn add_rejected(&mut self, device: DeviceId, interface: Mac) {
        let p = RejectedPair { device, interface };
        if !self.rejected.contains(&p) {
            self.rejected.push_back(p);
            cap_ring(&mut self.rejected, Self::MAX_REJECTED);
        }
    }

    /// Retention: unreviewed unlabelled devices not seen for `keep_days` go with their
    /// interfaces; history entries whose `to` is older than `history_days` go. Approved,
    /// ignored and labelled devices stay however old.
    pub fn retain(&mut self, now: u64, keep_days: u32, history_days: u32) {
        let keep = u64::from(keep_days) * 86_400;
        let history = u64::from(history_days) * 86_400;
        let gone: HashSet<DeviceId> = self
            .devices
            .iter()
            .filter(|d| {
                d.approval == Approval::Unreviewed
                    && d.label.is_none()
                    && now.saturating_sub(d.last_seen) > keep
            })
            .map(|d| d.id)
            .collect();
        self.devices.retain(|d| !gone.contains(&d.id));
        self.index.dirty = true;
        let cutoff = now.saturating_sub(history);
        for d in &mut self.devices {
            d.mac_history.retain(|s| s.to >= cutoff);
        }
        for i in &mut self.interfaces {
            i.ip_history.retain(|s| s.to >= cutoff);
        }
        self.drop_dangling();
    }

    /// Makes a registry read from a file safe: limits, rings, budgets, texts and times are
    /// brought inside what the code itself would have produced.
    pub fn sanitize(&mut self) {
        self.v = VERSION;
        self.index.dirty = true;
        self.devices.truncate(Self::MAX_DEVICES);
        let mut seen = HashSet::new();
        self.devices.retain(|d| seen.insert(d.id));
        for d in &mut self.devices {
            d.created = d.created.min(MAX_TIME);
            d.last_seen = d.last_seen.min(MAX_TIME);
            d.label = d
                .label
                .as_deref()
                .map(|l| clean_text(l, MAX_LABEL))
                .filter(|l| !l.is_empty());
            for s in &mut d.mac_history {
                s.from = s.from.min(MAX_TIME);
                s.to = s.to.min(MAX_TIME);
            }
            for e in &mut d.evidence {
                e.first_seen = e.first_seen.min(MAX_TIME);
                e.last_seen = e.last_seen.min(MAX_TIME);
                e.display = e.display.as_deref().map(|t| clean_text(t, MAX_DISPLAY));
            }
            cap_ring(&mut d.mac_history, Self::MAC_HISTORY);
            cap_ring(&mut d.evidence, Self::EVIDENCE);
        }
        let ids: HashSet<DeviceId> = self.devices.iter().map(|d| d.id).collect();
        let mut macs = HashSet::new();
        self.interfaces.retain(|i| {
            ids.contains(&i.device) && is_interface(classify(&i.mac)) && macs.insert(i.mac)
        });
        self.interfaces.truncate(Self::MAX_INTERFACES);
        for i in &mut self.interfaces {
            i.kind = classify(&i.mac);
            i.first_seen = i.first_seen.min(MAX_TIME);
            i.last_seen = i.last_seen.min(MAX_TIME);
            for s in &mut i.ip_history {
                s.from = s.from.min(MAX_TIME);
                s.to = s.to.min(MAX_TIME);
            }
            cap_ring(&mut i.ip_history, Self::IP_HISTORY);
        }
        self.drop_dangling();
        cap_ring(&mut self.rejected, Self::MAX_REJECTED);
        self.suggestions.truncate(Self::MAX_SUGGESTIONS);
        self.possible.truncate(Self::MAX_POSSIBLE);
        for s in &mut self.suggestions {
            s.at = s.at.min(MAX_TIME);
            s.score = s.score.min(100);
        }
        for p in &mut self.possible {
            p.score = p.score.min(100);
        }
        let n = trim_total(
            self.devices.iter_mut().map(|d| &mut d.mac_history),
            Self::MAC_HISTORY_TOTAL,
            |s| s.to,
        ) + trim_total(
            self.interfaces.iter_mut().map(|i| &mut i.ip_history),
            Self::IP_HISTORY_TOTAL,
            |s| s.to,
        ) + trim_total(
            self.devices.iter_mut().map(|d| &mut d.evidence),
            Self::EVIDENCE_TOTAL,
            |e| e.last_seen,
        );
        self.history_dropped = self.history_dropped.saturating_add(n);
    }

    // -- internals ------------------------------------------------------------------------

    /// Interfaces of unknown devices and rejected pairs naming nothing known go.
    fn drop_dangling(&mut self) {
        let ids: HashSet<DeviceId> = self.devices.iter().map(|d| d.id).collect();
        self.interfaces.retain(|i| ids.contains(&i.device));
        let macs: HashSet<Mac> = self.interfaces.iter().map(|i| i.mac).collect();
        self.rejected
            .retain(|p| ids.contains(&p.device) && macs.contains(&p.interface));
        self.suggestions
            .retain(|s| ids.contains(&s.device) && macs.contains(&s.interface));
        self.possible
            .retain(|p| ids.contains(&p.device) && macs.contains(&p.interface));
    }

    /// Room for one more device: evicts the oldest evictable one (with its interfaces) at the cap.
    fn make_room_device(&mut self, now: u64) -> bool {
        if self.devices.len() < Self::MAX_DEVICES {
            return true;
        }
        let pick = self
            .devices
            .iter()
            .enumerate()
            .filter(|(_, d)| can_evict(d, now))
            .min_by_key(|(_, d)| d.last_seen)
            .map(|(p, _)| p);
        let Some(p) = pick else {
            return false;
        };
        let d = self.devices.remove(p);
        self.index.remove_device(&d);
        let before = self.interfaces.len();
        self.interfaces.retain(|i| i.device != d.id);
        self.evicted_interfaces = self
            .evicted_interfaces
            .saturating_add((before - self.interfaces.len()) as u64);
        self.evicted_devices = self.evicted_devices.saturating_add(1);
        self.drop_dangling();
        true
    }

    /// Room for one more interface: evicts the oldest offline interface of an evictable device
    /// (never one of `protect`) at the cap; a device left without interfaces goes too.
    fn make_room_interface(&mut self, now: u64, protect: &DeviceId) -> bool {
        if self.interfaces.len() < Self::MAX_INTERFACES {
            return true;
        }
        let pick = self
            .interfaces
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                i.device != *protect
                    && offline(i.last_seen, now)
                    && self
                        .devices
                        .iter()
                        .find(|d| d.id == i.device)
                        .is_none_or(|d| can_evict(d, now))
            })
            .min_by_key(|(_, i)| i.last_seen)
            .map(|(p, _)| p);
        let Some(p) = pick else {
            return false;
        };
        let gone = self.interfaces.remove(p);
        self.evicted_interfaces = self.evicted_interfaces.saturating_add(1);
        if !self.interfaces.iter().any(|i| i.device == gone.device) {
            if let Some(dp) = self.device_pos(&gone.device) {
                let d = self.devices.remove(dp);
                self.index.remove_device(&d);
                self.evicted_devices = self.evicted_devices.saturating_add(1);
            }
        }
        self.drop_dangling();
        true
    }

    fn add_interface(&mut self, device: DeviceId, mac: Mac, link: Link, now: u64) -> bool {
        if !self.make_room_interface(now, &device) {
            self.refused_interfaces = self.refused_interfaces.saturating_add(1);
            return false;
        }
        self.interfaces.push(Interface {
            mac,
            device,
            kind: classify(&mac),
            first_seen: now,
            last_seen: now,
            link,
            ip_history: VecDeque::new(),
        });
        true
    }

    /// Times move forward only: the interface, its device and the MAC history.
    fn touch(&mut self, mac: &Mac, now: u64) {
        let Some(i) = self.interfaces.iter_mut().find(|i| i.mac == *mac) else {
            return;
        };
        i.last_seen = i.last_seen.max(now);
        let dev = i.device;
        if let Some(p) = self.device_pos(&dev) {
            let d = &mut self.devices[p];
            d.last_seen = d.last_seen.max(now);
        }
        self.index.note_seen(dev, now);
        self.record_mac(&dev, *mac, now);
    }

    fn push_ip(&mut self, mac: &Mac, ip: IpAddr, src: IpSource, now: u64) {
        let Some(i) = self.interfaces.iter_mut().find(|i| i.mac == *mac) else {
            return;
        };
        let h = &mut i.ip_history;
        if matches!(h.back(), Some(s) if s.ip == ip) {
            if let Some(s) = h.back_mut() {
                s.to = s.to.max(now);
                s.src = src;
            }
            return;
        }
        h.push_back(IpSpan {
            ip,
            from: now,
            to: now,
            src,
        });
        cap_ring(h, Self::IP_HISTORY);
        let n = trim_total(
            self.interfaces.iter_mut().map(|i| &mut i.ip_history),
            Self::IP_HISTORY_TOTAL,
            |s| s.to,
        );
        self.history_dropped = self.history_dropped.saturating_add(n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test MAC, distinct for every n. For n < 256 it is inside the documentation block
    /// 00:00:5e:00:53:00/24; for larger n (volume tests) it is a synthetic locally administered
    /// address (first octet 02, then 5e) carrying n in its last three octets.
    fn m(n: u32) -> Mac {
        if n < 256 {
            Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n as u8])
        } else {
            Mac([0x02, 0x00, 0x5e, (n >> 16) as u8, (n >> 8) as u8, n as u8])
        }
    }

    fn ip(n: u32) -> IpAddr {
        IpAddr::from([192, 0, 2, (n % 250) as u8 + 1])
    }

    fn doc(last: u8) -> Mac {
        Mac::parse(&format!("00:00:5e:00:53:{last:02x}")).unwrap()
    }

    #[test]
    fn device_id_is_a_version_4_uuid() {
        let a = DeviceId::generate().unwrap();
        let b = DeviceId::generate().unwrap();
        assert_ne!(a, b);
        let t = a.to_string();
        assert_eq!(t.len(), 36);
        assert_eq!(&t[14..15], "4");
        assert!(matches!(&t[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(DeviceId::parse(&t), Some(a));
        assert_eq!(DeviceId::parse(&t.to_uppercase()), Some(a));
        for bad in ["", "x", &t[..35], &t.replace('-', "_")] {
            assert!(DeviceId::parse(bad).is_none(), "{bad}");
        }
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, format!("\"{t}\""));
    }

    #[test]
    fn seed_makes_one_provisional_device_per_unicast_mac() {
        // Multicast and broadcast addresses are built, not written out. The multicast value is a
        // special value under test (the multicast bit in the first octet), so it is not in the block.
        let multicast = Mac([0x03, 0, 0, 0, 0, 9]);
        let broadcast = Mac([0xff; 6]);
        let leases = crate::devices::parse_leases(&format!(
            "4102444800 00:00:5e:00:53:01 192.0.2.10 a *\n\
             4102444800 00:00:5E:00:53:02 192.0.2.11 b *\n\
             4102444800 {multicast} 192.0.2.12 multicast *\n\
             4102444800 00:00:00:00:00:00 192.0.2.13 zero *\n"
        ));
        let arp = crate::devices::parse_arp(&format!(
            "IP address HW type Flags HW address Mask Device\n\
             192.0.2.10 0x1 0x2 00:00:5e:00:53:01 * br0\n\
             192.0.2.20 0x1 0x2 00:00:5e:00:53:04 * br0\n\
             192.0.2.21 0x1 0x0 00:00:00:00:00:00 * br0\n\
             192.0.2.22 0x1 0x2 {broadcast} * br0\n"
        ));
        assert_eq!((leases.len(), arp.len()), (4, 4));
        let r = Registry::seed(&leases, &arp, 5000);
        assert_eq!(r.devices.len(), 3);
        assert_eq!(r.interfaces.len(), 3);
        for d in &r.devices {
            assert_eq!(d.identity, Identity::Provisional);
            assert_eq!(d.approval, Approval::Unreviewed);
        }
        let i = r.interface(&doc(1)).unwrap();
        assert_eq!(i.ip_history.len(), 1, "same address from lease and ARP");
        assert!(r.interface(&doc(3)).is_none());
        assert!(r.interface(&doc(4)).is_some());
        assert_eq!(r.v, 1);
    }

    #[test]
    fn caps_evict_only_unreviewed_offline_unlabelled_oldest_first() {
        let mut r = Registry::new();
        for i in 0..Registry::MAX_DEVICES as u32 {
            r.observe(m(i), Some((ip(i), IpSource::Lease)), 1000 + u64::from(i));
        }
        assert_eq!(r.devices.len(), 256);
        // Every tenth approved, every tenth plus one labelled.
        let ids: Vec<DeviceId> = r.devices.iter().map(|d| d.id).collect();
        let mut kept = Vec::new();
        for (k, id) in ids.iter().enumerate() {
            match k % 10 {
                0 => r.devices[k].approval = Approval::Approved,
                1 => {
                    r.set_label(id, Some("kitchen"));
                }
                _ => continue,
            }
            kept.push(*id);
        }
        let evictable: Vec<DeviceId> = ids.iter().copied().filter(|i| !kept.contains(i)).collect();
        // 300 devices in all: 44 more than the cap.
        for i in 256..300u32 {
            assert!(r.observe(m(i), None, 100_000).is_some());
        }
        assert_eq!(r.devices.len(), 256);
        assert_eq!(r.evicted_devices, 44);
        assert_eq!(r.evicted_interfaces, 44);
        assert_eq!(r.refused_devices, 0);
        for id in &kept {
            assert!(r.device(id).is_some(), "approved or labelled stays");
        }
        for (n, id) in evictable.iter().enumerate() {
            assert_eq!(r.device(id).is_some(), n >= 44, "the 44 oldest went");
        }
        assert_eq!(r.interfaces.len(), 256);
    }

    #[test]
    fn nothing_evictable_refuses_and_counts() {
        // Everything approved.
        let mut r = Registry::new();
        for i in 0..256u32 {
            r.observe(m(i), None, 1000);
        }
        for d in &mut r.devices {
            d.approval = Approval::Approved;
        }
        assert!(r.observe(m(999), None, 100_000).is_none());
        assert_eq!((r.devices.len(), r.refused_devices), (256, 1));
        // Everything unreviewed but online (seen within the last tick).
        let mut r = Registry::new();
        for i in 0..256u32 {
            r.observe(m(i), None, 1000);
        }
        assert!(r.observe(m(999), None, 1000 + OFFLINE_SECS).is_none());
        assert!(r.observe(m(999), None, 1000 + OFFLINE_SECS + 1).is_some());
        assert_eq!(
            (r.devices.len(), r.refused_devices, r.evicted_devices),
            (256, 1, 1)
        );
        // Ignored devices are not evicted either.
        let mut r = Registry::new();
        for i in 0..256u32 {
            r.observe(m(i), None, 1000);
        }
        for d in &mut r.devices {
            d.approval = Approval::Ignored;
        }
        assert!(r.observe(m(999), None, 100_000).is_none());
    }

    #[test]
    fn interface_cap_evicts_only_unreviewed_offline_unlabelled_oldest_first() {
        let mut r = Registry::new();
        // 256 devices with four interfaces each, all distinct times.
        for k in 0..256u32 {
            let t = 1000 + u64::from(k) * 4;
            let id = r.observe(m(k * 4), None, t).unwrap();
            for j in 1..4u32 {
                let ok = r.attach(
                    &id,
                    m(k * 4 + j),
                    Link::Auto {
                        score: 90,
                        decision: 0,
                    },
                    t + u64::from(j),
                );
                assert!(ok);
            }
        }
        assert_eq!((r.devices.len(), r.interfaces.len()), (256, 1024));
        let ids: Vec<DeviceId> = r.devices.iter().map(|d| d.id).collect();
        let mut protected = Vec::new();
        for (k, id) in ids.iter().enumerate() {
            match k % 10 {
                0 => r.devices[k].approval = Approval::Approved,
                1 => {
                    r.set_label(id, Some("lamp"));
                }
                _ => continue,
            }
            protected.push(*id);
        }
        let mut expect: Vec<(u64, Mac)> = r
            .interfaces
            .iter()
            .filter(|i| !protected.contains(&i.device))
            .map(|i| (i.last_seen, i.mac))
            .collect();
        expect.sort();
        let evicted: Vec<Mac> = expect.iter().take(76).map(|e| e.1).collect();
        let before_protected: Vec<Mac> = r
            .interfaces
            .iter()
            .filter(|i| protected.contains(&i.device))
            .map(|i| i.mac)
            .collect();
        // 1100 interfaces in all: 76 more than the cap, added to an approved device.
        for n in 0..76u32 {
            assert!(r.attach(&ids[0], m(10_000 + n), Link::Admin, 100_000));
        }
        assert_eq!(r.interfaces.len(), 1024);
        assert_eq!(r.evicted_interfaces, 76);
        assert_eq!(r.refused_interfaces, 0);
        for mac in &evicted {
            assert!(r.interface(mac).is_none());
        }
        for mac in &before_protected {
            assert!(r.interface(mac).is_some(), "protected interface stays");
        }
        // A device left without interfaces went too; the rest keep theirs.
        for d in &r.devices {
            assert!(r.interfaces.iter().any(|i| i.device == d.id));
        }
        assert_eq!(r.devices.len() as u64, 256 - r.evicted_devices);
        // Nothing evictable: refused, counted.
        for d in &mut r.devices {
            d.approval = Approval::Approved;
        }
        assert!(!r.attach(&ids[0], m(20_000), Link::Admin, 200_000));
        assert_eq!(r.refused_interfaces, 1);
        assert_eq!(r.interfaces.len(), 1024);
    }

    #[test]
    fn a_flood_of_random_macs_never_pushes_out_approved_devices() {
        let mut r = Registry::new();
        let first = r.observe(doc(1), None, 1000).unwrap();
        r.devices[0].approval = Approval::Approved;
        for n in 0..10_000u32 {
            r.observe(m(n), None, 2000 + u64::from(n) * 200);
        }
        assert!(r.device(&first).is_some());
        assert!(r.devices.len() <= 256 && r.interfaces.len() <= 1024);
        assert!(r.evicted_devices > 0);
    }

    #[test]
    fn rings_drop_the_oldest() {
        let mut r = Registry::new();
        let id = r.observe(m(0), None, 1).unwrap();
        for n in 1..=70u32 {
            r.attach(&id, m(n), Link::Admin, 1 + u64::from(n));
        }
        let d = r.device(&id).unwrap();
        assert_eq!(d.mac_history.len(), 64);
        assert_eq!(d.mac_history.front().unwrap().mac, m(7));
        assert_eq!(d.mac_history.back().unwrap().mac, m(70));

        let mac = m(0);
        for n in 0..40u32 {
            r.observe(mac, Some((ip(n), IpSource::Arp)), 100 + u64::from(n));
        }
        let h = &r.interface(&mac).unwrap().ip_history;
        assert_eq!(h.len(), 32);
        assert_eq!(h.front().unwrap().ip, ip(8));
        // The same address again extends the last entry.
        r.observe(mac, Some((ip(39), IpSource::Lease)), 500);
        let h = &r.interface(&mac).unwrap().ip_history;
        assert_eq!((h.len(), h.back().unwrap().to), (32, 500));

        for n in 0..40u64 {
            r.add_evidence(&id, EvidenceKind::HostName, ValueKey(n), Some("h"), 10 + n);
        }
        let e = &r.device(&id).unwrap().evidence;
        assert_eq!(e.len(), 32);
        assert_eq!(e.front().unwrap().value_key, ValueKey(8));
        r.add_evidence(&id, EvidenceKind::HostName, ValueKey(39), None, 900);
        let e = r.device(&id).unwrap().evidence.back().unwrap().clone();
        assert_eq!(
            (e.count, e.last_seen, e.display.as_deref()),
            (2, 900, Some("h"))
        );
    }

    #[test]
    fn registry_wide_totals_drop_the_oldest_and_count() {
        // MAC history: 17 devices of 64 spans = 1088 > 1024; the oldest go (device 0 empties).
        let mut r = Registry::new();
        let ids: Vec<DeviceId> = (0..17u32)
            .map(|k| r.observe(m(k), None, 1).unwrap())
            .collect();
        let mut t = 10;
        for (k, id) in ids.iter().enumerate() {
            for n in 0..64u32 {
                t += 1;
                r.record_mac(id, m(1000 + k as u32 * 100 + n), t);
            }
        }
        let total: usize = r.devices.iter().map(|d| d.mac_history.len()).sum();
        assert_eq!(total, Registry::MAC_HISTORY_TOTAL);
        assert!(r.history_dropped >= 64, "{}", r.history_dropped);
        assert!(r.device(&ids[0]).unwrap().mac_history.is_empty());
        assert_eq!(r.device(&ids[16]).unwrap().mac_history.len(), 64);

        // IP history: 65 interfaces of 32 addresses = 2080 > 2048; interface 0 loses its 32.
        let mut r = Registry::new();
        let mut t = 0;
        for k in 0..65u32 {
            for n in 0..32u32 {
                t += 1;
                let a = IpAddr::from([192, 0, 2, n as u8 + 1]);
                r.observe(m(k), Some((a, IpSource::Lease)), t);
            }
        }
        let total: usize = r.interfaces.iter().map(|i| i.ip_history.len()).sum();
        assert_eq!(total, Registry::IP_HISTORY_TOTAL);
        assert_eq!(r.history_dropped, 32);
        assert!(r.interface(&m(0)).unwrap().ip_history.is_empty());
        assert_eq!(r.interface(&m(64)).unwrap().ip_history.len(), 32);

        // Evidence: 45 devices of 32 = 1440 > 1408; device 0 loses its 32.
        let mut r = Registry::new();
        let mut t = 0;
        let ids: Vec<DeviceId> = (0..45u32)
            .map(|k| r.observe(m(k), None, 1).unwrap())
            .collect();
        for id in &ids {
            for n in 0..32u64 {
                t += 1;
                r.add_evidence(id, EvidenceKind::Model, ValueKey(n), None, t);
            }
        }
        let total: usize = r.devices.iter().map(|d| d.evidence.len()).sum();
        assert_eq!(total, Registry::EVIDENCE_TOTAL);
        assert_eq!(r.history_dropped, 32);
        assert!(r.device(&ids[0]).unwrap().evidence.is_empty());
    }

    #[test]
    fn decision_ids_count_up_and_stop_at_the_end() {
        let mut r = Registry::new();
        assert_eq!((r.next_decision(), r.next_decision()), (1, 2));
        r.next_decision_id = u64::MAX;
        assert_eq!(r.next_decision(), u64::MAX);
        assert_eq!(r.next_decision(), u64::MAX);
    }

    #[test]
    fn rejected_pairs_keep_the_newest_256() {
        let mut r = Registry::new();
        let d = DeviceId::generate().unwrap();
        for n in 0..300u32 {
            r.add_rejected(d, m(n));
        }
        r.add_rejected(d, m(299));
        assert_eq!(r.rejected.len(), 256);
        assert_eq!(r.rejected.front().unwrap().interface, m(44));
    }

    #[test]
    fn zero_width_and_line_separator_characters_are_stripped() {
        // F6: zero-width space, non-joiner, joiner, BOM, line and paragraph separators.
        let s = "a\u{200b}b\u{200c}c\u{200d}d\u{feff}e\u{2028}f\u{2029}g";
        assert_eq!(clean_text(s, 63), "abcdefg");
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        // F2: a counter at the maximum stays there.
        let mut r = Registry::new();
        r.refused_devices = u64::MAX;
        r.refused_interfaces = u64::MAX;
        r.evicted_devices = u64::MAX;
        r.evicted_interfaces = u64::MAX;
        r.history_dropped = u64::MAX;
        for k in 0..(Registry::MAX_DEVICES as u32 + 40) {
            r.observe(m(k), Some((ip(k), IpSource::Lease)), 1000 + u64::from(k));
        }
        // Everything is online at the last time, so the cap refuses the extra devices.
        assert_eq!(r.refused_devices, u64::MAX);
        let id = r.devices[0].id;
        for k in 0..70u64 {
            r.record_mac(&id, m(900 + k as u32), 5000 + k);
        }
        assert_eq!(r.history_dropped, u64::MAX);
        r.sanitize();
        assert_eq!(r.history_dropped, u64::MAX);
        assert_eq!(r.evicted_devices, u64::MAX);
    }

    #[test]
    fn a_new_device_refused_for_want_of_an_interface_slot_is_counted() {
        let mut r = Registry::new();
        // The device cap has room, the interface cap is full of approved devices' interfaces.
        let first = r.observe(m(0), None, 1000).unwrap();
        let mut n = 1u32;
        while r.interfaces.len() < Registry::MAX_INTERFACES {
            assert!(r.attach(&first, m(n), Link::Admin, 1000));
            n += 1;
        }
        r.devices[0].approval = Approval::Approved;
        let before = (r.refused_devices, r.refused_interfaces);
        assert!(r.observe(m(5000), None, 100_000).is_none());
        assert_eq!(r.devices.len(), 1, "the device made for it went again");
        assert_eq!(r.refused_devices, before.0 + 1);
        assert_eq!(r.refused_interfaces, before.1 + 1);
    }

    #[test]
    fn texts_are_cleaned_and_cut() {
        assert_eq!(clean_text("a\u{202e}b\u{0}c\n", 63), "abc");
        let long = "é".repeat(100);
        let c = clean_text(&long, 63);
        assert_eq!(c.len(), 62, "cut at a char boundary");
        let mut r = Registry::new();
        let id = r.observe(m(0), None, 1).unwrap();
        r.add_evidence(&id, EvidenceKind::MdnsName, ValueKey(1), Some(&long), 2);
        let shown = r.device(&id).unwrap().evidence[0].display.clone().unwrap();
        assert_eq!(shown.len(), 62);
        r.set_label(&id, Some(&"x".repeat(200)));
        assert_eq!(r.device(&id).unwrap().label.as_ref().unwrap().len(), 64);
        r.set_label(&id, Some("  \u{202e} "));
        assert!(r.device(&id).unwrap().label.is_none());
        let d = Decision {
            id: 1,
            at: u64::MAX,
            actor: Actor::Admin,
            action: "a".repeat(100),
            before: "b".repeat(1000),
            after: String::new(),
            reverted_by: None,
            failed: false,
            undo: None,
        }
        .cleaned();
        assert_eq!((d.action.len(), d.before.len(), d.at), (32, 256, MAX_TIME));
    }

    #[test]
    fn retention_removes_old_unreviewed_and_old_history_only() {
        let day = 86_400;
        let now = 200 * day;
        let mut r = Registry::new();
        let lease = |n: u32| Some((ip(n), IpSource::Lease));
        let old = r.observe(m(1), lease(1), 10 * day).unwrap();
        let approved = r.observe(m(2), lease(2), 10 * day).unwrap();
        let labelled = r.observe(m(3), lease(3), 10 * day).unwrap();
        let ignored = r.observe(m(4), None, 10 * day).unwrap();
        let recent = r.observe(m(5), lease(5), now - 5 * day).unwrap();
        let middle = r.observe(m(6), lease(6), now - 60 * day).unwrap();
        r.devices[1].approval = Approval::Approved;
        r.set_label(&labelled, Some("tv"));
        r.devices[3].approval = Approval::Ignored;
        r.observe(m(5), lease(55), now - 40 * day);
        r.observe(m(5), lease(56), now - 2 * day);
        r.add_rejected(old, m(1));
        r.add_rejected(approved, m(2));
        r.retain(now, 90, 30);
        assert!(r.device(&old).is_none(), "unreviewed and 190 days old");
        assert!(r.interface(&m(1)).is_none());
        for id in [approved, labelled, ignored, recent, middle] {
            assert!(r.device(&id).is_some());
        }
        // History older than 30 days is dropped, newer kept.
        let ips: Vec<IpAddr> = r
            .interface(&m(5))
            .unwrap()
            .ip_history
            .iter()
            .map(|s| s.ip)
            .collect();
        assert_eq!(ips, vec![ip(5), ip(56)]);
        // The approved device keeps itself, not its old history.
        assert!(r.device(&approved).unwrap().mac_history.is_empty());
        assert!(r.interface(&m(2)).unwrap().ip_history.is_empty());
        assert_eq!(r.rejected.len(), 1);
        assert_eq!(r.rejected[0].device, approved);
        // A shorter keep time, with the same given now.
        r.retain(now, 30, 30);
        assert!(r.device(&middle).is_none());
        assert!(r.device(&recent).is_some());
        assert_eq!(r.evicted_devices, 0, "retention is not eviction");
    }

    fn big_text(n: usize) -> String {
        "\"".repeat(n)
    }

    /// A registry with every cap and every budget full and every field at its largest.
    fn full() -> Registry {
        let mut r = Registry::new();
        let ipv6 = IpAddr::from([
            0x2001, 0x0db8, 0xabcd, 0x1234, 0x5678, 0x9abc, 0xdef0, 0x1234,
        ]);
        for k in 0..Registry::MAX_DEVICES {
            let id = DeviceId::generate().unwrap();
            let mut d = Device::new(id, MAX_TIME);
            d.label = Some(big_text(MAX_LABEL));
            // MAC history budget: 4 spans per device.
            for n in 0..4 {
                d.mac_history.push_back(MacSpan {
                    mac: m(256),
                    from: MAX_TIME - n,
                    to: MAX_TIME,
                });
            }
            // Evidence budget: 5 per device, 6 for as many devices as the rest of the total takes.
            let per = if k < Registry::EVIDENCE_TOTAL - 5 * Registry::MAX_DEVICES {
                6
            } else {
                5
            };
            for n in 0..per as u64 {
                d.evidence.push_back(Evidence {
                    kind: EvidenceKind::ServiceFingerprint,
                    value_key: ValueKey(u64::MAX - n),
                    display: Some(big_text(MAX_DISPLAY)),
                    first_seen: MAX_TIME,
                    last_seen: MAX_TIME,
                    count: u32::MAX,
                    generic: true,
                });
            }
            for j in 0..4 {
                r.interfaces.push(Interface {
                    // Volume fill (devices x 4): distinct from m(256) above.
                    mac: m(512 + (k * 4) as u32 + j as u32),
                    device: id,
                    kind: MacBits::LocalUnicast,
                    first_seen: MAX_TIME,
                    last_seen: MAX_TIME,
                    link: Link::Auto {
                        score: 255,
                        decision: u64::MAX,
                    },
                    // IP history budget: 2 per interface.
                    ip_history: (0..2)
                        .map(|_| IpSpan {
                            ip: ipv6,
                            from: MAX_TIME,
                            to: MAX_TIME,
                            src: IpSource::Neighbour,
                        })
                        .collect(),
                });
            }
            r.devices.push(d);
        }
        for n in 0..Registry::MAX_REJECTED {
            r.rejected.push_back(RejectedPair {
                device: r.devices[n].id,
                interface: r.interfaces[n].mac,
            });
        }
        for n in 0..Registry::MAX_SUGGESTIONS {
            r.suggestions.push(Suggestion {
                interface: r.interfaces[n].mac,
                device: r.devices[n].id,
                score: 100,
                second_interface: true,
                at: MAX_TIME,
            });
        }
        for n in 0..Registry::MAX_POSSIBLE {
            r.possible.push(PossibleMatch {
                interface: r.interfaces[n].mac,
                device: r.devices[n].id,
                score: 100,
            });
        }
        r.suggestions_dropped = u64::MAX;
        r.next_decision_id = u64::MAX;
        r.evicted_devices = u64::MAX;
        r.evicted_interfaces = u64::MAX;
        r.refused_devices = u64::MAX;
        r.refused_interfaces = u64::MAX;
        r.history_dropped = u64::MAX;
        r
    }

    #[test]
    fn worst_case_json_fits_one_mebibyte_and_the_bound() {
        let r = full();
        assert_eq!(r.devices.len(), Registry::MAX_DEVICES);
        assert_eq!(r.interfaces.len(), Registry::MAX_INTERFACES);
        let macs: usize = r.devices.iter().map(|d| d.mac_history.len()).sum();
        let ips: usize = r.interfaces.iter().map(|i| i.ip_history.len()).sum();
        let ev: usize = r.devices.iter().map(|d| d.evidence.len()).sum();
        assert_eq!(macs, Registry::MAC_HISTORY_TOTAL);
        assert_eq!(ips, Registry::IP_HISTORY_TOTAL);
        assert_eq!(ev, Registry::EVIDENCE_TOTAL);
        let json = serde_json::to_vec(&r).unwrap();
        assert!(json.len() < 1024 * 1024, "{}", json.len());
        assert!(
            json.len() <= MAX_JSON_BYTES,
            "{} > {}",
            json.len(),
            MAX_JSON_BYTES
        );
        // Nothing in it is dropped by the safety pass.
        let mut back: Registry = serde_json::from_slice(&json).unwrap();
        back.sanitize();
        assert_eq!(back, r);
    }

    #[test]
    fn sanitize_bounds_a_hostile_registry() {
        let mut r = Registry::new();
        // m(256) is locally administered: the kind check below needs the local bit.
        let id = r.observe(m(256), None, 5).unwrap();
        r.devices[0].last_seen = u64::MAX;
        r.devices[0].label = Some("x".repeat(5000));
        for n in 0..500u32 {
            r.devices[0].mac_history.push_back(MacSpan {
                mac: m(n + 5),
                from: 0,
                to: u64::MAX,
            });
        }
        r.interfaces.push(r.interfaces[0].clone());
        r.interfaces.push(Interface {
            mac: m(77),
            device: DeviceId::generate().unwrap(),
            kind: MacBits::GlobalUnicast,
            first_seen: 0,
            last_seen: 0,
            link: Link::Admin,
            ip_history: VecDeque::new(),
        });
        r.interfaces[0].kind = MacBits::Multicast;
        r.sanitize();
        assert_eq!(r.interfaces.len(), 1, "duplicate and orphan gone");
        assert_eq!(r.interfaces[0].kind, MacBits::LocalUnicast);
        let d = r.device(&id).unwrap();
        assert_eq!(d.last_seen, MAX_TIME);
        assert_eq!(d.label.as_ref().unwrap().len(), 64);
        assert_eq!(d.mac_history.len(), 64);
        assert!(d.mac_history.iter().all(|s| s.to == MAX_TIME));
    }
}
