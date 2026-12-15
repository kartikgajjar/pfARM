//! Admin actions on the registry (design R080-1 section 5, decision U70): rename, approve, ignore,
//! confirm, reject, merge, split, archive, unarchive, and the revert of each.
//!
//! Pure functions over `&mut Registry` and the clock value passed in; no I/O (`IdentityState::act`
//! appends the Decision and saves). Every action writes pfARM's own state only. An action is
//! planned from the registry into a record (`Op`) that holds what both directions need, then done
//! from that record; the Decision keeps the record as its `undo`, so a revert undoes exactly what
//! the action did (F19: a merge stores the keys it moved) and a revert, being a Decision with the
//! same record marked `reversed`, can be reverted in turn.
//!
//! Both `apply` and `revert` work on a copy and replace the registry only when they succeed, so an
//! error leaves the registry as it was. No text made here holds a MAC, an address or a name:
//! Decisions carry device ids and counts only (the previous label lives in the `undo` record).

use serde::{Deserialize, Serialize};

use super::mac::Mac;
use super::registry::{
    clean_text, is_bidi, Actor, Approval, Decision, DeviceId, Evidence, Link, MacSpan,
    PossibleMatch, Registry, RejectedPair, Suggestion, MAX_LABEL, MAX_TIME,
};

/// A label is at most this many characters (and `MAX_LABEL` bytes).
pub const MAX_RENAME_CHARS: usize = 48;
/// A merge moves at most this many interfaces in one step.
pub const MAX_MOVED_INTERFACES: usize = 64;
/// One serialized undo record is at most this many bytes (H4); a larger action is refused.
pub const MAX_UNDO_BYTES: usize = 16 * 1024;
/// The words that end a revert Decision's text when items could not be put back.
const NOT_PUT_BACK: &str = " items not put back";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Rename { label: String },
    Approve,
    Ignore,
    Confirm { interface: Mac },
    Reject { interface: Mac },
    Merge { into: DeviceId },
    Split { interface: Mac },
    Archive,
    Unarchive,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Rename { .. } => "rename",
            Action::Approve => "approve",
            Action::Ignore => "ignore",
            Action::Confirm { .. } => "confirm",
            Action::Reject { .. } => "reject",
            Action::Merge { .. } => "merge",
            Action::Split { .. } => "split",
            Action::Archive => "archive",
            Action::Unarchive => "unarchive",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The undo record

fn is_false(b: &bool) -> bool {
    !*b
}

/// What a revert needs. `reversed` is false for the Decision of an action (a revert undoes `op`)
/// and true for the Decision of a revert (reverting that does `op` again).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undo {
    pub op: Op,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reversed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Label {
        device: DeviceId,
        before: Option<String>,
        after: Option<String>,
    },
    Approval {
        device: DeviceId,
        before: Approval,
        after: Approval,
    },
    Archived {
        device: DeviceId,
        before: bool,
        after: bool,
    },
    Reject(Reject),
    Confirm(Move),
    Merge(Move),
    Split(Split),
}

/// The keys one move took from a device to another, bounded by the registry caps: interfaces (with
/// the link each had), evidence entries and MAC history spans (each with its place in the ring it
/// left).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moved {
    pub interfaces: Vec<(Mac, Link)>,
    pub evidence: Vec<(usize, Evidence)>,
    pub spans: Vec<(usize, MacSpan)>,
}

/// Confirm and merge: interfaces go from `from` to `to` with the link Admin. `archive_from` holds
/// the archived flag `from` had when the move archived it (a merge always does; a confirm does when
/// the interface was the last one of its device). The suggestions and possible matches that were
/// open for the interface are put back by a revert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Move {
    pub from: DeviceId,
    pub to: DeviceId,
    pub moved: Moved,
    pub archive_from: Option<bool>,
    pub suggestions: Vec<(usize, Suggestion)>,
    pub possible: Vec<(usize, PossibleMatch)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reject {
    pub device: DeviceId,
    pub interface: Mac,
    /// The pair the cap of the rejected list pushed out.
    pub evicted: Option<RejectedPair>,
    pub suggestions: Vec<(usize, Suggestion)>,
    pub possible: Vec<(usize, PossibleMatch)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Split {
    pub interface: Mac,
    pub from: DeviceId,
    pub new: DeviceId,
    pub created: u64,
    pub link_before: Link,
    pub spans: Vec<(usize, MacSpan)>,
}

fn changed() -> String {
    "the registry has changed since; nothing was changed".to_string()
}

fn malformed() -> String {
    "the undo record is not valid".to_string()
}

fn dev_pos(reg: &Registry, id: &DeviceId) -> Result<usize, String> {
    reg.device_pos(id)
        .ok_or_else(|| "unknown device".to_string())
}

fn ascending<T>(v: &[(usize, T)]) -> bool {
    v.windows(2).all(|w| w[0].0 < w[1].0)
}

fn check_move(m: &Move) -> Result<(), String> {
    let ok = m.moved.interfaces.len() <= MAX_MOVED_INTERFACES
        && m.moved.evidence.len() <= Registry::EVIDENCE
        && m.moved.spans.len() <= Registry::MAC_HISTORY
        && m.suggestions.len() <= Registry::MAX_SUGGESTIONS
        && m.possible.len() <= Registry::MAX_POSSIBLE
        && ascending(&m.moved.evidence)
        && ascending(&m.moved.spans)
        && ascending(&m.suggestions)
        && ascending(&m.possible);
    if ok {
        Ok(())
    } else {
        Err(malformed())
    }
}

fn same_key(a: &Evidence, b: &Evidence) -> bool {
    a.kind == b.kind && a.value_key == b.value_key
}

/// Puts removed entries back at the places they had (ascending), as far as the cap allows. An
/// entry whose key (`key`) is already present is skipped (H5): the entry now in the registry is
/// newer and stays, and the skipped one is not counted as lost, because the registry keeps one
/// entry per key and the newer one supersedes it. Returns how many entries could not be put back
/// because the cap was reached (H7).
fn put_back<T: Clone, K: PartialEq>(
    v: &mut Vec<T>,
    items: &[(usize, T)],
    cap: usize,
    key: impl Fn(&T) -> K,
) -> usize {
    let mut dropped = 0;
    for (i, x) in items {
        let k = key(x);
        if v.iter().any(|y| key(y) == k) {
            continue;
        }
        if v.len() >= cap {
            dropped += 1;
            continue;
        }
        v.insert((*i).min(v.len()), x.clone());
    }
    dropped
}

/// The entries of a record whose device and interface still exist (H5); with the count of those
/// that do not.
fn still_there<T: Clone>(
    reg: &Registry,
    items: &[(usize, T)],
    names: impl Fn(&T) -> (DeviceId, Mac),
) -> (Vec<(usize, T)>, usize) {
    let kept: Vec<(usize, T)> = items
        .iter()
        .filter(|(_, x)| {
            let (d, m) = names(x);
            reg.device(&d).is_some() && reg.interface(&m).is_some()
        })
        .cloned()
        .collect();
    let missing = items.len() - kept.len();
    (kept, missing)
}

/// Puts back the suggestions and possible matches of a record; returns how many were lost.
fn restore_open_matches(
    reg: &mut Registry,
    suggestions: &[(usize, Suggestion)],
    possible: &[(usize, PossibleMatch)],
) -> usize {
    let (s, s_missing) = still_there(reg, suggestions, |s| (s.device, s.interface));
    let (p, p_missing) = still_there(reg, possible, |p| (p.device, p.interface));
    s_missing
        + p_missing
        + put_back(&mut reg.suggestions, &s, Registry::MAX_SUGGESTIONS, |x| {
            x.interface
        })
        + put_back(&mut reg.possible, &p, Registry::MAX_POSSIBLE, |x| {
            (x.interface, x.device)
        })
}

// ---------------------------------------------------------------------------------------------
// Move (confirm, merge)

fn do_move(reg: &mut Registry, m: &Move) -> Result<(), String> {
    check_move(m)?;
    let fp = dev_pos(reg, &m.from)?;
    let tp = dev_pos(reg, &m.to)?;
    let moved = &m.moved;
    if fp == tp && (!moved.spans.is_empty() || !moved.evidence.is_empty()) {
        return Err(malformed());
    }
    // H5: a merge replayed by a revert of its revert must not land on a device archived since.
    if fp != tp && reg.devices[tp].archived {
        return Err(changed());
    }
    for (mac, _) in &moved.interfaces {
        if !matches!(reg.interface(mac), Some(i) if i.device == m.from) {
            return Err(changed());
        }
    }
    for (idx, s) in &moved.spans {
        if reg.devices[fp].mac_history.get(*idx) != Some(s) {
            return Err(changed());
        }
    }
    for (idx, e) in &moved.evidence {
        match reg.devices[fp].evidence.get(*idx) {
            Some(x) if same_key(x, e) => {}
            _ => return Err(changed()),
        }
        if reg.devices[tp].evidence.iter().any(|x| same_key(x, e)) {
            return Err(changed());
        }
    }
    if reg.devices[tp].mac_history.len() + moved.spans.len() > Registry::MAC_HISTORY
        || reg.devices[tp].evidence.len() + moved.evidence.len() > Registry::EVIDENCE
    {
        return Err(changed());
    }
    // Nothing fails from here on.
    for (mac, _) in &moved.interfaces {
        if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == *mac) {
            i.device = m.to;
            i.link = Link::Admin;
        }
    }
    let mut spans = Vec::new();
    for (idx, _) in moved.spans.iter().rev() {
        spans.extend(reg.devices[fp].mac_history.remove(*idx));
    }
    spans.reverse();
    reg.devices[tp].mac_history.extend(spans);
    let mut evidence = Vec::new();
    for (idx, _) in moved.evidence.iter().rev() {
        evidence.extend(reg.devices[fp].evidence.remove(*idx));
    }
    evidence.reverse();
    reg.devices[tp].evidence.extend(evidence);
    if m.archive_from.is_some() {
        reg.devices[fp].archived = true;
    }
    reg.suggestions
        .retain(|s| !m.suggestions.iter().any(|(_, x)| x == s));
    reg.possible
        .retain(|p| !m.possible.iter().any(|(_, x)| x == p));
    reg.index.dirty = true;
    Ok(())
}

/// Undoes a move; returns how many items could not be put back (a full ring or an entry whose
/// device or interface is gone).
fn undo_move(reg: &mut Registry, m: &Move) -> Result<usize, String> {
    check_move(m)?;
    let fp = dev_pos(reg, &m.from)?;
    let tp = dev_pos(reg, &m.to)?;
    let moved = &m.moved;
    if fp == tp && (!moved.spans.is_empty() || !moved.evidence.is_empty()) {
        return Err(malformed());
    }
    for (mac, _) in &moved.interfaces {
        if !matches!(reg.interface(mac), Some(i) if i.device == m.to) {
            return Err(changed());
        }
    }
    let mut dropped = 0;
    for (mac, link) in &moved.interfaces {
        if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == *mac) {
            i.device = m.from;
            i.link = *link;
        }
    }
    for (idx, s) in &moved.spans {
        let mut span = *s;
        let ring = &mut reg.devices[tp].mac_history;
        if let Some(p) = ring.iter().position(|x| x.mac == s.mac && x.from == s.from) {
            if let Some(now) = ring.remove(p) {
                span.to = span.to.max(now.to);
            }
        }
        let back = &mut reg.devices[fp].mac_history;
        if back.len() < Registry::MAC_HISTORY {
            back.insert((*idx).min(back.len()), span);
        } else {
            dropped += 1;
        }
    }
    for (idx, e) in &moved.evidence {
        let ring = &mut reg.devices[tp].evidence;
        if let Some(p) = ring.iter().position(|x| same_key(x, e)) {
            ring.remove(p);
        }
        let back = &mut reg.devices[fp].evidence;
        if back.len() < Registry::EVIDENCE {
            back.insert((*idx).min(back.len()), e.clone());
        } else {
            dropped += 1;
        }
    }
    if let Some(prev) = m.archive_from {
        reg.devices[fp].archived = prev;
    }
    dropped += restore_open_matches(reg, &m.suggestions, &m.possible);
    reg.index.dirty = true;
    Ok(dropped)
}

/// The keys of `macs` (all the evidence and history of `from` when `all`) that can go to `to`:
/// nothing the target already has, nothing past its caps. What does not go stays on `from`.
fn plan_moved(reg: &Registry, from: &DeviceId, to: &DeviceId, macs: &[Mac], all: bool) -> Moved {
    let interfaces = macs
        .iter()
        .filter_map(|m| reg.interface(m).map(|i| (*m, i.link)))
        .collect();
    let (Some(f), Some(t)) = (reg.device(from), reg.device(to)) else {
        return Moved::default();
    };
    if from == to {
        return Moved {
            interfaces,
            ..Moved::default()
        };
    }
    let free_spans = Registry::MAC_HISTORY.saturating_sub(t.mac_history.len());
    let spans = f
        .mac_history
        .iter()
        .enumerate()
        .filter(|(_, s)| all || macs.contains(&s.mac))
        .map(|(i, s)| (i, *s))
        .take(free_spans)
        .collect();
    let free_ev = Registry::EVIDENCE.saturating_sub(t.evidence.len());
    let evidence = if all {
        f.evidence
            .iter()
            .enumerate()
            .filter(|(_, e)| !t.evidence.iter().any(|x| same_key(x, e)))
            .map(|(i, e)| (i, e.clone()))
            .take(free_ev)
            .collect()
    } else {
        Vec::new()
    };
    Moved {
        interfaces,
        evidence,
        spans,
    }
}

// ---------------------------------------------------------------------------------------------
// Reject, split

fn do_reject(reg: &mut Registry, r: &Reject) -> Result<(), String> {
    if r.suggestions.len() > Registry::MAX_SUGGESTIONS || r.possible.len() > Registry::MAX_POSSIBLE
    {
        return Err(malformed());
    }
    dev_pos(reg, &r.device)?;
    if reg.interface(&r.interface).is_none() {
        return Err("unknown interface".to_string());
    }
    let pair = RejectedPair {
        device: r.device,
        interface: r.interface,
    };
    if reg.rejected.contains(&pair) {
        return Err("that match is rejected already".to_string());
    }
    reg.add_rejected(r.device, r.interface);
    reg.suggestions
        .retain(|s| !(s.interface == r.interface && s.device == r.device));
    reg.possible
        .retain(|p| !(p.interface == r.interface && p.device == r.device));
    Ok(())
}

fn undo_reject(reg: &mut Registry, r: &Reject) -> Result<usize, String> {
    if r.suggestions.len() > Registry::MAX_SUGGESTIONS || r.possible.len() > Registry::MAX_POSSIBLE
    {
        return Err(malformed());
    }
    let pair = RejectedPair {
        device: r.device,
        interface: r.interface,
    };
    let Some(p) = reg.rejected.iter().position(|x| *x == pair) else {
        return Err(changed());
    };
    reg.rejected.remove(p);
    let mut dropped = 0;
    if let Some(e) = r.evicted {
        if reg.rejected.contains(&e) {
            // Present already: nothing to give back.
        } else if reg.rejected.len() < Registry::MAX_REJECTED {
            reg.rejected.push_front(e);
        } else {
            dropped += 1;
        }
    }
    dropped += restore_open_matches(reg, &r.suggestions, &r.possible);
    Ok(dropped)
}

fn do_split(reg: &mut Registry, s: &Split) -> Result<(), String> {
    if s.spans.len() > Registry::MAC_HISTORY || !ascending(&s.spans) {
        return Err(malformed());
    }
    let fp = dev_pos(reg, &s.from)?;
    if !matches!(reg.interface(&s.interface), Some(i) if i.device == s.from) {
        return Err(changed());
    }
    for (idx, sp) in &s.spans {
        if reg.devices[fp].mac_history.get(*idx) != Some(sp) {
            return Err(changed());
        }
    }
    if !reg.insert_device(s.new, s.created) {
        return Err("no room for a device".to_string());
    }
    let mut spans = Vec::new();
    for (idx, _) in s.spans.iter().rev() {
        spans.extend(reg.devices[fp].mac_history.remove(*idx));
    }
    spans.reverse();
    let mut seen = s.created;
    if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == s.interface) {
        i.device = s.new;
        i.link = Link::AdminSplit;
        seen = i.last_seen;
    }
    if let Some(np) = reg.device_pos(&s.new) {
        reg.devices[np].mac_history.extend(spans);
        reg.devices[np].last_seen = seen;
    }
    reg.index.dirty = true;
    Ok(())
}

fn undo_split(reg: &mut Registry, s: &Split) -> Result<usize, String> {
    if s.spans.len() > Registry::MAC_HISTORY || !ascending(&s.spans) {
        return Err(malformed());
    }
    let fp = dev_pos(reg, &s.from)?;
    let np = dev_pos(reg, &s.new)?;
    let on_new: Vec<&Mac> = reg
        .interfaces
        .iter()
        .filter(|i| i.device == s.new)
        .map(|i| &i.mac)
        .collect();
    if on_new != [&s.interface] {
        return Err(changed());
    }
    if let Some(i) = reg.interfaces.iter_mut().find(|i| i.mac == s.interface) {
        i.device = s.from;
        i.link = s.link_before;
    }
    let mut dropped = 0;
    for (idx, sp) in &s.spans {
        let mut span = *sp;
        let ring = &mut reg.devices[np].mac_history;
        if let Some(p) = ring
            .iter()
            .position(|x| x.mac == sp.mac && x.from == sp.from)
        {
            if let Some(now) = ring.remove(p) {
                span.to = span.to.max(now.to);
            }
        }
        let back = &mut reg.devices[fp].mac_history;
        if back.len() < Registry::MAC_HISTORY {
            back.insert((*idx).min(back.len()), span);
        } else {
            dropped += 1;
        }
    }
    // What the collectors learned about the interface while it stood alone goes back with it.
    let evidence: Vec<Evidence> = reg.devices[np].evidence.iter().cloned().collect();
    for e in &evidence {
        reg.add_evidence_generic(
            &s.from,
            e.kind,
            e.value_key,
            e.display.as_deref(),
            e.generic,
            e.last_seen,
        );
    }
    reg.remove_empty_device(&s.new);
    reg.index.dirty = true;
    Ok(dropped)
}

// ---------------------------------------------------------------------------------------------
// Do and undo of a record

/// Does a record; returns how many items it could not put back (always 0 for a first do).
fn do_op(reg: &mut Registry, op: &Op) -> Result<usize, String> {
    match op {
        Op::Label {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if clean_label(reg.devices[p].label.as_deref()) != clean_label(before.as_deref()) {
                return Err(changed());
            }
            reg.devices[p].label = clean_label(after.as_deref());
            Ok(0)
        }
        Op::Approval {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if reg.devices[p].approval != *before {
                return Err(changed());
            }
            reg.devices[p].approval = *after;
            Ok(0)
        }
        Op::Archived {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if reg.devices[p].archived != *before {
                return Err(changed());
            }
            reg.devices[p].archived = *after;
            Ok(0)
        }
        Op::Reject(r) => do_reject(reg, r).map(|()| 0),
        Op::Confirm(m) | Op::Merge(m) => do_move(reg, m).map(|()| 0),
        Op::Split(s) => do_split(reg, s).map(|()| 0),
    }
}

/// Undoes a record (H2: a field is set back only when it still holds what the action set);
/// returns how many items could not be put back.
fn undo_op(reg: &mut Registry, op: &Op) -> Result<usize, String> {
    match op {
        Op::Label {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if clean_label(reg.devices[p].label.as_deref()) != clean_label(after.as_deref()) {
                return Err(changed());
            }
            reg.devices[p].label = clean_label(before.as_deref());
            Ok(0)
        }
        Op::Approval {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if reg.devices[p].approval != *after {
                return Err(changed());
            }
            reg.devices[p].approval = *before;
            Ok(0)
        }
        Op::Archived {
            device,
            before,
            after,
        } => {
            let p = dev_pos(reg, device)?;
            if reg.devices[p].archived != *after {
                return Err(changed());
            }
            reg.devices[p].archived = *before;
            Ok(0)
        }
        Op::Reject(r) => undo_reject(reg, r),
        Op::Confirm(m) | Op::Merge(m) => undo_move(reg, m),
        Op::Split(s) => undo_split(reg, s),
    }
}

/// A label as the registry keeps it (what a record from a file says is cleaned again).
fn clean_label(l: Option<&str>) -> Option<String> {
    l.map(|l| clean_text(l, MAX_LABEL))
        .filter(|l| !l.is_empty())
}

// ---------------------------------------------------------------------------------------------
// Planning

/// A new label: trimmed, 1 to 48 printable characters; empty (after trimming) clears it.
pub fn valid_label(s: &str) -> Result<Option<String>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.chars().any(|c| c.is_control() || is_bidi(c)) {
        return Err("the name has characters that cannot be shown".to_string());
    }
    if t.chars().count() > MAX_RENAME_CHARS || t.len() > MAX_LABEL {
        return Err(format!(
            "the name is too long ({MAX_RENAME_CHARS} characters at most)"
        ));
    }
    Ok(Some(t.to_string()))
}

fn approval_name(a: Approval) -> &'static str {
    match a {
        Approval::Unreviewed => "unreviewed",
        Approval::Approved => "approved",
        Approval::Ignored => "ignored",
    }
}

struct Plan {
    op: Op,
    before: String,
    after: String,
}

fn plan(reg: &Registry, device: &DeviceId, action: &Action, now: u64) -> Result<Plan, String> {
    let dev = reg
        .device(device)
        .ok_or_else(|| "unknown device".to_string())?;
    let simple = |op: Op, before: &str, after: &str| Plan {
        op,
        before: before.to_string(),
        after: after.to_string(),
    };
    match action {
        Action::Rename { label } => {
            let after = valid_label(label)?;
            if after == dev.label {
                return Err("the name is unchanged".to_string());
            }
            let words = |l: &Option<String>| if l.is_some() { "named" } else { "unnamed" };
            let (b, a) = (words(&dev.label), words(&after));
            Ok(simple(
                Op::Label {
                    device: *device,
                    before: dev.label.clone(),
                    after,
                },
                b,
                a,
            ))
        }
        Action::Approve | Action::Ignore => {
            let after = if *action == Action::Approve {
                Approval::Approved
            } else {
                Approval::Ignored
            };
            if dev.approval == after {
                return Err(format!("already {}", approval_name(after)));
            }
            Ok(simple(
                Op::Approval {
                    device: *device,
                    before: dev.approval,
                    after,
                },
                approval_name(dev.approval),
                approval_name(after),
            ))
        }
        Action::Archive | Action::Unarchive => {
            let after = *action == Action::Archive;
            if dev.archived == after {
                return Err(if after {
                    "already archived".to_string()
                } else {
                    "not archived".to_string()
                });
            }
            let words = |a: bool| if a { "archived" } else { "not archived" };
            Ok(simple(
                Op::Archived {
                    device: *device,
                    before: dev.archived,
                    after,
                },
                words(dev.archived),
                words(after),
            ))
        }
        Action::Confirm { interface } => plan_confirm(reg, device, interface),
        Action::Reject { interface } => {
            let i = reg
                .interface(interface)
                .ok_or_else(|| "unknown interface".to_string())?;
            if i.device == *device {
                return Err("the interface is on this device".to_string());
            }
            let pair = RejectedPair {
                device: *device,
                interface: *interface,
            };
            if reg.rejected.contains(&pair) {
                return Err("that match is rejected already".to_string());
            }
            let evicted = if reg.rejected.len() >= Registry::MAX_REJECTED {
                reg.rejected.front().copied()
            } else {
                None
            };
            let suggestions = reg
                .suggestions
                .iter()
                .enumerate()
                .filter(|(_, s)| s.interface == *interface && s.device == *device)
                .map(|(n, s)| (n, *s))
                .collect();
            let possible = reg
                .possible
                .iter()
                .enumerate()
                .filter(|(_, p)| p.interface == *interface && p.device == *device)
                .map(|(n, p)| (n, *p))
                .collect();
            Ok(Plan {
                op: Op::Reject(Reject {
                    device: *device,
                    interface: *interface,
                    evicted,
                    suggestions,
                    possible,
                }),
                before: format!("interface on device {}", i.device),
                after: format!("match with device {device} rejected"),
            })
        }
        Action::Merge { into } => {
            if into == device {
                return Err("a device cannot be merged into itself".to_string());
            }
            let target = reg
                .device(into)
                .ok_or_else(|| "unknown device to merge into".to_string())?;
            if target.archived {
                return Err("cannot merge into an archived device".to_string());
            }
            let macs: Vec<Mac> = reg
                .interfaces
                .iter()
                .filter(|i| i.device == *device)
                .map(|i| i.mac)
                .collect();
            if macs.is_empty() {
                return Err("the device has no interface to move".to_string());
            }
            if macs.len() > MAX_MOVED_INTERFACES {
                return Err(format!(
                    "the device has more than {MAX_MOVED_INTERFACES} interfaces; split some out first"
                ));
            }
            let moved = plan_moved(reg, device, into, &macs, true);
            let n = moved.interfaces.len();
            Ok(Plan {
                op: Op::Merge(Move {
                    from: *device,
                    to: *into,
                    moved,
                    archive_from: Some(dev.archived),
                    suggestions: Vec::new(),
                    possible: Vec::new(),
                }),
                before: format!("{n} interfaces on device {device}"),
                after: format!("{n} interfaces on device {into}, device {device} archived"),
            })
        }
        Action::Split { interface } => {
            let i = reg
                .interface(interface)
                .ok_or_else(|| "unknown interface".to_string())?;
            if i.device != *device {
                return Err("the interface is not on this device".to_string());
            }
            if reg
                .interfaces
                .iter()
                .filter(|x| x.device == *device)
                .count()
                < 2
            {
                return Err("it is the only interface of the device".to_string());
            }
            if reg.devices.len() >= Registry::MAX_DEVICES {
                return Err("no room for another device".to_string());
            }
            let new = DeviceId::generate().ok_or_else(|| "no random source".to_string())?;
            let spans = dev
                .mac_history
                .iter()
                .enumerate()
                .filter(|(_, s)| s.mac == *interface)
                .map(|(n, s)| (n, *s))
                .collect();
            Ok(Plan {
                op: Op::Split(Split {
                    interface: *interface,
                    from: *device,
                    new,
                    created: now,
                    link_before: i.link,
                    spans,
                }),
                before: format!("interface on device {device}"),
                after: format!("interface on device {new}"),
            })
        }
    }
}

fn plan_confirm(reg: &Registry, device: &DeviceId, interface: &Mac) -> Result<Plan, String> {
    let i = reg
        .interface(interface)
        .ok_or_else(|| "unknown interface".to_string())?;
    if !matches!(i.link, Link::Auto { .. } | Link::Suggested { .. }) {
        return Err("the link is set by the admin already".to_string());
    }
    let target = reg
        .device(device)
        .ok_or_else(|| "unknown device".to_string())?;
    let from = i.device;
    let (suggestions, possible, archive_from, moved);
    if from == *device {
        // An interface that is on the device already (an automatic link): it becomes Admin.
        suggestions = Vec::new();
        possible = Vec::new();
        archive_from = None;
        moved = plan_moved(reg, &from, device, &[*interface], false);
    } else {
        if target.archived {
            return Err("cannot confirm into an archived device".to_string());
        }
        let offered = reg
            .suggestions
            .iter()
            .any(|s| s.interface == *interface && s.device == *device)
            || reg
                .possible
                .iter()
                .any(|p| p.interface == *interface && p.device == *device);
        if !offered {
            return Err("no match was offered for that interface and device".to_string());
        }
        suggestions = reg
            .suggestions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.interface == *interface)
            .map(|(n, s)| (n, *s))
            .collect();
        possible = reg
            .possible
            .iter()
            .enumerate()
            .filter(|(_, p)| p.interface == *interface)
            .map(|(n, p)| (n, *p))
            .collect();
        let alone = reg.interfaces.iter().filter(|x| x.device == from).count() < 2;
        let old = reg
            .device(&from)
            .ok_or_else(|| "unknown device".to_string())?;
        // The device the interface leaves is archived when nothing else is left on it.
        archive_from = alone.then_some(old.archived);
        moved = plan_moved(reg, &from, device, &[*interface], alone);
    }
    Ok(Plan {
        op: Op::Confirm(Move {
            from,
            to: *device,
            moved,
            archive_from,
            suggestions,
            possible,
        }),
        before: format!("interface on device {from}"),
        after: format!("interface on device {device}, link by admin"),
    })
}

// ---------------------------------------------------------------------------------------------
// Apply and revert

/// Does one admin action on `device`: returns the Decision (actor Admin, with its undo record) for
/// the caller to append; the registry is replaced only on success. The Decision id is taken from
/// the registry.
pub fn apply(
    reg: &mut Registry,
    device: &DeviceId,
    action: &Action,
    now: u64,
) -> Result<Decision, String> {
    apply_capped(reg, device, action, now, MAX_UNDO_BYTES)
}

/// H4: the serialized size of an undo record; over `cap` the action is refused.
fn check_undo_size(op: &Op, cap: usize) -> Result<(), String> {
    let size = serde_json::to_vec(&Undo {
        op: op.clone(),
        reversed: true,
    })
    .map_or(usize::MAX, |v| v.len());
    if size > cap {
        return Err(format!(
            "the change moves too much to be undone ({cap} bytes at most); nothing was changed"
        ));
    }
    Ok(())
}

fn apply_capped(
    reg: &mut Registry,
    device: &DeviceId,
    action: &Action,
    now: u64,
    cap: usize,
) -> Result<Decision, String> {
    let now = now.min(MAX_TIME);
    let mut work = reg.clone();
    let p = plan(&work, device, action, now)?;
    check_undo_size(&p.op, cap)?;
    do_op(&mut work, &p.op)?;
    let id = work.next_decision();
    *reg = work;
    Ok(Decision {
        id,
        at: now,
        actor: Actor::Admin,
        action: action.name().to_string(),
        before: p.before,
        after: p.after,
        reverted_by: None,
        failed: false,
        undo: Some(Undo {
            op: p.op,
            reversed: false,
        }),
    })
}

/// Reverts an admin Decision from its undo record; the revert is a Decision of its own (actor
/// Admin, action "revert") whose record makes it revertable. The caller appends it and marks
/// `decision.reverted_by` (`store::mark_reverted`). Errors leave the registry unchanged: not an
/// admin decision with a record, already reverted, failed, or the registry no longer as it was.
pub fn revert(reg: &mut Registry, decision: &Decision, now: u64) -> Result<Decision, String> {
    let now = now.min(MAX_TIME);
    if decision.actor != Actor::Admin {
        return Err("that decision cannot be reverted here".to_string());
    }
    if decision.reverted_by.is_some() {
        return Err("already reverted".to_string());
    }
    if decision.failed {
        return Err("that change did not happen".to_string());
    }
    let Some(undo) = decision.undo.as_ref() else {
        return if decision.action == "merge" {
            revert_merge_approximately(reg, decision, now)
        } else {
            Err("that decision cannot be reverted here".to_string())
        };
    };
    let mut work = reg.clone();
    let dropped = if undo.reversed {
        do_op(&mut work, &undo.op)?
    } else {
        undo_op(&mut work, &undo.op)?
    };
    let id = work.next_decision();
    *reg = work;
    // H7: what could not be put back is said in the Decision (and so in its log line).
    let mut after = format!("decision {} undone", decision.id);
    if dropped > 0 {
        after.push_str(&format!(", {dropped}{NOT_PUT_BACK}"));
    }
    Ok(Decision {
        id,
        at: now,
        actor: Actor::Admin,
        action: "revert".to_string(),
        before: format!(
            "decision {} ({})",
            decision.id,
            clean_text(&decision.action, 32)
        ),
        after,
        reverted_by: None,
        failed: false,
        undo: Some(Undo {
            op: undo.op.clone(),
            reversed: !undo.reversed,
        }),
    })
}

/// The device ids a Decision text names, in order ("device <uuid>").
fn device_ids(text: &str) -> Vec<DeviceId> {
    text.match_indices("device ")
        .filter_map(|(i, w)| text.get(i + w.len()..i + w.len() + 36))
        .filter_map(DeviceId::parse)
        .collect()
}

/// A merge Decision without an undo record (an older file): the interfaces of the merged-in
/// device seen at or after the Decision go back to the device they came from, which is named in
/// the Decision text. Evidence stays. Errors (nothing changed) when either device is gone or no
/// interface fits.
fn revert_merge_approximately(
    reg: &mut Registry,
    decision: &Decision,
    now: u64,
) -> Result<Decision, String> {
    let from = device_ids(&decision.before).first().copied();
    let into = device_ids(&decision.after).first().copied();
    let (Some(from), Some(into)) = (from, into) else {
        return Err("that decision cannot be reverted here".to_string());
    };
    if from == into || reg.device(&from).is_none() || reg.device(&into).is_none() {
        return Err(changed());
    }
    // H6: only an interface that existed at the merge can have been merged, and the target keeps
    // at least one interface.
    let macs: Vec<Mac> = reg
        .interfaces
        .iter()
        .filter(|i| i.device == into && i.last_seen >= decision.at && i.first_seen <= decision.at)
        .map(|i| i.mac)
        .collect();
    let on_target = reg.interfaces.iter().filter(|i| i.device == into).count();
    if macs.is_empty() {
        return Err(changed());
    }
    if macs.len() >= on_target {
        return Err(
            "that revert would leave the device without an interface; nothing was changed"
                .to_string(),
        );
    }
    let mut work = reg.clone();
    for i in work.interfaces.iter_mut().filter(|i| macs.contains(&i.mac)) {
        i.device = from;
        i.link = Link::Admin;
    }
    if let Some(d) = work.devices.iter_mut().find(|d| d.id == from) {
        d.archived = false;
    }
    let id = work.next_decision();
    *reg = work;
    Ok(Decision {
        id,
        at: now,
        actor: Actor::Admin,
        action: "revert".to_string(),
        before: format!("decision {} (merge)", decision.id),
        after: format!("decision {} undone, approximate revert", decision.id),
        reverted_by: None,
        failed: false,
        undo: None,
    })
}

/// How many items a revert Decision says it could not put back (0 when it says nothing, and for
/// any decision that is not a revert).
pub fn not_put_back(d: &Decision) -> usize {
    if d.action != "revert" {
        return 0;
    }
    d.after
        .strip_suffix(NOT_PUT_BACK)
        .and_then(|head| head.rsplit(", ").next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// The log line for a Decision: its id and action only, never a name or an address; a revert that
/// could not put everything back carries the count.
pub fn log_line(d: &Decision) -> String {
    let base = format!(
        "pfarm: identity {} decision {}",
        clean_text(&d.action, 32),
        d.id
    );
    match not_put_back(d) {
        0 => base,
        n => format!("{base}, {n}{NOT_PUT_BACK}"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::keyed::ValueKey;
    use super::super::registry::{EvidenceKind, IpSource};
    use super::*;

    fn doc(n: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n])
    }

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

    fn ip(n: u8) -> std::net::IpAddr {
        std::net::IpAddr::from([192, 0, 2, n])
    }

    /// Two devices: A with interfaces 1 and 2 (evidence, history), B with interface 3.
    fn lab() -> (Registry, DeviceId, DeviceId) {
        let mut r = Registry::new();
        let a = r
            .observe(doc(1), Some((ip(1), IpSource::Lease)), 100)
            .unwrap();
        assert!(r.attach(
            &a,
            doc(2),
            Link::Auto {
                score: 90,
                decision: 7
            },
            120
        ));
        r.record_mac(&a, doc(2), 120);
        r.add_evidence(&a, EvidenceKind::ClientId, ValueKey(1), None, 110);
        r.add_evidence(&a, EvidenceKind::HostName, ValueKey(2), Some("a-host"), 111);
        let b = r
            .observe(doc(3), Some((ip(3), IpSource::Arp)), 130)
            .unwrap();
        r.add_evidence(&b, EvidenceKind::HostName, ValueKey(2), Some("a-host"), 131);
        r.add_evidence(&b, EvidenceKind::Model, ValueKey(9), None, 132);
        (r, a, b)
    }

    fn json(r: &Registry) -> String {
        let mut c = r.clone();
        // Decisions take ids; the counter is the one part an undo cannot give back.
        c.next_decision_id = 0;
        serde_json::to_string(&c).unwrap()
    }

    /// Applies, checks the registry changed, reverts, checks it is as before, reverts the revert
    /// (the action again) and reverts that once more.
    fn round_trip(r: &mut Registry, device: &DeviceId, action: Action) -> Decision {
        let before = json(r);
        let d = apply(r, device, &action, 500).unwrap();
        assert_eq!(d.actor, Actor::Admin);
        assert_eq!(d.action, action.name());
        assert!(d.undo.is_some());
        let after = json(r);
        assert_ne!(before, after, "{} changed nothing", action.name());
        let rev = revert(r, &d, 600).unwrap();
        assert_eq!(json(r), before, "revert of {}", action.name());
        assert_eq!(rev.action, "revert");
        let rev2 = revert(r, &rev, 700).unwrap();
        assert_eq!(json(r), after, "revert of the revert of {}", action.name());
        revert(r, &rev2, 800).unwrap();
        assert_eq!(json(r), before);
        d
    }

    #[test]
    fn rename_approve_ignore_archive_unarchive_round_trip() {
        let (mut r, a, _) = lab();
        round_trip(
            &mut r,
            &a,
            Action::Rename {
                label: "Kitchen".into(),
            },
        );
        r.set_label(&a, Some("Old"));
        round_trip(
            &mut r,
            &a,
            Action::Rename {
                label: String::new(),
            },
        );
        round_trip(
            &mut r,
            &a,
            Action::Rename {
                label: "New".into(),
            },
        );
        round_trip(&mut r, &a, Action::Approve);
        round_trip(&mut r, &a, Action::Ignore);
        round_trip(&mut r, &a, Action::Archive);
        r.devices[0].archived = true;
        round_trip(&mut r, &a, Action::Unarchive);
    }

    #[test]
    fn confirm_a_suggestion_round_trips_and_clears_what_was_open() {
        let (mut r, a, b) = lab();
        r.set_suggestion(Suggestion {
            interface: doc(3),
            device: a,
            score: 70,
            second_interface: false,
            at: 140,
        });
        r.set_possible(doc(3), &[(a, 40)]);
        let d = round_trip(&mut r, &a, Action::Confirm { interface: doc(3) });
        // Looked at once more: what the action did.
        let before = json(&r);
        let d2 = apply(&mut r, &a, &Action::Confirm { interface: doc(3) }, 500).unwrap();
        let i = r.interface(&doc(3)).unwrap();
        assert_eq!((i.device, i.link), (a, Link::Admin));
        assert!(r.suggestions.is_empty() && r.possible.is_empty());
        let old = r.device(&b).unwrap();
        assert!(old.archived, "nothing is left on the old device");
        assert_eq!(
            old.evidence.len(),
            1,
            "the host name the target has stays behind"
        );
        let target = r.device(&a).unwrap();
        assert!(target
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::Model));
        assert!(target.mac_history.iter().any(|s| s.mac == doc(3)));
        revert(&mut r, &d2, 600).unwrap();
        assert_eq!(json(&r), before);
        assert_eq!(d.action, "confirm");
        // Without an offered match there is nothing to confirm.
        r.suggestions.clear();
        r.possible.clear();
        assert!(apply(&mut r, &a, &Action::Confirm { interface: doc(3) }, 500).is_err());
    }

    #[test]
    fn confirm_an_interface_already_on_the_device_makes_the_link_admin() {
        let (mut r, a, _) = lab();
        let before = json(&r);
        let d = round_trip(&mut r, &a, Action::Confirm { interface: doc(2) });
        assert_eq!(json(&r), before);
        apply(&mut r, &a, &Action::Confirm { interface: doc(2) }, 500).unwrap();
        assert_eq!(r.interface(&doc(2)).unwrap().link, Link::Admin);
        assert!(apply(&mut r, &a, &Action::Confirm { interface: doc(2) }, 501).is_err());
        assert_eq!(d.action, "confirm");
    }

    #[test]
    fn reject_round_trips_and_keeps_the_interface_where_it_is() {
        let (mut r, a, b) = lab();
        r.set_suggestion(Suggestion {
            interface: doc(3),
            device: a,
            score: 70,
            second_interface: false,
            at: 140,
        });
        r.set_possible(doc(3), &[(a, 40)]);
        round_trip(&mut r, &a, Action::Reject { interface: doc(3) });
        apply(&mut r, &a, &Action::Reject { interface: doc(3) }, 500).unwrap();
        assert_eq!(r.interface(&doc(3)).unwrap().device, b);
        assert_eq!(r.rejected.len(), 1);
        assert!(r.suggestions.is_empty() && r.possible.is_empty());
        assert!(apply(&mut r, &a, &Action::Reject { interface: doc(3) }, 501).is_err());
        assert!(apply(&mut r, &a, &Action::Reject { interface: doc(1) }, 501).is_err());
    }

    #[test]
    fn reject_at_the_cap_gives_the_evicted_pair_back() {
        let (mut r, a, _) = lab();
        // Volume fill: m(256 + n) is above the documentation block, so it cannot collide with lab().
        for n in 0..Registry::MAX_REJECTED {
            r.rejected.push_back(RejectedPair {
                device: a,
                interface: m(256 + n as u32),
            });
        }
        let before = json(&r);
        let d = apply(&mut r, &a, &Action::Reject { interface: doc(3) }, 500).unwrap();
        assert_eq!(r.rejected.len(), Registry::MAX_REJECTED);
        revert(&mut r, &d, 600).unwrap();
        assert_eq!(json(&r), before);
    }

    #[test]
    fn merge_round_trips() {
        let (mut r, a, b) = lab();
        round_trip(&mut r, &a, Action::Merge { into: b });
        apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        assert!(r.device(&a).unwrap().archived);
        assert!(r
            .interfaces
            .iter()
            .all(|i| i.device == b && (i.mac == doc(3) || i.link == Link::Admin)));
        // The host name both had stays on the target once; the rest moved.
        let target = r.device(&b).unwrap();
        assert_eq!(target.evidence.len(), 3);
    }

    #[test]
    fn merge_stores_the_exact_keys_and_a_revert_moves_exactly_those() {
        let (mut r, a, b) = lab();
        let before = json(&r);
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        let Some(Undo {
            op: Op::Merge(m), ..
        }) = &d.undo
        else {
            panic!("no merge record");
        };
        let macs: Vec<Mac> = m.moved.interfaces.iter().map(|(x, _)| *x).collect();
        assert_eq!(macs, vec![doc(1), doc(2)]);
        // Only the ClientId moved: the host name is on the target already.
        assert_eq!(m.moved.evidence.len(), 1);
        assert_eq!(m.moved.evidence[0].1.kind, EvidenceKind::ClientId);
        assert_eq!(m.moved.spans.len(), 2);
        assert!(m.moved.interfaces.len() <= MAX_MOVED_INTERFACES);
        assert!(m.moved.evidence.len() <= Registry::EVIDENCE);
        assert!(m.moved.spans.len() <= Registry::MAC_HISTORY);
        // After the merge the target learns new things; they are not on the moved list.
        r.add_evidence(&b, EvidenceKind::ClientId, ValueKey(77), None, 520);
        r.add_evidence(&b, EvidenceKind::HostName, ValueKey(2), Some("a-host"), 530);
        r.add_evidence(&a, EvidenceKind::Os, ValueKey(5), None, 540);
        r.record_mac(&b, doc(9), 560);
        // The interface seen again after the merge: its span on the target grows.
        r.record_mac(&b, doc(2), 570);
        revert(&mut r, &d, 600).unwrap();
        let back = r.device(&a).unwrap();
        assert!(back
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::ClientId && e.value_key == ValueKey(1)));
        let target = r.device(&b).unwrap();
        assert!(
            !target
                .evidence
                .iter()
                .any(|e| e.kind == EvidenceKind::ClientId && e.value_key == ValueKey(1)),
            "the moved key is not on the target any more"
        );
        assert!(
            target
                .evidence
                .iter()
                .any(|e| e.kind == EvidenceKind::ClientId && e.value_key == ValueKey(77)),
            "evidence that came after the merge stays on the target"
        );
        assert!(target.mac_history.iter().any(|s| s.mac == doc(9)));
        assert_eq!(r.interface(&doc(3)).unwrap().device, b);
        assert_eq!(r.interface(&doc(1)).unwrap().device, a);
        assert_eq!(r.interface(&doc(2)).unwrap().device, a);
        assert_eq!(
            r.interface(&doc(2)).unwrap().link,
            Link::Auto {
                score: 90,
                decision: 7
            }
        );
        assert!(!r.device(&a).unwrap().archived);
        let _ = before;
    }

    #[test]
    fn merge_errors_name_the_cause_and_leave_the_registry_alone() {
        let (mut r, a, b) = lab();
        let before = serde_json::to_string(&r).unwrap();
        let other = DeviceId::generate().unwrap();
        for (dev, action, want) in [
            (a, Action::Merge { into: a }, "itself"),
            (a, Action::Merge { into: other }, "unknown"),
            (other, Action::Merge { into: b }, "unknown device"),
            (a, Action::Split { interface: doc(3) }, "not on this device"),
            (b, Action::Split { interface: doc(3) }, "only interface"),
            (a, Action::Split { interface: doc(9) }, "unknown interface"),
            (a, Action::Reject { interface: doc(9) }, "unknown interface"),
            (
                a,
                Action::Confirm { interface: doc(9) },
                "unknown interface",
            ),
            (a, Action::Unarchive, "not archived"),
            (
                a,
                Action::Rename {
                    label: "x".repeat(49),
                },
                "too long",
            ),
        ] {
            let e = apply(&mut r, &dev, &action, 500).unwrap_err();
            assert!(e.contains(want), "{action:?}: {e}");
            assert_eq!(serde_json::to_string(&r).unwrap(), before);
        }
        r.devices[1].archived = true;
        let e = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap_err();
        assert!(e.contains("archived"), "{e}");
    }

    #[test]
    fn merge_leaves_what_does_not_fit_on_the_source() {
        let (mut r, a, b) = lab();
        for n in 0..Registry::EVIDENCE as u64 - 2 {
            r.add_evidence(&b, EvidenceKind::Os, ValueKey(1000 + n), None, 200 + n);
        }
        assert_eq!(r.device(&b).unwrap().evidence.len(), 32);
        let before = json(&r);
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        assert_eq!(r.device(&b).unwrap().evidence.len(), 32, "within the cap");
        assert_eq!(
            r.device(&a).unwrap().evidence.len(),
            2,
            "kept on the source"
        );
        revert(&mut r, &d, 600).unwrap();
        assert_eq!(json(&r), before);
    }

    #[test]
    fn a_merge_of_more_than_the_cap_of_interfaces_is_refused() {
        let (mut r, a, b) = lab();
        for n in 0..=MAX_MOVED_INTERFACES as u32 {
            // Documentation MACs after the ones lab() uses (1..=3).
            let mac = doc(16 + n as u8);
            assert!(r.attach(&a, mac, Link::Admin, 150));
        }
        let e = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap_err();
        assert!(e.contains("more than 64"), "{e}");
    }

    #[test]
    fn split_round_trips_and_marks_the_interface() {
        let (mut r, a, _) = lab();
        round_trip(&mut r, &a, Action::Split { interface: doc(2) });
        apply(&mut r, &a, &Action::Split { interface: doc(2) }, 500).unwrap();
        let i = r.interface(&doc(2)).unwrap();
        assert_eq!(i.link, Link::AdminSplit);
        assert_ne!(i.device, a);
        let own = r.device(&i.device).unwrap();
        assert!(own.mac_history.iter().any(|s| s.mac == doc(2)));
        assert!(r
            .device(&a)
            .unwrap()
            .mac_history
            .iter()
            .all(|s| s.mac != doc(2)));
    }

    #[test]
    fn a_split_back_keeps_what_the_new_device_learned() {
        let (mut r, a, _) = lab();
        let d = apply(&mut r, &a, &Action::Split { interface: doc(2) }, 500).unwrap();
        let new = r.interface(&doc(2)).unwrap().device;
        r.add_evidence(&new, EvidenceKind::Os, ValueKey(55), None, 520);
        revert(&mut r, &d, 600).unwrap();
        assert!(r.device(&new).is_none());
        assert!(r
            .device(&a)
            .unwrap()
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::Os));
    }

    #[test]
    fn a_revert_that_no_longer_fits_is_an_error_and_changes_nothing() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        // The interface was split out of the target in the meantime.
        apply(&mut r, &b, &Action::Split { interface: doc(2) }, 510).unwrap();
        let before = serde_json::to_string(&r).unwrap();
        assert!(revert(&mut r, &d, 600).is_err());
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
        // An admin decision without a record, an engine decision, a reverted and a failed one.
        let mut plain = d.clone();
        plain.undo = None;
        plain.action = "rename".into();
        assert!(revert(&mut r, &plain, 600).is_err());
        let mut engine = d.clone();
        engine.actor = Actor::Engine;
        assert!(revert(&mut r, &engine, 600).is_err());
        let mut done = d.clone();
        done.reverted_by = Some(99);
        assert!(revert(&mut r, &done, 600).is_err());
        let mut failed = d;
        failed.failed = true;
        assert!(revert(&mut r, &failed, 600).is_err());
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
    }

    #[test]
    fn a_merge_without_a_record_reverts_approximately() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        // Interface 2 is seen again after the merge; interfaces 1 and 3 are not.
        r.observe(doc(2), Some((ip(2), IpSource::Lease)), 520)
            .unwrap();
        let mut old = d.clone();
        old.undo = None;
        let rev = revert(&mut r, &old, 600).unwrap();
        assert!(rev.after.contains("approximate revert"));
        assert_eq!(rev.actor, Actor::Admin);
        assert_eq!(r.interface(&doc(2)).unwrap().device, a);
        assert_eq!(r.interface(&doc(1)).unwrap().device, b);
        assert_eq!(r.interface(&doc(3)).unwrap().device, b);
        assert!(!r.device(&a).unwrap().archived);
    }

    #[test]
    fn a_merge_revert_naming_a_missing_device_is_an_error_and_changes_nothing() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        r.observe(doc(2), Some((ip(2), IpSource::Lease)), 520)
            .unwrap();
        let mut old = d.clone();
        old.undo = None;
        let mut gone = r.clone();
        gone.devices.retain(|x| x.id != a);
        let before = serde_json::to_string(&gone).unwrap();
        assert!(revert(&mut gone, &old, 600).is_err());
        assert_eq!(serde_json::to_string(&gone).unwrap(), before);
        // Nothing seen since the merge: nothing fits.
        let (mut r2, a2, b2) = lab();
        let mut d2 = apply(&mut r2, &a2, &Action::Merge { into: b2 }, 500).unwrap();
        d2.undo = None;
        let before = serde_json::to_string(&r2).unwrap();
        assert!(revert(&mut r2, &d2, 600).is_err());
        assert_eq!(serde_json::to_string(&r2).unwrap(), before);
    }

    #[test]
    fn rename_takes_one_to_48_printable_characters() {
        let (mut r, a, _) = lab();
        for bad in ["a\u{7}b", "line\nbreak", "bidi\u{202e}x", &"x".repeat(49)] {
            assert!(
                apply(
                    &mut r,
                    &a,
                    &Action::Rename {
                        label: bad.to_string()
                    },
                    1
                )
                .is_err(),
                "{bad:?}"
            );
        }
        // 48 wide characters are 144 bytes: over the 64 bytes a label may take.
        assert!(valid_label(&"\u{20ac}".repeat(48)).is_err());
        assert!(valid_label(&"\u{20ac}".repeat(21)).is_ok());
        assert_eq!(valid_label("  Kitchen  ").unwrap(), Some("Kitchen".into()));
        assert_eq!(valid_label("   ").unwrap(), None);
        assert_eq!(valid_label(&"x".repeat(48)).unwrap().unwrap().len(), 48);
        apply(
            &mut r,
            &a,
            &Action::Rename {
                label: "  Kitchen ".into(),
            },
            1,
        )
        .unwrap();
        assert_eq!(r.device(&a).unwrap().label.as_deref(), Some("Kitchen"));
        assert!(apply(
            &mut r,
            &a,
            &Action::Rename {
                label: "Kitchen".into()
            },
            2
        )
        .is_err());
        apply(
            &mut r,
            &a,
            &Action::Rename {
                label: String::new(),
            },
            3,
        )
        .unwrap();
        assert_eq!(r.device(&a).unwrap().label, None);
    }

    #[test]
    fn no_label_reaches_a_log_line_or_a_decision_text() {
        let (mut r, a, _) = lab();
        let secret = "Zebra-Lounge-Speaker";
        let d = apply(
            &mut r,
            &a,
            &Action::Rename {
                label: secret.into(),
            },
            1,
        )
        .unwrap();
        let rev = revert(&mut r, &d, 2).unwrap();
        for x in [&d, &rev] {
            let text = format!("{} {} {} {}", log_line(x), x.action, x.before, x.after);
            assert!(
                !text.contains("Zebra") && !text.contains("Lounge"),
                "{text}"
            );
            assert!(log_line(x).contains(&x.id.to_string()));
        }
        assert_eq!(
            log_line(&d),
            format!("pfarm: identity rename decision {}", d.id)
        );
    }

    #[test]
    fn decisions_without_the_new_fields_still_parse() {
        let line = r#"{"id":3,"at":10,"actor":"engine","action":"auto_link","before":"b","after":"a","reverted_by":null}"#;
        let d: Decision = serde_json::from_str(line).unwrap();
        assert!(d.undo.is_none() && !d.failed);
        let back = serde_json::to_string(&d).unwrap();
        assert!(back.contains("\"undo\":null"));
        // The record of an action survives a file round trip.
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        let text = serde_json::to_string(&d.cleaned()).unwrap();
        let again: Decision = serde_json::from_str(&text).unwrap();
        assert_eq!(again, d);
        assert!(revert(&mut r, &again, 600).is_ok());
    }

    #[test]
    fn an_oversized_record_is_refused() {
        let (mut r, a, b) = lab();
        let mut d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        if let Some(Undo {
            op: Op::Merge(m), ..
        }) = d.undo.as_mut()
        {
            let e = m.moved.evidence[0].clone();
            m.moved.evidence = vec![e; Registry::EVIDENCE + 1];
        }
        let before = serde_json::to_string(&r).unwrap();
        assert!(revert(&mut r, &d, 600).is_err());
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
    }

    fn rename(r: &mut Registry, a: &DeviceId, label: &str, at: u64) -> Decision {
        apply(
            r,
            a,
            &Action::Rename {
                label: label.into(),
            },
            at,
        )
        .unwrap()
    }

    #[test]
    fn h2_a_label_revert_is_refused_when_the_label_changed_since() {
        let (mut r, a, _) = lab();
        let first = rename(&mut r, &a, "Alpha", 500);
        let second = rename(&mut r, &a, "Beta", 510);
        let before = serde_json::to_string(&r).unwrap();
        let e = revert(&mut r, &first, 600).unwrap_err();
        assert!(e.contains("changed"), "{e}");
        assert_eq!(r.device(&a).unwrap().label.as_deref(), Some("Beta"));
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
        // Newest first works.
        revert(&mut r, &second, 610).unwrap();
        assert_eq!(r.device(&a).unwrap().label.as_deref(), Some("Alpha"));
    }

    #[test]
    fn h2_an_approval_or_archive_revert_is_refused_when_the_value_changed_since() {
        let (mut r, a, _) = lab();
        let approve = apply(&mut r, &a, &Action::Approve, 500).unwrap();
        apply(&mut r, &a, &Action::Ignore, 510).unwrap();
        let before = serde_json::to_string(&r).unwrap();
        assert!(revert(&mut r, &approve, 600).is_err());
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
        let archive = apply(&mut r, &a, &Action::Archive, 520).unwrap();
        r.devices[0].archived = false;
        let before = serde_json::to_string(&r).unwrap();
        assert!(revert(&mut r, &archive, 600).is_err());
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
    }

    #[test]
    fn h2_the_revert_of_a_revert_is_refused_when_the_value_changed_since() {
        let (mut r, a, _) = lab();
        let d = rename(&mut r, &a, "Alpha", 500);
        let rev = revert(&mut r, &d, 600).unwrap();
        rename(&mut r, &a, "Gamma", 610);
        assert!(revert(&mut r, &rev, 620).is_err());
        assert_eq!(r.device(&a).unwrap().label.as_deref(), Some("Gamma"));
    }

    #[test]
    fn h5_a_replayed_merge_into_a_device_archived_since_is_refused() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        let rev = revert(&mut r, &d, 600).unwrap();
        r.devices.iter_mut().find(|x| x.id == b).unwrap().archived = true;
        let before = serde_json::to_string(&r).unwrap();
        let e = revert(&mut r, &rev, 700).unwrap_err();
        assert!(e.contains("changed"), "{e}");
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
    }

    #[test]
    fn h5_put_back_skips_what_is_present_and_counts_what_the_cap_refuses() {
        let mut v = vec![1u8, 2];
        assert_eq!(put_back(&mut v, &[(0, 2), (1, 3), (2, 4)], 3, |x| *x), 1);
        assert_eq!(v, vec![1, 3, 2], "2 is present, 3 fits, 4 is over the cap");
        assert_eq!(
            put_back(&mut v, &[(0, 1), (0, 3)], 3, |x| *x),
            0,
            "present: not lost"
        );
    }

    #[test]
    fn h5_a_suggestion_for_a_device_that_is_gone_is_not_restored() {
        let (mut r, a, _) = lab();
        let gone = DeviceId::generate().unwrap();
        let live = Suggestion {
            interface: doc(3),
            device: a,
            score: 70,
            second_interface: false,
            at: 140,
        };
        let dead = Suggestion {
            device: gone,
            ..live
        };
        let lost = restore_open_matches(&mut r, &[(0, dead), (1, live)], &[]);
        assert_eq!(lost, 1);
        assert_eq!(r.suggestions, vec![live]);
        // Restoring the same record again adds nothing.
        assert_eq!(restore_open_matches(&mut r, &[(0, live)], &[]), 0);
        assert_eq!(r.suggestions.len(), 1);
    }

    #[test]
    fn h5_a_newer_suggestion_for_the_same_interface_stays_and_is_not_duplicated() {
        let (mut r, a, b) = lab();
        let old = Suggestion {
            interface: doc(3),
            device: a,
            score: 70,
            second_interface: false,
            at: 140,
        };
        let newer = Suggestion {
            device: b,
            score: 90,
            second_interface: true,
            at: 300,
            ..old
        };
        r.suggestions = vec![newer];
        let lost = restore_open_matches(&mut r, &[(0, old)], &[]);
        assert_eq!(lost, 0, "superseded by the newer one: not lost");
        assert_eq!(r.suggestions, vec![newer]);
    }

    #[test]
    fn h5_a_newer_possible_match_for_the_same_interface_and_device_stays() {
        let (mut r, a, b) = lab();
        let old = PossibleMatch {
            interface: doc(3),
            device: a,
            score: 40,
        };
        let newer = PossibleMatch { score: 55, ..old };
        let other = PossibleMatch { device: b, ..old };
        r.possible = vec![newer];
        let lost = restore_open_matches(&mut r, &[], &[(0, old), (1, other)]);
        assert_eq!(lost, 0);
        assert_eq!(
            r.possible.len(),
            2,
            "same key skipped, other device put back"
        );
        assert!(r.possible.contains(&newer) && r.possible.contains(&other));
        assert!(!r.possible.contains(&old));
    }

    #[test]
    fn h7_a_rename_whose_label_ends_like_the_suffix_yields_no_count() {
        let (mut r, a, _) = lab();
        let d = rename(&mut r, &a, "Box, 5 items not put back", 500);
        assert_eq!(not_put_back(&d), 0);
        assert!(!log_line(&d).contains("not put back"));
        // Even a non-revert decision whose text ends with the suffix carries no count.
        let mut fake = d.clone();
        fake.after = format!("x, 5{NOT_PUT_BACK}");
        assert_eq!(not_put_back(&fake), 0);
        fake.action = "revert".into();
        assert_eq!(not_put_back(&fake), 5);
    }

    #[test]
    fn h4_an_action_whose_undo_record_is_over_the_cap_is_refused_without_a_change() {
        assert_eq!(MAX_UNDO_BYTES, 16 * 1024);
        let (mut r, a, b) = lab();
        let before = serde_json::to_string(&r).unwrap();
        let e = apply_capped(&mut r, &a, &Action::Merge { into: b }, 500, 100).unwrap_err();
        assert!(e.contains("too much") && e.contains("(100 bytes"), "{e}");
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
        assert!(apply(&mut r, &a, &Action::Merge { into: b }, 500).is_ok());
    }

    #[test]
    fn h6_the_approximate_revert_keeps_an_interface_added_to_the_target_after_the_merge() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        // Interface 2 is seen again; interface 3 (the target's own) is seen again too, and a
        // new interface appears on the target after the merge.
        r.observe(doc(2), Some((ip(2), IpSource::Lease)), 520)
            .unwrap();
        r.observe(doc(3), Some((ip(3), IpSource::Lease)), 521)
            .unwrap();
        assert!(r.attach(&b, doc(9), Link::Admin, 530));
        r.observe(doc(9), Some((ip(9), IpSource::Lease)), 531)
            .unwrap();
        let mut old = d.clone();
        old.undo = None;
        // doc(3) existed at the merge and was seen since: it is a candidate; doc(9) is not.
        revert(&mut r, &old, 600).unwrap();
        assert_eq!(
            r.interface(&doc(9)).unwrap().device,
            b,
            "new after the merge"
        );
        assert!(r.interfaces.iter().any(|i| i.device == b));
    }

    #[test]
    fn h6_the_approximate_revert_never_empties_the_target() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        for n in 1..=3u8 {
            r.observe(doc(n), Some((ip(n), IpSource::Lease)), 520)
                .unwrap();
        }
        let mut old = d;
        old.undo = None;
        let before = serde_json::to_string(&r).unwrap();
        let e = revert(&mut r, &old, 600).unwrap_err();
        assert!(e.contains("without an interface"), "{e}");
        assert_eq!(serde_json::to_string(&r).unwrap(), before);
    }

    #[test]
    fn h7_a_revert_that_cannot_put_every_item_back_says_so() {
        let (mut r, a, b) = lab();
        let d = apply(&mut r, &a, &Action::Merge { into: b }, 500).unwrap();
        // The source ring fills up after the merge.
        for n in 0..Registry::MAC_HISTORY as u32 + 4 {
            // Documentation MACs after the ones lab() uses (1..=3).
            r.record_mac(&a, doc(16 + n as u8), 520 + u64::from(n));
        }
        let rev = revert(&mut r, &d, 600).unwrap();
        let n = not_put_back(&rev);
        assert!(n > 0, "{}", rev.after);
        assert!(log_line(&rev).ends_with(&format!(", {n} items not put back")));
        assert!(!log_line(&d).contains("not put back"));
        assert_eq!(not_put_back(&d), 0);
    }

    #[test]
    fn h7_no_label_is_in_the_not_put_back_log_line() {
        let (mut r, a, _) = lab();
        let d = rename(&mut r, &a, "Zebra-Lounge", 500);
        let rev = revert(&mut r, &d, 600).unwrap();
        assert!(!log_line(&rev).contains("Zebra"));
    }
}
