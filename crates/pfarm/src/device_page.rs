//! The device detail page (`/devices/<id>`), its confirmation page and its error page.
//!
//! The handler reads the leases, then the registry once (`snapshot`, inside `with_registry`; the
//! leases give the names as the device list shows them), then the ARP table, the DNS counts and
//! the decision log outside the registry lock, and `build`
//! makes the page from owned rows. Nothing here changes the registry: the actions go through
//! `IdentityState::act` and `revert` in `web.rs`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use askama::Template;
use axum::http::StatusCode;

use crate::devices::{format_utc, ArpEntry, Lease};
use crate::dnsclients::{Counts, Hint};
use crate::identity::actions::{not_put_back, Op, MAX_UNDO_BYTES};
use crate::identity::correlate::{joined_automatically, Signal, GENERIC_FACTOR};
use crate::identity::mac::{self, Mac};
use crate::identity::registry::{
    clean_text, Actor, Decision, Device, DeviceId, EvidenceKind, Interface, IpSource, Link,
    Registry, MAX_DECISION_TEXT, MAX_DISPLAY,
};
use crate::inventory::{
    approval_text, current_ip, display_name, identity_text, lease_names, open_suggestions, UNNAMED,
};

/// Rows shown at most, per section (the registry keeps no more than these either).
pub const MAX_MACS: usize = 64;
pub const MAX_IPS: usize = 32;
pub const MAX_EVIDENCE: usize = 32;
pub const MAX_POSSIBLE: usize = 64;
pub const MAX_DECISIONS: usize = 64;

/// The actions with a confirmation page first: nothing changes until the form says confirm=1.
pub const CONFIRMED: [&str; 3] = ["merge", "split", "archive"];

// ---------------------------------------------------------------------------------------------
// The registry snapshot

/// A match offered between an interface and a device, as the page shows it.
#[derive(Debug, Clone)]
pub struct MatchRow {
    pub interface: String,
    /// The device the interface is on now.
    pub owner: String,
    pub owner_id: String,
    /// The device the interface may join; the Confirm and Reject forms post to its page.
    pub target: String,
    pub target_id: String,
    pub score: u8,
}

/// What the page needs from the registry, owned, taken under the lock in one go.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub device: Device,
    /// The device's name as the device list shows it (label, else lease name, else unnamed).
    pub name: String,
    /// The device's interfaces, each with "joined automatically".
    pub interfaces: Vec<(Interface, bool)>,
    pub matches: Vec<MatchRow>,
    /// The devices this one can be merged into: id and name.
    pub targets: Vec<(String, String)>,
}

/// Device names as the device list gives them (`inventory::display_name`), for one registry and
/// one set of leases: the interfaces are grouped by device once.
struct Names<'a> {
    reg: &'a Registry,
    /// The MACs of each device's interfaces, newest first.
    by_device: HashMap<DeviceId, Vec<Mac>>,
    named: HashMap<Mac, &'a str>,
}

impl<'a> Names<'a> {
    fn new(reg: &'a Registry, leases: &'a [Lease]) -> Names<'a> {
        let mut seen: HashMap<DeviceId, Vec<(u64, Mac)>> = HashMap::new();
        for i in &reg.interfaces {
            seen.entry(i.device).or_default().push((i.last_seen, i.mac));
        }
        let by_device = seen
            .into_iter()
            .map(|(d, mut v)| {
                v.sort_by_key(|k| std::cmp::Reverse(*k));
                (d, v.into_iter().map(|(_, m)| m).collect())
            })
            .collect();
        Names {
            reg,
            by_device,
            named: lease_names(leases),
        }
    }

    fn of(&self, d: &Device) -> String {
        let macs = self.by_device.get(&d.id).into_iter().flatten().copied();
        display_name(d.label.as_deref(), macs, &self.named)
    }

    fn of_id(&self, id: &DeviceId) -> String {
        self.reg
            .device(id)
            .map(|d| self.of(d))
            .unwrap_or_else(|| UNNAMED.to_string())
    }
}

/// The name of the device `id` in `reg`, as the device list shows it with these leases (the
/// unnamed text for an unknown id).
pub fn name_in(reg: &Registry, leases: &[Lease], id: &DeviceId) -> String {
    Names::new(reg, leases).of_id(id)
}

/// The snapshot of device `id`; None when it is not in the registry. `leases` give the names
/// of devices without a label, as on the device list.
pub fn snapshot(reg: &Registry, id: &DeviceId, leases: &[Lease]) -> Option<Snapshot> {
    let device = reg.device(id)?.clone();
    let names = Names::new(reg, leases);
    let name = names.of(&device);
    let interfaces: Vec<(Interface, bool)> = reg
        .interfaces
        .iter()
        .filter(|i| i.device == *id)
        .map(|i| (i.clone(), joined_automatically(reg, &i.mac)))
        .collect();
    let mine: HashSet<Mac> = interfaces.iter().map(|(i, _)| i.mac).collect();
    let open = open_suggestions(reg);
    let rejected: HashSet<(Mac, DeviceId)> = reg
        .rejected
        .iter()
        .map(|p| (p.interface, p.device))
        .collect();
    let mut seen: HashSet<(Mac, DeviceId)> = HashSet::new();
    let mut matches = Vec::new();
    let offers = reg
        .suggestions
        .iter()
        .filter(|s| open.contains(&(s.interface, s.device)))
        .map(|s| (s.interface, s.device, s.score))
        .chain(
            reg.possible
                .iter()
                .map(|p| (p.interface, p.device, p.score)),
        );
    for (iface, target, score) in offers {
        let Some(owner) = reg.interface(&iface).map(|i| i.device) else {
            continue;
        };
        let concerns = target == *id || mine.contains(&iface);
        if !concerns
            || owner == target
            || rejected.contains(&(iface, target))
            || !seen.insert((iface, target))
        {
            continue;
        }
        matches.push(MatchRow {
            interface: iface.to_string(),
            owner: names.of_id(&owner),
            owner_id: owner.to_string(),
            target: names.of_id(&target),
            target_id: target.to_string(),
            score,
        });
        if matches.len() >= MAX_POSSIBLE {
            break;
        }
    }
    let targets = reg
        .devices
        .iter()
        .filter(|d| d.id != *id && !d.archived)
        .map(|d| (d.id.to_string(), names.of(d)))
        .collect();
    Some(Snapshot {
        device,
        name,
        interfaces,
        matches,
        targets,
    })
}

impl Snapshot {
    /// The current address of each interface that has one (the DNS counts are asked for these).
    pub fn current_ips(&self) -> Vec<IpAddr> {
        let mut ips: Vec<IpAddr> = self
            .interfaces
            .iter()
            .filter_map(|(i, _)| current_ip(i))
            .collect();
        ips.sort();
        ips.dedup();
        ips
    }
}

/// What the page needs from outside the registry.
#[derive(Debug, Clone, Default)]
pub struct Outside {
    pub leases: Vec<Lease>,
    pub arp: Vec<ArpEntry>,
    /// DNS counts by address (for the addresses of `Snapshot::current_ips`).
    pub dns: Vec<(IpAddr, Counts)>,
    pub hint: Option<Hint>,
    /// The decision log, any order.
    pub decisions: Vec<Decision>,
    /// Decisions whose record could not be written (no Revert button for these).
    pub failed: Vec<u64>,
}

// ---------------------------------------------------------------------------------------------
// The page

/// One address span: address, from, to, source.
pub type IpRow = (String, String, String, &'static str);

#[derive(Debug, Clone)]
pub struct IfaceRow {
    pub mac: String,
    pub mac_type: &'static str,
    pub link: String,
    pub joined: bool,
    pub first_seen: String,
    pub last_seen: String,
    pub can_split: bool,
    /// Address history, newest first.
    pub ips: Vec<IpRow>,
}

#[derive(Debug, Clone)]
pub struct NetRow {
    pub mac: String,
    pub ip: String,
    pub lease_name: String,
    pub lease_expiry: String,
    pub arp: String,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone)]
pub struct EvidenceRow {
    pub kind: &'static str,
    pub value: String,
    pub weight: String,
    pub count: u32,
    pub last_seen: String,
}

#[derive(Debug, Clone)]
pub struct DecisionRow {
    pub id: u64,
    pub at: String,
    pub actor: &'static str,
    pub action: String,
    pub before: String,
    pub after: String,
    pub reverted: bool,
    pub failed: bool,
    pub can_revert: bool,
    /// F19: a newer decision touches the same interfaces, so a revert is approximate.
    pub approximate: bool,
    pub not_put_back: usize,
}

#[derive(Debug, Clone)]
pub struct HintRow {
    pub maker: String,
    pub matched: u64,
    pub total: u64,
}

#[derive(Template)]
#[template(path = "device.html")]
pub struct DevicePage {
    pub id: String,
    pub name: String,
    /// The label for the rename field (empty without one).
    pub label: String,
    pub identity: &'static str,
    pub approval: &'static str,
    pub archived: bool,
    pub hint: Option<HintRow>,
    pub interfaces: Vec<IfaceRow>,
    /// MAC history, newest first: MAC, from, to.
    pub mac_history: Vec<(String, String, String)>,
    pub net: Vec<NetRow>,
    pub evidence: Vec<EvidenceRow>,
    pub conflicts: Vec<String>,
    pub matches: Vec<MatchRow>,
    pub targets: Vec<(String, String)>,
    pub decisions: Vec<DecisionRow>,
    pub csrf: crate::web::Csrf,
}

fn link_text(l: Link) -> String {
    match l {
        Link::Auto { score, .. } => format!("Auto (score {score})"),
        Link::Suggested { score } => format!("Suggested (score {score})"),
        Link::Admin => "Admin".to_string(),
        Link::AdminSplit => "Admin split".to_string(),
    }
}

fn source_text(s: IpSource) -> &'static str {
    match s {
        IpSource::Lease => "DHCP lease",
        IpSource::Arp => "ARP",
        IpSource::Neighbour => "Neighbour table",
    }
}

fn kind_text(k: EvidenceKind) -> &'static str {
    match k {
        EvidenceKind::ClientId => "DHCP client id",
        EvidenceKind::ServiceUuid => "Service UUID",
        EvidenceKind::HostName => "Host name",
        EvidenceKind::MdnsName => "mDNS name",
        EvidenceKind::Model => "Model",
        EvidenceKind::ServiceFingerprint => "Service fingerprint",
        EvidenceKind::DhcpFingerprint => "DHCP fingerprint",
        EvidenceKind::Os => "Operating system",
    }
}

/// The score weight of one evidence entry: its signal's weight, times the generic factor for a
/// generic name.
pub fn weight_of(kind: EvidenceKind, generic: bool) -> String {
    let w = Signal::ALL
        .iter()
        .find(|s| s.kind() == Some(kind))
        .map(|s| s.weight())
        .unwrap_or(0);
    if generic {
        format!("{:.0}", f64::from(w) * GENERIC_FACTOR)
    } else {
        w.to_string()
    }
}

/// The devices and interfaces a decision touches (from its undo record; nothing without one).
fn touches(d: &Decision) -> (Vec<DeviceId>, Vec<Mac>) {
    let Some(undo) = &d.undo else {
        return (Vec::new(), Vec::new());
    };
    match &undo.op {
        Op::Label { device, .. } | Op::Approval { device, .. } | Op::Archived { device, .. } => {
            (vec![*device], Vec::new())
        }
        Op::Reject(r) => (vec![r.device], vec![r.interface]),
        Op::Confirm(m) | Op::Merge(m) => (
            vec![m.from, m.to],
            m.moved.interfaces.iter().map(|(mac, _)| *mac).collect(),
        ),
        Op::Split(s) => (vec![s.from, s.new], vec![s.interface]),
    }
}

/// The decisions of the device, newest first, at most `MAX_DECISIONS`, with the Revert rules.
fn decision_rows(
    id: &DeviceId,
    macs: &HashSet<Mac>,
    decisions: &[Decision],
    failed: &[u64],
) -> Vec<DecisionRow> {
    let id_text = id.to_string();
    let mut mine: Vec<(&Decision, Vec<Mac>)> = decisions
        .iter()
        .filter_map(|d| {
            let (devs, ms) = touches(d);
            let own = devs.contains(id)
                || ms.iter().any(|m| macs.contains(m))
                || (d.undo.is_none()
                    && (d.before.contains(&id_text) || d.after.contains(&id_text)));
            own.then_some((d, ms))
        })
        .collect();
    mine.sort_by_key(|a| std::cmp::Reverse(a.0.id));
    let failed: HashSet<u64> = failed.iter().copied().collect();
    mine.iter()
        .enumerate()
        .take(MAX_DECISIONS)
        .map(|(n, (d, ms))| {
            let bad = d.failed || failed.contains(&d.id);
            let can_revert = d.undo.is_some() && d.reverted_by.is_none() && !bad;
            // Newer decisions come before this one in `mine`.
            let approximate = can_revert
                && !ms.is_empty()
                && mine[..n]
                    .iter()
                    .any(|(e, ems)| !e.failed && ems.iter().any(|m| ms.contains(m)));
            DecisionRow {
                id: d.id,
                at: format_utc(d.at),
                actor: match d.actor {
                    Actor::Admin => "Admin",
                    Actor::Engine => "Engine",
                },
                action: clean_text(&d.action, 32),
                before: clean_text(&d.before, MAX_DECISION_TEXT),
                after: clean_text(&d.after, MAX_DECISION_TEXT),
                reverted: d.reverted_by.is_some(),
                failed: bad,
                can_revert,
                approximate,
                not_put_back: not_put_back(d),
            }
        })
        .collect()
}

fn net_row(i: &Interface, out: &Outside, dns: &HashMap<IpAddr, &Counts>) -> NetRow {
    let lease = out
        .leases
        .iter()
        .filter(|l| Mac::parse(&l.mac) == Some(i.mac))
        .max_by_key(|l| if l.expiry == 0 { u64::MAX } else { l.expiry });
    let arp = out
        .arp
        .iter()
        .find(|a| a.complete() && Mac::parse(&a.mac) == Some(i.mac));
    let ip = current_ip(i);
    let counts = ip.and_then(|ip| dns.get(&ip).copied());
    NetRow {
        mac: i.mac.to_string(),
        ip: ip.map(|ip| ip.to_string()).unwrap_or_default(),
        lease_name: lease
            .and_then(|l| l.name.as_deref())
            .map(|n| clean_text(n, MAX_DISPLAY))
            .unwrap_or_default(),
        lease_expiry: match lease {
            None => String::new(),
            Some(l) if l.expiry == 0 => "never".to_string(),
            Some(l) => format_utc(l.expiry),
        },
        arp: match arp {
            Some(a) => format!("Online on {}", clean_text(&a.device, 16)),
            None => "Not in the ARP table".to_string(),
        },
        queries: counts.map(|c| c.queries).unwrap_or(0),
        blocked: counts.map(|c| c.blocked).unwrap_or(0),
    }
}

/// The page: pure over the snapshot and what was read outside the registry.
pub fn build(snap: &Snapshot, out: &Outside) -> DevicePage {
    let dev = &snap.device;
    let multi = snap.interfaces.len() > 1;
    let dns: HashMap<IpAddr, &Counts> = out.dns.iter().map(|(ip, c)| (*ip, c)).collect();
    let mut interfaces = Vec::new();
    let mut net = Vec::new();
    for (i, joined) in &snap.interfaces {
        let mut spans: Vec<_> = i.ip_history.iter().collect();
        spans.sort_by_key(|a| std::cmp::Reverse((a.to, a.from)));
        interfaces.push(IfaceRow {
            mac: i.mac.to_string(),
            mac_type: mac::label(i.kind),
            link: link_text(i.link),
            joined: *joined,
            first_seen: format_utc(i.first_seen),
            last_seen: format_utc(i.last_seen),
            can_split: multi,
            ips: spans
                .iter()
                .take(MAX_IPS)
                .map(|s| {
                    (
                        s.ip.to_string(),
                        format_utc(s.from),
                        format_utc(s.to),
                        source_text(s.src),
                    )
                })
                .collect(),
        });
        net.push(net_row(i, out, &dns));
    }
    let mut history: Vec<_> = dev.mac_history.iter().collect();
    history.sort_by_key(|a| std::cmp::Reverse((a.to, a.from)));
    let mac_history = history
        .iter()
        .take(MAX_MACS)
        .map(|s| (s.mac.to_string(), format_utc(s.from), format_utc(s.to)))
        .collect();
    let evidence = dev
        .evidence
        .iter()
        .take(MAX_EVIDENCE)
        .map(|e| EvidenceRow {
            kind: kind_text(e.kind),
            value: e
                .display
                .as_deref()
                .map(|v| clean_text(v, MAX_DISPLAY))
                .unwrap_or_else(|| "(kept as a key only)".to_string()),
            weight: weight_of(e.kind, e.generic),
            count: e.count,
            last_seen: format_utc(e.last_seen),
        })
        .collect();
    let mut conflicts = Vec::new();
    for kind in [EvidenceKind::ClientId, EvidenceKind::ServiceUuid] {
        let keys: HashSet<_> = dev
            .evidence
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.value_key)
            .collect();
        if keys.len() > 1 {
            conflicts.push(format!(
                "{} different values of {}: one device normally has one.",
                keys.len(),
                kind_text(kind)
            ));
        }
    }
    let macs: HashSet<Mac> = snap.interfaces.iter().map(|(i, _)| i.mac).collect();
    let hint = match (&dev.label, &out.hint) {
        (None, Some(h)) if h.matched > 0 => Some(HintRow {
            maker: h.maker.to_string(),
            matched: h.matched,
            total: h.total,
        }),
        _ => None,
    };
    DevicePage {
        id: dev.id.to_string(),
        name: snap.name.clone(),
        label: dev.label.clone().unwrap_or_default(),
        identity: identity_text(dev.identity),
        approval: approval_text(dev.approval),
        archived: dev.archived,
        hint,
        interfaces,
        mac_history,
        net,
        evidence,
        conflicts,
        matches: snap.matches.clone(),
        targets: snap.targets.clone(),
        decisions: decision_rows(&dev.id, &macs, &out.decisions, &out.failed),
        csrf: crate::web::Csrf::default(),
    }
}

// ---------------------------------------------------------------------------------------------
// The confirmation and error pages

#[derive(Template)]
#[template(path = "device_confirm.html")]
pub struct ConfirmPage {
    pub question: String,
    /// The form target, `/devices/<id>/<action>`.
    pub action: String,
    /// The fields the form posts again, besides confirm=1 and csrf.
    pub fields: Vec<(String, String)>,
    pub back: String,
    pub csrf: crate::web::Csrf,
}

/// The confirmation page of `action` (merge, split or archive) on device `id`. `other` is the
/// device merged into, with its name; `interface` the MAC split out.
pub fn confirm_page(
    id: &DeviceId,
    name: &str,
    action: &str,
    other: Option<(&DeviceId, &str)>,
    interface: Option<&Mac>,
) -> ConfirmPage {
    let mut fields = Vec::new();
    let question = match (action, other, interface) {
        ("merge", Some((into, other)), _) => {
            fields.push(("into".to_string(), into.to_string()));
            format!("Merge {name} into {other}?")
        }
        ("split", _, Some(mac)) => {
            fields.push(("interface".to_string(), mac.to_string()));
            format!("Split {mac} out of {name} into a device of its own?")
        }
        _ => format!("Archive {name}?"),
    };
    ConfirmPage {
        question,
        action: format!("/devices/{id}/{action}"),
        fields,
        back: format!("/devices/{id}"),
        csrf: crate::web::Csrf::default(),
    }
}

#[derive(Template)]
#[template(path = "device_error.html")]
pub struct ErrorPage {
    pub message: String,
    pub back: String,
    pub csrf: crate::web::Csrf,
}

impl ErrorPage {
    pub fn new(message: impl Into<String>, back: String) -> ErrorPage {
        ErrorPage {
            message: message.into(),
            back,
            csrf: crate::web::Csrf::default(),
        }
    }
}

const SAVE_FAILED: [&str; 4] = [
    "could not be saved",
    "could not be recorded",
    "could not be written",
    "could not be marked",
];

/// The status and the plain sentence for an error of `act` or `revert`. The errors of the
/// identity module are fixed texts (never a path or a name): a save failure is a 500, anything
/// else a 400. J3: an undo record over the cap explains the cap.
pub fn error_of(action: &str, err: &str) -> (StatusCode, String) {
    if err.contains("too much to be undone") {
        let kib = MAX_UNDO_BYTES / 1024;
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "The {action} is too large to undo, so it was not applied. pfARM keeps at most \
                 {kib} KiB of undo record per change so that every change can be reverted; this \
                 {action} would need more."
            ),
        );
    }
    let status = if SAVE_FAILED.iter().any(|w| err.contains(w)) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    };
    let mut text = clean_text(err, 200);
    if let Some(first) = text.get(..1) {
        text = first.to_uppercase() + &text[1..];
    }
    if !text.ends_with('.') {
        text.push('.');
    }
    (status, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::actions::{Move, Moved, Reject, Undo};
    use crate::identity::keyed::ValueKey;
    use crate::identity::registry::{
        Approval, Evidence, Identity, IpSpan, MacSpan, PossibleMatch, Suggestion,
    };
    use std::collections::VecDeque;
    use std::time::Instant;

    const NOW: u64 = 1_700_000_000;
    const PAGE: &str = include_str!("../templates/device.html");
    const CONFIRM: &str = include_str!("../templates/device_confirm.html");

    fn id(n: u16) -> DeviceId {
        let mut b = [0u8; 16];
        b[14..].copy_from_slice(&n.to_be_bytes());
        DeviceId(b)
    }

    fn hw(n: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n])
    }

    fn device(n: u16, label: Option<&str>) -> Device {
        Device {
            id: id(n),
            label: label.map(str::to_string),
            created: NOW - 1000,
            last_seen: NOW - 10,
            identity: Identity::Provisional,
            approval: Approval::Unreviewed,
            archived: false,
            mac_history: VecDeque::new(),
            evidence: VecDeque::new(),
        }
    }

    fn iface(dev: u16, mac: Mac) -> Interface {
        Interface {
            mac,
            device: id(dev),
            kind: crate::identity::mac::classify(&mac),
            first_seen: NOW - 100,
            last_seen: NOW - 10,
            link: Link::Auto {
                score: 100,
                decision: 0,
            },
            ip_history: VecDeque::new(),
        }
    }

    fn decision(n: u64, op: Option<Op>) -> Decision {
        Decision {
            id: n,
            at: NOW - 100 + n,
            actor: Actor::Admin,
            action: "rename".to_string(),
            before: "unnamed".to_string(),
            after: "named".to_string(),
            reverted_by: None,
            failed: false,
            undo: op.map(|op| Undo {
                op,
                reversed: false,
            }),
        }
    }

    fn label_op(dev: u16) -> Op {
        Op::Label {
            device: id(dev),
            before: None,
            after: Some("Device A".to_string()),
        }
    }

    fn confirm_op(from: u16, to: u16, mac: Mac) -> Op {
        Op::Confirm(Move {
            from: id(from),
            to: id(to),
            moved: Moved {
                interfaces: vec![(mac, Link::Admin)],
                ..Moved::default()
            },
            archive_from: None,
            suggestions: Vec::new(),
            possible: Vec::new(),
        })
    }

    fn small() -> Registry {
        let mut reg = Registry::new();
        reg.devices.push(device(1, None));
        reg.devices.push(device(2, Some("Device B")));
        reg.interfaces.push(iface(1, hw(1)));
        reg.interfaces.push(iface(2, hw(2)));
        reg
    }

    fn page_of(reg: &Registry, out: &Outside) -> DevicePage {
        build(&snapshot(reg, &id(1), &out.leases).unwrap(), out)
    }

    /// The registry at the caps: 64 MAC history spans, 32 addresses on each of 16 interfaces,
    /// 32 evidence entries, 64 possible matches and 64 decisions.
    fn at_caps() -> (Registry, Outside) {
        let mut reg = Registry::new();
        let mut dev = device(1, Some("Device A"));
        for n in 0..MAX_MACS as u64 {
            dev.mac_history.push_back(MacSpan {
                mac: hw(n as u8),
                from: NOW - 10_000 + n,
                to: NOW - 5_000 + n,
            });
        }
        for n in 0..MAX_EVIDENCE as u64 {
            dev.evidence.push_back(Evidence {
                kind: EvidenceKind::HostName,
                value_key: ValueKey(n),
                display: Some(format!("host-{n}.example.com")),
                first_seen: NOW - 100,
                last_seen: NOW - 10,
                count: 3,
                generic: n % 2 == 0,
            });
        }
        reg.devices.push(dev);
        reg.devices.push(device(2, Some("Device B")));
        for m in 0..16u8 {
            let mut i = iface(1, hw(m));
            for n in 0..MAX_IPS as u64 {
                i.ip_history.push_back(IpSpan {
                    ip: IpAddr::from([192, 0, 2, (n + 1) as u8]),
                    from: NOW - 1000 + n,
                    to: NOW - 500 + n,
                    src: IpSource::Lease,
                });
            }
            reg.interfaces.push(i);
        }
        for m in 0..MAX_POSSIBLE as u8 {
            reg.interfaces.push(iface(2, hw(100 + m)));
            reg.possible.push(PossibleMatch {
                interface: hw(100 + m),
                device: id(1),
                score: 40,
            });
        }
        let decisions = (1..=MAX_DECISIONS as u64)
            .map(|n| decision(n, Some(confirm_op(2, 1, hw((n % 16) as u8)))))
            .collect();
        let out = Outside {
            decisions,
            ..Outside::default()
        };
        (reg, out)
    }

    const LIMIT_MS: u128 = 50;
    /// Debug builds run several times slower than release; the limit is scaled by this factor
    /// when the test runs without optimisation.
    const DEBUG_FACTOR: u128 = 10;

    #[test]
    fn render_at_caps_is_fast() {
        let (reg, out) = at_caps();
        let limit = if cfg!(debug_assertions) {
            LIMIT_MS * DEBUG_FACTOR
        } else {
            LIMIT_MS
        };
        let mut best = u128::MAX;
        for _ in 0..5 {
            let t = Instant::now();
            let snap = snapshot(&reg, &id(1), &[]).unwrap();
            let html = build(&snap, &out).render().unwrap();
            best = best.min(t.elapsed().as_millis());
            assert!(html.contains("Device A"));
        }
        assert!(best <= limit, "render took {best} ms, limit {limit} ms");
        let page = page_of(&reg, &out);
        assert_eq!(page.mac_history.len(), MAX_MACS);
        assert_eq!(page.interfaces.len(), 16);
        assert!(page.interfaces.iter().all(|i| i.ips.len() == MAX_IPS));
        assert_eq!(page.evidence.len(), MAX_EVIDENCE);
        assert_eq!(page.decisions.len(), MAX_DECISIONS);
        assert_eq!(page.matches.len(), MAX_POSSIBLE);
        // Newest first.
        assert_eq!(page.decisions[0].id, MAX_DECISIONS as u64);
        assert_eq!(page.interfaces[0].ips[0].0, "192.0.2.32");
    }

    #[test]
    fn sections_come_in_order() {
        let (reg, out) = at_caps();
        let html = page_of(&reg, &out).render().unwrap();
        let order = [
            "<h2>State</h2>",
            "<h2>Name</h2>",
            "<h2>Interfaces</h2>",
            "<h2>Address history</h2>",
            "<h2>Network</h2>",
            "<h2>Evidence</h2>",
            "<h2>Conflicts</h2>",
            "<h2>Possible matches</h2>",
            "<h2>Decisions</h2>",
            "<h2>Policy</h2>",
        ];
        let mut at = 0;
        for h in order {
            let pos = html[at..]
                .find(h)
                .unwrap_or_else(|| panic!("{h} missing or out of order"));
            at += pos + h.len();
        }
        assert!(html.contains("Not available: pfARM is read-only."));
        assert!(html.contains("<div class=\"scroll\"><table class=\"devices\">"));
    }

    #[test]
    fn no_revert_button_without_undo_or_when_reverted_or_failed() {
        let reg = small();
        let mut reverted = decision(2, Some(label_op(1)));
        reverted.reverted_by = Some(9);
        let mut failed = decision(3, Some(label_op(1)));
        failed.failed = true;
        let mut engine = decision(4, None);
        engine.actor = Actor::Engine;
        engine.after = format!("device {}", id(1));
        let logged_failed = decision(5, Some(label_op(1)));
        let fine = decision(6, Some(label_op(1)));
        let out = Outside {
            decisions: vec![reverted, failed, engine, logged_failed, fine],
            failed: vec![5],
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        let by: HashMap<u64, &DecisionRow> = page.decisions.iter().map(|d| (d.id, d)).collect();
        assert!(!by[&2].can_revert);
        assert!(!by[&3].can_revert);
        assert!(!by[&4].can_revert);
        assert!(!by[&5].can_revert);
        assert!(by[&6].can_revert);
        let html = page.render().unwrap();
        assert_eq!(html.matches("/revert\"").count(), 1);
        assert!(html.contains("/devices/decisions/6/revert"));
    }

    #[test]
    fn approximate_label_when_a_newer_decision_touches_the_interface() {
        let reg = small();
        let older = decision(1, Some(confirm_op(2, 1, hw(1))));
        let newer = decision(
            2,
            Some(Op::Reject(Reject {
                device: id(2),
                interface: hw(1),
                evicted: None,
                suggestions: Vec::new(),
                possible: Vec::new(),
            })),
        );
        let other = decision(3, Some(label_op(1)));
        let out = Outside {
            decisions: vec![older, newer, other],
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        let by: HashMap<u64, &DecisionRow> = page.decisions.iter().map(|d| (d.id, d)).collect();
        assert!(by[&1].approximate);
        assert!(!by[&2].approximate);
        assert!(!by[&3].approximate);
        let html = page.render().unwrap();
        assert_eq!(html.matches("approximate revert").count(), 1);
    }

    /// Bar 4: an old merge, followed by a newer decision on an interface the merge moved, is
    /// labelled "approximate revert" and keeps its Revert button.
    #[test]
    fn approximate_label_on_an_old_merge_revert() {
        let reg = small();
        let mut merge = decision(1, None);
        merge.action = "merge".to_string();
        merge.undo = Some(Undo {
            op: Op::Merge(Move {
                from: id(2),
                to: id(1),
                moved: Moved {
                    interfaces: vec![(hw(2), Link::Admin)],
                    ..Moved::default()
                },
                archive_from: Some(false),
                suggestions: Vec::new(),
                possible: Vec::new(),
            }),
            reversed: false,
        });
        let newer = decision(
            2,
            Some(Op::Reject(Reject {
                device: id(1),
                interface: hw(2),
                evicted: None,
                suggestions: Vec::new(),
                possible: Vec::new(),
            })),
        );
        let out = Outside {
            decisions: vec![merge, newer],
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        let by: HashMap<u64, &DecisionRow> = page.decisions.iter().map(|d| (d.id, d)).collect();
        assert!(by[&1].can_revert);
        assert!(by[&1].approximate);
        assert!(!by[&2].approximate);
        let html = page.render().unwrap();
        assert_eq!(html.matches("approximate revert").count(), 1);
        assert!(html.contains("/devices/decisions/1/revert"));
    }

    #[test]
    fn not_put_back_count_is_shown() {
        let reg = small();
        let mut d = decision(7, Some(label_op(1)));
        d.action = "revert".to_string();
        d.after = "reverted 3, 2 items not put back".to_string();
        let out = Outside {
            decisions: vec![d],
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        assert_eq!(page.decisions[0].not_put_back, 2);
        let html = page.render().unwrap();
        assert!(html.contains("2 entries could not be put back."));
    }

    fn hint(matched: u64) -> Option<Hint> {
        Some(Hint {
            maker: "Maker A",
            matched,
            total: 40,
        })
    }

    #[test]
    fn hint_only_without_a_label_and_with_a_match() {
        let mut reg = small();
        let out = Outside {
            hint: hint(12),
            ..Outside::default()
        };
        let html = page_of(&reg, &out).render().unwrap();
        assert!(html.contains("Possible name: Maker A"));
        assert!(html.contains("from 12 of 40 lookups"));
        assert!(html.contains("Use this name"));
        assert!(html.contains("name=\"label\" value=\"Maker A\""));
        let none = Outside {
            hint: hint(0),
            ..Outside::default()
        };
        assert!(page_of(&reg, &none).hint.is_none());
        reg.devices[0].label = Some("Device A".to_string());
        let page = page_of(&reg, &out);
        assert!(page.hint.is_none());
        assert!(!page.render().unwrap().contains("Use this name"));
    }

    #[test]
    fn markup_in_a_label_is_text() {
        let mut reg = small();
        reg.devices[0].label = Some("<b>x</b>".to_string());
        let html = page_of(&reg, &Outside::default()).render().unwrap();
        assert!(!html.contains("<b>x</b>"));
        assert!(html.contains("&#60;b&#62;x"));
        let page = confirm_page(
            &id(1),
            "<b>x</b>",
            "merge",
            Some((&id(2), "<b>y</b>")),
            None,
        );
        let html = page.render().unwrap();
        assert!(!html.contains("<b>x</b>") && !html.contains("<b>y</b>"));
        assert!(html.contains("&#60;b&#62;x"));
    }

    #[test]
    fn interfaces_show_type_link_and_joined() {
        let mut reg = small();
        reg.interfaces[0].link = Link::AdminSplit;
        // In-range MAC; the private type is set by hand (the /24 has no locally administered bit).
        let mut i = iface(1, hw(9));
        i.kind = mac::MacBits::LocalUnicast;
        i.link = Link::Suggested { score: 55 };
        reg.interfaces.push(i);
        let page = page_of(&reg, &Outside::default());
        let types: Vec<&str> = page.interfaces.iter().map(|i| i.mac_type).collect();
        assert_eq!(types, ["Hardware MAC", "Private MAC"]);
        assert_eq!(page.interfaces[0].link, "Admin split");
        assert_eq!(page.interfaces[1].link, "Suggested (score 55)");
        assert!(page.interfaces.iter().all(|i| i.can_split));
    }

    #[test]
    fn network_row_from_lease_and_arp() {
        let mut reg = small();
        reg.interfaces[0].ip_history.push_back(IpSpan {
            ip: IpAddr::from([192, 0, 2, 7]),
            from: NOW - 50,
            to: NOW - 10,
            src: IpSource::Lease,
        });
        let out = Outside {
            leases: vec![Lease {
                expiry: 0,
                mac: hw(1).to_string(),
                ip: IpAddr::from([192, 0, 2, 7]),
                name: Some("host-a".to_string()),
                client_id: None,
            }],
            arp: crate::devices::parse_arp(&format!(
                "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.0.2.7        0x1         0x2         {}     *        eth1\n",
                hw(1)
            )),
            dns: vec![(
                IpAddr::from([192, 0, 2, 7]),
                Counts {
                    queries: 9,
                    blocked: 2,
                },
            )],
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        let n = &page.net[0];
        assert_eq!(n.ip, "192.0.2.7");
        assert_eq!(n.lease_name, "host-a");
        assert_eq!(n.lease_expiry, "never");
        assert_eq!(n.arp, "Online on eth1");
        assert_eq!((n.queries, n.blocked), (9, 2));
    }

    fn lease(mac: Mac, name: &str) -> Lease {
        Lease {
            expiry: 0,
            mac: mac.to_string(),
            ip: IpAddr::from([192, 0, 2, 7]),
            name: Some(name.to_string()),
            client_id: None,
        }
    }

    #[test]
    fn names_follow_the_device_list() {
        let mut reg = small();
        // Device 1 has two interfaces; the newest one's lease name wins.
        let mut newer = iface(1, hw(3));
        newer.last_seen = NOW - 5;
        reg.interfaces.push(newer);
        reg.devices.push(device(3, None));
        reg.interfaces.push(iface(3, hw(4)));
        let leases = vec![
            lease(hw(1), "host-old"),
            lease(hw(3), "host-a"),
            lease(hw(2), "host-b"),
        ];
        let out = Outside {
            leases: leases.clone(),
            ..Outside::default()
        };
        let page = page_of(&reg, &out);
        assert_eq!(page.name, "host-a");
        assert_eq!(page.label, "", "the rename field keeps the label only");
        let targets: HashMap<String, String> = snapshot(&reg, &id(1), &leases)
            .unwrap()
            .targets
            .into_iter()
            .collect();
        assert_eq!(targets[&id(2).to_string()], "Device B", "a label wins");
        assert_eq!(targets[&id(3).to_string()], UNNAMED);
        assert_eq!(name_in(&reg, &leases, &id(1)), "host-a");
        assert_eq!(name_in(&reg, &leases, &id(3)), UNNAMED);
        assert_eq!(name_in(&reg, &[], &id(1)), UNNAMED);
        assert_eq!(name_in(&reg, &leases, &id(9)), UNNAMED);
        assert_eq!(page_of(&reg, &Outside::default()).name, UNNAMED);
    }

    #[test]
    fn possible_matches_and_conflicts() {
        let mut reg = small();
        reg.suggestions.push(Suggestion {
            interface: hw(2),
            device: id(1),
            score: 70,
            second_interface: false,
            at: NOW,
        });
        for n in 0..2 {
            reg.devices[0].evidence.push_back(Evidence {
                kind: EvidenceKind::ClientId,
                value_key: ValueKey(n),
                display: None,
                first_seen: NOW,
                last_seen: NOW,
                count: 1,
                generic: false,
            });
        }
        let page = page_of(&reg, &Outside::default());
        assert_eq!(page.matches.len(), 1);
        assert_eq!(page.matches[0].owner, "Device B");
        assert_eq!(page.conflicts.len(), 1);
        assert_eq!(page.evidence[0].weight, "50");
        assert_eq!(weight_of(EvidenceKind::HostName, true), "6");
        let html = page.render().unwrap();
        assert!(html.contains(&format!("/devices/{}/confirm", id(1))));
        assert!(html.contains(&format!("/devices/{}/reject", id(1))));
    }

    #[test]
    fn words_of_the_page() {
        let (mut reg, out) = at_caps();
        // In-range MAC; the private type is set by hand (the /24 has no locally administered bit).
        reg.interfaces[0].mac = hw(200);
        reg.interfaces[0].kind = mac::MacBits::LocalUnicast;
        // One decision older than a newer one on the same interface: approximate.
        let mut out = out;
        out.decisions
            .push(decision(500, Some(confirm_op(2, 1, hw(1)))));
        out.decisions
            .push(decision(501, Some(confirm_op(2, 1, hw(1)))));
        let html = page_of(&reg, &out).render().unwrap();
        for text in [PAGE, html.as_str()] {
            for w in [
                "Private MAC",
                "possible match",
                "same device",
                "joined automatically",
                "approximate revert",
            ] {
                assert!(text.contains(w), "{w} missing");
            }
        }
        for text in [PAGE, CONFIRM, html.as_str()] {
            let lower = text.to_lowercase();
            assert!(!lower.contains("suspicious") && !lower.contains("spoofed"));
        }
    }

    #[test]
    fn confirm_page_posts_the_same_form_with_confirm() {
        let html = confirm_page(
            &id(1),
            "Device A",
            "merge",
            Some((&id(2), "Device B")),
            None,
        )
        .render()
        .unwrap();
        assert!(html.contains("Merge Device A into Device B?"));
        assert!(html.contains("name=\"confirm\" value=\"1\""));
        assert!(html.contains(&format!("name=\"into\" value=\"{}\"", id(2))));
        assert!(html.contains("name=\"csrf\""));
        assert!(html.contains(&format!("href=\"/devices/{}\">Cancel</a>", id(1))));
        let split = confirm_page(&id(1), "Device A", "split", None, Some(&hw(1)));
        assert!(split
            .question
            .starts_with("Split 00:00:5e:00:53:01 out of Device A"));
        assert_eq!(
            confirm_page(&id(1), "Device A", "archive", None, None).question,
            "Archive Device A?"
        );
    }

    #[test]
    fn errors_are_plain_sentences() {
        let (status, text) = error_of(
            "merge",
            "the change moves too much to be undone (16384 bytes at most); nothing was changed",
        );
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(text.starts_with("The merge is too large to undo, so it was not applied."));
        assert!(text.contains("16 KiB"));
        let (status, text) = error_of(
            "rename",
            "the change could not be saved; nothing was changed",
        );
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(text, "The change could not be saved; nothing was changed.");
        let (status, text) = error_of("rename", "the name is unchanged");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(text, "The name is unchanged.");
    }
}
