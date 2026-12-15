//! The Inventory page (`/devices`, design R080-1 section 3): the devices of the identity registry
//! with their state, filtered and paged.
//!
//! The registry is read once per request (`IdentityState::with_registry`, inside
//! `spawn_blocking`) into plain owned rows; no lock is held while the template renders. Every
//! text (label, lease host name, query) reaches the page through Askama's escaping. No new
//! persistent state, and nothing here writes a label, MAC or address to a log line.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use askama::Template;

use crate::devices::{format_utc, Lease};
use crate::identity::correlate::joined_automatically;
use crate::identity::mac::{Mac, MacBits};
use crate::identity::registry::{
    clean_text, Approval, Device, DeviceId, Identity, Interface, Link, Registry, MAX_DISPLAY,
    MAX_LABEL,
};

/// A device is online when one of its interfaces was seen this many seconds ago or less.
pub const ONLINE_SECS: u64 = 300;
/// Rows on one page.
pub const PAGE_SIZE: usize = 50;
/// Characters of the search text that are used.
pub const MAX_Q_CHARS: usize = 64;
/// A longer query string gives the defaults (a 64-character text of 4-byte characters, all
/// percent-encoded, is 768 bytes).
pub const MAX_QUERY_BYTES: usize = 1024;

pub(crate) const UNNAMED: &str = "Unnamed device";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Conn {
    #[default]
    All,
    Online,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MacFilter {
    #[default]
    All,
    Hardware,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalFilter {
    #[default]
    All,
    Unreviewed,
    Approved,
    Ignored,
}

impl Conn {
    const ALL: [Conn; 3] = [Conn::All, Conn::Online, Conn::Offline];
    fn as_str(self) -> &'static str {
        match self {
            Conn::All => "all",
            Conn::Online => "online",
            Conn::Offline => "offline",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Conn::All => "All",
            Conn::Online => "Online",
            Conn::Offline => "Offline",
        }
    }
}

impl MacFilter {
    const ALL: [MacFilter; 3] = [MacFilter::All, MacFilter::Hardware, MacFilter::Private];
    fn as_str(self) -> &'static str {
        match self {
            MacFilter::All => "all",
            MacFilter::Hardware => "hardware",
            MacFilter::Private => "private",
        }
    }
    fn label(self) -> &'static str {
        match self {
            MacFilter::All => "All",
            MacFilter::Hardware => "Hardware MAC",
            MacFilter::Private => "Private MAC",
        }
    }
}

impl ApprovalFilter {
    const ALL: [ApprovalFilter; 4] = [
        ApprovalFilter::All,
        ApprovalFilter::Unreviewed,
        ApprovalFilter::Approved,
        ApprovalFilter::Ignored,
    ];
    fn as_str(self) -> &'static str {
        match self {
            ApprovalFilter::All => "all",
            ApprovalFilter::Unreviewed => "unreviewed",
            ApprovalFilter::Approved => "approved",
            ApprovalFilter::Ignored => "ignored",
        }
    }
    fn label(self) -> &'static str {
        match self {
            ApprovalFilter::All => "All",
            ApprovalFilter::Unreviewed => "Unreviewed",
            ApprovalFilter::Approved => "Approved",
            ApprovalFilter::Ignored => "Ignored",
        }
    }
}

/// The parameters of the page, from the query string. Every field has a default; the raw text
/// never reaches the page except `q`, which is cut and escaped by the template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryQuery {
    pub conn: Conn,
    pub mac: MacFilter,
    pub approval: ApprovalFilter,
    /// True (`archived=1`): archived devices are listed too.
    pub archived: bool,
    /// The search text (at most 64 characters, no control characters); empty: no search.
    pub q: String,
    /// 1-based; a page past the end shows the last page.
    pub page: usize,
}

impl Default for InventoryQuery {
    fn default() -> Self {
        InventoryQuery {
            conn: Conn::default(),
            mac: MacFilter::default(),
            approval: ApprovalFilter::default(),
            archived: false,
            q: String::new(),
            page: 1,
        }
    }
}

/// `%XX` decoded and `+` as a space (a browser's GET form writes a space that way); `None` for a
/// bad escape or bytes that are not UTF-8.
fn decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Everything but unreserved characters as `%XX`.
fn encode(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl InventoryQuery {
    /// Reads the raw query string (without the `?`). Unknown keys are ignored; an unknown, bad
    /// or out-of-range value gives that key's default; a key given twice uses its first value;
    /// a query of more than `MAX_QUERY_BYTES` bytes gives the defaults altogether.
    pub fn parse(raw: Option<&str>) -> InventoryQuery {
        let mut out = InventoryQuery::default();
        let Some(raw) = raw.filter(|r| r.len() <= MAX_QUERY_BYTES) else {
            return out;
        };
        let mut seen: HashSet<&str> = HashSet::new();
        for pair in raw.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if !matches!(k, "conn" | "mac" | "approval" | "archived" | "q" | "page")
                || !seen.insert(k)
            {
                continue;
            }
            // A bad escape never matches a value.
            let v = decode(v).unwrap_or_default();
            match k {
                "conn" => {
                    out.conn = Conn::ALL
                        .into_iter()
                        .find(|c| c.as_str() == v)
                        .unwrap_or_default()
                }
                "mac" => {
                    out.mac = MacFilter::ALL
                        .into_iter()
                        .find(|c| c.as_str() == v)
                        .unwrap_or_default();
                }
                "approval" => {
                    out.approval = ApprovalFilter::ALL
                        .into_iter()
                        .find(|c| c.as_str() == v)
                        .unwrap_or_default();
                }
                "archived" => out.archived = v == "1",
                "q" => {
                    out.q = v
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(MAX_Q_CHARS)
                        .collect();
                }
                _ => out.page = v.parse().ok().filter(|p| *p >= 1).unwrap_or(1),
            }
        }
        out
    }

    /// The link to `page` of this query: only non-default values, `q` percent-encoded (the
    /// template escapes the whole link again for the attribute).
    pub fn href(&self, page: usize) -> String {
        let mut parts = Vec::new();
        if self.conn != Conn::default() {
            parts.push(format!("conn={}", self.conn.as_str()));
        }
        if self.mac != MacFilter::default() {
            parts.push(format!("mac={}", self.mac.as_str()));
        }
        if self.approval != ApprovalFilter::default() {
            parts.push(format!("approval={}", self.approval.as_str()));
        }
        if self.archived {
            parts.push("archived=1".to_string());
        }
        if !self.q.is_empty() {
            parts.push(format!("q={}", encode(&self.q)));
        }
        if page > 1 {
            parts.push(format!("page={page}"));
        }
        if parts.is_empty() {
            "/devices".to_string()
        } else {
            format!("/devices?{}", parts.join("&"))
        }
    }
}

/// One option of a select.
pub struct Opt {
    pub value: &'static str,
    pub label: &'static str,
    pub selected: bool,
}

/// The counts above the table: all devices that are not archived, whatever the filter.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub devices: usize,
    pub online: usize,
    pub private: usize,
    pub unreviewed: usize,
    /// Open suggestions of the registry.
    pub suggestions: usize,
    /// Devices with an automatic link into a reviewed device that nobody confirmed or reverted
    /// (U77).
    pub joined: usize,
}

/// One row of the table, as text.
pub struct InvRow {
    pub id: String,
    pub name: String,
    pub mac_type: &'static str,
    /// The MAC of the newest interface.
    pub mac: String,
    pub ip: String,
    pub last_seen: String,
    pub online: bool,
    pub identity: &'static str,
    pub approval: &'static str,
    pub archived: bool,
    pub possible: bool,
    pub joined: bool,
}

#[derive(Template)]
#[template(path = "devices.html")]
pub struct InventoryPage {
    /// False when the app has no identity registry: a note and no rows.
    pub available: bool,
    pub summary: Summary,
    pub rows: Vec<InvRow>,
    pub conn_opts: Vec<Opt>,
    pub mac_opts: Vec<Opt>,
    pub approval_opts: Vec<Opt>,
    pub archived: bool,
    pub q: String,
    pub page: usize,
    pub pages: usize,
    /// Devices that match the filter (all pages).
    pub total: usize,
    pub prev: Option<String>,
    pub next: Option<String>,
    /// Set by `web.rs` when the page is rendered for a session.
    pub csrf: crate::web::Csrf,
}

fn options<T: Copy + PartialEq>(
    all: &[T],
    current: T,
    text: impl Fn(T) -> (&'static str, &'static str),
) -> Vec<Opt> {
    all.iter()
        .map(|o| {
            let (value, label) = text(*o);
            Opt {
                value,
                label,
                selected: *o == current,
            }
        })
        .collect()
}

impl InventoryPage {
    fn frame(q: &InventoryQuery, available: bool) -> InventoryPage {
        InventoryPage {
            available,
            summary: Summary::default(),
            rows: Vec::new(),
            conn_opts: options(&Conn::ALL, q.conn, |o| (o.as_str(), o.label())),
            mac_opts: options(&MacFilter::ALL, q.mac, |o| (o.as_str(), o.label())),
            approval_opts: options(&ApprovalFilter::ALL, q.approval, |o| {
                (o.as_str(), o.label())
            }),
            archived: q.archived,
            q: q.q.clone(),
            page: 1,
            pages: 1,
            total: 0,
            prev: None,
            next: None,
            csrf: crate::web::Csrf::default(),
        }
    }

    /// The page when the app has no identity registry.
    pub fn unavailable(q: &InventoryQuery) -> InventoryPage {
        InventoryPage::frame(q, false)
    }
}

/// What the page needs of one device, computed once.
struct Fact<'a> {
    dev: &'a Device,
    online: bool,
    /// Last time an interface was seen (the device's own when it has none).
    last: u64,
    newest: Option<&'a Interface>,
    private: bool,
    ip: Option<IpAddr>,
    name: String,
    possible: bool,
    joined: bool,
}

/// The newest address of an interface.
pub(crate) fn current_ip(i: &Interface) -> Option<IpAddr> {
    i.ip_history
        .iter()
        .max_by_key(|s| (s.to, s.from))
        .map(|s| s.ip)
}

/// Host names from the leases, by MAC (the lease with the latest expiry wins; 0 never expires).
pub(crate) fn lease_names(leases: &[Lease]) -> HashMap<Mac, &str> {
    let mut best: HashMap<Mac, (u64, &str)> = HashMap::new();
    for l in leases {
        let (Some(mac), Some(name)) = (Mac::parse(&l.mac), l.name.as_deref()) else {
            continue;
        };
        let rank = if l.expiry == 0 { u64::MAX } else { l.expiry };
        if best.get(&mac).is_none_or(|(r, _)| rank >= *r) {
            best.insert(mac, (rank, name));
        }
    }
    best.into_iter().map(|(m, (_, n))| (m, n)).collect()
}

/// A device's display name, the one rule for the device list and the device page: the label
/// (cleaned) when it is set and not empty, else the first lease host name among its interfaces
/// (`newest_first`: the MACs of its interfaces, newest first; `named` from `lease_names`), else
/// the unnamed text.
pub(crate) fn display_name(
    label: Option<&str>,
    newest_first: impl IntoIterator<Item = Mac>,
    named: &HashMap<Mac, &str>,
) -> String {
    label
        .map(|l| clean_text(l, MAX_LABEL))
        .filter(|l| !l.is_empty())
        .or_else(|| {
            newest_first.into_iter().find_map(|mac| {
                let n = clean_text(named.get(&mac)?, MAX_DISPLAY);
                (!n.is_empty()).then_some(n)
            })
        })
        .unwrap_or_else(|| UNNAMED.to_string())
}

/// The open suggestions as (interface, device) pairs, each once: a suggestion is open while its
/// interface is not linked to the suggested device (confirmed) and the pair was not rejected.
pub fn open_suggestions(reg: &Registry) -> HashSet<(Mac, DeviceId)> {
    let linked: HashSet<(Mac, DeviceId)> =
        reg.interfaces.iter().map(|i| (i.mac, i.device)).collect();
    let rejected: HashSet<(Mac, DeviceId)> = reg
        .rejected
        .iter()
        .map(|p| (p.interface, p.device))
        .collect();
    reg.suggestions
        .iter()
        .map(|s| (s.interface, s.device))
        .filter(|p| !linked.contains(p) && !rejected.contains(p))
        .collect()
}

fn facts<'a>(reg: &'a Registry, leases: &'a [Lease], now: u64) -> Vec<Fact<'a>> {
    let mut by_device: HashMap<DeviceId, Vec<&Interface>> = HashMap::new();
    for i in &reg.interfaces {
        by_device.entry(i.device).or_default().push(i);
    }
    let named = lease_names(leases);
    let suggested: HashSet<DeviceId> = open_suggestions(reg).into_iter().map(|(_, d)| d).collect();
    reg.devices
        .iter()
        .map(|dev| {
            let mut ifaces = by_device.remove(&dev.id).unwrap_or_default();
            // Newest first.
            ifaces.sort_by_key(|i| std::cmp::Reverse((i.last_seen, i.mac)));
            let newest = ifaces.first().copied();
            let last = newest.map_or(dev.last_seen, |i| i.last_seen);
            let name = display_name(dev.label.as_deref(), ifaces.iter().map(|i| i.mac), &named);
            let joined = ifaces.iter().any(|i| {
                matches!(i.link, Link::Auto { decision, .. } if decision != 0)
                    && joined_automatically(reg, &i.mac)
            });
            Fact {
                dev,
                online: now.saturating_sub(last) <= ONLINE_SECS && newest.is_some(),
                last,
                newest,
                private: newest.is_some_and(|i| i.kind == MacBits::LocalUnicast),
                ip: newest.and_then(current_ip),
                name,
                possible: suggested.contains(&dev.id),
                joined,
            }
        })
        .collect()
}

pub(crate) fn identity_text(i: Identity) -> &'static str {
    match i {
        Identity::Unknown => "Unknown",
        Identity::Provisional => "Provisional",
        Identity::Identified => "Identified",
        Identity::Verified => "Verified",
    }
}

pub(crate) fn approval_text(a: Approval) -> &'static str {
    match a {
        Approval::Unreviewed => "Unreviewed",
        Approval::Approved => "Approved",
        Approval::Ignored => "Ignored",
    }
}

/// The filter of the query (the search text is `needle`, lower case, and `macs` the device's MAC
/// texts).
fn passes(f: &Fact, q: &InventoryQuery, needle: &str, macs: &[String]) -> bool {
    (q.archived || !f.dev.archived)
        && match q.conn {
            Conn::All => true,
            Conn::Online => f.online,
            Conn::Offline => !f.online,
        }
        && match q.mac {
            MacFilter::All => true,
            MacFilter::Private => f.private,
            MacFilter::Hardware => !f.private,
        }
        && match q.approval {
            ApprovalFilter::All => true,
            ApprovalFilter::Unreviewed => f.dev.approval == Approval::Unreviewed,
            ApprovalFilter::Approved => f.dev.approval == Approval::Approved,
            ApprovalFilter::Ignored => f.dev.approval == Approval::Ignored,
        }
        && (needle.is_empty()
            || f.name.to_lowercase().contains(needle)
            || macs.iter().any(|m| m.contains(needle))
            || f.ip
                .is_some_and(|ip| ip.to_string().to_lowercase().contains(needle)))
}

/// The page for `q`: summary, the filtered devices in order (online first, then last seen newest,
/// then device id), 50 a page. Blocking-free: pure over the registry and the lease list.
pub fn build(reg: &Registry, leases: &[Lease], now: u64, q: &InventoryQuery) -> InventoryPage {
    let all = facts(reg, leases, now);
    let mut page = InventoryPage::frame(q, true);
    page.summary = Summary {
        devices: all.iter().filter(|f| !f.dev.archived).count(),
        online: all.iter().filter(|f| !f.dev.archived && f.online).count(),
        private: all.iter().filter(|f| !f.dev.archived && f.private).count(),
        unreviewed: all
            .iter()
            .filter(|f| !f.dev.archived && f.dev.approval == Approval::Unreviewed)
            .count(),
        suggestions: open_suggestions(reg).len(),
        joined: all.iter().filter(|f| !f.dev.archived && f.joined).count(),
    };
    let needle = q.q.to_lowercase();
    // The MAC texts of each device, only when a search needs them.
    let mut macs: HashMap<DeviceId, Vec<String>> = HashMap::new();
    if !needle.is_empty() {
        for i in &reg.interfaces {
            macs.entry(i.device).or_default().push(i.mac.to_string());
        }
    }
    let none = Vec::new();
    let mut shown: Vec<&Fact> = all
        .iter()
        .filter(|f| passes(f, q, &needle, macs.get(&f.dev.id).unwrap_or(&none)))
        .collect();
    shown.sort_by_key(|f| {
        (
            std::cmp::Reverse(f.online),
            std::cmp::Reverse(f.last),
            f.dev.id,
        )
    });
    page.total = shown.len();
    page.pages = shown.len().div_ceil(PAGE_SIZE).max(1);
    page.page = q.page.clamp(1, page.pages);
    let from = (page.page - 1) * PAGE_SIZE;
    page.rows = shown
        .iter()
        .skip(from)
        .take(PAGE_SIZE)
        .map(|f| InvRow {
            id: f.dev.id.to_string(),
            name: f.name.clone(),
            mac_type: if f.private {
                "Private MAC"
            } else {
                "Hardware MAC"
            },
            mac: f.newest.map(|i| i.mac.to_string()).unwrap_or_default(),
            ip: f.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            last_seen: format_utc(f.last),
            online: f.online,
            identity: identity_text(f.dev.identity),
            approval: approval_text(f.dev.approval),
            archived: f.dev.archived,
            possible: f.possible,
            joined: f.joined,
        })
        .collect();
    if page.page > 1 {
        page.prev = Some(q.href(page.page - 1));
    }
    if page.page < page.pages {
        page.next = Some(q.href(page.page + 1));
    }
    page
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::registry::{Evidence, IpSource, IpSpan, MacSpan, Suggestion, MAX_TIME};
    use std::collections::VecDeque;
    use std::time::Instant;

    const NOW: u64 = 1_800_000_000;

    fn id(n: u16) -> DeviceId {
        let mut b = [0u8; 16];
        b[14..].copy_from_slice(&n.to_be_bytes());
        DeviceId(b)
    }

    fn hw(n: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n])
    }

    /// Marks an interface as a private MAC. Its address stays in the documentation range
    /// 00:00:5e:00:53:xx (which has no locally administered bit), so the type is set by hand.
    fn make_private(i: &mut Interface) {
        i.kind = MacBits::LocalUnicast;
    }

    fn device(n: u16, label: Option<&str>) -> Device {
        Device {
            id: id(n),
            label: label.map(str::to_string),
            created: NOW - 1000,
            last_seen: NOW - 1000,
            identity: Identity::Provisional,
            approval: Approval::Unreviewed,
            archived: false,
            mac_history: VecDeque::<MacSpan>::new(),
            evidence: VecDeque::<Evidence>::new(),
        }
    }

    fn iface(dev: u16, mac: Mac, last_seen: u64, ip: Option<&str>) -> Interface {
        Interface {
            mac,
            device: id(dev),
            kind: crate::identity::mac::classify(&mac),
            first_seen: last_seen.saturating_sub(100),
            last_seen,
            link: Link::Auto {
                score: 100,
                decision: 0,
            },
            ip_history: ip
                .map(|ip| IpSpan {
                    ip: ip.parse().unwrap(),
                    from: last_seen.saturating_sub(100),
                    to: last_seen,
                    src: IpSource::Lease,
                })
                .into_iter()
                .collect(),
        }
    }

    fn q(raw: &str) -> InventoryQuery {
        InventoryQuery::parse(Some(raw))
    }

    fn names(p: &InventoryPage) -> Vec<&str> {
        p.rows.iter().map(|r| r.name.as_str()).collect()
    }

    // ---- query ----

    #[test]
    fn query_defaults_and_the_documented_values() {
        assert_eq!(InventoryQuery::parse(None), InventoryQuery::default());
        assert_eq!(q(""), InventoryQuery::default());
        let all = q("conn=online&mac=private&approval=ignored&archived=1&q=abc&page=3");
        assert_eq!(all.conn, Conn::Online);
        assert_eq!(all.mac, MacFilter::Private);
        assert_eq!(all.approval, ApprovalFilter::Ignored);
        assert!(all.archived);
        assert_eq!(all.q, "abc");
        assert_eq!(all.page, 3);
        assert_eq!(q("conn=offline").conn, Conn::Offline);
        assert_eq!(q("mac=hardware").mac, MacFilter::Hardware);
        assert_eq!(q("approval=approved").approval, ApprovalFilter::Approved);
        assert_eq!(
            q("approval=unreviewed").approval,
            ApprovalFilter::Unreviewed
        );
    }

    #[test]
    fn query_ignores_unknown_keys_and_falls_back_on_bad_values() {
        assert_eq!(q("junk=1&x=<b>&conn=online").conn, Conn::Online);
        assert_eq!(q("junk=1"), InventoryQuery::default());
        let bad = q("conn=sideways&mac=PRIVATE&approval=&archived=yes&page=abc");
        assert_eq!(bad, InventoryQuery::default());
        // A bad escape is a bad value, also for q.
        assert_eq!(q("q=%zz").q, "");
        assert_eq!(q("conn=on%6Cine").conn, Conn::Online);
        // The first of a repeated key counts.
        assert_eq!(q("conn=online&conn=offline").conn, Conn::Online);
        // Too long a query gives the defaults.
        let long = format!("conn=online&q={}", "a".repeat(MAX_QUERY_BYTES));
        assert_eq!(q(&long), InventoryQuery::default());
    }

    #[test]
    fn query_q_is_decoded_cut_to_64_chars_and_cleaned() {
        let long = "a".repeat(100);
        assert_eq!(q(&format!("q={long}")).q, "a".repeat(64));
        assert_eq!(q("q=Device%20A").q, "Device A");
        assert_eq!(q("q=Device+A").q, "Device A");
        assert_eq!(q("q=a%0Ab").q, "ab", "control characters go");
        // Characters, not bytes: 100 two-byte characters give 64.
        let wide = "%C3%A9".repeat(100);
        assert_eq!(q(&format!("q={wide}")).q.chars().count(), 64);
    }

    #[test]
    fn query_page_zero_is_one_and_a_page_past_the_end_shows_the_last() {
        assert_eq!(q("page=0").page, 1);
        assert_eq!(q("page=-4").page, 1);
        assert_eq!(q("page=99999999999999999999999").page, 1);
        let mut reg = Registry::new();
        for n in 0..120 {
            reg.devices.push(device(n, Some("Device A")));
        }
        let p = build(&reg, &[], NOW, &q("page=99"));
        assert_eq!((p.page, p.pages, p.total), (3, 3, 120));
        assert_eq!(p.rows.len(), 20);
        assert!(p.next.is_none());
        assert!(p.prev.is_some());
        let first = build(&reg, &[], NOW, &q("page=0"));
        assert_eq!(first.page, 1);
        assert_eq!(first.rows.len(), PAGE_SIZE);
    }

    #[test]
    fn page_links_keep_the_other_values_encoded_and_escaped() {
        let mut reg = Registry::new();
        for n in 0..120 {
            reg.devices.push(device(n, Some("Device A&B")));
        }
        let query =
            q("conn=offline&mac=hardware&approval=unreviewed&archived=1&q=Device+A%26B&page=2");
        let p = build(&reg, &[], NOW, &query);
        assert_eq!(
            p.next.as_deref(),
            Some("/devices?conn=offline&mac=hardware&approval=unreviewed&archived=1&q=Device%20A%26B&page=3")
        );
        assert_eq!(
            p.prev.as_deref(),
            Some("/devices?conn=offline&mac=hardware&approval=unreviewed&archived=1&q=Device%20A%26B")
        );
        let html = p.render().unwrap();
        assert!(html.contains("Previous") && html.contains("Next"));
        // The attribute is escaped by Askama: no bare `&` between parameters.
        assert!(!html.contains("conn=offline&mac"), "{html}");
        assert!(html.contains("conn=offline&#38;mac=hardware"));
    }

    // ---- filters and order ----

    fn registry_mixed() -> Registry {
        let mut reg = Registry::new();
        // 1: online, hardware, seen 10 s ago. 2: online, private, seen 20 s ago.
        // 3: offline hardware, seen 1 h ago. 4: offline, 2 h ago, same time as 5 (id breaks tie).
        // 6: archived, online.
        let specs: [(u16, Mac, u64, Option<&str>); 6] = [
            (1, hw(1), NOW - 10, Some("Device A")),
            (2, hw(2), NOW - 20, Some("Device B")),
            (3, hw(3), NOW - 3600, Some("Device C")),
            (4, hw(4), NOW - 7200, Some("Device D")),
            (5, hw(5), NOW - 7200, Some("Device E")),
            (6, hw(6), NOW - 5, Some("Device F")),
        ];
        for (n, mac, seen, label) in specs {
            reg.devices.push(device(n, label));
            reg.interfaces
                .push(iface(n, mac, seen, Some(&format!("192.0.2.{n}"))));
        }
        make_private(&mut reg.interfaces[1]);
        reg.devices[5].archived = true;
        reg.devices[2].approval = Approval::Approved;
        reg.devices[3].approval = Approval::Ignored;
        reg
    }

    #[test]
    fn order_is_online_first_then_last_seen_newest_then_id() {
        let reg = registry_mixed();
        let p = build(&reg, &[], NOW, &q(""));
        assert_eq!(
            names(&p),
            ["Device A", "Device B", "Device C", "Device D", "Device E"]
        );
        assert_eq!(p.rows.iter().filter(|r| r.online).count(), 2);
        // An offline device seen later goes before an online... never: online comes first.
        let mut reg = registry_mixed();
        reg.interfaces[2].last_seen = NOW - 1; // device 3 online and newest of all
        let p = build(&reg, &[], NOW, &q(""));
        assert_eq!(names(&p)[..3], ["Device C", "Device A", "Device B"]);
    }

    #[test]
    fn online_means_seen_within_the_constant() {
        let mut reg = registry_mixed();
        reg.interfaces[2].last_seen = NOW - ONLINE_SECS;
        reg.interfaces[3].last_seen = NOW - ONLINE_SECS - 1;
        let p = build(&reg, &[], NOW, &q(""));
        let online: Vec<&str> = p
            .rows
            .iter()
            .filter(|r| r.online)
            .map(|r| r.name.as_str())
            .collect();
        assert!(online.contains(&"Device C"));
        assert!(!online.contains(&"Device D"));
        assert_eq!(ONLINE_SECS, 300);
        // A device without any interface is not online.
        let mut reg = Registry::new();
        reg.devices.push(device(1, Some("Device A")));
        reg.devices[0].last_seen = NOW;
        assert!(!build(&reg, &[], NOW, &q("")).rows[0].online);
    }

    #[test]
    fn filters_conn_mac_approval_archived() {
        let reg = registry_mixed();
        let n = |raw: &str| names(&build(&reg, &[], NOW, &q(raw))).join(",");
        assert_eq!(n("conn=online"), "Device A,Device B");
        assert_eq!(n("conn=offline"), "Device C,Device D,Device E");
        assert_eq!(n("mac=private"), "Device B");
        assert_eq!(n("mac=hardware"), "Device A,Device C,Device D,Device E");
        assert_eq!(n("approval=approved"), "Device C");
        assert_eq!(n("approval=ignored"), "Device D");
        assert_eq!(n("approval=unreviewed"), "Device A,Device B,Device E");
        // Archived devices are hidden unless archived=1.
        assert!(!n("").contains("Device F"));
        assert!(!n("archived=0").contains("Device F"));
        assert_eq!(
            n("archived=1"),
            "Device F,Device A,Device B,Device C,Device D,Device E"
        );
        assert_eq!(n("conn=online&mac=private&approval=unreviewed"), "Device B");
    }

    #[test]
    fn search_matches_name_lease_name_mac_and_ip_case_insensitively() {
        let mut reg = registry_mixed();
        reg.devices[0].label = None; // device 1 is named by its lease
        let leases = crate::devices::parse_leases(&format!(
            "{} {} 192.0.2.1 Host-One *\n",
            NOW + 1000,
            hw(1)
        ));
        let n = |raw: &str| names(&build(&reg, &leases, NOW, &q(raw))).join(",");
        assert_eq!(n("q=host-ONE"), "Host-One");
        assert_eq!(n("q=device+b"), "Device B");
        assert_eq!(n("q=00:00:5E:00:53:03"), "Device C");
        assert_eq!(n("q=192.0.2.4"), "Device D");
        assert_eq!(n("q=nothing"), "");
        // The label wins over the lease name; no label and no lease name: "Unnamed device".
        reg.devices[0].label = Some("Device A".into());
        assert_eq!(names(&build(&reg, &leases, NOW, &q("")))[0], "Device A");
        reg.devices[0].label = None;
        assert_eq!(names(&build(&reg, &[], NOW, &q("")))[0], "Unnamed device");
        // An old address is not "current".
        reg.interfaces[3].ip_history.push_back(IpSpan {
            ip: "192.0.2.99".parse().unwrap(),
            from: NOW - 9000,
            to: NOW - 8000,
            src: IpSource::Lease,
        });
        let p = build(&reg, &[], NOW, &q("q=192.0.2.99"));
        assert_eq!(p.rows.len(), 0, "the newest span is the current one");
    }

    #[test]
    fn rows_show_the_columns_and_the_current_ip_of_the_newest_interface() {
        let mut reg = registry_mixed();
        // Device 1 gets a second, older interface with another address.
        reg.interfaces
            .push(iface(1, hw(11), NOW - 500, Some("2001:db8::7")));
        reg.devices[0].identity = Identity::Verified;
        let p = build(&reg, &[], NOW, &q("q=Device A"));
        let r = &p.rows[0];
        assert_eq!(r.ip, "192.0.2.1");
        assert_eq!(r.mac, "00:00:5e:00:53:01");
        assert_eq!(r.mac_type, "Hardware MAC");
        assert_eq!(r.identity, "Verified");
        assert_eq!(r.approval, "Unreviewed");
        assert_eq!(r.last_seen, format_utc(NOW - 10));
        assert_eq!(r.id, id(1).to_string());
        let priv_row = &build(&reg, &[], NOW, &q("mac=private")).rows[0];
        assert_eq!(priv_row.mac_type, "Private MAC");
        let html = build(&reg, &[], NOW, &q("")).render().unwrap();
        for col in [
            "Name",
            "MAC type",
            "IP",
            "Last seen",
            "Identity",
            "Approval",
        ] {
            assert!(html.contains(&format!("<th>{col}</th>")), "{col}");
        }
        assert!(html.contains(&format!("<a href=\"/devices/{}\">Device A</a>", id(1))));
    }

    // ---- summary, badges, joined automatically ----

    #[test]
    fn summary_counts_and_the_possible_match_badge() {
        let mut reg = registry_mixed();
        reg.suggestions.push(Suggestion {
            interface: hw(33),
            device: id(3),
            score: 40,
            second_interface: false,
            at: NOW,
        });
        let p = build(&reg, &[], NOW, &q(""));
        // Archived device 6 is not counted.
        assert_eq!(
            p.summary,
            Summary {
                devices: 5,
                online: 2,
                private: 1,
                unreviewed: 3,
                suggestions: 1,
                joined: 0,
            }
        );
        let badge: Vec<&str> = p
            .rows
            .iter()
            .filter(|r| r.possible)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(badge, ["Device C"]);
        let html = p.render().unwrap();
        assert_eq!(
            html.matches("<span class=\"badge\">possible match</span>")
                .count(),
            1
        );
        // The summary does not change with the filter.
        let f = build(&reg, &[], NOW, &q("conn=online&q=zzz"));
        assert_eq!(f.summary, p.summary);
    }

    #[test]
    fn open_suggestions_leave_out_confirmed_and_rejected_and_count_once() {
        let mut reg = registry_mixed();
        // Open: hw(33) is not on device 3.
        reg.suggestions.push(Suggestion {
            interface: hw(33),
            device: id(3),
            score: 40,
            second_interface: false,
            at: NOW,
        });
        // Confirmed: hw(34) is linked to device 4 now, its suggestion is no longer open.
        reg.interfaces
            .push(iface(4, hw(34), NOW - 7200, Some("192.0.2.34")));
        reg.suggestions.push(Suggestion {
            interface: hw(34),
            device: id(4),
            score: 40,
            second_interface: false,
            at: NOW,
        });
        let p = build(&reg, &[], NOW, &q(""));
        assert_eq!(p.summary.suggestions, 1);
        let badge: Vec<&str> = p
            .rows
            .iter()
            .filter(|r| r.possible)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(badge, ["Device C"]);
        // The same pair twice counts once.
        let dup = reg.suggestions[0];
        reg.suggestions.push(dup);
        assert_eq!(build(&reg, &[], NOW, &q("")).summary.suggestions, 1);
        // Rejected: the pair is left out.
        reg.add_rejected(id(3), hw(33));
        let p = build(&reg, &[], NOW, &q(""));
        assert_eq!(p.summary.suggestions, 0);
        assert!(p.rows.iter().all(|r| !r.possible));
    }

    #[test]
    fn auto_links_into_reviewed_devices_are_flagged_and_counted() {
        let mut reg = registry_mixed();
        // Device 3 is Approved: an engine link (decision 9) of a new interface into it is flagged.
        reg.interfaces.push(Interface {
            link: Link::Auto {
                score: 90,
                decision: 9,
            },
            ..iface(3, hw(13), NOW - 30, Some("192.0.2.13"))
        });
        // Device 1 is unreviewed: the same kind of link is not flagged. Device 3's own first
        // interface (decision 0) is not either.
        reg.interfaces.push(Interface {
            link: Link::Auto {
                score: 90,
                decision: 10,
            },
            ..iface(1, hw(14), NOW - 30, None)
        });
        let p = build(&reg, &[], NOW, &q(""));
        let flagged: Vec<&str> = p
            .rows
            .iter()
            .filter(|r| r.joined)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(flagged, ["Device C"]);
        assert_eq!(p.summary.joined, 1);
        let html = p.render().unwrap();
        assert_eq!(html.matches("joined automatically</span>").count(), 1);
        assert!(html.contains("1 joined automatically"));
        // Confirmed (link Admin): no flag, no count.
        let at = reg.interfaces.iter().position(|i| i.mac == hw(13)).unwrap();
        reg.interfaces[at].link = Link::Admin;
        let p = build(&reg, &[], NOW, &q(""));
        assert_eq!(p.summary.joined, 0);
        assert!(p.rows.iter().all(|r| !r.joined));
    }

    #[test]
    fn two_flagged_interfaces_of_one_device_count_the_device_once() {
        let mut reg = registry_mixed();
        for (k, mac) in [hw(21), hw(22)].into_iter().enumerate() {
            reg.interfaces.push(Interface {
                link: Link::Auto {
                    score: 90,
                    decision: 20 + k as u64,
                },
                ..iface(3, mac, NOW - 30, None)
            });
        }
        assert_eq!(build(&reg, &[], NOW, &q("")).summary.joined, 1);
    }

    // ---- words, escaping, unavailable ----

    #[test]
    fn labels_and_the_query_are_escaped_and_the_words_are_plain() {
        let mut reg = registry_mixed();
        reg.devices[0].label = Some("<b>x</b>".to_string());
        let p = build(&reg, &[], NOW, &q("q=%3Cscript%3E"));
        let html = p.render().unwrap();
        assert!(!html.contains("<script"));
        assert!(html.contains("&#60;script&#62;"));
        let html = build(&reg, &[], NOW, &q("")).render().unwrap();
        assert!(html.contains("&#60;b&#62;x&#60;/b&#62;"));
        assert!(!html.contains("<b>x"));
        // Words: never "suspicious" or "spoofed", in the template or in a rendered page.
        let template = include_str!("../templates/devices.html").to_lowercase();
        for page in [template, html.to_lowercase()] {
            for bad in ["suspicious", "spoofed"] {
                assert!(!page.contains(bad), "{bad}");
            }
        }
        for word in [
            "Private MAC",
            "possible match",
            "same device",
            "joined automatically",
        ] {
            assert!(
                include_str!("../templates/devices.html").contains(word),
                "{word}"
            );
        }
        assert!(!html.contains("<script"));
    }

    #[test]
    fn without_a_registry_the_page_says_so_and_has_no_rows() {
        let p = InventoryPage::unavailable(&q(""));
        let html = p.render().unwrap();
        assert!(html.contains("Device identity is not available."));
        assert!(html.contains("<h1>Devices</h1>"));
        assert!(!html.contains("<tbody>"));
    }

    #[test]
    fn an_empty_registry_has_a_page_without_rows() {
        let p = build(&Registry::new(), &[], NOW, &q(""));
        assert_eq!((p.page, p.pages, p.total), (1, 1, 0));
        assert!(p.render().unwrap().contains("No devices match."));
    }

    #[test]
    fn times_past_the_clamp_do_not_panic() {
        let mut reg = registry_mixed();
        reg.interfaces[0].last_seen = MAX_TIME;
        let p = build(&reg, &[], NOW, &q(""));
        assert!(p.rows[0].online, "a time in the future counts as just seen");
        p.render().unwrap();
    }

    // ---- render time (U73) ----

    /// A registry at the cap: `n` devices with four interfaces each (at most 1024 in all), one
    /// of them a private MAC, every tenth device approved with an engine link, some labelled.
    fn registry_of(n: usize) -> Registry {
        let mut reg = Registry::new();
        for d in 0..n {
            let dn = d as u16;
            let mut dev = device(dn, (d % 3 != 0).then_some("Device A"));
            if d % 10 == 0 {
                dev.approval = Approval::Approved;
            }
            reg.devices.push(dev);
            for k in 0..(1024 / n.max(1)).clamp(1, 4) {
                // Every MAC comes from 00:00:5e:00:53:xx. 256 devices times four interfaces do
                // not fit in one /24, so at the cap the last byte repeats; devices stay distinct
                // by id, which is all this timing test needs.
                let mac = hw((d * 4 + k) as u8);
                let mut i = iface(
                    dn,
                    mac,
                    NOW - (d as u64 * 37) % 4000 - k as u64,
                    Some(&format!("192.0.2.{}", d % 250 + 1)),
                );
                if k == 0 {
                    make_private(&mut i);
                }
                if k == 1 {
                    i.link = Link::Auto {
                        score: 90,
                        decision: 1 + d as u64,
                    };
                }
                reg.interfaces.push(i);
            }
        }
        reg
    }

    /// One page of 50 must build and render within 20 ms. The step measured is the build of the
    /// rows from the registry plus the Askama render, nothing else (no HTTP, no file read). The
    /// best of five runs counts, so one scheduling hiccup of the test machine is not a failure.
    /// A debug build (no optimisation, no inlining of the template code) is allowed 10 times the
    /// limit; a release build is held to 20 ms itself.
    const LIMIT_MS: u128 = 20;
    const DEBUG_FACTOR: u128 = 10;

    fn assert_fast(devices: usize) {
        let reg = registry_of(devices);
        assert_eq!(reg.devices.len(), devices);
        assert!(reg.interfaces.len() <= Registry::MAX_INTERFACES);
        let limit = if cfg!(debug_assertions) {
            LIMIT_MS * DEBUG_FACTOR
        } else {
            LIMIT_MS
        };
        let query = q("");
        let mut best = u128::MAX;
        for _ in 0..5 {
            let t = Instant::now();
            let page = build(&reg, &[], NOW, &query);
            let html = page.render().unwrap();
            best = best.min(t.elapsed().as_millis());
            assert_eq!(page.rows.len(), PAGE_SIZE.min(devices));
            assert!(html.contains("<tbody>"));
        }
        assert!(
            best <= limit,
            "{devices} devices: {best} ms, limit {limit} ms"
        );
    }

    #[test]
    fn a_page_of_50_builds_and_renders_within_20_ms_at_60_devices() {
        assert_fast(60);
    }

    #[test]
    fn a_page_of_50_builds_and_renders_within_20_ms_at_256_devices() {
        assert_fast(Registry::MAX_DEVICES);
    }
}
