//! DNS lookups per client address from the Pi-hole query log: queries, blocked queries and
//! queries per device maker over the last 24 hours (U76, U78).
//!
//! Fed line by line by the one reader of the query log (`traffic::Core::feed_log`); there is no
//! second reader. A query line is `query[A] <domain> from <ip>`; a blocked line names the domain
//! after `blocked`, `blacklisted` or `denied` and is counted for the client that asked for that
//! domain last (the recent-query map, at most `MAX_RECENT` domains).
//!
//! Counts sit in hourly buckets, 24 kept: a line counts in the hour it was read (the log's own
//! time stamps carry no year and no zone). The first read starts up to `dnslog::READ_BUDGET`
//! bytes before the end of the log, so the lines found there count in the hour of the first
//! sample.
//!
//! Memory is bounded: at most `MAX_CLIENTS` addresses, each with one query and one blocked ring
//! and at most one ring per maker of the table (at most `MAX_MAKERS`), so at most
//! `MAX_CLIENTS * MAX_MAKERS` maker rings. A full map drops the addresses with no count in the
//! last 24 hours (at most once an hour); when it is still full, a new address is not counted.

use std::collections::HashMap;
use std::net::IpAddr;

/// Hourly buckets kept.
pub const HOURS: usize = 24;
/// Most client addresses counted (the cap the old Devices list had).
pub const MAX_CLIENTS: usize = 4096;
/// Recent queries remembered to match a blocked line to its client.
const MAX_RECENT: usize = 256;
/// Most entries in a maker table.
pub const MAX_MAKERS: usize = 64;

/// The built-in maker table: a DNS name suffix and the maker it points to. Well-known public
/// vendor domains only, which their devices look up on their own. A name matches a suffix when it
/// equals it or ends with `.` and the suffix. On a tie the earlier entry wins.
pub const MAKERS: &[(&str, &str)] = &[
    ("apple.com", "Apple"),
    ("icloud.com", "Apple"),
    ("samsung.com", "Samsung"),
    ("samsungcloudsolution.com", "Samsung"),
    ("roku.com", "Roku"),
    ("sonos.com", "Sonos"),
    ("xboxlive.com", "Xbox"),
    ("playstation.net", "PlayStation"),
    ("nintendo.net", "Nintendo"),
    ("lgtvsdp.com", "LG TV"),
    ("lgsmartad.com", "LG TV"),
    ("hpeprint.com", "HP printer"),
    ("epson.net", "Epson printer"),
    ("brother.com", "Brother printer"),
    ("tplinkcloud.com", "TP-Link"),
    ("meethue.com", "Philips Hue"),
    ("ring.com", "Ring"),
    ("nest.com", "Google Nest"),
    ("tesla.com", "Tesla"),
    ("tesla.services", "Tesla"),
    ("synology.com", "Synology"),
    ("ui.com", "Ubiquiti"),
    ("ecobee.com", "ecobee"),
    ("garmin.com", "Garmin"),
    ("fitbit.com", "Fitbit"),
    ("xiaomi.com", "Xiaomi"),
    ("mi.com", "Xiaomi"),
    ("huawei.com", "Huawei"),
    ("hicloud.com", "Huawei"),
    ("amazonalexa.com", "Amazon Echo"),
    ("kindle.amazon.com", "Amazon Kindle"),
    ("netflix.com", "Netflix"),
    ("nvidia.com", "NVIDIA"),
    ("vizio.com", "Vizio"),
    ("tuyaus.com", "Tuya"),
    ("tuyaeu.com", "Tuya"),
    ("wyze.com", "Wyze"),
    ("arlo.com", "Arlo"),
    ("logitech.com", "Logitech"),
    ("bose.com", "Bose"),
    ("oculus.com", "Meta Quest"),
    ("windowsupdate.com", "Windows PC"),
    ("android.com", "Android"),
];

const _: () = assert!(MAKERS.len() <= MAX_MAKERS);

/// Counts of the last 24 hours for one address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub queries: u64,
    pub blocked: u64,
}

/// The possible name of a device: the maker with the most matched lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    pub maker: &'static str,
    /// Lookups that matched the maker.
    pub matched: u64,
    /// All lookups of the addresses.
    pub total: u64,
}

/// One address: the epoch hour each bucket holds, and the counts per bucket.
#[derive(Debug, Clone)]
struct Client {
    stamp: [u64; HOURS],
    queries: [u32; HOURS],
    blocked: [u32; HOURS],
    /// Per maker (index into the table): queries per bucket.
    makers: Vec<(u8, [u32; HOURS])>,
}

impl Client {
    fn new() -> Client {
        Client {
            stamp: [u64::MAX; HOURS],
            queries: [0; HOURS],
            blocked: [0; HOURS],
            makers: Vec::new(),
        }
    }

    /// The bucket of `hour`, emptied first when it held an older hour.
    fn slot(&mut self, hour: u64) -> usize {
        let i = (hour % HOURS as u64) as usize;
        if self.stamp[i] != hour {
            self.stamp[i] = hour;
            self.queries[i] = 0;
            self.blocked[i] = 0;
            for (_, m) in &mut self.makers {
                m[i] = 0;
            }
        }
        i
    }

    /// True for a bucket of the 24 hours up to `hour`.
    fn live(&self, i: usize, hour: u64) -> bool {
        self.stamp[i] != u64::MAX && self.stamp[i] <= hour && hour - self.stamp[i] < HOURS as u64
    }

    fn sum(&self, row: &[u32; HOURS], hour: u64) -> u64 {
        (0..HOURS)
            .filter(|i| self.live(*i, hour))
            .map(|i| u64::from(row[i]))
            .sum()
    }

    fn any(&self, hour: u64) -> bool {
        (0..HOURS).any(|i| self.live(i, hour) && (self.queries[i] > 0 || self.blocked[i] > 0))
    }
}

/// Per-address DNS counts, fed by the query-log reader.
#[derive(Debug)]
pub struct DnsClients {
    table: &'static [(&'static str, &'static str)],
    clients: HashMap<IpAddr, Client>,
    /// domain -> client of recent queries, to attribute blocked lines.
    recent: HashMap<String, IpAddr>,
    /// The hour of the last prune of a full map.
    pruned: Option<u64>,
}

impl Default for DnsClients {
    fn default() -> DnsClients {
        DnsClients::with_table(MAKERS)
    }
}

fn hour_of(now: u64) -> u64 {
    now / 3600
}

impl DnsClients {
    /// Counts with another maker table (tests use a fixed one). A table longer than
    /// `MAX_MAKERS` is cut there.
    pub fn with_table(table: &'static [(&'static str, &'static str)]) -> DnsClients {
        DnsClients {
            table: &table[..table.len().min(MAX_MAKERS)],
            clients: HashMap::new(),
            recent: HashMap::new(),
            pruned: None,
        }
    }

    /// Forgets every count (Reset all data); the table stays.
    pub fn clear(&mut self) {
        self.clients.clear();
        self.recent.clear();
        self.pruned = None;
    }

    /// The table entry a domain (lower case) matches, if any.
    fn maker_of(&self, domain: &str) -> Option<u8> {
        self.table
            .iter()
            .position(|(suffix, _)| {
                domain == *suffix
                    || domain
                        .strip_suffix(suffix)
                        .is_some_and(|rest| rest.ends_with('.'))
            })
            .map(|i| i as u8)
    }

    /// The counts of `ip`, `None` when it has no room (the map is full).
    fn client(&mut self, ip: IpAddr, hour: u64) -> Option<&mut Client> {
        if self.clients.len() >= MAX_CLIENTS && !self.clients.contains_key(&ip) {
            if self.pruned != Some(hour) {
                self.pruned = Some(hour);
                self.clients.retain(|_, c| c.any(hour));
            }
            if self.clients.len() >= MAX_CLIENTS {
                return None;
            }
        }
        Some(self.clients.entry(ip).or_insert_with(Client::new))
    }

    /// Takes one log line, read at `now` (seconds since the epoch).
    pub fn line(&mut self, line: &str, now: u64) {
        let Some((_, msg)) = line.split_once("]: ") else {
            return;
        };
        let hour = hour_of(now);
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
            let domain = domain.to_ascii_lowercase();
            let maker = self.maker_of(&domain);
            if let Some(c) = self.client(ip, hour) {
                let i = c.slot(hour);
                c.queries[i] = c.queries[i].saturating_add(1);
                if let Some(m) = maker {
                    let row = match c.makers.iter().position(|(k, _)| *k == m) {
                        Some(p) => &mut c.makers[p].1,
                        None => {
                            c.makers.push((m, [0; HOURS]));
                            &mut c.makers.last_mut().expect("just pushed").1
                        }
                    };
                    row[i] = row[i].saturating_add(1);
                }
            }
            if self.recent.len() >= MAX_RECENT && !self.recent.contains_key(&domain) {
                self.recent.clear();
            }
            self.recent.insert(domain, ip);
            return;
        }
        // "gravity blocked <domain> is ...", "exactly blacklisted <domain> is ...",
        // "regex denied <domain> is ..."
        let tokens: Vec<&str> = msg.split_whitespace().take(4).collect();
        let Some(at) = tokens
            .iter()
            .position(|t| matches!(*t, "blocked" | "blacklisted" | "denied"))
        else {
            return;
        };
        let Some(domain) = tokens.get(at + 1) else {
            return;
        };
        let Some(ip) = self.recent.get(&domain.to_ascii_lowercase()).copied() else {
            return;
        };
        if let Some(c) = self.client(ip, hour) {
            let i = c.slot(hour);
            c.blocked[i] = c.blocked[i].saturating_add(1);
        }
    }

    /// Queries and blocked queries of `ip` in the 24 hours up to `now`.
    pub fn counts(&self, ip: &IpAddr, now: u64) -> Counts {
        let hour = hour_of(now);
        self.clients
            .get(ip)
            .map_or_else(Counts::default, |c| Counts {
                queries: c.sum(&c.queries, hour),
                blocked: c.sum(&c.blocked, hour),
            })
    }

    /// The maker with the most lookups over `ips` in the 24 hours up to `now`, with the total
    /// lookups of those addresses; `None` when no lookup matched the table.
    pub fn hint(&self, ips: &[IpAddr], now: u64) -> Option<Hint> {
        let hour = hour_of(now);
        let mut per = vec![0u64; self.table.len()];
        let mut total = 0;
        let mut seen: Vec<&IpAddr> = Vec::new();
        for ip in ips {
            if seen.contains(&ip) {
                continue;
            }
            seen.push(ip);
            let Some(c) = self.clients.get(ip) else {
                continue;
            };
            total += c.sum(&c.queries, hour);
            for (m, row) in &c.makers {
                if let Some(p) = per.get_mut(usize::from(*m)) {
                    *p += c.sum(row, hour);
                }
            }
        }
        // Most matched; on a tie the earlier table entry.
        let (best, matched) =
            per.iter()
                .enumerate()
                .fold(None, |acc: Option<(usize, u64)>, (i, n)| match acc {
                    Some((_, b)) if b >= *n => acc,
                    _ if *n > 0 => Some((i, *n)),
                    _ => acc,
                })?;
        Some(Hint {
            maker: self.table[best].1,
            matched,
            total: total.max(matched),
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.clients.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;
    const H: u64 = 3600;
    const TABLE: &[(&str, &str)] = &[
        ("example.com", "Maker A"),
        ("example.net", "Maker B"),
        ("tv.example.org", "Maker C"),
    ];

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn query(domain: &str, client: &str) -> String {
        format!("Dec 11 10:00:00 dnsmasq[1]: query[A] {domain} from {client}")
    }

    #[test]
    fn the_builtin_table_fits_its_cap_and_has_no_test_domains() {
        assert!(MAKERS.len() <= MAX_MAKERS);
        for (suffix, maker) in MAKERS {
            assert!(!suffix.is_empty() && !maker.is_empty());
            assert_eq!(*suffix, suffix.to_ascii_lowercase());
            for doc in ["example.com", "example.net", "example.org"] {
                assert!(!suffix.ends_with(doc));
            }
        }
    }

    #[test]
    fn queries_and_blocked_lines_count_per_client() {
        let mut d = DnsClients::with_table(TABLE);
        for l in [
            query("www.example.com", "192.0.2.10"),
            query("ads.example.net", "192.0.2.10"),
            "Dec 11 10:00:00 dnsmasq[1]: gravity blocked ads.example.net is 0.0.0.0".to_string(),
            query("Video.Example.Org", "192.0.2.11"),
            "Dec 11 10:00:00 dnsmasq[1]: regex denied video.example.org is ::".to_string(),
            "Dec 11 10:00:00 dnsmasq[1]: exactly blacklisted unknown.example.org is 0.0.0.0"
                .to_string(),
            query("x.example.com", "2001:db8::10"),
            "Dec 11 10:00:00 dnsmasq[1]: reply www.example.com is 203.0.113.5".to_string(),
            "garbage".to_string(),
        ] {
            d.line(&l, T0);
        }
        assert_eq!(
            d.counts(&ip("192.0.2.10"), T0),
            Counts {
                queries: 2,
                blocked: 1
            }
        );
        assert_eq!(
            d.counts(&ip("192.0.2.11"), T0),
            Counts {
                queries: 1,
                blocked: 1
            }
        );
        assert_eq!(d.counts(&ip("2001:db8::10"), T0).queries, 1);
        assert_eq!(d.counts(&ip("192.0.2.99"), T0), Counts::default());
    }

    #[test]
    fn counts_and_hints_cover_the_last_24_hours_only() {
        let mut d = DnsClients::with_table(TABLE);
        d.line(&query("a.example.com", "192.0.2.10"), T0);
        d.line(&query("b.example.net", "192.0.2.10"), T0 + 2 * H);
        d.line(&query("c.example.net", "192.0.2.10"), T0 + 2 * H);
        assert_eq!(d.counts(&ip("192.0.2.10"), T0 + 2 * H).queries, 3);
        // 24 hours after the first line it no longer counts.
        let later = T0 + 24 * H;
        assert_eq!(d.counts(&ip("192.0.2.10"), later).queries, 2);
        let h = d.hint(&[ip("192.0.2.10")], later).unwrap();
        assert_eq!((h.maker, h.matched, h.total), ("Maker B", 2, 2));
        // A bucket reused a day later is emptied first.
        d.line(&query("d.example.org", "192.0.2.10"), T0 + 24 * H);
        assert_eq!(d.counts(&ip("192.0.2.10"), later).queries, 3);
        assert!(d.hint(&[ip("192.0.2.10")], T0 + 50 * H).is_none());
    }

    #[test]
    fn the_hint_is_the_maker_with_most_lookups_over_all_addresses() {
        let mut d = DnsClients::with_table(TABLE);
        d.line(&query("a.example.com", "192.0.2.10"), T0);
        d.line(&query("b.example.net", "192.0.2.10"), T0);
        d.line(&query("c.example.net", "2001:db8::10"), T0);
        d.line(&query("other.example.org", "2001:db8::10"), T0);
        d.line(&query("x.tv.example.org", "192.0.2.10"), T0);
        // Not a suffix match: "notexample.com" does not end with ".example.com".
        d.line(&query("notexample.com", "192.0.2.10"), T0);
        let ips = [ip("192.0.2.10"), ip("2001:db8::10"), ip("192.0.2.10")];
        let h = d.hint(&ips, T0).unwrap();
        assert_eq!(
            h,
            Hint {
                maker: "Maker B",
                matched: 2,
                total: 6
            }
        );
        // A tie goes to the earlier entry.
        let h = d.hint(&[ip("192.0.2.10")], T0).unwrap();
        assert_eq!(h.maker, "Maker A");
        assert_eq!(h.total, 4);
        // No match: no hint.
        let mut e = DnsClients::with_table(TABLE);
        e.line(&query("www.example.edu", "192.0.2.12"), T0);
        assert!(e.hint(&[ip("192.0.2.12")], T0).is_none());
        assert!(e.hint(&[], T0).is_none());
    }

    #[test]
    fn clients_and_recent_queries_are_capped() {
        let mut d = DnsClients::with_table(TABLE);
        for n in 0..(MAX_CLIENTS as u32 + 100) {
            let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 1, n as u16);
            d.line(&query(&format!("n{n}.example.com"), &a.to_string()), T0);
            assert!(d.len() <= MAX_CLIENTS);
            assert!(d.recent.len() <= MAX_RECENT);
        }
        assert_eq!(d.len(), MAX_CLIENTS);
        // A day later the stale addresses make room for a new one.
        d.line(&query("new.example.com", "2001:db8::2:1"), T0 + 25 * H);
        assert_eq!(d.len(), 1);
        assert_eq!(d.counts(&ip("2001:db8::2:1"), T0 + 25 * H).queries, 1);
        // One ring per maker of the table at most.
        for c in d.clients.values() {
            assert!(c.makers.len() <= TABLE.len());
        }
    }

    #[test]
    fn a_long_table_is_cut_at_the_cap() {
        static LONG: [(&str, &str); 70] = [("example.com", "Maker A"); 70];
        let d = DnsClients::with_table(&LONG);
        assert_eq!(d.table.len(), MAX_MAKERS);
    }
}
