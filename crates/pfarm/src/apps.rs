//! Type of traffic: domain -> app and category through an embedded TOML list (overridable by
//! /etc/pfarm/apps.toml), and protocol-and-port types for flows with no known name.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use pfarm_classify::engine::Known;
use serde::Deserialize;

use crate::conntrack::{TCP, UDP};

pub const DEFAULT_OVERRIDE: &str = "/etc/pfarm/apps.toml";
const BUILTIN: &str = include_str!("apps.toml");
/// Largest override file read.
const MAX_OVERRIDE: u64 = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppsFile {
    #[serde(default)]
    doh_resolvers: Vec<IpAddr>,
    #[serde(default)]
    doh_names: Vec<String>,
    #[serde(default)]
    app: Vec<AppEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppEntry {
    name: String,
    category: String,
    domains: Vec<String>,
}

/// The loaded list.
#[derive(Debug, Default)]
pub struct Apps {
    /// (app, category) pairs.
    names: Vec<(String, String)>,
    /// domain suffix -> index into `names`.
    by_suffix: HashMap<String, usize>,
    /// DoH resolver addresses and names, for the protocol engine.
    known: Known,
}

impl Apps {
    fn add(&mut self, text: &str) -> Result<(), String> {
        let file: AppsFile = toml::from_str(text).map_err(|e| e.to_string())?;
        for ip in file.doh_resolvers {
            self.known.add_doh_addr(ip);
        }
        for name in &file.doh_names {
            self.known.add_doh_name(name);
        }
        for entry in file.app {
            let i = self.names.len();
            self.names.push((entry.name, entry.category));
            for d in entry.domains {
                let d = d.trim().trim_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    self.by_suffix.insert(d, i);
                }
            }
        }
        Ok(())
    }

    /// The embedded list only.
    pub fn builtin() -> Apps {
        let mut apps = Apps::default();
        // The embedded list is checked by a test; an error here leaves the list empty.
        let _ = apps.add(BUILTIN);
        apps
    }

    /// The embedded list, then the override file when it exists. Returns a note when the
    /// override cannot be read or parsed (the embedded list is still used).
    pub fn load(override_file: &Path) -> (Apps, Option<String>) {
        let mut apps = Apps::builtin();
        let text = match std::fs::File::open(override_file) {
            Ok(f) => {
                use std::io::Read;
                let mut s = String::new();
                match f.take(MAX_OVERRIDE).read_to_string(&mut s) {
                    Ok(_) => s,
                    Err(_) => return (apps, Some(override_note(override_file))),
                }
            }
            Err(_) => return (apps, None),
        };
        let note = apps.add(&text).err().map(|_| override_note(override_file));
        (apps, note)
    }

    /// App and category of a domain, by the longest matching suffix.
    pub fn classify(&self, domain: &str) -> Option<(&str, &str)> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = domain.as_str();
        loop {
            if let Some(i) = self.by_suffix.get(rest) {
                let (a, c) = &self.names[*i];
                return Some((a, c));
            }
            rest = rest.split_once('.')?.1;
        }
    }

    pub fn is_doh_resolver(&self, ip: &IpAddr) -> bool {
        self.known.is_doh_addr(ip)
    }

    /// The DoH resolvers the protocol engine tells DoH apart by.
    pub fn known(&self) -> &Known {
        &self.known
    }
}

fn override_note(path: &Path) -> String {
    format!(
        "{} could not be read; the built-in app list is used.",
        path.display()
    )
}

/// Type of a flow with no known name, from its protocol and destination port.
pub fn port_type(proto: u8, dport: Option<u16>) -> (&'static str, &'static str) {
    match (proto, dport) {
        (TCP, Some(80 | 443)) => ("Web", "web"),
        (UDP, Some(443)) => ("QUIC", "web"),
        (_, Some(53 | 853)) => ("DNS", "dns"),
        (_, Some(123)) => ("NTP", "system"),
        (_, Some(22)) => ("SSH", "remote access"),
        (_, Some(51820 | 1194 | 500 | 4500)) => ("VPN", "vpn"),
        (_, Some(25 | 465 | 587 | 993)) => ("Mail", "mail"),
        _ => ("Other", "other"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn builtin_list_parses_without_duplicates() {
        let file: AppsFile = toml::from_str(BUILTIN).unwrap();
        assert!(file.app.len() >= 30);
        assert!(file.doh_resolvers.len() >= 10);
        assert!(file.doh_names.len() >= 5);
        let apps = Apps::builtin();
        assert!(apps.known().is_doh_name("cloudflare-dns.com"));
        assert!(apps.known().is_doh_name("mozilla.cloudflare-dns.com"));
        assert!(!apps.known().is_doh_name("www.example.com"));
        assert!(apps.known().is_doh_addr(&"1.1.1.1".parse().unwrap()));
        let mut seen = HashSet::new();
        for e in &file.app {
            for d in &e.domains {
                assert!(seen.insert(d.clone()), "{d} listed twice");
            }
        }
        let cats: HashSet<&str> = file.app.iter().map(|e| e.category.as_str()).collect();
        for c in [
            "streaming",
            "video calls",
            "gaming",
            "social",
            "web",
            "cloud",
            "updates",
        ] {
            assert!(cats.contains(c), "{c}");
        }
    }

    #[test]
    fn domains_match_by_suffix_longest_first() {
        let a = Apps::builtin();
        assert_eq!(
            a.classify("rr3---sn-abc.googlevideo.com"),
            Some(("YouTube", "streaming"))
        );
        assert_eq!(
            a.classify("www.youtube.com."),
            Some(("YouTube", "streaming"))
        );
        assert_eq!(a.classify("NETFLIX.COM"), Some(("Netflix", "streaming")));
        assert_eq!(
            a.classify("teams.microsoft.com"),
            Some(("Microsoft Teams", "video calls"))
        );
        assert_eq!(a.classify("www.microsoft.com"), Some(("Microsoft", "web")));
        // Suffix means whole labels.
        assert_eq!(a.classify("notyoutube.com"), None);
        assert_eq!(a.classify("example.com"), None);
        assert_eq!(a.classify("com"), None);
    }

    #[test]
    fn override_file_adds_and_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("apps.toml");
        std::fs::write(
            &path,
            "doh_resolvers = [\"203.0.113.53\"]\ndoh_names = [\"doh.example.net\"]\n\
             [[app]]\nname = \"Example TV\"\ncategory = \"streaming\"\ndomains = [\"example.com\"]\n\
             [[app]]\nname = \"Tube\"\ncategory = \"video\"\ndomains = [\"youtube.com\"]\n",
        )
        .unwrap();
        let (a, note) = Apps::load(&path);
        assert_eq!(note, None);
        assert_eq!(
            a.classify("www.example.com"),
            Some(("Example TV", "streaming"))
        );
        assert_eq!(a.classify("youtube.com"), Some(("Tube", "video")));
        assert_eq!(a.classify("netflix.com"), Some(("Netflix", "streaming")));
        assert!(a.is_doh_resolver(&"203.0.113.53".parse().unwrap()));
        assert!(a.is_doh_resolver(&"1.1.1.1".parse().unwrap()));
        assert!(a.known().is_doh_name("doh.example.net"));
        assert!(a.known().is_doh_name("dns.google"));
        // A broken override keeps the built-in list and says so.
        std::fs::write(&path, "[[app]]\nname = 3\n").unwrap();
        let (a, note) = Apps::load(&path);
        assert!(note.is_some());
        assert_eq!(a.classify("netflix.com"), Some(("Netflix", "streaming")));
        // A missing override is fine.
        let (_, note) = Apps::load(&dir.path().join("missing.toml"));
        assert_eq!(note, None);
    }

    #[test]
    fn port_types() {
        assert_eq!(port_type(TCP, Some(443)), ("Web", "web"));
        assert_eq!(port_type(TCP, Some(80)), ("Web", "web"));
        assert_eq!(port_type(UDP, Some(443)), ("QUIC", "web"));
        assert_eq!(port_type(UDP, Some(53)), ("DNS", "dns"));
        assert_eq!(port_type(TCP, Some(53)), ("DNS", "dns"));
        assert_eq!(port_type(UDP, Some(123)), ("NTP", "system"));
        assert_eq!(port_type(TCP, Some(22)), ("SSH", "remote access"));
        for p in [51820, 1194, 500, 4500] {
            assert_eq!(port_type(UDP, Some(p)), ("VPN", "vpn"));
        }
        for p in [25, 465, 587, 993] {
            assert_eq!(port_type(TCP, Some(p)), ("Mail", "mail"));
        }
        assert_eq!(port_type(1, None), ("Other", "other"));
        assert_eq!(port_type(UDP, Some(80)), ("Other", "other"));
    }
}
