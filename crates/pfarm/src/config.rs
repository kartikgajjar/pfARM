//! Configuration, loaded from a TOML file. Every key has a default.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address and port of the HTTPS listener.
    pub listen: SocketAddr,
    /// Directory for the certificate, key and (later) history.
    pub state_dir: PathBuf,
    /// File holding the Argon2id PHC string of the admin password.
    pub hash_file: PathBuf,
    /// dnsmasq lease file (Pi-hole DHCP) for the Devices page.
    pub leases_file: PathBuf,
    /// Pi-hole query log for the per-device DNS counts.
    pub query_log: PathBuf,
    /// Unix socket of pfarm-helper.
    pub helper_socket: PathBuf,
    /// WAN interface for the Traffic page (e.g. `eth0`). With neither `wan_if` nor `lan_if`
    /// set, every interface except `lo` is listed.
    pub wan_if: Option<String>,
    /// LAN interface for the Traffic page (e.g. `br-lan`).
    pub lan_if: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: SocketAddr::from(([127, 0, 0, 1], 8443)),
            state_dir: PathBuf::from("/var/lib/pfarm"),
            hash_file: PathBuf::from(DEFAULT_HASH_FILE),
            leases_file: PathBuf::from(crate::devices::DEFAULT_LEASES_FILE),
            query_log: PathBuf::from(crate::devices::DEFAULT_QUERY_LOG),
            helper_socket: PathBuf::from(crate::rules::DEFAULT_HELPER_SOCKET),
            wan_if: None,
            lan_if: None,
        }
    }
}

/// In the console's state directory, so the console can replace it (password change).
pub const DEFAULT_HASH_FILE: &str = "/var/lib/pfarm/admin.hash";

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| format!("config: {e}"))
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("config: cannot read {}: {e}", path.display()))?;
        Config::parse(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_apply_to_empty_config() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(c.state_dir, PathBuf::from("/var/lib/pfarm"));
        assert_eq!(c.hash_file, PathBuf::from("/var/lib/pfarm/admin.hash"));
        assert_eq!(c, Config::default());
        assert_eq!(c.leases_file, PathBuf::from("/etc/pihole/dhcp.leases"));
        assert_eq!(c.query_log, PathBuf::from("/var/log/pihole/pihole.log"));
        let c = Config::parse("leases_file = \"/tmp/l\"\nquery_log = \"/tmp/q\"").unwrap();
        assert_eq!(c.leases_file, PathBuf::from("/tmp/l"));
        assert_eq!(c.query_log, PathBuf::from("/tmp/q"));
    }

    #[test]
    fn interface_keys_are_optional() {
        let old = "listen = \"192.0.2.1:9443\"\nstate_dir = \"/tmp/s\"\nhash_file = \"/tmp/h\"\n\
                   leases_file = \"/tmp/l\"\nquery_log = \"/tmp/q\"\nhelper_socket = \"/tmp/sock\"\n";
        let c = Config::parse(old).unwrap();
        assert_eq!((c.wan_if, c.lan_if), (None, None));
        let c = Config::parse("wan_if = \"eth0\"\nlan_if = \"br-lan\"\n").unwrap();
        assert_eq!(c.wan_if.as_deref(), Some("eth0"));
        assert_eq!(c.lan_if.as_deref(), Some("br-lan"));
        assert!(Config::parse("wan = \"eth0\"").is_err());
    }

    #[test]
    fn sample_config_loads_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pfarm.toml");
        std::fs::write(
            &path,
            "listen = \"192.0.2.1:9443\"\nstate_dir = \"/tmp/pfarm-state\"\nhash_file = \"/tmp/admin.hash\"\n",
        )
        .unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.listen, "192.0.2.1:9443".parse().unwrap());
        assert_eq!(c.state_dir, PathBuf::from("/tmp/pfarm-state"));
        assert_eq!(c.hash_file, PathBuf::from("/tmp/admin.hash"));
    }

    #[test]
    fn partial_config_keeps_other_defaults() {
        let c = Config::parse("listen = \"192.0.2.1:9443\"").unwrap();
        assert_eq!(c.state_dir, Config::default().state_dir);
    }

    #[test]
    fn packaged_default_config_parses() {
        let text = include_str!("../../../packaging/pfarm.toml");
        let c = Config::parse(text).unwrap();
        assert_eq!(c, Config::default());
        assert!(c.listen.ip().is_loopback());
        // The commented keys are real keys and show the defaults (placeholders left out).
        let shown: String = text
            .lines()
            .filter_map(|l| l.strip_prefix("# "))
            .filter(|l| l.contains(" = \"") && !l.contains('<'))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(shown.lines().count(), 5, "{shown}");
        assert_eq!(Config::parse(&shown).unwrap(), Config::default());
    }

    #[test]
    fn unknown_key_and_bad_address_are_refused() {
        assert!(Config::parse("lisen = \"x\"").is_err());
        assert!(Config::parse("listen = \"not an address\"").is_err());
    }
}
