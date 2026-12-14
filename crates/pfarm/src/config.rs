//! Configuration, loaded from a TOML file. Every key has a default.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};

/// A fixed offset from UTC for showing times (`display_utc_offset`), in seconds. No daylight-saving
/// rules: where they apply the admin edits the offset. History stays in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UtcOffset(i32);

impl UtcOffset {
    pub const UTC: UtcOffset = UtcOffset(0);

    /// `+HH:MM` or `-HH:MM`, from -12:00 to +14:00, minutes 00, 15, 30 or 45; nothing else.
    pub fn parse(s: &str) -> Result<UtcOffset, String> {
        let bad = || {
            "display_utc_offset must be +HH:MM or -HH:MM from -12:00 to +14:00 with minutes \
             00, 15, 30 or 45 (for example \"+05:30\")"
                .to_string()
        };
        let b = s.as_bytes();
        if b.len() != 6 || !(b[0] == b'+' || b[0] == b'-') || b[3] != b':' {
            return Err(bad());
        }
        let digit = |i: usize| b[i].is_ascii_digit().then(|| i32::from(b[i] - b'0'));
        let (Some(h1), Some(h2), Some(m1), Some(m2)) = (digit(1), digit(2), digit(4), digit(5))
        else {
            return Err(bad());
        };
        let (h, m) = (h1 * 10 + h2, m1 * 10 + m2);
        if !matches!(m, 0 | 15 | 30 | 45) {
            return Err(bad());
        }
        let minutes = h * 60 + m;
        let signed = if b[0] == b'-' { -minutes } else { minutes };
        if !(-12 * 60..=14 * 60).contains(&signed) {
            return Err(bad());
        }
        Ok(UtcOffset(signed * 60))
    }

    /// The offset in seconds.
    pub fn seconds(self) -> i64 {
        i64::from(self.0)
    }
}

impl fmt::Display for UtcOffset {
    /// "UTC" or "UTC+05:30".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("UTC");
        }
        let m = self.0.abs() / 60;
        let sign = if self.0 < 0 { '-' } else { '+' };
        write!(f, "UTC{sign}{:02}:{:02}", m / 60, m % 60)
    }
}

impl<'de> Deserialize<'de> for UtcOffset {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<UtcOffset, D::Error> {
        let s = String::deserialize(d)?;
        UtcOffset::parse(&s).map_err(serde::de::Error::custom)
    }
}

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
    /// Time zone of the Trends page as a fixed offset from UTC, `"+05:30"`; default UTC.
    pub display_utc_offset: UtcOffset,
    /// Days an unreviewed, unlabelled device may go unseen before the identity registry drops
    /// it (1 to 3650).
    pub identity_keep_days: u32,
    /// Days of MAC and IP history the identity registry keeps (1 to 3650).
    pub identity_history_days: u32,
}

/// Range of the two identity retention keys, in days.
const IDENTITY_DAYS: std::ops::RangeInclusive<u32> = 1..=3650;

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
            display_utc_offset: UtcOffset::UTC,
            identity_keep_days: 90,
            identity_history_days: 30,
        }
    }
}

/// In the console's state directory, so the console can replace it (password change).
pub const DEFAULT_HASH_FILE: &str = "/var/lib/pfarm/admin.hash";

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let c: Config = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        for (key, days) in [
            ("identity_keep_days", c.identity_keep_days),
            ("identity_history_days", c.identity_history_days),
        ] {
            if !IDENTITY_DAYS.contains(&days) {
                return Err(format!("config: {key} must be from 1 to 3650 (days)"));
            }
        }
        Ok(c)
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
        assert_eq!(shown.lines().count(), 6, "{shown}");
        assert!(shown.contains("display_utc_offset = \"+00:00\""));
        assert_eq!(Config::parse(&shown).unwrap(), Config::default());
    }

    fn offset(s: &str) -> Result<UtcOffset, String> {
        Config::parse(&format!("display_utc_offset = \"{s}\"")).map(|c| c.display_utc_offset)
    }

    #[test]
    fn display_utc_offset_accepts_exactly_the_documented_forms() {
        assert_eq!(Config::default().display_utc_offset, UtcOffset::UTC);
        assert_eq!(
            Config::parse("").unwrap().display_utc_offset.to_string(),
            "UTC"
        );
        for (text, secs, shown) in [
            ("+05:30", 19_800, "UTC+05:30"),
            ("-08:00", -28_800, "UTC-08:00"),
            ("+14:00", 50_400, "UTC+14:00"),
            ("-12:00", -43_200, "UTC-12:00"),
            ("+00:00", 0, "UTC"),
            ("-00:00", 0, "UTC"),
            ("+05:45", 20_700, "UTC+05:45"),
            ("-03:15", -11_700, "UTC-03:15"),
        ] {
            let o = offset(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(
                (o.seconds(), o.to_string().as_str()),
                (secs, shown),
                "{text}"
            );
        }
    }

    #[test]
    fn display_utc_offset_refuses_the_rest_naming_the_key() {
        for text in [
            "5:30", "+5:30", "+05:07", "+14:15", "-12:30", "+05:30x", "", "05:30", "+0530",
            "+15:00", "-13:00", "+05:60", "+ 5:30", "+05:3", "+０5:30", " +05:30",
        ] {
            let e = offset(text).expect_err(text);
            assert!(e.contains("display_utc_offset"), "{text}: {e}");
        }
        // Not a string.
        let e = Config::parse("display_utc_offset = 5").unwrap_err();
        assert!(e.contains("display_utc_offset"), "{e}");
    }

    #[test]
    fn identity_retention_keys_are_optional_and_ranged() {
        let c = Config::parse("").unwrap();
        assert_eq!((c.identity_keep_days, c.identity_history_days), (90, 30));
        let c = Config::parse("identity_keep_days = 7\nidentity_history_days = 3650\n").unwrap();
        assert_eq!((c.identity_keep_days, c.identity_history_days), (7, 3650));
        let c = Config::parse("identity_history_days = 1\n").unwrap();
        assert_eq!((c.identity_keep_days, c.identity_history_days), (90, 1));
        for bad in [
            "identity_keep_days = 0",
            "identity_keep_days = 3651",
            "identity_history_days = 0",
            "identity_history_days = 4000000000",
            "identity_keep_days = -1",
            "identity_keep_days = \"90\"",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        let e = Config::parse("identity_keep_days = 0").unwrap_err();
        assert!(e.contains("identity_keep_days"), "{e}");
        // Unknown keys are still refused next to the new ones.
        assert!(Config::parse("identity_keep_days = 7\nidentity_keep = 7").is_err());
    }

    #[test]
    fn unknown_key_and_bad_address_are_refused() {
        assert!(Config::parse("lisen = \"x\"").is_err());
        assert!(Config::parse("listen = \"not an address\"").is_err());
    }
}
