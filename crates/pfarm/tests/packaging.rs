//! Tests of `packaging/`: the two systemd units, the default config's place, and the install and
//! uninstall scripts (run with `--root` into a staging folder, so no root and no systemctl).
//! The parts that run a Unix shell are `#[cfg(unix)]`; the text checks run everywhere.
//! (`packaging/pfarm.toml` is parsed with the real `Config` parser in `src/config.rs`.)

use std::path::PathBuf;

/// The repository root. Read at run time first: a test binary built on one OS may run on
/// another (WSL), where the compiled-in path does not exist.
fn repo() -> PathBuf {
    let dir = std::env::var("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
    PathBuf::from(dir).join("../..")
}

fn packaging(rel: &str) -> PathBuf {
    repo().join("packaging").join(rel)
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(packaging(rel)).unwrap_or_else(|e| panic!("packaging/{rel}: {e}"))
}

/// The `Key=value` lines of a unit file, comments and section headers left out.
fn directives(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .map(|l| {
            let (k, v) = l
                .split_once('=')
                .unwrap_or_else(|| panic!("not a directive: {l}"));
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn values(d: &[(String, String)], key: &str) -> Vec<String> {
    d.iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

/// Exactly one line `key=value`.
fn has_one(d: &[(String, String)], key: &str, value: &str, unit: &str) {
    assert_eq!(values(d, key), [value], "{unit}: {key}");
}

const COMMON: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectControlGroups", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("MemoryDenyWriteExecute", "yes"),
    ("RestrictRealtime", "yes"),
    ("SystemCallArchitectures", "native"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("Restart", "on-failure"),
    ("StartLimitIntervalSec", "300"),
    ("StartLimitBurst", "10"),
];

/// The `[Section]` each `Key=` line sits in.
fn section_of(text: &str, key: &str) -> Vec<String> {
    let mut section = String::new();
    let mut out = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            section = l.to_string();
        } else if l.starts_with(&format!("{key}=")) {
            out.push(section.clone());
        }
    }
    out
}

/// Start rate limits belong to [Unit]: in [Service] systemd ignores them with a warning.
fn check_start_limits(text: &str, unit: &str) {
    for key in ["StartLimitIntervalSec", "StartLimitBurst"] {
        assert_eq!(section_of(text, key), ["[Unit]"], "{unit}: {key}");
    }
}

fn check_common(d: &[(String, String)], unit: &str) {
    for (k, v) in COMMON {
        has_one(d, k, v, unit);
    }
    let one = |k: &str| {
        let v = values(d, k);
        assert_eq!(v.len(), 1, "{unit}: {k}");
        v[0].clone()
    };
    assert!(one("MemoryMax").ends_with('M'), "{unit}: MemoryMax");
    let weight: u32 = one("CPUWeight").parse().unwrap();
    assert!(
        (1..100).contains(&weight),
        "{unit}: CPU weight below the default 100"
    );
    let nice: i32 = one("Nice").parse().unwrap();
    assert!((1..=19).contains(&nice), "{unit}: positive Nice");
    assert!(!one("RestartSec").is_empty(), "{unit}: restart delay");
    assert!(values(d, "AmbientCapabilities").is_empty(), "{unit}");
    has_one(d, "WantedBy", "multi-user.target", unit);
}

#[test]
fn helper_unit_carries_the_required_directives() {
    let text = read("systemd/pfarm-helper.service");
    let d = directives(&text);
    check_common(&d, "pfarm-helper.service");
    check_start_limits(&text, "pfarm-helper.service");
    let u = "pfarm-helper.service";
    has_one(&d, "User", "root", u);
    has_one(&d, "Group", "pfarm", u);
    has_one(&d, "CapabilityBoundingSet", "CAP_NET_ADMIN", u);
    has_one(&d, "RuntimeDirectory", "pfarm", u);
    has_one(&d, "RuntimeDirectoryMode", "0750", u);
    has_one(&d, "RestrictAddressFamilies", "AF_UNIX AF_NETLINK", u);
    has_one(
        &d,
        "ExecStart",
        "/usr/local/bin/pfarm-helper /run/pfarm/helper.sock",
        u,
    );
}

#[test]
fn console_unit_carries_the_required_directives() {
    let text = read("systemd/pfarm.service");
    let d = directives(&text);
    check_common(&d, "pfarm.service");
    check_start_limits(&text, "pfarm.service");
    let u = "pfarm.service";
    // health.rs runs df and systemctl by bare name.
    has_one(&d, "Environment", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", u);
    has_one(&d, "User", "pfarm", u);
    has_one(&d, "Group", "pfarm", u);
    has_one(&d, "CapabilityBoundingSet", "", u);
    has_one(&d, "StateDirectory", "pfarm", u);
    has_one(&d, "StateDirectoryMode", "0750", u);
    has_one(&d, "UMask", "0027", u);
    has_one(&d, "RestrictAddressFamilies", "AF_INET AF_INET6 AF_UNIX", u);
    // The helper, and the network: a LAN listen address must be up before the console binds it
    // (a failed bind counts against the start limit).
    for key in ["Wants", "After"] {
        assert_eq!(
            values(&d, key),
            ["pfarm-helper.service", "network-online.target"],
            "{u}: {key}"
        );
        assert_eq!(section_of(&text, key), ["[Unit]", "[Unit]"], "{u}: {key}");
    }
    has_one(&d, "ConditionFileNotEmpty", "/var/lib/pfarm/admin.hash", u);
    has_one(
        &d,
        "ExecStart",
        "/usr/local/bin/pfarm serve --config /etc/pfarm/pfarm.toml",
        u,
    );
}

const HASH_FILE: &str = "/var/lib/pfarm/admin.hash";

/// The default hash file is one path in the config default, the packaged config, the
/// console unit, install.sh and the READMEs.
#[test]
fn hash_file_path_agrees_everywhere() {
    let config_rs = std::fs::read_to_string(repo().join("crates/pfarm/src/config.rs")).unwrap();
    assert!(config_rs.contains(&format!(
        "pub const DEFAULT_HASH_FILE: &str = \"{HASH_FILE}\";"
    )));
    assert!(read("pfarm.toml").contains(&format!("# hash_file = \"{HASH_FILE}\"")));
    let d = directives(&read("systemd/pfarm.service"));
    assert_eq!(values(&d, "ConditionFileNotEmpty"), [HASH_FILE]);
    // The console writes in its state directory, which is the folder of the hash file.
    has_one(&d, "StateDirectory", "pfarm", "pfarm.service");
    let install = read("install.sh");
    assert!(install.contains("HASH=$ROOT/var/lib/pfarm/admin.hash"));
    let readme = read("README.md");
    assert!(readme.contains(&format!(
        "`{HASH_FILE}` (the password hash), only when absent"
    )));
    assert!(readme.contains(&format!("ConditionFileNotEmpty={HASH_FILE}")));
    // The old path appears only where the move from it is described.
    for (name, text) in [
        ("config.rs", config_rs.as_str()),
        ("pfarm.toml", read("pfarm.toml").as_str()),
        ("pfarm.service", read("systemd/pfarm.service").as_str()),
    ] {
        assert!(!text.contains("/etc/pfarm/admin.hash"), "{name}");
    }
}

/// The helper runs as root but must not read the hash: no capability that bypasses file
/// permissions, and the hash file is pfarm's, mode 0600 (install test below).
#[test]
fn helper_cannot_read_the_hash_file() {
    let text = read("systemd/pfarm-helper.service");
    assert!(!text.contains("CAP_DAC_"));
    assert!(!text.contains("CAP_FOWNER"));
    assert!(!text.contains("CAP_SYS_ADMIN"));
    let d = directives(&text);
    assert!(values(&d, "ReadWritePaths").is_empty());
    assert!(values(&d, "StateDirectory").is_empty());
}

#[test]
fn capture_appears_only_in_the_install_script_drop_in() {
    for unit in ["systemd/pfarm.service", "systemd/pfarm-helper.service"] {
        let text = read(unit);
        for word in ["CAP_NET_RAW", "AF_PACKET", "--capture-if"] {
            // Comments may name the drop-in; no directive may carry these.
            for (k, v) in directives(&text) {
                assert!(!v.contains(word) && !k.contains(word), "{unit}: {k}={v}");
            }
        }
    }
    let install = read("install.sh");
    for word in ["CAP_NET_RAW", "AF_PACKET", "--capture-if $CAPTURE_IF"] {
        assert!(install.contains(word), "install.sh drop-in: {word}");
    }
    assert!(!read("uninstall.sh").contains("CAP_NET_RAW"));
}

#[test]
fn install_resets_the_start_limit_before_it_restarts() {
    let install = read("install.sh");
    let reset = install
        .find("run systemctl reset-failed pfarm-helper.service pfarm.service || true\n")
        .expect("install.sh: reset-failed through run, failure tolerated");
    let restart = install
        .find("run systemctl restart ")
        .expect("install.sh: restart");
    assert!(reset < restart);
    let readme = read("README.md");
    assert!(readme.contains("systemctl reset-failed pfarm.service"));
}

/// Words at a command position of a shell line (first word, after `;`, `|`, `&&`, `||`, `$(`,
/// `then`, `do`, `else`, `!`), comments removed. Quoted text is left out.
fn command_words(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in script.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        // Drop quoted strings (the scripts print messages that name programs).
        let mut plain = String::new();
        let mut quote: Option<char> = None;
        for c in line.chars() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '\'' || c == '"' => {
                    quote = Some(c);
                    plain.push_str(" Q ");
                }
                None if c == '#' => break,
                None => plain.push(c),
            }
        }
        let spaced = plain
            .replace("$(", " ; ")
            .replace("&&", " ; ")
            .replace("||", " ; ")
            .replace(['|', ';', '(', ')', '{', '}'], " ; ");
        let mut at_start = true;
        for w in spaced.split_whitespace() {
            if w == ";" {
                at_start = true;
                continue;
            }
            if at_start && matches!(w, "then" | "do" | "else" | "!" | "if" | "while" | "elif") {
                continue;
            }
            if at_start {
                out.push(w.to_string());
            }
            at_start = false;
        }
    }
    out
}

#[test]
fn scripts_are_posix_sh_and_run_no_firewall_dns_or_dhcp_command() {
    for name in ["install.sh", "uninstall.sh"] {
        let text = read(name);
        assert!(text.starts_with("#!/bin/sh\n"), "{name}: #!/bin/sh");
        assert!(text.lines().any(|l| l == "set -eu"), "{name}: set -eu");
        for bashism in [
            "[[",
            "function ",
            "local ",
            "source ",
            "$'",
            "echo -e",
            "<<<",
            "${!",
            "declare ",
            "pushd",
            "&>",
            "$RANDOM",
            "{1..",
            " == ",
        ] {
            assert!(
                !text.contains(bashism),
                "{name}: bash-only syntax {bashism:?}"
            );
        }
        let words = command_words(&text);
        assert!(words.iter().any(|w| w == "printf"), "{name}: parser sanity");
        for w in &words {
            assert!(
                !matches!(
                    w.as_str(),
                    "nft"
                        | "iptables"
                        | "ip6tables"
                        | "iptables-restore"
                        | "dnsmasq"
                        | "pihole"
                        | "pihole-FTL"
                        | "ufw"
                        | "sysctl"
                        | "bash"
                ),
                "{name}: runs {w}"
            );
            assert!(!w.contains("/usr/sbin/nft"), "{name}: runs {w}");
        }
        assert!(text.contains("--root"), "{name}: the --root staging option");
    }
    // The command-position parser finds what it should.
    assert_eq!(
        command_words("a b; c | d && e $(f g) # nft\nif x; then y; fi\necho 'nft'"),
        ["a", "c", "d", "e", "f", "x", "y", "fi", "echo"]
    );
}

#[test]
fn packaging_files_are_lf_and_hold_no_real_address() {
    for name in [
        "systemd/pfarm.service",
        "systemd/pfarm-helper.service",
        "pfarm.toml",
        "install.sh",
        "uninstall.sh",
        "README.md",
    ] {
        let text = read(name);
        assert!(!text.contains('\r'), "{name}: CRLF");
        for word in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if let Ok(ip) = word.trim_matches('.').parse::<std::net::Ipv4Addr>() {
                let o = ip.octets();
                let doc = matches!(o, [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]);
                assert!(doc || ip.is_loopback(), "{name}: address {ip}");
            }
        }
        for word in text.split(|c: char| !(c.is_ascii_hexdigit() || c == ':')) {
            let w = word.trim_matches(':').to_ascii_lowercase();
            // A MAC: six two-digit hex groups; only the documentation block is allowed.
            let parts: Vec<&str> = w.split(':').collect();
            if parts.len() == 6 && parts.iter().all(|p| p.len() == 2) {
                assert!(w.starts_with("00:00:5e:00:53:"), "{name}: MAC {w}");
            }
        }
    }
}

#[test]
fn readmes_give_the_procedure() {
    let top = std::fs::read_to_string(repo().join("README.md")).unwrap();
    assert!(top.contains("packaging/README.md"));
    assert!(!top.contains("no supported install procedure"));
    let p = read("README.md");
    for heading in [
        "## Install",
        "## Upgrade",
        "## Capture on and off",
        "## Removal",
        "## Not tested",
        "## Deviations from the design record",
        "## Sandbox directives left out",
    ] {
        assert!(p.contains(heading), "packaging/README.md: {heading}");
    }
    assert!(p.contains("ABSOLUTELY NO WARRANTY"));
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Output};

    struct Stage {
        _dir: tempfile::TempDir,
        bin: PathBuf,
        root: PathBuf,
    }

    fn stage() -> Stage {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        let root = dir.path().join("root");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        for b in ["pfarm", "pfarm-helper"] {
            std::fs::write(bin.join(b), format!("fake {b} 1\n")).unwrap();
        }
        Stage {
            _dir: dir,
            bin,
            root,
        }
    }

    fn sh(script: &str, args: &[&str]) -> Output {
        Command::new("sh")
            .arg(packaging(script))
            .args(args)
            .output()
            .unwrap()
    }

    fn install(s: &Stage, extra: &[&str]) -> Output {
        let mut args = vec![
            "--bin-dir",
            s.bin.to_str().unwrap(),
            "--root",
            s.root.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let out = sh("install.sh", &args);
        assert!(out.status.success(), "install: {}", text(&out.stderr));
        out
    }

    fn uninstall(s: &Stage, extra: &[&str]) -> Output {
        let mut args = vec!["--root", s.root.to_str().unwrap()];
        args.extend_from_slice(extra);
        let out = sh("uninstall.sh", &args);
        assert!(out.status.success(), "uninstall: {}", text(&out.stderr));
        out
    }

    fn text(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// `owner USER:GROUP MODE PATH` lines the script prints with --root.
    fn owners(out: &Output) -> BTreeMap<String, (String, String)> {
        text(&out.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix("owner "))
            .map(|l| {
                let f: Vec<&str> = l.split(' ').collect();
                assert_eq!(f.len(), 3, "{l}");
                (f[2].to_string(), (f[0].to_string(), f[1].to_string()))
            })
            .collect()
    }

    /// Path, owner, mode: the design record's table (R030-1, Files and Privilege split).
    const EXPECTED: &[(&str, &str, u32)] = &[
        ("/usr/local/bin/pfarm", "root:root", 0o755),
        ("/usr/local/bin/pfarm-helper", "root:root", 0o755),
        ("/etc/systemd/system/pfarm.service", "root:root", 0o644),
        (
            "/etc/systemd/system/pfarm-helper.service",
            "root:root",
            0o644,
        ),
        ("/etc/pfarm", "root:pfarm", 0o750),
        ("/etc/pfarm/pfarm.toml", "root:pfarm", 0o640),
        ("/var/lib/pfarm", "pfarm:pfarm", 0o750),
        ("/var/lib/pfarm/admin.hash", "pfarm:pfarm", 0o600),
    ];

    #[test]
    fn install_gives_every_path_its_owner_and_mode() {
        let s = stage();
        let out = install(&s, &[]);
        let own = owners(&out);
        for (path, owner, m) in EXPECTED {
            let p = s.root.join(&path[1..]);
            assert_eq!(mode(&p), *m, "{path}");
            assert_eq!(
                own.get(*path),
                Some(&(owner.to_string(), format!("{m:04o}"))),
                "{path}"
            );
        }
        assert_eq!(own.len(), EXPECTED.len(), "{own:?}");
        assert_eq!(
            std::fs::read(s.root.join("usr/local/bin/pfarm")).unwrap(),
            b"fake pfarm 1\n"
        );
        assert_eq!(
            std::fs::read_to_string(s.root.join("etc/pfarm/pfarm.toml")).unwrap(),
            read("pfarm.toml")
        );
        assert_eq!(
            std::fs::metadata(s.root.join("var/lib/pfarm/admin.hash"))
                .unwrap()
                .len(),
            0
        );
        // Nothing at the old path, and no staged file left.
        assert!(!s.root.join("etc/pfarm/admin.hash").exists());
        assert!(!s.root.join("etc/pfarm/admin.hash.pfarm-new").exists());
        assert!(!text(&out.stdout).contains("moved:"));
        assert!(!text(&out.stdout).contains("note:"));
        assert!(!s
            .root
            .join("etc/systemd/system/pfarm-helper.service.d")
            .exists());
        // No user, group or systemctl command ran; the empty hash file means the console
        // is not started and the one command to run is printed.
        let o = text(&out.stdout);
        assert!(o.contains("skip: systemctl daemon-reload"));
        assert!(o.contains("skip: systemctl restart pfarm-helper.service"));
        assert!(!o.contains("skip: systemctl restart pfarm.service"));
        assert!(o.contains("sudo -u pfarm /usr/local/bin/pfarm passwd"));
        // reset-failed comes before the restart, so a unit stopped by its start limit restarts.
        let reset = o
            .find("skip: systemctl reset-failed pfarm-helper.service pfarm.service")
            .expect("reset-failed");
        assert!(
            reset
                < o.find("skip: systemctl restart pfarm-helper.service")
                    .unwrap()
        );
    }

    /// A relative --root is a folder under the working directory, also when it is named `-`
    /// (which `cd` alone would read as $OLDPWD).
    #[test]
    fn relative_root_is_under_the_working_directory() {
        let s = stage();
        let work = s._dir.path();
        let other = tempfile::tempdir().unwrap();
        for name in ["-", "root"] {
            if name == "-" {
                std::fs::create_dir(work.join("-")).unwrap();
            }
            for script in ["install.sh", "uninstall.sh"] {
                let mut args = vec!["--root", name];
                if script == "install.sh" {
                    args.extend(["--bin-dir", s.bin.to_str().unwrap()]);
                }
                let out = Command::new("sh")
                    .arg(packaging(script))
                    .args(&args)
                    .current_dir(work)
                    .env("OLDPWD", other.path())
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{script} --root {name}: {}",
                    text(&out.stderr)
                );
                if script == "install.sh" {
                    assert!(work.join(name).join("etc/pfarm/pfarm.toml").exists());
                }
            }
            assert!(
                std::fs::read_dir(other.path()).unwrap().next().is_none(),
                "--root {name} wrote to $OLDPWD"
            );
        }
    }

    #[test]
    fn second_install_keeps_a_changed_config_and_hash_file() {
        let s = stage();
        install(&s, &[]);
        let config = s.root.join("etc/pfarm/pfarm.toml");
        let hash = s.root.join("var/lib/pfarm/admin.hash");
        std::fs::write(&config, "listen = \"192.0.2.1:8443\"\n").unwrap();
        std::fs::write(&hash, "$argon2id$placeholder\n").unwrap();
        std::fs::write(s.bin.join("pfarm"), "fake pfarm 2\n").unwrap();
        let out = install(&s, &[]);
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "listen = \"192.0.2.1:8443\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(&hash).unwrap(),
            "$argon2id$placeholder\n"
        );
        assert_eq!(mode(&hash), 0o600);
        // The upgrade: new binary, and the console is restarted now that the hash is set.
        assert_eq!(
            std::fs::read(s.root.join("usr/local/bin/pfarm")).unwrap(),
            b"fake pfarm 2\n"
        );
        let o = text(&out.stdout);
        assert!(o.contains("kept: /etc/pfarm/pfarm.toml"));
        assert!(o.contains("kept: /var/lib/pfarm/admin.hash"));
        assert!(o.contains("skip: systemctl restart pfarm.service"));
        let own = owners(&out);
        assert!(!own.contains_key("/var/lib/pfarm/admin.hash"));
        assert!(!own.contains_key("/etc/pfarm/pfarm.toml"));
        // The config directory's mode and owner are set again on every run.
        assert_eq!(
            own.get("/etc/pfarm"),
            Some(&("root:pfarm".to_string(), "0750".to_string()))
        );
    }

    const OLD: &str = "etc/pfarm/admin.hash";
    const NEW: &str = "var/lib/pfarm/admin.hash";
    const PHC: &str = "$argon2id$placeholder-old\n";

    /// A v0.4.0 layout: config and a set hash file in /etc/pfarm, no /var/lib/pfarm/admin.hash.
    fn old_layout(s: &Stage, config: Option<&str>) {
        install(s, &[]);
        std::fs::remove_file(s.root.join(NEW)).unwrap();
        std::fs::write(s.root.join(OLD), PHC).unwrap();
        std::fs::set_permissions(s.root.join(OLD), std::fs::Permissions::from_mode(0o600)).unwrap();
        if let Some(c) = config {
            std::fs::write(s.root.join("etc/pfarm/pfarm.toml"), c).unwrap();
        }
    }

    #[test]
    fn old_hash_file_is_moved_once() {
        for new_empty in [false, true] {
            let s = stage();
            old_layout(&s, None);
            if new_empty {
                // An empty file at the new path (a run of a newer install.sh before passwd).
                std::fs::write(s.root.join(NEW), "").unwrap();
            }
            let out = install(&s, &[]);
            let o = text(&out.stdout);
            assert!(
                o.contains("moved: /etc/pfarm/admin.hash to /var/lib/pfarm/admin.hash"),
                "{o}"
            );
            assert!(!s.root.join(OLD).exists());
            assert!(!s.root.join("etc/pfarm/admin.hash.pfarm-new").exists());
            assert_eq!(std::fs::read_to_string(s.root.join(NEW)).unwrap(), PHC);
            assert_eq!(mode(&s.root.join(NEW)), 0o600);
            assert_eq!(
                owners(&out).get("/var/lib/pfarm/admin.hash"),
                Some(&("pfarm:pfarm".to_string(), "0600".to_string()))
            );
            assert!(o.contains("skip: systemctl restart pfarm.service"));
            assert!(!o.contains("note:"));
            // The second run changes nothing.
            let out = install(&s, &[]);
            let o = text(&out.stdout);
            assert!(!o.contains("moved:"));
            assert!(o.contains("kept: /var/lib/pfarm/admin.hash"));
            assert!(!owners(&out).contains_key("/var/lib/pfarm/admin.hash"));
            assert!(!s.root.join(OLD).exists());
            assert_eq!(std::fs::read_to_string(s.root.join(NEW)).unwrap(), PHC);
            assert_eq!(mode(&s.root.join(NEW)), 0o600);
        }
    }

    #[test]
    fn a_set_new_hash_file_is_never_overwritten_by_the_old_one() {
        let s = stage();
        old_layout(&s, None);
        std::fs::write(s.root.join(NEW), "$argon2id$placeholder-new\n").unwrap();
        let o = text(&install(&s, &[]).stdout);
        assert!(!o.contains("moved:"));
        assert!(o.contains("kept: /var/lib/pfarm/admin.hash"));
        assert!(o.contains("note: /etc/pfarm/admin.hash is not used any more"));
        assert_eq!(
            std::fs::read_to_string(s.root.join(NEW)).unwrap(),
            "$argon2id$placeholder-new\n"
        );
        assert_eq!(std::fs::read_to_string(s.root.join(OLD)).unwrap(), PHC);
    }

    /// A config that still names the old path (R040-S2): install.sh does not edit it, keeps the
    /// old file, copies nothing to the new path, and leaves the console stopped with a note.
    /// Once the line is gone, a second run moves the file.
    #[test]
    fn config_naming_the_old_path_keeps_it() {
        let config = "listen = \"192.0.2.1:8443\"\nhash_file = \"/etc/pfarm/admin.hash\"\n";
        let s = stage();
        old_layout(&s, Some(config));
        let out = install(&s, &[]);
        let o = text(&out.stdout);
        assert!(!o.contains("copied:") && !o.contains("moved:"), "{o}");
        let notes: Vec<_> = o.lines().filter(|l| l.starts_with("note:")).collect();
        assert_eq!(notes.len(), 1, "{o}");
        assert!(notes[0].contains("sets hash_file to /etc/pfarm/admin.hash"));
        assert!(notes[0].contains("left stopped"));
        assert!(notes[0].contains("remove that line, then run install.sh again"));
        assert!(o.contains("The console is not started; see the note above."));
        // R040-N5: the note is repeated as the last line of the output.
        assert_eq!(
            o.lines().last().unwrap(),
            "The console is not started: /etc/pfarm/pfarm.toml sets hash_file to \
             /etc/pfarm/admin.hash; remove that line, then run install.sh again.",
            "{o}"
        );
        assert!(!o.contains("skip: systemctl restart pfarm.service"));
        assert!(!o.contains("pfarm passwd"));
        assert_eq!(
            std::fs::read_to_string(s.root.join("etc/pfarm/pfarm.toml")).unwrap(),
            config
        );
        assert_eq!(std::fs::read_to_string(s.root.join(OLD)).unwrap(), PHC);
        assert_eq!(mode(&s.root.join(OLD)), 0o600);
        // No copy of the hash: the new path holds the empty file of a fresh install.
        assert_eq!(std::fs::read_to_string(s.root.join(NEW)).unwrap(), "");
        assert!(!s.root.join("var/lib/pfarm-install").exists());
        // The second run changes nothing and says the same.
        let o = text(&install(&s, &[]).stdout);
        assert!(!o.contains("copied:") && !o.contains("moved:"));
        assert!(o.contains("kept: /var/lib/pfarm/admin.hash"));
        assert_eq!(o.lines().filter(|l| l.starts_with("note:")).count(), 1);
        assert!(o.contains("The console is not started"));
        assert!(o
            .lines()
            .last()
            .unwrap()
            .starts_with("The console is not started:"));
        assert_eq!(std::fs::read_to_string(s.root.join(OLD)).unwrap(), PHC);
        assert_eq!(std::fs::read_to_string(s.root.join(NEW)).unwrap(), "");
        // The line removed: the next run moves the file and restarts the console.
        std::fs::write(
            s.root.join("etc/pfarm/pfarm.toml"),
            "listen = \"192.0.2.1:8443\"\n",
        )
        .unwrap();
        let o = text(&install(&s, &[]).stdout);
        assert!(o.contains("moved: /etc/pfarm/admin.hash to /var/lib/pfarm/admin.hash"));
        assert!(o.contains("skip: systemctl restart pfarm.service"));
        assert!(!o.contains("note:"));
        assert!(!o.contains("The console is not started"));
        assert_eq!(std::fs::read_to_string(s.root.join(NEW)).unwrap(), PHC);
        assert!(!s.root.join(OLD).exists());
    }

    /// The verifier's note: only a setting of exactly the old path counts; a commented line, a
    /// longer path or another key does not.
    #[test]
    fn only_an_exact_setting_of_the_old_path_counts() {
        let named = [
            "hash_file = \"/etc/pfarm/admin.hash\"\n",
            "hash_file='/etc/pfarm/admin.hash'\n",
            "  hash_file\t=\t\"/etc/pfarm/admin.hash\"  # still in use\n",
            "listen = \"192.0.2.1:8443\"\nhash_file = \"/etc/pfarm/admin.hash\"\n",
        ];
        let not_named = [
            "# hash_file = \"/etc/pfarm/admin.hash\"\n",
            "  # hash_file = \"/etc/pfarm/admin.hash\"\n",
            "hash_file = \"/etc/pfarm/admin.hash.bak\"\n",
            "hash_file = \"/etc/pfarm/admin.hash2\"\n",
            "hash_file = \"/etc/pfarm/adminxhash\"\n",
            "hash_file = \"/old/etc/pfarm/admin.hash\"\n",
            "old_hash_file = \"/etc/pfarm/admin.hash\"\n",
            "listen = \"192.0.2.1:8443\"\n",
        ];
        for (config, is_named) in named
            .iter()
            .map(|c| (c, true))
            .chain(not_named.iter().map(|c| (c, false)))
        {
            let s = stage();
            old_layout(&s, Some(config));
            let o = text(&install(&s, &[]).stdout);
            assert_eq!(o.contains("left stopped"), is_named, "{config:?}: {o}");
            assert_eq!(o.contains("moved:"), !is_named, "{config:?}: {o}");
            assert_eq!(s.root.join(OLD).exists(), is_named, "{config:?}");
        }
    }

    /// R040-S1: the console is stopped before the hash section, the file is staged in a
    /// root-only directory outside /var/lib/pfarm and renamed with mv -T; nothing is left.
    #[test]
    fn hash_section_runs_with_the_console_stopped_and_leaves_no_stage() {
        let s = stage();
        let out = install(&s, &[]);
        let o = text(&out.stdout);
        let stop = o
            .find("skip: systemctl stop pfarm.service\n")
            .expect("stop");
        let reload = o.find("skip: systemctl daemon-reload").unwrap();
        let hash = o
            .find("owner pfarm:pfarm 0600 /var/lib/pfarm/admin.hash")
            .unwrap();
        let restart = o
            .find("skip: systemctl restart pfarm-helper.service")
            .unwrap();
        assert!(reload < stop && stop < hash && hash < restart, "{o}");
        assert!(!s.root.join("var/lib/pfarm-install").exists());
        only_allowed_paths(&s.root);
        // A leftover of an interrupted run is removed first.
        let stage_dir = s.root.join("var/lib/pfarm-install");
        std::fs::create_dir(&stage_dir).unwrap();
        std::fs::write(stage_dir.join("admin.hash"), "partial\n").unwrap();
        install(&s, &[]);
        assert!(!stage_dir.exists());
        // A link at the staging name is refused, and nothing is written through it.
        let outside = s._dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &stage_dir).unwrap();
        let out = sh(
            "install.sh",
            &[
                "--bin-dir",
                s.bin.to_str().unwrap(),
                "--root",
                s.root.to_str().unwrap(),
            ],
        );
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("is a symbolic link"));
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
        std::fs::remove_file(&stage_dir).unwrap();
        // The script text: every rename of the hash file is mv -fT, from the stage.
        let script = read("install.sh");
        assert!(script.contains("STAGE=$ROOT/var/lib/pfarm-install\n"));
        assert!(script.contains("mkdir -m 0700 -- \"$STAGE\""));
        assert!(script.contains("    mv -fT -- \"$1\" \"$HASH\"\n"));
        assert!(script.contains("stat -c %d"));
        assert!(script.contains("this mv has no -T"));
        for line in script.lines().filter(|l| l.contains("\"$HASH\"")) {
            assert!(
                !line.trim_start().starts_with("mv -f ")
                    && !line.trim_start().starts_with("cp ")
                    && !line.contains(">\"$HASH\""),
                "writes through the name: {line}"
            );
        }
        // Uninstall removes a leftover stage too.
        std::fs::create_dir(&stage_dir).unwrap();
        uninstall(&s, &[]);
        assert!(!stage_dir.exists());
    }

    /// An mv without -T makes install.sh stop before it touches the hash file.
    #[test]
    fn an_mv_without_t_is_refused() {
        let s = stage();
        // install.sh sets its own PATH, so the stand-in is a shell function defined right
        // after that line, in a copy of the packaging folder: an mv that refuses -T, as an old
        // busybox does, and is the system mv otherwise.
        let copy = s._dir.path().join("packaging");
        std::fs::create_dir_all(copy.join("systemd")).unwrap();
        for f in [
            "pfarm.toml",
            "systemd/pfarm.service",
            "systemd/pfarm-helper.service",
        ] {
            std::fs::copy(packaging(f), copy.join(f)).unwrap();
        }
        let script = read("install.sh");
        let anchor = "export PATH\n";
        assert!(script.contains(anchor));
        let fake = "mv() {\n    for a in \"$@\"; do\n        case $a in\n            -*T*) echo 'mv: invalid option' >&2; return 1 ;;\n        esac\n    done\n    command mv \"$@\"\n}\n";
        std::fs::write(
            copy.join("install.sh"),
            script.replacen(anchor, &format!("{anchor}{fake}"), 1),
        )
        .unwrap();
        let out = Command::new("sh")
            .arg(copy.join("install.sh"))
            .args([
                "--bin-dir",
                s.bin.to_str().unwrap(),
                "--root",
                s.root.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            text(&out.stderr).contains("this mv has no -T"),
            "{}",
            text(&out.stderr)
        );
        assert!(!s.root.join(NEW).exists());
    }

    /// pfarm may write in /var/lib/pfarm: a link or a non-file there is refused, and nothing
    /// is written through it.
    #[test]
    fn a_link_at_the_new_hash_path_is_refused() {
        let s = stage();
        install(&s, &[]);
        let target = s._dir.path().join("target");
        std::fs::write(&target, "untouched\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(s.root.join(NEW)).unwrap();
        std::os::unix::fs::symlink(&target, s.root.join(NEW)).unwrap();
        std::fs::write(s.root.join(OLD), PHC).unwrap();
        let out = sh(
            "install.sh",
            &[
                "--bin-dir",
                s.bin.to_str().unwrap(),
                "--root",
                s.root.to_str().unwrap(),
            ],
        );
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("not a regular file"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert_eq!(mode(&target), 0o644);
        assert_eq!(std::fs::read_to_string(s.root.join(OLD)).unwrap(), PHC);
        // A directory there is refused the same way.
        std::fs::remove_file(s.root.join(NEW)).unwrap();
        std::fs::create_dir(s.root.join(NEW)).unwrap();
        let out = sh(
            "install.sh",
            &[
                "--bin-dir",
                s.bin.to_str().unwrap(),
                "--root",
                s.root.to_str().unwrap(),
            ],
        );
        assert!(!out.status.success());
        assert_eq!(std::fs::read_to_string(s.root.join(OLD)).unwrap(), PHC);
    }

    /// Every path under the staging root is an allowed install path or one of its parents.
    fn only_allowed_paths(root: &Path) {
        const ALLOWED: [&str; 4] = [
            "usr/local/bin",
            "etc/systemd/system",
            "etc/pfarm",
            "var/lib/pfarm",
        ];
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                out.push(p.strip_prefix(root).unwrap().to_str().unwrap().to_string());
                if p.is_dir() {
                    walk(root, &p, out);
                }
            }
        }
        let mut all = Vec::new();
        walk(root, root, &mut all);
        for rel in all {
            let ok = ALLOWED.iter().any(|a| {
                rel == *a || rel.starts_with(&format!("{a}/")) || a.starts_with(&format!("{rel}/"))
            });
            assert!(ok, "written outside the allowed paths: {rel}");
        }
    }

    #[test]
    fn uninstall_keeps_data_and_purge_removes_it() {
        let s = stage();
        install(&s, &["--capture-if", "lan0"]);
        only_allowed_paths(&s.root);
        let out = uninstall(&s, &[]);
        let gone = [
            "usr/local/bin/pfarm",
            "usr/local/bin/pfarm-helper",
            "etc/systemd/system/pfarm.service",
            "etc/systemd/system/pfarm-helper.service",
            "etc/systemd/system/pfarm-helper.service.d",
        ];
        for g in gone {
            assert!(!s.root.join(g).exists(), "{g} left behind");
        }
        for kept in [
            "etc/pfarm/pfarm.toml",
            "var/lib/pfarm/admin.hash",
            "var/lib/pfarm",
        ] {
            assert!(s.root.join(kept).exists(), "{kept} removed without --purge");
        }
        let o = text(&out.stdout);
        assert!(o.contains("skip: systemctl stop pfarm.service pfarm-helper.service"));
        assert!(o.contains("skip: systemctl disable pfarm.service pfarm-helper.service"));
        let out = uninstall(&s, &["--purge"]);
        for g in ["etc/pfarm", "var/lib/pfarm"] {
            assert!(!s.root.join(g).exists(), "{g} left after --purge");
        }
        assert!(text(&out.stdout).contains("skip: remove user pfarm and group pfarm"));
        only_allowed_paths(&s.root);
        // Nothing but empty parent directories is left.
        let left: Vec<_> = walkdir_files(&s.root);
        assert!(left.is_empty(), "{left:?}");
    }

    fn walkdir_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.extend(walkdir_files(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn capture_drop_in_is_written_only_with_a_valid_interface() {
        let s = stage();
        let out = install(&s, &["--capture-if", "lan0.10"]);
        let dropin = s
            .root
            .join("etc/systemd/system/pfarm-helper.service.d/capture.conf");
        assert_eq!(mode(&dropin), 0o644);
        let d = directives(&std::fs::read_to_string(&dropin).unwrap());
        assert_eq!(
            values(&d, "CapabilityBoundingSet"),
            ["CAP_NET_ADMIN CAP_NET_RAW"]
        );
        assert_eq!(
            values(&d, "RestrictAddressFamilies"),
            ["", "AF_UNIX AF_NETLINK AF_PACKET"]
        );
        assert_eq!(
            values(&d, "ExecStart"),
            [
                "",
                "/usr/local/bin/pfarm-helper --capture-if lan0.10 /run/pfarm/helper.sock"
            ]
        );
        assert!(
            owners(&out).contains_key("/etc/systemd/system/pfarm-helper.service.d/capture.conf")
        );
        // The characters pfarm-helper accepts (capture.rs valid_if_name): letters, digits,
        // `.`, `-`, `_`, at most 15.
        for good in ["br-lan", "eth1", "a_b.c-d", "abcdefghijklmno"] {
            install(&stage(), &["--capture-if", good]);
        }
        for bad in [
            "",
            "bad name",
            "eth0;id",
            "$(id)",
            "a/b",
            "abcdefghijklmnop",
            "x%n",
            "eth0\nExecStartPre=/bin/x",
        ] {
            let s = stage();
            let out = sh(
                "install.sh",
                &[
                    "--bin-dir",
                    s.bin.to_str().unwrap(),
                    "--root",
                    s.root.to_str().unwrap(),
                    "--capture-if",
                    bad,
                ],
            );
            assert!(!out.status.success(), "{bad:?} accepted");
            assert!(
                std::fs::read_dir(&s.root).unwrap().next().is_none(),
                "{bad:?}: wrote files"
            );
        }
    }

    fn euid_is_root() -> bool {
        let out = Command::new("id").arg("-u").output().unwrap();
        text(&out.stdout).trim() == "0"
    }

    #[test]
    fn scripts_refuse_without_root_or_root_dir() {
        // Run without --root only when this test is not root: as root it would install.
        if euid_is_root() {
            eprintln!("skipped: the test runs as root");
            return;
        }
        let s = stage();
        let out = sh("install.sh", &["--bin-dir", s.bin.to_str().unwrap()]);
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("run as root"));
        let out = sh("uninstall.sh", &["--purge"]);
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("run as root"));
        // --root must name an existing directory other than /.
        for args in [
            &["--root", "/"][..],
            &["--root", "//"],
            &["--root", "///"],
            &["--root", ""],
            &["--root", "/nonexistent/pfarm"],
        ] {
            assert!(!sh("install.sh", args).status.success(), "{args:?}");
            assert!(!sh("uninstall.sh", args).status.success(), "{args:?}");
        }
        for slashes in ["//", "///"] {
            for script in ["install.sh", "uninstall.sh"] {
                let out = sh(script, &["--root", slashes]);
                assert!(
                    text(&out.stderr).contains("real system"),
                    "{script} {slashes}"
                );
            }
        }
        // A symbolic link to / is the real system too (making the link needs no root).
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link-to-slash");
        std::os::unix::fs::symlink("/", &link).unwrap();
        let link = link.to_str().unwrap();
        let out = sh(
            "install.sh",
            &["--bin-dir", s.bin.to_str().unwrap(), "--root", link],
        );
        assert!(!out.status.success(), "install.sh --root link to /");
        assert!(
            text(&out.stderr).contains("resolves to /"),
            "{}",
            text(&out.stderr)
        );
        let out = sh("uninstall.sh", &["--purge", "--root", link]);
        assert!(!out.status.success(), "uninstall.sh --root link to /");
        assert!(
            text(&out.stderr).contains("resolves to /"),
            "{}",
            text(&out.stderr)
        );
    }

    #[test]
    fn stale_temporary_names_are_replaced_not_written_through() {
        let s = stage();
        let outside = s._dir.path().join("outside");
        std::fs::write(&outside, "keep\n").unwrap();
        let bin_dir = s.root.join("usr/local/bin");
        let unit_dir = s.root.join("etc/systemd/system");
        let dropin_dir = unit_dir.join("pfarm-helper.service.d");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&dropin_dir).unwrap();
        let stale = [
            bin_dir.join("pfarm.pfarm-new"),
            bin_dir.join("pfarm-helper.pfarm-new"),
            unit_dir.join("pfarm.service.pfarm-new"),
            unit_dir.join("pfarm-helper.service.pfarm-new"),
            dropin_dir.join("capture.conf.pfarm-new"),
        ];
        for p in &stale {
            std::os::unix::fs::symlink(&outside, p).unwrap();
        }
        install(&s, &["--capture-if", "lan0"]);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep\n");
        assert_eq!(
            std::fs::read(bin_dir.join("pfarm")).unwrap(),
            b"fake pfarm 1\n"
        );
        for p in &stale {
            assert!(p.symlink_metadata().is_err(), "{} left", p.display());
        }
        // Uninstall removes temporary names an interrupted install left.
        for p in &stale[..4] {
            std::fs::write(p, "partial\n").unwrap();
        }
        uninstall(&s, &[]);
        for p in &stale {
            assert!(p.symlink_metadata().is_err(), "{} left", p.display());
        }
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep\n");
    }

    /// The text of shell function NAME in a script, from `NAME() {` to its closing `}`.
    fn shell_function(script: &str, name: &str) -> String {
        let start = format!("{name}() {{");
        let mut out = String::new();
        let mut inside = false;
        for l in script.lines() {
            if l == start {
                inside = true;
            }
            if inside {
                out.push_str(l);
                out.push('\n');
                if l == "}" {
                    return out;
                }
            }
        }
        panic!("no shell function {name}");
    }

    /// getent lines of a system account as install.sh makes it, and of other accounts.
    const SYSTEM_ACCOUNTS: &[(&str, &str)] = &[
        ("group", "pfarm:x:998:"),
        ("user", "pfarm:x:998:998::/nonexistent:/usr/sbin/nologin"),
        ("user", "pfarm:x:120:998::/nonexistent:/bin/false"),
    ];
    const OTHER_ACCOUNTS: &[(&str, &str)] = &[
        ("group", "pfarm:x:1001:"),
        ("group", "pfarm:x:0:"),
        ("group", "pfarm:x::"),
        ("user", "pfarm:x:1000:1000:A person:/home/pfarm:/bin/sh"),
        ("user", "pfarm:x:1000:998::/nonexistent:/usr/sbin/nologin"),
        ("user", "pfarm:x:0:0::/root:/usr/sbin/nologin"),
        ("user", "pfarm:x:998:998::/nonexistent:/bin/bash"),
        ("user", "pfarm:x:998:998::/nonexistent:"),
        ("user", "pfarm:x:-1:998::/nonexistent:/usr/sbin/nologin"),
    ];

    #[test]
    fn purge_deletes_the_pfarm_account_only_when_it_is_a_system_account() {
        let script = read("uninstall.sh");
        // userdel and groupdel run only inside the check (run as root only).
        let user = script
            .find("if is_system_account user \"$ENTRY\"; then\n                userdel pfarm")
            .expect("userdel guarded");
        let group = script
            .find("if is_system_account group \"$ENTRY\"; then\n                groupdel pfarm")
            .expect("groupdel guarded");
        assert_eq!(script.matches("userdel").count(), 1);
        assert_eq!(script.matches("groupdel").count(), 1);
        assert!(user < group);
        assert!(script.contains("left alone: user pfarm"));
        assert!(script.contains("left alone: group pfarm"));
        let func = shell_function(&script, "is_system_account");
        let check = |kind: &str, entry: &str| {
            Command::new("sh")
                .arg("-c")
                .arg(format!("{func}is_system_account \"$1\" \"$2\""))
                .arg("sh")
                .arg(kind)
                .arg(entry)
                .output()
                .unwrap()
                .status
                .success()
        };
        for (kind, entry) in SYSTEM_ACCOUNTS {
            assert!(check(kind, entry), "{entry} not deleted");
        }
        for (kind, entry) in OTHER_ACCOUNTS {
            assert!(!check(kind, entry), "{entry} would be deleted");
        }
    }

    #[test]
    fn an_existing_pfarm_account_is_kept_only_when_it_is_a_system_account() {
        let script = read("install.sh");
        // The script checks an existing group and user (run as root only), both before it
        // creates an account or writes a file.
        let checks = [
            "system_account group \"$GROUP_ENTRY\"",
            "system_account user \"$USER_ENTRY\"",
        ];
        let changes = [
            "groupadd",
            "useradd",
            "usermod",
            "mkdir -p \"$ROOT",
            "put \"$BIN_DIR",
        ];
        for c in checks {
            let at = script.find(c).unwrap_or_else(|| panic!("install.sh: {c}"));
            for change in changes {
                let first = script.find(change).unwrap_or_else(|| panic!("{change}"));
                assert!(at < first, "install.sh: {c} after {change}");
            }
        }
        let funcs = format!(
            "{}{}",
            shell_function(&script, "die"),
            shell_function(&script, "system_account")
        );
        let check = |kind: &str, entry: &str| {
            Command::new("sh")
                .arg("-c")
                .arg(format!("{funcs}system_account \"$1\" \"$2\""))
                .arg("sh")
                .arg(kind)
                .arg(entry)
                .output()
                .unwrap()
        };
        for (kind, entry) in SYSTEM_ACCOUNTS {
            let out = check(kind, entry);
            assert!(out.status.success(), "{entry}: {}", text(&out.stderr));
            assert_eq!(text(&out.stdout), format!("kept existing {kind} pfarm\n"));
        }
        for (kind, entry) in OTHER_ACCOUNTS {
            let out = check(kind, entry);
            assert!(!out.status.success(), "{entry} accepted");
            assert!(text(&out.stderr).contains("pfarm exists"), "{entry}");
            assert!(!text(&out.stdout).contains("kept existing"), "{entry}");
        }
    }

    #[test]
    fn sh_n_passes_on_both_scripts() {
        for name in ["install.sh", "uninstall.sh"] {
            let out = Command::new("sh")
                .arg("-n")
                .arg(packaging(name))
                .output()
                .unwrap();
            assert!(out.status.success(), "{name}: {}", text(&out.stderr));
        }
    }

    #[test]
    fn systemd_analyze_verify_passes_when_present() {
        let Ok(v) = Command::new("systemd-analyze").arg("--version").output() else {
            eprintln!("systemd-analyze verify: skipped (systemd-analyze is not on PATH)");
            return;
        };
        if !v.status.success() {
            eprintln!("systemd-analyze verify: skipped (systemd-analyze does not run here)");
            return;
        }
        // verify needs the ExecStart programs to exist: point them at a stand-in in a
        // temporary folder; everything else is the file as shipped, plus the capture drop-in.
        let s = stage();
        install(&s, &["--capture-if", "lan0"]);
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake");
        std::fs::write(&fake, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake = fake.to_str().unwrap();
        let swap = |t: String| {
            t.replace("/usr/local/bin/pfarm-helper ", &format!("{fake} "))
                .replace("/usr/local/bin/pfarm ", &format!("{fake} "))
        };
        let mut units = Vec::new();
        for u in ["pfarm.service", "pfarm-helper.service"] {
            let p = dir.path().join(u);
            std::fs::write(&p, swap(read(&format!("systemd/{u}")))).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            units.push(p);
        }
        let dropin_dir = dir.path().join("pfarm-helper.service.d");
        std::fs::create_dir(&dropin_dir).unwrap();
        let staged = s
            .root
            .join("etc/systemd/system/pfarm-helper.service.d/capture.conf");
        std::fs::write(
            dropin_dir.join("capture.conf"),
            swap(std::fs::read_to_string(staged).unwrap()),
        )
        .unwrap();
        let out = Command::new("systemd-analyze")
            .arg("verify")
            .args(&units)
            .current_dir(dir.path())
            .output()
            .unwrap();
        let msg = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(out.status.success(), "systemd-analyze verify: {msg}");
        for bad in [
            "Unknown key",
            "Unknown section",
            "Failed to parse",
            "Invalid",
        ] {
            assert!(!msg.contains(bad), "systemd-analyze verify: {msg}");
        }
        eprintln!("systemd-analyze verify: ran on both units and the capture drop-in, passed");
    }
}
