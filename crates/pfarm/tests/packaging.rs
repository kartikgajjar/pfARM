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
    check_helper_unit(&read("systemd/pfarm-helper.service"), "/usr/local/bin");
}

/// The helper unit's directives, with its binary in BIN (the source unit: /usr/local/bin; the
/// packaged one: /usr/bin).
fn check_helper_unit(text: &str, bin: &str) {
    let d = directives(text);
    check_common(&d, "pfarm-helper.service");
    check_start_limits(text, "pfarm-helper.service");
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
        &format!("{bin}/pfarm-helper /run/pfarm/helper.sock"),
        u,
    );
}

#[test]
fn console_unit_carries_the_required_directives() {
    check_console_unit(&read("systemd/pfarm.service"), "/usr/local/bin");
}

/// The console unit's directives, with its binary in BIN.
fn check_console_unit(text: &str, bin: &str) {
    let d = directives(text);
    check_common(&d, "pfarm.service");
    check_start_limits(text, "pfarm.service");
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
        assert_eq!(section_of(text, key), ["[Unit]", "[Unit]"], "{u}: {key}");
    }
    has_one(&d, "ConditionFileNotEmpty", "/var/lib/pfarm/admin.hash", u);
    has_one(
        &d,
        "ExecStart",
        &format!("{bin}/pfarm serve --config /etc/pfarm/pfarm.toml"),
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
    // The hash section is the shared setup's (install.sh and the package's postinst).
    let setup = read("pfarm-setup.sh");
    assert!(setup.contains("HASH=$ROOT/var/lib/pfarm/admin.hash"));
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
        posix_and_no_network_command(name, &text);
        assert!(text.contains("--root"), "{name}: the --root staging option");
    }
    // The command-position parser finds what it should.
    assert_eq!(
        command_words("a b; c | d && e $(f g) # nft\nif x; then y; fi\necho 'nft'"),
        ["a", "c", "d", "e", "f", "x", "y", "fi", "echo"]
    );
}

/// No bash-only syntax, and no firewall, DHCP, DNS or sysctl command, nor bash, at a command
/// position.
fn posix_and_no_network_command(name: &str, text: &str) {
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
    let words = command_words(text);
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
        "pfarm-setup.sh",
        "deb/build-deb.sh",
        "deb/preinst",
        "deb/postinst",
        "deb/prerm",
        "deb/postrm",
        "deb/copyright",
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

// --- The Debian package (packaging/deb, packaging/pfarm-setup.sh) ---

const MAINTAINER_SCRIPTS: [&str; 4] = ["preinst", "postinst", "prerm", "postrm"];
const MAINTAINER: &str = "pfArm maintainers <kartikgajjar@users.noreply.github.com>";

fn deb(name: &str) -> String {
    read(&format!("deb/{name}"))
}

/// A script without its comment lines.
fn code(script: &str) -> String {
    script
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// The names a script reads with `$NAME` or `${NAME`, positional and special parameters left out.
fn variables_read(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = script.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' && (i == 0 || b[i - 1] != b'\\') {
            let mut j = i + 1;
            if j < b.len() && b[j] == b'{' {
                j += 1;
            }
            let start = j;
            if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                out.push(script[start..j].to_string());
            }
        }
        i += 1;
    }
    out.sort();
    out.dedup();
    out
}

/// True when the script assigns NAME itself (`NAME=` or `for NAME in`).
fn assigns(script: &str, name: &str) -> bool {
    let set = format!("{name}=");
    script.lines().any(|l| {
        let l = l.trim_start();
        l.starts_with(&set)
            || l.contains(&format!(" {set}"))
            || l.contains(&format!("for {name} in"))
    })
}

#[test]
fn maintainer_scripts_are_posix_sh_and_take_nothing_from_the_environment() {
    let setup = read("pfarm-setup.sh");
    for name in MAINTAINER_SCRIPTS.iter().chain(&["build-deb.sh"]) {
        let text = deb(name);
        assert!(text.starts_with("#!/bin/sh\n"), "{name}: #!/bin/sh");
        assert!(text.lines().any(|l| l == "set -eu"), "{name}: set -eu");
        assert!(
            text.contains("\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"),
            "{name}: fixed PATH"
        );
        assert!(text.contains("\nunset CDPATH\n"), "{name}: CDPATH");
        posix_and_no_network_command(name, &text);
        assert!(!text.contains("eval "), "{name}: eval");
    }
    posix_and_no_network_command("pfarm-setup.sh", &setup);
    assert!(!setup.contains("eval "));
    for name in MAINTAINER_SCRIPTS {
        let text = deb(name);
        // ROOT is set to empty in the script, once, and nowhere else.
        assert_eq!(text.matches("\nROOT=\n").count(), 1, "{name}: ROOT=");
        assert_eq!(text.matches("ROOT=").count(), 1, "{name}: ROOT set once");
        // Every variable read is set by the script (postinst: with the setup it sources), so
        // nothing comes from the environment.
        let all = if name == "postinst" {
            format!("{text}{setup}")
        } else {
            text.clone()
        };
        for v in variables_read(&all) {
            assert!(assigns(&all, &v), "{name}: ${v} is not set by the script");
        }
        // Every way dpkg calls it that the script does not name does nothing and succeeds.
        assert!(
            text.ends_with("    *) ;;\nesac\nexit 0\n"),
            "{name}: unknown arguments"
        );
    }
    // The checker finds what it should.
    assert_eq!(
        variables_read("a=$1 ${b-} \"$c\" \\$d ${e#\"$f\"} $* $_g"),
        ["_g", "b", "c", "e", "f"]
    );
    assert!(assigns("x=1\n", "x") && assigns("for y in a; do", "y") && !assigns("$z\n", "z"));
}

/// One implementation of the account, /etc/pfarm, /var/lib/pfarm and the hash file: the shared
/// setup, sourced by install.sh from its own folder and by postinst from /usr/share/pfarm.
#[test]
fn both_routes_use_the_one_shared_setup() {
    let setup = read("pfarm-setup.sh");
    let install = read("install.sh");
    let postinst = deb("postinst");
    assert!(install.contains("\nSETUP=$HERE/pfarm-setup.sh\n"));
    assert!(install.contains("\n. \"$SETUP\"\n"));
    assert!(postinst.contains("    . \"$ROOT/usr/share/pfarm/pfarm-setup.sh\"\n"));
    assert!(postinst.contains("    pfarm_config_dir \"$ROOT/usr/share/pfarm/pfarm.toml\"\n"));
    for step in [
        "pfarm_account",
        "pfarm_config_dir",
        "pfarm_state_dir",
        "pfarm_hash",
    ] {
        assert_eq!(
            setup.matches(&format!("\n{step}() {{\n")).count(),
            1,
            "{step}"
        );
        for (name, text) in [("install.sh", &install), ("postinst", &postinst)] {
            assert!(
                text.lines()
                    .any(|l| l.trim() == step || l.trim().starts_with(&format!("{step} "))),
                "{name} runs {step}"
            );
        }
    }
    // The steps' code is in the setup only.
    for word in [
        "groupadd",
        "useradd",
        "usermod",
        "getent",
        "mv -fT",
        "pfarm-install",
        "stat -c",
        "chown",
        "mkdir \"$ROOT/etc/pfarm\"",
        "mkdir \"$ROOT/var/lib/pfarm\"",
        "hash_file[",
    ] {
        assert!(code(&setup).contains(word), "pfarm-setup.sh: {word}");
        for (name, text) in [("install.sh", &install), ("postinst", &postinst)] {
            assert!(!code(text).contains(word), "{name} has its own {word}");
        }
    }
    // chmod and chown end their options with --, so no path is taken for an option.
    let own = shell_function(&setup, "own");
    assert!(own.contains("    chmod -- \"$2\" \"$3\"\n"), "{own}");
    assert!(own.contains("        chown -- \"$1\" \"$3\"\n"), "{own}");
    for word in ["chmod", "chown"] {
        for (at, _) in code(&setup).match_indices(&format!("{word} ")) {
            assert!(
                code(&setup)[at..].starts_with(&format!("{word} -- ")),
                "pfarm-setup.sh: {word} without --"
            );
        }
    }
    // A failure in the package's setup names the command that runs it again.
    assert!(postinst.contains("\nAGAIN='run sudo dpkg --configure pfarm'\n"));
    assert!(install.contains("\nRERUN=$AGAIN\n"));
    // Sourced, never run: no #! line, and no command outside a function.
    assert!(!setup.starts_with("#!"));
    let mut depth = 0;
    for l in setup.lines() {
        if l.ends_with("() {") {
            depth += 1;
        } else if l == "}" {
            depth -= 1;
        } else if depth == 0 {
            assert!(
                l.is_empty() || l.starts_with('#'),
                "pfarm-setup.sh runs at the top: {l}"
            );
        }
    }
    assert_eq!(depth, 0);
}

/// The account check postrm makes before userdel and groupdel is uninstall.sh's, word for word,
/// and both commands are skipped when missing.
#[test]
fn postrm_account_check_is_the_one_of_uninstall_sh() {
    let postrm = deb("postrm");
    assert_eq!(
        shell_function(&postrm, "is_system_account"),
        shell_function(&read("uninstall.sh"), "is_system_account")
    );
    assert!(postrm.contains(
        "        elif is_system_account user \"$ENTRY\"; then\n            userdel pfarm"
    ));
    assert!(postrm.contains(
        "        elif is_system_account group \"$ENTRY\"; then\n            groupdel pfarm"
    ));
    assert!(postrm.contains("if ! command -v userdel >/dev/null 2>&1; then"));
    assert!(postrm.contains("if ! command -v groupdel >/dev/null 2>&1; then"));
    assert_eq!(postrm.matches("userdel pfarm").count(), 1);
    assert_eq!(postrm.matches("groupdel pfarm").count(), 1);
    // postrm and preinst run without the package's files: they source nothing.
    for name in ["preinst", "postrm", "prerm"] {
        assert!(!deb(name).contains("pfarm-setup.sh"), "{name}");
        assert!(!deb(name).contains("\n. "), "{name}");
    }
}

/// The package never carries or writes the capture drop-in; only install.sh does.
#[test]
fn the_package_never_installs_the_capture_drop_in() {
    for (name, text) in [
        ("deb/build-deb.sh", deb("build-deb.sh")),
        ("deb/postinst", deb("postinst")),
        ("pfarm-setup.sh", read("pfarm-setup.sh")),
    ] {
        for word in [
            "capture.conf",
            "CAP_NET_RAW",
            "AF_PACKET",
            "--capture-if",
            "service.d",
        ] {
            assert!(!text.contains(word), "{name}: {word}");
        }
    }
    for name in MAINTAINER_SCRIPTS {
        for word in ["CAP_NET_RAW", "AF_PACKET", "--capture-if"] {
            assert!(!deb(name).contains(word), "{name}: {word}");
        }
    }
}

/// The only e-mail address in packaging/ is the maintainer address.
#[test]
fn the_maintainer_address_is_the_only_address() {
    assert!(deb("build-deb.sh").contains(&format!("MAINTAINER='{MAINTAINER}'")));
    for name in [
        "README.md",
        "install.sh",
        "uninstall.sh",
        "pfarm-setup.sh",
        "pfarm.toml",
        "deb/build-deb.sh",
        "deb/preinst",
        "deb/postinst",
        "deb/prerm",
        "deb/postrm",
        "deb/copyright",
    ] {
        let text = read(name);
        for (at, _) in text.match_indices('@') {
            let before = text[..at].chars().last().unwrap_or(' ');
            if !(before.is_ascii_alphanumeric() || before == '.' || before == '-') {
                continue;
            }
            let start = text[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || "._-+".contains(c)))
                .map_or(0, |i| i + 1);
            let end = at
                + text[at..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "@._-".contains(c)))
                    .unwrap_or(text.len() - at);
            assert_eq!(
                &text[start..end],
                "kartikgajjar@users.noreply.github.com",
                "{name}"
            );
        }
    }
}

#[test]
fn readme_gives_the_package_route_first() {
    let p = read("README.md");
    let package = p
        .find("## Install with the package")
        .expect("package route");
    let script = p.find("## Install with the scripts").expect("script route");
    assert!(package < script);
    for text in [
        "sudo apt install ./pfarm_<version>_arm64.deb",
        "sudo -u pfarm /usr/bin/pfarm passwd",
        "sudo apt remove pfarm",
        "sudo apt purge pfarm",
        "uninstall.sh",
        "/etc/systemd/system/pfarm-helper.service.d/capture.conf",
        "ExecStart=/usr/bin/pfarm-helper --capture-if <LAN_IF> /run/pfarm/helper.sock",
        "R040-T1",
        "line ending",
        "dpkg 1.19.0",
    ] {
        assert!(p.contains(text), "packaging/README.md: {text}");
    }
    let not_tested = &p[p.find("## Not tested").unwrap()..];
    for text in [
        "real dpkg",
        "as root",
        "arm64",
        "systemd",
        "PFARM_REQUIRE_DPKG_DEB=1",
        "GITHUB_ACTIONS=true",
    ] {
        assert!(not_tested.contains(text), "Not tested: {text}");
    }
    // The advice to move the capture drop-in away before an install is gone: it no longer
    // stops the install.
    assert!(!p.contains("move the file and the folder away"));
    assert!(p.contains("sudo dpkg --configure pfarm"));
    // Only the Rust tests read the variables that make the dpkg-deb tests required.
    for name in [
        "install.sh",
        "uninstall.sh",
        "pfarm-setup.sh",
        "deb/build-deb.sh",
        "deb/preinst",
        "deb/postinst",
        "deb/prerm",
        "deb/postrm",
    ] {
        let text = read(name);
        assert!(
            !text.contains("PFARM_REQUIRE_DPKG_DEB") && !text.contains("GITHUB_ACTIONS"),
            "{name}"
        );
    }
}

/// The unit comments are true for both routes, and name no old binary path the package's
/// sed would change.
#[test]
fn unit_comments_name_both_routes() {
    for u in ["pfarm.service", "pfarm-helper.service"] {
        let text = read(&format!("systemd/{u}"));
        let comments: String = text
            .lines()
            .filter(|l| l.starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        for want in [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/usr/bin",
            "Debian package",
            "install.sh",
        ] {
            assert!(comments.contains(want), "{u}: {want}");
        }
        assert!(!comments.contains("/usr/local/bin/pfarm"), "{u}");
    }
    let helper = read("systemd/pfarm-helper.service");
    assert!(helper.contains("install.sh --capture-if"));
    assert!(helper.contains("by hand (packaging/README.md)"));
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
        // The script text (the shared setup install.sh sources): every rename of the hash file
        // is mv -fT, from the stage.
        let script = read("pfarm-setup.sh");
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
            "pfarm-setup.sh",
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

    /// install.sh and uninstall.sh on the real system stop while the Debian package is
    /// installed: its unit is there, or dpkg-query (when present) reports the package. With
    /// --root they go on.
    #[test]
    fn scripts_refuse_while_the_package_is_installed() {
        let script = read("install.sh");
        let f = shell_function(&script, "package_installed");
        // Runs package_installed PREFIX with a PATH that holds only FAKE (a dpkg-query that
        // prints STATUS and exits with CODE) or nothing at all.
        let check = |prefix: &Path, fake: Option<(&str, i32)>| -> bool {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            if let Some((status, code)) = fake {
                let q = bin.join("dpkg-query");
                std::fs::write(
                    &q,
                    format!(
                        "#!/bin/sh\n[ \"$1 $2 $3\" = '-W -f=${{Status}} pfarm' ] || exit 9\nprintf '%s' '{status}'\nexit {code}\n"
                    ),
                )
                .unwrap();
                std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let out = Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("{f}package_installed \"$1\""))
                .arg("sh")
                .arg(prefix)
                .env("PATH", &bin)
                .output()
                .unwrap();
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            match out.status.code() {
                Some(0) => true,
                Some(1) => false,
                c => panic!("package_installed: exit {c:?}"),
            }
        };
        let empty = tempfile::tempdir().unwrap();
        let with_unit = tempfile::tempdir().unwrap();
        let unit = with_unit
            .path()
            .join("usr/lib/systemd/system/pfarm.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(&unit, "[Unit]\n").unwrap();
        // The unit file alone is enough, with or without dpkg-query.
        assert!(check(with_unit.path(), None));
        assert!(check(
            with_unit.path(),
            Some(("unknown ok not-installed", 1))
        ));
        // No unit and no dpkg-query: not installed.
        assert!(!check(empty.path(), None));
        // dpkg-query's view of the package.
        for (status, code, installed) in [
            ("install ok installed", 0, true),
            ("install ok unpacked", 0, true),
            ("install ok half-configured", 0, true),
            ("deinstall ok config-files", 0, false),
            ("unknown ok not-installed", 0, false),
            ("", 1, false),
            ("install ok installed", 1, false),
        ] {
            assert_eq!(
                check(empty.path(), Some((status, code))),
                installed,
                "{status:?} {code}"
            );
        }
        // The check runs on the real system only, after the root check and before the setup.
        in_order(
            &code(&script),
            &[
                "elif [ \"$(id -u)\" -ne 0 ]; then\n",
                "elif package_installed ''; then\n",
                "    die \"the Debian package pfarm is installed: update it with apt",
                "\nfi\n",
                "\npfarm_account\n",
            ],
        );
        assert_eq!(script.matches("package_installed ").count(), 2);
        // uninstall.sh has the same check, word for word, on the real system only, after the
        // root check and before it stops or removes anything; it names apt remove and purge.
        let un = read("uninstall.sh");
        assert_eq!(shell_function(&un, "package_installed"), f);
        in_order(
            &code(&un),
            &[
                "elif [ \"$(id -u)\" -ne 0 ]; then\n",
                "elif package_installed ''; then\n",
                "    die \"the Debian package pfarm is installed: remove it with sudo apt remove pfarm",
                "sudo apt purge pfarm",
                "\nfi\n",
                "\nrun systemctl stop ",
                "\nrm -f -- ",
            ],
        );
        assert_eq!(un.matches("package_installed ").count(), 2);
        // With --root a staged package unit changes nothing, for either script.
        let s = stage();
        let staged = s.root.join("usr/lib/systemd/system/pfarm.service");
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, "[Unit]\n").unwrap();
        let out = install(&s, &[]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let out = uninstall(&s, &["--purge"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(!s.root.join("usr/local/bin/pfarm").exists());
        assert!(staged.is_file());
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
        // The account step is the shared setup's (install.sh and the package's postinst).
        let script = read("pfarm-setup.sh");
        // The setup checks an existing group and user (run as root only), both before it
        // creates an account; install.sh runs that step before it writes a file.
        let checks = [
            "system_account group \"$GROUP_ENTRY\"",
            "system_account user \"$USER_ENTRY\"",
        ];
        for c in checks {
            let at = script
                .find(c)
                .unwrap_or_else(|| panic!("pfarm-setup.sh: {c}"));
            for change in ["groupadd", "useradd", "usermod"] {
                let first = script.find(change).unwrap_or_else(|| panic!("{change}"));
                assert!(at < first, "pfarm-setup.sh: {c} after {change}");
            }
        }
        let install = read("install.sh");
        let step = install
            .find("\npfarm_account\n")
            .expect("install.sh: pfarm_account");
        for change in ["mkdir -p \"$ROOT", "put \"$BIN_DIR"] {
            let first = install.find(change).unwrap_or_else(|| panic!("{change}"));
            assert!(step < first, "install.sh: pfarm_account after {change}");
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

    // --- The Debian package ---

    #[test]
    fn sh_n_passes_on_the_package_scripts_and_the_shared_setup() {
        let mut names = vec!["pfarm-setup.sh".to_string(), "deb/build-deb.sh".to_string()];
        names.extend(MAINTAINER_SCRIPTS.iter().map(|s| format!("deb/{s}")));
        for name in names {
            let out = Command::new("sh")
                .arg("-n")
                .arg(packaging(&name))
                .output()
                .unwrap();
            assert!(out.status.success(), "{name}: {}", text(&out.stderr));
        }
    }

    /// A staging root as dpkg leaves it after unpacking the package: the files postinst uses
    /// in /usr/share/pfarm, /etc and /var/lib, and /run/systemd/system when SYSTEMD.
    struct PkgRoot {
        _dir: tempfile::TempDir,
        root: PathBuf,
    }

    fn pkg_root(systemd: bool) -> PkgRoot {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for d in ["etc", "var/lib", "usr/share/pfarm"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        if systemd {
            std::fs::create_dir_all(root.join("run/systemd/system")).unwrap();
        }
        for f in ["pfarm-setup.sh", "pfarm.toml"] {
            std::fs::copy(packaging(f), root.join("usr/share/pfarm").join(f)).unwrap();
        }
        PkgRoot { _dir: dir, root }
    }

    /// Runs maintainer script NAME with ARGS on the staging root ROOT: a copy of the script whose
    /// only change is the line `ROOT=` set to that folder.
    fn maint(name: &str, root: &Path, args: &[&str]) -> Output {
        let script = deb(name);
        assert_eq!(script.matches("\nROOT=\n").count(), 1, "{name}");
        let dir = root.parent().unwrap().join("scripts");
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join(name);
        let line = format!("\nROOT='{}'\n", root.to_str().unwrap());
        std::fs::write(&copy, script.replacen("\nROOT=\n", &line, 1)).unwrap();
        Command::new("sh")
            .arg(&copy)
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap()
    }

    fn maint_ok(name: &str, root: &Path, args: &[&str]) -> String {
        let out = maint(name, root, args);
        assert!(
            out.status.success(),
            "{name} {args:?}: {}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "{name} {args:?}: {}",
            text(&out.stderr)
        );
        text(&out.stdout)
    }

    /// Every path under ROOT with its kind, mode and content.
    fn snapshot(root: &Path) -> BTreeMap<String, String> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
                let m = std::fs::symlink_metadata(&p).unwrap();
                let mode = m.permissions().mode() & 0o7777;
                if m.file_type().is_symlink() {
                    let target = std::fs::read_link(&p).unwrap();
                    out.insert(rel, format!("link {}", target.display()));
                } else if m.is_dir() {
                    out.insert(rel, format!("dir {mode:o}"));
                    walk(root, &p, out);
                } else {
                    let content = String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned();
                    out.insert(rel, format!("file {mode:o} {content}"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    /// The paths the shared setup owns.
    const SETUP_PATHS: [&str; 4] = [
        "/etc/pfarm",
        "/etc/pfarm/pfarm.toml",
        "/var/lib/pfarm",
        "/var/lib/pfarm/admin.hash",
    ];

    fn setup_owners(
        all: &BTreeMap<String, (String, String)>,
    ) -> BTreeMap<String, (String, String)> {
        all.iter()
            .filter(|(k, _)| SETUP_PATHS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    #[test]
    fn the_shared_setup_in_a_staging_root_gives_the_owners_and_modes_of_install_sh() {
        let s = stage();
        let by_install = owners(&install(&s, &[]));
        let p = pkg_root(true);
        let out = maint("postinst", &p.root, &["configure", ""]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let by_postinst = owners(&out);
        // postinst sets the owner of exactly these paths, the same way install.sh does.
        assert_eq!(
            by_postinst.keys().map(String::as_str).collect::<Vec<_>>(),
            SETUP_PATHS
        );
        assert_eq!(by_postinst, setup_owners(&by_install));
        for (path, owner, m) in EXPECTED.iter().filter(|e| SETUP_PATHS.contains(&e.0)) {
            assert_eq!(
                by_postinst.get(*path),
                Some(&(owner.to_string(), format!("{m:04o}"))),
                "{path}"
            );
        }
        for path in SETUP_PATHS {
            let a = s.root.join(&path[1..]);
            let b = p.root.join(&path[1..]);
            assert_eq!(mode(&a), mode(&b), "{path}");
            if a.is_file() {
                assert_eq!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
            }
        }
        assert!(!p.root.join("var/lib/pfarm-install").exists());
        // An update on both routes: again the same owners (only /etc/pfarm is set again).
        let by_install = owners(&install(&s, &[]));
        let by_postinst = owners(&maint("postinst", &p.root, &["configure", "0.4.0"]));
        assert_eq!(by_postinst, setup_owners(&by_install));
        assert_eq!(
            by_postinst.keys().map(String::as_str).collect::<Vec<_>>(),
            ["/etc/pfarm"]
        );
        // The one-time move of an old /etc/pfarm/admin.hash is the package's too.
        let p = pkg_root(true);
        std::fs::create_dir(p.root.join("etc/pfarm")).unwrap();
        std::fs::write(p.root.join(OLD), PHC).unwrap();
        let o = maint_ok("postinst", &p.root, &["configure", ""]);
        assert!(o.contains("moved: /etc/pfarm/admin.hash to /var/lib/pfarm/admin.hash"));
        assert_eq!(std::fs::read_to_string(p.root.join(NEW)).unwrap(), PHC);
        assert_eq!(mode(&p.root.join(NEW)), 0o600);
        assert!(!p.root.join(OLD).exists());
        assert!(o.contains("skip: systemctl restart pfarm.service\n"));
    }

    /// Each string of WANT is in OUT, in that order.
    fn in_order(out: &str, want: &[&str]) {
        let mut from = 0;
        for w in want {
            let at = out[from..]
                .find(w)
                .unwrap_or_else(|| panic!("{w:?} missing or out of order in:\n{out}"));
            from += at + w.len();
        }
    }

    #[test]
    fn postinst_configure_sets_up_then_starts_what_it_should() {
        // A first install, systemd running: set up, reload, enable, restart the helper; the
        // hash file is empty, so the console is not started and passwd is named.
        let p = pkg_root(true);
        let o = maint_ok("postinst", &p.root, &["configure", ""]);
        in_order(
            &o,
            &[
                "skip: create system group pfarm and user pfarm",
                "owner root:pfarm 0750 /etc/pfarm\n",
                "owner root:pfarm 0640 /etc/pfarm/pfarm.toml\n",
                "owner pfarm:pfarm 0750 /var/lib/pfarm\n",
                "skip: systemctl daemon-reload\n",
                "skip: systemctl stop pfarm.service\n",
                "owner pfarm:pfarm 0600 /var/lib/pfarm/admin.hash\n",
                "skip: systemctl enable pfarm-helper.service pfarm.service\n",
                "skip: systemctl reset-failed pfarm-helper.service pfarm.service\n",
                "skip: systemctl restart pfarm-helper.service\n",
                "  sudo -u pfarm /usr/bin/pfarm passwd\n",
            ],
        );
        assert!(!o.contains("skip: systemctl restart pfarm.service"), "{o}");
        assert!(
            !o.contains("/usr/local/bin") && !o.contains("install.sh"),
            "{o}"
        );
        assert!(!o.contains("systemd is not running"));
        assert_eq!(
            std::fs::read_to_string(p.root.join("etc/pfarm/pfarm.toml")).unwrap(),
            read("pfarm.toml")
        );

        // An update with the hash set: not enabled again (an administrator's disable stays),
        // the helper and the console restarted, the config and the hash kept.
        std::fs::write(p.root.join(NEW), "$argon2id$placeholder\n").unwrap();
        std::fs::write(
            p.root.join("etc/pfarm/pfarm.toml"),
            "listen = \"192.0.2.1:8443\"\n",
        )
        .unwrap();
        let o = maint_ok("postinst", &p.root, &["configure", "0.4.0"]);
        assert!(!o.contains("systemctl enable"), "{o}");
        in_order(
            &o,
            &[
                "kept: /etc/pfarm/pfarm.toml\n",
                "skip: systemctl stop pfarm.service\n",
                "kept: /var/lib/pfarm/admin.hash\n",
                "skip: systemctl restart pfarm-helper.service\n",
                "skip: systemctl restart pfarm.service\n",
            ],
        );
        assert!(!o.contains("pfarm passwd"));
        assert_eq!(
            std::fs::read_to_string(p.root.join(NEW)).unwrap(),
            "$argon2id$placeholder\n"
        );
        assert_eq!(
            std::fs::read_to_string(p.root.join("etc/pfarm/pfarm.toml")).unwrap(),
            "listen = \"192.0.2.1:8443\"\n"
        );

        // A config that names the old path: the console is not restarted, and the messages
        // say what to do on the package route.
        std::fs::write(
            p.root.join("etc/pfarm/pfarm.toml"),
            "hash_file = \"/etc/pfarm/admin.hash\"\n",
        )
        .unwrap();
        std::fs::write(p.root.join(OLD), PHC).unwrap();
        let o = maint_ok("postinst", &p.root, &["configure", "0.5.0"]);
        assert!(o.contains("skip: systemctl restart pfarm-helper.service\n"));
        assert!(!o.contains("skip: systemctl restart pfarm.service"), "{o}");
        let note = o.lines().find(|l| l.starts_with("note:")).unwrap();
        assert!(note.contains("left stopped"));
        assert!(note.contains("remove that line, then reinstall the package (sudo apt install --reinstall ./pfarm_<version>_arm64.deb)"));
        let last = o.lines().last().unwrap();
        assert!(last.starts_with("The console is not started: "), "{o}");
        assert!(last.contains("reinstall the package"), "{last}");
        assert!(!o.contains("install.sh"), "{o}");
        assert_eq!(std::fs::read_to_string(p.root.join(OLD)).unwrap(), PHC);

        // No systemd (a chroot or a container): the same setup; the units are enabled
        // (systemctl enable works offline), nothing is reloaded, started or stopped.
        let p = pkg_root(false);
        let o = maint_ok("postinst", &p.root, &["configure", ""]);
        let systemctl: Vec<&str> = o
            .lines()
            .filter(|l| l.starts_with("skip: systemctl"))
            .collect();
        assert_eq!(
            systemctl,
            ["skip: systemctl enable pfarm-helper.service pfarm.service"],
            "{o}"
        );
        assert!(o.contains("systemd is not running: the units are not reloaded or started\n"));
        assert!(o.contains("owner pfarm:pfarm 0600 /var/lib/pfarm/admin.hash\n"));
        assert_eq!(mode(&p.root.join(NEW)), 0o600);
        // An update without systemd: no enable either.
        let o = maint_ok("postinst", &p.root, &["configure", "0.4.0"]);
        assert!(!o.contains("skip: systemctl"), "{o}");

        // abort-remove (prerm remove failed): set up and restarted as on an update, never
        // enabled, so a unit the administrator disabled stays disabled.
        let p = pkg_root(true);
        maint_ok("postinst", &p.root, &["configure", ""]);
        let o = maint_ok("postinst", &p.root, &["abort-remove"]);
        assert!(!o.contains("systemctl enable"), "{o}");
        assert!(o.contains("skip: systemctl restart pfarm-helper.service\n"));
    }

    /// preinst install leaves the enable marker; postinst configure enables the units when the
    /// marker is there (an install after a remove without purge) and removes it.
    const MARK: &str = "var/lib/pfarm-enable";

    #[test]
    fn units_are_enabled_again_on_an_install_after_a_remove() {
        let p = pkg_root(true);
        let mark = p.root.join(MARK);
        // A first install: the marker is made, used and removed.
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        let m = std::fs::symlink_metadata(&mark).unwrap();
        assert!(m.file_type().is_file() && m.len() == 0);
        assert_eq!(m.permissions().mode() & 0o7777, 0o644);
        let o = maint_ok("postinst", &p.root, &["configure", ""]);
        assert!(o.contains("skip: systemctl enable pfarm-helper.service pfarm.service\n"));
        assert!(!mark.exists() && std::fs::symlink_metadata(&mark).is_err());

        // An upgrade makes no marker and enables nothing.
        assert_eq!(maint_ok("preinst", &p.root, &["upgrade", "0.4.0"]), "");
        assert!(std::fs::symlink_metadata(&mark).is_err());
        let o = maint_ok("postinst", &p.root, &["configure", "0.4.0"]);
        assert!(!o.contains("systemctl enable"), "{o}");

        // Remove (without purge), then install again: dpkg passes the old version, and the
        // marker makes postinst enable the units prerm remove had disabled.
        maint_ok("prerm", &p.root, &["remove"]);
        maint_ok("postrm", &p.root, &["remove"]);
        assert_eq!(maint_ok("preinst", &p.root, &["install", "0.4.0"]), "");
        assert!(mark.is_file());
        let o = maint_ok("postinst", &p.root, &["configure", "0.4.0"]);
        assert!(o.contains("skip: systemctl enable pfarm-helper.service pfarm.service\n"));
        assert!(std::fs::symlink_metadata(&mark).is_err());

        // The same without systemd: still enabled.
        let q = pkg_root(false);
        maint_ok("preinst", &q.root, &["install", "0.4.0"]);
        let o = maint_ok("postinst", &q.root, &["configure", "0.4.0"]);
        assert!(o.contains("skip: systemctl enable pfarm-helper.service pfarm.service\n"));
        assert!(std::fs::symlink_metadata(q.root.join(MARK)).is_err());
    }

    #[test]
    fn the_enable_marker_is_a_new_plain_file_and_goes_on_abort_or_purge() {
        // A link at the marker's name is replaced, never written through.
        let p = pkg_root(true);
        let mark = p.root.join(MARK);
        let target = p._dir.path().join("target");
        std::fs::write(&target, "untouched\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &mark).unwrap();
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        let m = std::fs::symlink_metadata(&mark).unwrap();
        assert!(m.file_type().is_file() && m.len() == 0);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert_eq!(mode(&target), 0o600);

        // postrm abort-install (the install failed) removes it, also when it is a link.
        assert_eq!(maint_ok("postrm", &p.root, &["abort-install"]), "");
        assert!(std::fs::symlink_metadata(&mark).is_err());
        std::os::unix::fs::symlink(&target, &mark).unwrap();
        assert_eq!(maint_ok("postrm", &p.root, &["abort-install", "0.4.0"]), "");
        assert!(std::fs::symlink_metadata(&mark).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

        // postrm purge removes it too.
        std::fs::write(&mark, "").unwrap();
        maint_ok("postrm", &p.root, &["purge"]);
        assert!(std::fs::symlink_metadata(&mark).is_err());

        // A refused install makes no marker.
        let q = pkg_root(true);
        std::fs::create_dir_all(q.root.join("usr/local/bin")).unwrap();
        std::fs::write(q.root.join("usr/local/bin/pfarm"), "hand-made\n").unwrap();
        assert!(!maint("preinst", &q.root, &["install"]).status.success());
        assert!(std::fs::symlink_metadata(q.root.join(MARK)).is_err());

        // The marker is made with set -C after rm -f, and postinst removes it with rm -f.
        let preinst = deb("preinst");
        in_order(
            &preinst,
            &[
                "MARK=$ROOT/var/lib/pfarm-enable\n",
                "        rm -f -- \"$MARK\"\n",
                "            set -C\n",
                "            : >\"$MARK\"\n",
            ],
        );
        assert!(deb("postinst").contains("    rm -f -- \"$MARK\"\n"));
    }

    /// A failure in postinst names the command that runs it again.
    #[test]
    fn a_postinst_failure_names_dpkg_configure() {
        let p = pkg_root(true);
        std::fs::create_dir_all(p.root.join("var/lib/pfarm")).unwrap();
        let target = p._dir.path().join("target");
        std::fs::write(&target, "untouched\n").unwrap();
        std::os::unix::fs::symlink(&target, p.root.join(NEW)).unwrap();
        let out = maint("postinst", &p.root, &["configure", ""]);
        assert!(!out.status.success());
        let e = text(&out.stderr);
        assert!(e.contains("sudo dpkg --configure pfarm"), "{e}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
    }

    /// The setup's run: systemctl runs only when SYSTEMD is yes (postinst sets it from
    /// /run/systemd/system), and with ROOT it is printed, never run.
    #[test]
    fn setup_runs_systemctl_only_when_systemd_runs() {
        let run = shell_function(&read("pfarm-setup.sh"), "run");
        let script = format!(
            "{run}systemctl() {{ echo \"called $*\"; }}\n\
             ROOT=; SYSTEMD=no; run systemctl stop a\n\
             ROOT=; SYSTEMD=yes; run systemctl stop b\n\
             ROOT=/x; SYSTEMD=yes; run systemctl stop c\n\
             ROOT=/x; SYSTEMD=no; run systemctl stop d\n"
        );
        let out = Command::new("sh").arg("-c").arg(script).output().unwrap();
        assert!(out.status.success());
        assert_eq!(text(&out.stdout), "called stop b\nskip: systemctl stop c\n");
        let postinst = deb("postinst");
        assert!(postinst.contains(
            "if [ -d \"$ROOT/run/systemd/system\" ]; then\n    SYSTEMD=yes\nelse\n    SYSTEMD=no\nfi\n"
        ));
        for name in ["prerm", "postrm"] {
            let text = deb(name);
            let sysd = shell_function(&text, "sysd");
            assert!(
                sysd.contains("    [ -d \"$ROOT/run/systemd/system\" ] || return 0\n"),
                "{name}: {sysd}"
            );
            // systemctl is named only inside sysd (prerm: and disable_units, which runs
            // without systemd too).
            let mut outside = text.replace(&sysd, "");
            if name == "prerm" {
                let disable = shell_function(&text, "disable_units");
                assert!(
                    disable.contains(
                        "        systemctl disable pfarm.service pfarm-helper.service || true\n"
                    ),
                    "{disable}"
                );
                outside = outside.replace(&disable, "");
            }
            assert!(!code(&outside).contains("systemctl"), "{name}");
        }
    }

    /// Every trace of a hand-made install makes preinst refuse an install (first, or after a
    /// remove without purge), before anything is changed; an upgrade is never refused.
    #[test]
    fn preinst_refuses_an_install_over_each_hand_made_trace() {
        enum Kind {
            /// A file with this content.
            File(&'static str),
            /// A link to this target.
            Link(&'static str),
        }
        const OLD_UNIT: &str = "[Service]\nExecStart=/usr/local/bin/pfarm serve\n";
        const OLD_HELPER: &str = "[Service]\nExecStart=/usr/local/bin/pfarm-helper /run/x\n";
        // (path written, path named in the message, kind)
        let traces = [
            (
                "usr/local/bin/pfarm",
                "usr/local/bin/pfarm",
                Kind::File("x\n"),
            ),
            (
                "usr/local/bin/pfarm-helper",
                "usr/local/bin/pfarm-helper",
                Kind::File("x\n"),
            ),
            (
                "usr/local/bin/pfarm",
                "usr/local/bin/pfarm",
                Kind::Link("/nonexistent/pfarm"),
            ),
            (
                "usr/local/bin/pfarm-helper",
                "usr/local/bin/pfarm-helper",
                Kind::Link("/dev/null"),
            ),
            (
                "etc/systemd/system/pfarm.service",
                "etc/systemd/system/pfarm.service",
                Kind::File(OLD_UNIT),
            ),
            (
                "etc/systemd/system/pfarm-helper.service",
                "etc/systemd/system/pfarm-helper.service",
                Kind::File(OLD_HELPER),
            ),
            (
                "etc/systemd/system/pfarm.service.d/override.conf",
                "etc/systemd/system/pfarm.service.d",
                Kind::File(OLD_UNIT),
            ),
            (
                "etc/systemd/system/pfarm-helper.service.d/capture.conf",
                "etc/systemd/system/pfarm-helper.service.d",
                Kind::File(OLD_HELPER),
            ),
            (
                "etc/systemd/system/pfarm-helper.service.d/sub/deep.conf",
                "etc/systemd/system/pfarm-helper.service.d",
                Kind::File(OLD_HELPER),
            ),
        ];
        for (trace, named, kind) in traces {
            let p = pkg_root(true);
            let path = p.root.join(trace);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            match kind {
                Kind::File(content) => std::fs::write(&path, content).unwrap(),
                Kind::Link(target) => std::os::unix::fs::symlink(target, &path).unwrap(),
            }
            let trace = named;
            let before = snapshot(&p.root);
            for args in [&["install"][..], &["install", "0.4.0"]] {
                let out = maint("preinst", &p.root, args);
                assert!(!out.status.success(), "{trace} {args:?}");
                let e = text(&out.stderr);
                assert!(e.contains(&format!("(/{trace})")), "{trace}: {e}");
                assert!(
                    e.contains("uninstall.sh") && e.contains("without --purge"),
                    "{e}"
                );
                assert!(out.stdout.is_empty());
                assert_eq!(snapshot(&p.root), before, "{trace}: changed");
            }
            assert_eq!(maint_ok("preinst", &p.root, &["upgrade", "0.4.0"]), "");
            assert_eq!(snapshot(&p.root), before);
        }
        // No trace: the install goes on.
        let p = pkg_root(true);
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        assert_eq!(maint_ok("preinst", &p.root, &["install", "0.4.0"]), "");
        // What does not name the old binaries is not a trace: empty drop-in folders, a
        // drop-in that names /usr/bin, an override.conf from systemctl edit, a mask, a unit
        // file of the administrator's own.
        let p = pkg_root(true);
        let sys = p.root.join("etc/systemd/system");
        std::fs::create_dir_all(sys.join("pfarm.service.d")).unwrap();
        std::fs::create_dir_all(sys.join("pfarm-helper.service.d")).unwrap();
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        std::fs::write(
            sys.join("pfarm-helper.service.d/capture.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/pfarm-helper --capture-if lan0 /run/pfarm/helper.sock\n",
        )
        .unwrap();
        std::fs::write(
            sys.join("pfarm.service.d/override.conf"),
            "[Service]\nNice=5\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/null", sys.join("pfarm.service")).unwrap();
        std::fs::write(
            sys.join("pfarm-helper.service"),
            "[Service]\nExecStart=/usr/bin/pfarm-helper /run/pfarm/helper.sock\n",
        )
        .unwrap();
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        assert_eq!(maint_ok("preinst", &p.root, &["install", "0.4.0"]), "");
        // A link at a unit name to a regular file that names the old binary is a trace.
        for u in ["pfarm.service", "pfarm-helper.service"] {
            let p = pkg_root(true);
            let sys = p.root.join("etc/systemd/system");
            std::fs::create_dir_all(&sys).unwrap();
            let elsewhere = p._dir.path().join("elsewhere.service");
            std::fs::write(&elsewhere, OLD_UNIT).unwrap();
            std::os::unix::fs::symlink(&elsewhere, sys.join(u)).unwrap();
            let before = snapshot(&p.root);
            let out = maint("preinst", &p.root, &["install"]);
            assert!(!out.status.success(), "{u}");
            assert!(text(&out.stderr).contains(&format!("(/etc/systemd/system/{u})")));
            assert_eq!(snapshot(&p.root), before);
        }
        // A dangling link, a link to a FIFO, and a FIFO in a drop-in folder are not traces,
        // and are never read (reading a FIFO with no writer would hang).
        let p = pkg_root(true);
        let sys = p.root.join("etc/systemd/system");
        std::fs::create_dir_all(sys.join("pfarm-helper.service.d")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/pfarm.service", sys.join("pfarm.service"))
            .unwrap();
        let fifo = p._dir.path().join("fifo");
        for f in [&fifo, &sys.join("pfarm-helper.service.d/fifo.conf")] {
            let o = Command::new("mkfifo").arg(f).output().unwrap();
            assert!(o.status.success(), "mkfifo: {}", text(&o.stderr));
        }
        std::os::unix::fs::symlink(&fifo, sys.join("pfarm-helper.service")).unwrap();
        assert_eq!(maint_ok("preinst", &p.root, &["install"]), "");
        assert_eq!(maint_ok("preinst", &p.root, &["install", "0.4.0"]), "");
        // What install.sh leaves is refused; after uninstall.sh (without --purge) it is not.
        let s = stage();
        install(&s, &["--capture-if", "lan0"]);
        assert!(!maint("preinst", &s.root, &["install"]).status.success());
        uninstall(&s, &[]);
        assert!(maint("preinst", &s.root, &["install"]).status.success());
    }

    /// Every way dpkg calls the scripts (Debian Policy chapter 6). The calls a script does not
    /// act on, and unknown ones, change nothing, print nothing and succeed.
    #[test]
    fn maintainer_scripts_handle_every_way_dpkg_calls_them() {
        let p = pkg_root(true);
        maint_ok("postinst", &p.root, &["configure", ""]);
        // A second configure (dpkg may run it again) changes nothing.
        let installed = snapshot(&p.root);
        maint_ok("postinst", &p.root, &["configure", ""]);
        assert_eq!(snapshot(&p.root), installed);

        let deconf: &[&str] = &[
            "deconfigure",
            "in-favour",
            "other",
            "1.0",
            "removing",
            "pfarm",
            "0.5.0",
        ];
        let mut quiet: Vec<(&str, Vec<&str>)> = vec![
            ("preinst", vec!["upgrade", "0.4.0"]),
            ("preinst", vec!["abort-upgrade", "0.5.0"]),
            ("postinst", vec!["abort-upgrade", "0.5.0"]),
            (
                "postinst",
                vec!["abort-deconfigure", "in-favour", "other", "1.0"],
            ),
            ("prerm", vec!["upgrade", "0.5.0"]),
            ("prerm", vec!["failed-upgrade", "0.4.0"]),
            ("prerm", deconf.to_vec()),
            ("postrm", vec!["upgrade", "0.5.0"]),
            ("postrm", vec!["failed-upgrade", "0.4.0"]),
            ("postrm", vec!["abort-install"]),
            ("postrm", vec!["abort-install", "0.4.0"]),
            ("postrm", vec!["abort-upgrade", "0.4.0"]),
            ("postrm", vec!["disappear", "other", "1.0"]),
        ];
        for name in MAINTAINER_SCRIPTS {
            for unknown in [
                &[][..],
                &["frobnicate"],
                &["CONFIGURE", ""],
                &["--root", "/"],
                &["remove-all"],
                &["purge "],
            ] {
                quiet.push((name, unknown.to_vec()));
            }
        }
        for (name, args) in &quiet {
            let out = maint(name, &p.root, args);
            assert!(
                out.status.success(),
                "{name} {args:?}: {}",
                text(&out.stderr)
            );
            assert!(
                out.stdout.is_empty() && out.stderr.is_empty(),
                "{name} {args:?}: {}{}",
                text(&out.stdout),
                text(&out.stderr)
            );
            assert_eq!(
                snapshot(&p.root),
                installed,
                "{name} {args:?} changed files"
            );
        }

        // prerm remove: stop and disable; nothing else.
        assert_eq!(
            maint_ok("prerm", &p.root, &["remove"]),
            "skip: systemctl stop pfarm.service pfarm-helper.service\n\
             skip: systemctl disable pfarm.service pfarm-helper.service\n"
        );
        assert_eq!(snapshot(&p.root), installed);
        // postrm remove keeps /etc/pfarm and /var/lib/pfarm.
        assert_eq!(
            maint_ok("postrm", &p.root, &["remove"]),
            "skip: systemctl daemon-reload\n"
        );
        assert_eq!(snapshot(&p.root), installed);
        // postrm purge removes them, a leftover staging directory, and the accounts (skipped
        // with ROOT, as uninstall.sh does).
        std::fs::create_dir(p.root.join("var/lib/pfarm-install")).unwrap();
        std::fs::write(p.root.join("var/lib/pfarm-install/admin.hash"), "partial\n").unwrap();
        let o = maint_ok("postrm", &p.root, &["purge"]);
        assert_eq!(o, "skip: remove user pfarm and group pfarm\n");
        for gone in ["etc/pfarm", "var/lib/pfarm", "var/lib/pfarm-install"] {
            assert!(!p.root.join(gone).exists(), "{gone} left after purge");
        }
        // The package's own files are dpkg's to remove, not postrm's.
        assert!(p.root.join("usr/share/pfarm/pfarm-setup.sh").exists());
        // purge does not cross into another filesystem (a mount under /var/lib/pfarm).
        let postrm = code(&deb("postrm"));
        assert!(postrm.contains(
            "        for d in \"$ROOT/etc/pfarm\" \"$ROOT/var/lib/pfarm\" \"$ROOT/var/lib/pfarm-install\"; do\n            rm -rf --one-file-system -- \"$d\" || true\n"
        ));
        assert_eq!(
            postrm
                .lines()
                .filter(|l| l.trim_start().starts_with("rm -rf"))
                .count(),
            1,
            "{postrm}"
        );
        // A second purge (nothing left) succeeds.
        assert_eq!(
            maint_ok("postrm", &p.root, &["purge"]),
            "skip: remove user pfarm and group pfarm\n"
        );

        // Without systemd prerm remove disables (systemctl disable works offline) but does
        // not stop; postrm remove runs no systemctl.
        let q = pkg_root(false);
        assert_eq!(
            maint_ok("prerm", &q.root, &["remove"]),
            "skip: systemctl disable pfarm.service pfarm-helper.service\n"
        );
        assert_eq!(maint_ok("postrm", &q.root, &["remove"]), "");
    }

    /// purge removes the enable links the units left, only when they point at nothing, and
    /// only those two names.
    #[test]
    fn purge_removes_only_dangling_enable_links_of_the_units() {
        let p = pkg_root(false);
        let wants = p.root.join("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        for u in ["pfarm.service", "pfarm-helper.service", "other.service"] {
            // In the field the target is /usr/lib/systemd/system/<unit>, gone at purge.
            std::os::unix::fs::symlink(format!("/nonexistent/{u}"), wants.join(u)).unwrap();
        }
        maint_ok("postrm", &p.root, &["purge"]);
        assert!(std::fs::symlink_metadata(wants.join("pfarm.service")).is_err());
        assert!(std::fs::symlink_metadata(wants.join("pfarm-helper.service")).is_err());
        assert!(std::fs::symlink_metadata(wants.join("other.service")).is_ok());
        // A link that resolves (a unit installed since) and a regular file stay.
        let unit = p.root.join("etc/systemd/system/pfarm.service");
        std::fs::write(&unit, "[Unit]\n").unwrap();
        std::os::unix::fs::symlink(&unit, wants.join("pfarm.service")).unwrap();
        std::fs::write(wants.join("pfarm-helper.service"), "x\n").unwrap();
        maint_ok("postrm", &p.root, &["purge"]);
        assert!(std::fs::symlink_metadata(wants.join("pfarm.service")).is_ok());
        assert!(wants.join("pfarm-helper.service").is_file());
    }

    /// When rm cannot remove a folder at purge (in the field: a filesystem mounted inside it),
    /// purge goes on, names the folder, and keeps the accounts that own its files.
    #[test]
    fn purge_that_cannot_remove_a_folder_keeps_the_accounts() {
        // A folder this user cannot write stands in for a mount: as root rm would remove it.
        if euid_is_root() {
            eprintln!("skipped: the test runs as root");
            return;
        }
        let p = pkg_root(true);
        let lib = p.root.join("var/lib/pfarm");
        std::fs::create_dir_all(lib.join("mnt")).unwrap();
        std::fs::write(lib.join("mnt/keep"), "data\n").unwrap();
        std::fs::create_dir_all(p.root.join("etc/pfarm")).unwrap();
        std::fs::write(p.root.join(MARK), "").unwrap();
        std::fs::set_permissions(lib.join("mnt"), std::fs::Permissions::from_mode(0o555)).unwrap();
        let out = maint("postrm", &p.root, &["purge"]);
        std::fs::set_permissions(lib.join("mnt"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
        let o = text(&out.stdout);
        assert!(
            o.contains("left alone: /var/lib/pfarm (a filesystem is mounted inside it: unmount it, then remove the folder with rm -rf --one-file-system)\n"),
            "{o}"
        );
        assert!(
            o.contains("left alone: user pfarm and group pfarm (files under /etc/pfarm or /var/lib/pfarm are left"),
            "{o}"
        );
        assert!(!o.contains("skip: remove user pfarm"), "{o}");
        // The rest went: /etc/pfarm and the marker; the files rm could not reach stay.
        assert!(!p.root.join("etc/pfarm").exists());
        assert!(std::fs::symlink_metadata(p.root.join(MARK)).is_err());
        assert_eq!(
            std::fs::read_to_string(lib.join("mnt/keep")).unwrap(),
            "data\n"
        );
        // userdel and groupdel run only when nothing is left.
        let postrm = code(&deb("postrm"));
        in_order(
            &postrm,
            &[
                "        if [ \"$LEFT\" = yes ]; then\n",
                "left alone: user pfarm and group pfarm",
                "        else\n            remove_accounts\n        fi\n",
            ],
        );
        assert_eq!(postrm.matches("remove_accounts\n").count(), 1);
    }

    // --- The package built with dpkg-deb ---

    const VERSION: &str = "0.5.0";
    const EPOCH: &str = "1765584000";

    /// True when the dpkg-deb tests must run: PFARM_REQUIRE_DPKG_DEB=1, or GITHUB_ACTIONS=true
    /// (GitHub's runners have dpkg-deb).
    fn dpkg_deb_required() -> bool {
        std::env::var("PFARM_REQUIRE_DPKG_DEB").is_ok_and(|v| v == "1")
            || std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true")
    }

    /// True when dpkg-deb runs here. Otherwise prints that TEST is skipped, or fails when
    /// dpkg_deb_required.
    fn have_dpkg_deb(test: &str) -> bool {
        match Command::new("dpkg-deb").arg("--version").output() {
            Ok(o) if o.status.success() => true,
            _ => {
                assert!(
                    !dpkg_deb_required(),
                    "{test}: dpkg-deb is not on PATH, and PFARM_REQUIRE_DPKG_DEB=1 or GITHUB_ACTIONS=true requires it"
                );
                eprintln!("{test}: skipped (dpkg-deb is not on PATH)");
                false
            }
        }
    }

    /// Builds the package in DIR from two small stand-in files, under UMASK.
    fn build_in(dir: &Path, umask: &str) -> PathBuf {
        let bin = dir.join("bin");
        let out = dir.join("out");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        for b in ["pfarm", "pfarm-helper"] {
            std::fs::write(bin.join(b), format!("stand-in {b}\n")).unwrap();
        }
        let o = Command::new("sh")
            .arg("-c")
            .arg(format!("umask {umask}; exec sh \"$0\" \"$@\""))
            .arg(packaging("deb/build-deb.sh"))
            .arg(&bin)
            .arg(VERSION)
            .arg(&out)
            .env("SOURCE_DATE_EPOCH", EPOCH)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "build-deb.sh: {}{}",
            text(&o.stdout),
            text(&o.stderr)
        );
        let deb = out.join(format!("pfarm_{VERSION}_arm64.deb"));
        assert!(deb.is_file());
        deb
    }

    fn dpkg_deb(args: &[&str], deb: &Path, extra: &[&PathBuf]) -> String {
        let o = Command::new("dpkg-deb")
            .args(args)
            .arg(deb)
            .args(extra)
            .output()
            .unwrap();
        assert!(o.status.success(), "dpkg-deb {args:?}: {}", text(&o.stderr));
        text(&o.stdout)
    }

    const LISTING: &[(&str, &str)] = &[
        ("./", "drwxr-xr-x"),
        ("./usr/", "drwxr-xr-x"),
        ("./usr/bin/", "drwxr-xr-x"),
        ("./usr/bin/pfarm", "-rwxr-xr-x"),
        ("./usr/bin/pfarm-helper", "-rwxr-xr-x"),
        ("./usr/lib/", "drwxr-xr-x"),
        ("./usr/lib/systemd/", "drwxr-xr-x"),
        ("./usr/lib/systemd/system/", "drwxr-xr-x"),
        (
            "./usr/lib/systemd/system/pfarm-helper.service",
            "-rw-r--r--",
        ),
        ("./usr/lib/systemd/system/pfarm.service", "-rw-r--r--"),
        ("./usr/share/", "drwxr-xr-x"),
        ("./usr/share/doc/", "drwxr-xr-x"),
        ("./usr/share/doc/pfarm/", "drwxr-xr-x"),
        ("./usr/share/doc/pfarm/changelog.gz", "-rw-r--r--"),
        ("./usr/share/doc/pfarm/copyright", "-rw-r--r--"),
        ("./usr/share/pfarm/", "drwxr-xr-x"),
        ("./usr/share/pfarm/pfarm-setup.sh", "-rw-r--r--"),
        ("./usr/share/pfarm/pfarm.toml", "-rw-r--r--"),
    ];

    #[test]
    fn package_lists_exactly_the_expected_paths_owners_and_modes() {
        if !have_dpkg_deb("package_lists_exactly_the_expected_paths_owners_and_modes") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pkg = build_in(dir.path(), "022");
        let mut got = BTreeMap::new();
        for line in dpkg_deb(&["--contents"], &pkg, &[]).lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(f.len(), 6, "{line}");
            got.insert(f[5].to_string(), (f[0].to_string(), f[1].to_string()));
        }
        let want: BTreeMap<String, (String, String)> = LISTING
            .iter()
            .map(|(p, m)| (p.to_string(), (m.to_string(), "root/root".to_string())))
            .collect();
        assert_eq!(got, want);
        // Not in the package: /etc (the config is copied by postinst), the capture drop-in.
        assert!(!got
            .keys()
            .any(|p| p.starts_with("./etc") || p.contains(".service.d")));
        eprintln!("package listing: checked with dpkg-deb");
    }

    #[test]
    fn package_control_fields_and_scripts() {
        if !have_dpkg_deb("package_control_fields_and_scripts") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pkg = build_in(dir.path(), "022");
        let mut fields = BTreeMap::new();
        for line in dpkg_deb(&["--field"], &pkg, &[]).lines() {
            if line.starts_with(' ') {
                continue;
            }
            let (k, v) = line.split_once(": ").unwrap_or_else(|| panic!("{line}"));
            fields.insert(k.to_string(), v.to_string());
        }
        assert_eq!(
            fields.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "Architecture",
                "Depends",
                "Description",
                "Installed-Size",
                "Maintainer",
                "Package",
                "Priority",
                "Section",
                "Version"
            ]
        );
        assert_eq!(fields["Package"], "pfarm");
        assert_eq!(fields["Version"], VERSION);
        assert_eq!(fields["Architecture"], "arm64");
        assert_eq!(fields["Maintainer"], MAINTAINER);
        // Only what the scripts call outside the essential set: the package that holds
        // groupadd, useradd, usermod, userdel and groupdel. systemctl runs only with systemd.
        assert_eq!(fields["Depends"], "passwd");
        // The control members: no conffiles (/etc/pfarm/pfarm.toml is the scripts' file).
        let ctl = dir.path().join("control");
        dpkg_deb(&["--control"], &pkg, &[&ctl]);
        let mut names: Vec<String> = std::fs::read_dir(&ctl)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["control", "md5sums", "postinst", "postrm", "preinst", "prerm"]
        );
        for s in MAINTAINER_SCRIPTS {
            assert_eq!(std::fs::read_to_string(ctl.join(s)).unwrap(), deb(s), "{s}");
            assert_eq!(mode(&ctl.join(s)), 0o755, "{s}");
        }
        let sums = std::fs::read_to_string(ctl.join("md5sums")).unwrap();
        assert_eq!(sums.lines().count(), 8, "{sums}");
        assert!(sums.contains("  usr/bin/pfarm\n"));
        eprintln!("package control fields: checked with dpkg-deb");
    }

    #[test]
    fn two_builds_with_the_same_source_date_epoch_are_byte_identical() {
        if !have_dpkg_deb("two_builds_with_the_same_source_date_epoch_are_byte_identical") {
            return;
        }
        // Different folders and umasks: the package must not depend on either.
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = std::fs::read(build_in(a.path(), "022")).unwrap();
        let second = std::fs::read(build_in(b.path(), "077")).unwrap();
        assert!(first == second, "the two builds differ");
        eprintln!("byte-identical rebuild: checked with dpkg-deb");
    }

    #[test]
    fn packaged_units_pass_the_source_checks_and_differ_only_in_binary_paths() {
        if !have_dpkg_deb("packaged_units_pass_the_source_checks_and_differ_only_in_binary_paths") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pkg = build_in(dir.path(), "022");
        let x = dir.path().join("x");
        dpkg_deb(&["-x"], &pkg, &[&x]);
        let unit =
            |u: &str| std::fs::read_to_string(x.join("usr/lib/systemd/system").join(u)).unwrap();
        check_helper_unit(&unit("pfarm-helper.service"), "/usr/bin");
        check_console_unit(&unit("pfarm.service"), "/usr/bin");
        for u in ["pfarm.service", "pfarm-helper.service"] {
            let source = read(&format!("systemd/{u}"));
            let packaged = unit(u);
            assert_eq!(source.lines().count(), packaged.lines().count(), "{u}");
            let mut changed = 0;
            for (s, p) in source.lines().zip(packaged.lines()) {
                if s != p {
                    changed += 1;
                    assert!(s.starts_with("ExecStart=/usr/local/bin/pfarm"), "{u}: {s}");
                    assert_eq!(p, s.replace("/usr/local/bin/", "/usr/bin/"), "{u}");
                }
            }
            assert_eq!(changed, 1, "{u}: only ExecStart changes");
            assert!(packaged.ends_with('\n') && !packaged.contains('\r'));
        }
        // The other files.
        assert_eq!(
            std::fs::read(x.join("usr/bin/pfarm")).unwrap(),
            b"stand-in pfarm\n"
        );
        assert_eq!(
            std::fs::read(x.join("usr/bin/pfarm-helper")).unwrap(),
            b"stand-in pfarm-helper\n"
        );
        for f in ["pfarm.toml", "pfarm-setup.sh"] {
            assert_eq!(
                std::fs::read_to_string(x.join("usr/share/pfarm").join(f)).unwrap(),
                read(f)
            );
        }
        let copyright = std::fs::read_to_string(x.join("usr/share/doc/pfarm/copyright")).unwrap();
        assert_eq!(copyright, deb("copyright"));
        assert!(copyright.contains("License: Apache-2.0"));
        assert!(copyright.contains("ABSOLUTELY NO WARRANTY"));
        // The changelog: gzip -9n (no name, no time in the header), one entry.
        let gz = std::fs::read(x.join("usr/share/doc/pfarm/changelog.gz")).unwrap();
        assert_eq!(&gz[..2], [0x1f, 0x8b]);
        assert_eq!(gz[3] & 0x08, 0, "no file name in the gzip header");
        assert_eq!(&gz[4..8], [0, 0, 0, 0], "no time in the gzip header");
        let o = Command::new("gzip")
            .arg("-dc")
            .arg(x.join("usr/share/doc/pfarm/changelog.gz"))
            .output()
            .unwrap();
        let log = text(&o.stdout);
        assert_eq!(
            log.matches(&format!("pfarm ({VERSION})")).count(),
            1,
            "{log}"
        );
        assert!(log.starts_with(&format!("pfarm ({VERSION}) ")), "{log}");
        assert!(log.contains(&format!(" -- {MAINTAINER}  ")), "{log}");
        assert!(log.contains("Sat, 13 Dec 2025 00:00:00 +0000"), "{log}");
        eprintln!("packaged units and files: checked with dpkg-deb");
    }

    /// The built package unpacked into a staging root and taken through install, update,
    /// remove and purge with its own scripts: afterwards only the package's files are left.
    #[test]
    fn package_install_cycle_in_a_staging_root() {
        if !have_dpkg_deb("package_install_cycle_in_a_staging_root") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pkg = build_in(dir.path(), "022");
        let root = dir.path().join("root");
        for d in ["etc", "var/lib", "run/systemd/system"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        maint_ok("preinst", &root, &["install"]);
        dpkg_deb(&["-x"], &pkg, &[&root]);
        let o = maint_ok("postinst", &root, &["configure", ""]);
        assert!(o.contains("owner pfarm:pfarm 0600 /var/lib/pfarm/admin.hash\n"));
        std::fs::write(root.join(NEW), "$argon2id$placeholder\n").unwrap();
        maint_ok("prerm", &root, &["upgrade", VERSION]);
        maint_ok("preinst", &root, &["upgrade", VERSION]);
        dpkg_deb(&["-x"], &pkg, &[&root]);
        maint_ok("postrm", &root, &["upgrade", VERSION]);
        let o = maint_ok("postinst", &root, &["configure", VERSION]);
        assert!(o.contains("skip: systemctl restart pfarm.service\n"));
        maint_ok("prerm", &root, &["remove"]);
        // dpkg removes the package's files between prerm and postrm.
        std::fs::remove_dir_all(root.join("usr")).unwrap();
        maint_ok("postrm", &root, &["remove"]);
        assert_eq!(
            std::fs::read_to_string(root.join(NEW)).unwrap(),
            "$argon2id$placeholder\n"
        );
        // Installed again after the remove: dpkg passes the old version; the units are
        // enabled again and the kept hash file starts the console.
        maint_ok("preinst", &root, &["install", VERSION]);
        dpkg_deb(&["-x"], &pkg, &[&root]);
        let o = maint_ok("postinst", &root, &["configure", VERSION]);
        assert!(o.contains("skip: systemctl enable pfarm-helper.service pfarm.service\n"));
        assert!(o.contains("skip: systemctl restart pfarm.service\n"));
        assert!(!root.join(MARK).exists());
        maint_ok("prerm", &root, &["remove"]);
        std::fs::remove_dir_all(root.join("usr")).unwrap();
        maint_ok("postrm", &root, &["remove"]);
        maint_ok("postrm", &root, &["purge"]);
        assert!(!root.join("etc/pfarm").exists() && !root.join("var/lib/pfarm").exists());
        assert!(!root.join("var/lib/pfarm-install").exists());
        eprintln!("package install cycle in a staging root: ran with dpkg-deb -x");
    }

    #[test]
    fn build_deb_refuses_a_bad_version_or_a_missing_binary() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(bin.join("pfarm"), "stand-in\n").unwrap();
        let build = |v: &str| {
            Command::new("sh")
                .arg(packaging("deb/build-deb.sh"))
                .arg(&bin)
                .arg(v)
                .arg(&out)
                .env("SOURCE_DATE_EPOCH", EPOCH)
                .output()
                .unwrap()
        };
        for v in [
            "", "1.0-1", "v1.0", "1..0", ".1", "1.", "1.0~rc1", "1 0", "../1", "-1", "1/0",
            "0.5.0\n", "1:0.5",
        ] {
            let o = build(v);
            assert!(!o.status.success(), "{v:?} accepted");
            assert!(text(&o.stderr).contains("digits and dots"), "{v:?}");
            assert!(std::fs::read_dir(&out).unwrap().next().is_none());
        }
        // A good version, but pfarm-helper is missing.
        let o = build(VERSION);
        assert!(!o.status.success());
        assert!(text(&o.stderr).contains("missing"), "{}", text(&o.stderr));
        assert!(std::fs::read_dir(&out).unwrap().next().is_none());
        // The wrong number of arguments.
        let o = Command::new("sh")
            .arg(packaging("deb/build-deb.sh"))
            .arg(&bin)
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert!(text(&o.stderr).contains("usage: build-deb.sh BIN_DIR VERSION OUT_DIR"));
    }
}
