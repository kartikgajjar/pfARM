//! pfARM: read-only router console. Comes with ABSOLUTELY NO WARRANTY.

mod apps;
mod config;
mod conntrack;
mod cred;
mod daily;
mod device_page;
mod devices;
mod dnsclients;
mod dnslog;
mod findings;
mod handshakes;
mod health;
mod helper_client;
mod history;
mod identity;
mod inventory;
mod netdev;
mod rdns;
mod rules;
mod server;
mod snapshot;
mod tls;
mod traffic;
mod trends;
mod version;
mod web;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:\n  pfarm serve [--config PATH]\n  pfarm passwd [--config PATH] [--hash-file PATH]\n  pfarm --version\n\npfarm passwd writes the hash_file of the config (default: /etc/pfarm/pfarm.toml when it\nexists); --hash-file writes another file.\n\npfARM comes with ABSOLUTELY NO WARRANTY.";

/// The config `pfarm passwd` reads when no --config is given (the one the unit serves).
const DEFAULT_CONFIG: &str = "/etc/pfarm/pfarm.toml";

/// Options given as `--flag VALUE` pairs, each of `allowed` at most once, in any order.
fn options(args: &[String], allowed: &[&str]) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let mut rest = args;
    while let [flag, value, tail @ ..] = rest {
        if !allowed.contains(&flag.as_str()) || out.iter().any(|(f, _)| f == flag) {
            return Err(USAGE.to_string());
        }
        out.push((flag.clone(), PathBuf::from(value)));
        rest = tail;
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(USAGE.to_string())
    }
}

/// The file `pfarm passwd` writes, and a warning when --hash-file is not the file the config
/// names (the console reads the config's file, so the new password would not be in force).
/// The config is `--config`, else `default_config` when it exists, else the built-in defaults;
/// a config that exists but cannot be read is an error, never a silent fallback, and so is a
/// default config whose existence cannot be checked (R040-N1).
fn passwd_target(
    config: Option<PathBuf>,
    hash_file: Option<PathBuf>,
    default_config: &std::path::Path,
) -> Result<(PathBuf, Option<String>), String> {
    let default_exists = || {
        default_config
            .try_exists()
            .map_err(|e| format!("cannot check {}: {e}", default_config.display()))
    };
    let (cfg, source) = match config {
        Some(path) => (config::Config::load(&path)?, path),
        None if default_exists()? => (
            config::Config::load(default_config)?,
            default_config.to_path_buf(),
        ),
        None => (
            config::Config::default(),
            PathBuf::from("the built-in defaults"),
        ),
    };
    match hash_file {
        None => Ok((cfg.hash_file, None)),
        Some(file) if file == cfg.hash_file => Ok((file, None)),
        Some(file) => {
            let warning = format!(
                "warning: writing {}, but {} sets hash_file to {}, the file the console reads; \
                 the new password is not in force there",
                file.display(),
                source.display(),
                cfg.hash_file.display()
            );
            Ok((file, Some(warning)))
        }
    }
}

/// Returns the value of `--flag VALUE` if present; rejects anything else.
fn single_option(args: &[String], flag: &str) -> Result<Option<PathBuf>, String> {
    match args {
        [] => Ok(None),
        [f, v] if f == flag => Ok(Some(PathBuf::from(v))),
        _ => Err(USAGE.to_string()),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.split_first() {
        Some((cmd, rest)) if cmd == "serve" => {
            let config = match single_option(rest, "--config")? {
                Some(path) => config::Config::load(&path)?,
                None => config::Config::default(),
            };
            server::run(&config)
        }
        Some((cmd, rest)) if cmd == "passwd" => {
            let opts = options(rest, &["--config", "--hash-file"])?;
            let get = |flag: &str| opts.iter().find(|(f, _)| f == flag).map(|(_, v)| v.clone());
            let (file, warning) = passwd_target(
                get("--config"),
                get("--hash-file"),
                std::path::Path::new(DEFAULT_CONFIG),
            )?;
            if let Some(w) = warning {
                eprintln!("pfarm: {w}");
            }
            cred::run(&file)
        }
        Some((cmd, [])) if cmd == "--version" => {
            println!("{}", version::TEXT);
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pfarm: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn option_parsing() {
        assert_eq!(single_option(&v(&[]), "--config").unwrap(), None);
        assert_eq!(
            single_option(&v(&["--config", "x.toml"]), "--config").unwrap(),
            Some(PathBuf::from("x.toml"))
        );
        assert!(single_option(&v(&["--config"]), "--config").is_err());
        assert!(single_option(&v(&["--other", "x"]), "--config").is_err());
        assert!(run(&v(&[])).is_err());
        assert!(run(&v(&["bogus"])).is_err());
        assert!(run(&v(&["--version"])).is_ok());
        assert!(run(&v(&["--version", "x"])).is_err());
    }

    #[test]
    fn passwd_options() {
        let both = ["--config", "--hash-file"];
        assert!(options(&v(&[]), &both).unwrap().is_empty());
        let o = options(&v(&["--hash-file", "h", "--config", "c"]), &both).unwrap();
        assert_eq!(
            o,
            [
                ("--hash-file".to_string(), PathBuf::from("h")),
                ("--config".to_string(), PathBuf::from("c"))
            ]
        );
        assert!(options(&v(&["--config"]), &both).is_err());
        assert!(options(&v(&["--config", "a", "--config", "b"]), &both).is_err());
        assert!(options(&v(&["--other", "x"]), &both).is_err());
        assert!(run(&v(&["passwd", "--bogus", "x"])).is_err());
        assert!(USAGE.contains("pfarm passwd [--config PATH] [--hash-file PATH]"));
    }

    /// R040-S2: passwd writes the file the console reads.
    #[test]
    fn passwd_writes_the_hash_file_of_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent.toml");
        let old_path = "/etc/pfarm/admin.hash";
        let cfg = dir.path().join("pfarm.toml");
        std::fs::write(&cfg, format!("hash_file = \"{old_path}\"\n")).unwrap();
        // No config at the default place: the built-in default.
        assert_eq!(
            passwd_target(None, None, &absent).unwrap(),
            (PathBuf::from(config::DEFAULT_HASH_FILE), None)
        );
        // The default config, and --config: its hash_file.
        assert_eq!(
            passwd_target(None, None, &cfg).unwrap(),
            (PathBuf::from(old_path), None)
        );
        assert_eq!(
            passwd_target(Some(cfg.clone()), None, &absent).unwrap(),
            (PathBuf::from(old_path), None)
        );
        // --hash-file wins; a warning names both files when they differ.
        let (file, warning) =
            passwd_target(Some(cfg.clone()), Some("/tmp/x.hash".into()), &absent).unwrap();
        assert_eq!(file, PathBuf::from("/tmp/x.hash"));
        let w = warning.unwrap();
        assert!(w.contains("/tmp/x.hash") && w.contains(old_path), "{w}");
        assert!(w.contains(&cfg.display().to_string()), "{w}");
        assert_eq!(
            passwd_target(Some(cfg.clone()), Some(old_path.into()), &absent).unwrap(),
            (PathBuf::from(old_path), None)
        );
        let (_, w) = passwd_target(None, Some("/tmp/x.hash".into()), &absent).unwrap();
        assert!(w.unwrap().contains(config::DEFAULT_HASH_FILE));
        // A config that cannot be read or parsed is an error, not a silent default.
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "hash_file = [\n").unwrap();
        assert!(passwd_target(None, None, &bad).is_err());
        assert!(passwd_target(Some(absent.clone()), None, &absent).is_err());
        assert!(run(&v(&["passwd", "--config", bad.to_str().unwrap()])).is_err());
    }

    /// R040-N1: a default config whose existence cannot be checked is an error, never taken as
    /// absent (which would write the built-in default hash file instead).
    #[test]
    fn unreadable_default_config_is_an_error() {
        // A name the system refuses to look up (`exists` says false for it).
        let refused = std::path::Path::new("pfarm\0.toml");
        assert!(!refused.exists());
        let e = passwd_target(None, None, refused).unwrap_err();
        assert!(e.starts_with("cannot check "), "{e}");
        // --config does not look at the default place.
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("pfarm.toml");
        std::fs::write(&cfg, "hash_file = \"/tmp/x.hash\"\n").unwrap();
        assert!(passwd_target(Some(cfg), None, refused).is_ok());
        #[cfg(unix)]
        {
            // A path through a regular file: not "absent", an error.
            let file = dir.path().join("plain");
            std::fs::write(&file, "x").unwrap();
            let below = file.join("pfarm.toml");
            assert!(!below.exists());
            assert!(passwd_target(None, None, &below).is_err());
        }
    }
}
