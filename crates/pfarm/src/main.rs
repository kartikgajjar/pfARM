//! pfArm: read-only router console. Comes with ABSOLUTELY NO WARRANTY.

mod apps;
mod config;
mod conntrack;
mod cred;
mod daily;
mod devices;
mod dnslog;
mod handshakes;
mod health;
mod helper_client;
mod history;
mod netdev;
mod rdns;
mod rules;
mod server;
mod tls;
mod traffic;
mod trends;
mod version;
mod web;

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:\n  pfarm serve [--config PATH]\n  pfarm passwd [--hash-file PATH]\n  pfarm --version\n\npfArm comes with ABSOLUTELY NO WARRANTY.";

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
            let file = single_option(rest, "--hash-file")?
                .unwrap_or_else(|| PathBuf::from(config::DEFAULT_HASH_FILE));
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
}
