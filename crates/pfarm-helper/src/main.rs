//! pfarm-helper: the small privileged process. It listens on a Unix socket, reads one line and
//! answers only two fixed requests. The request text never reaches a command line.
//! pfArm comes with ABSOLUTELY NO WARRANTY.
//!
//! Protocol: the client sends `ruleset\n` or `conntrack\n`. The answer is the command output,
//! or one line starting with `error: `. The connection is closed after the answer.

// On non-Unix targets only the pure parts are built (so the laptop can test them).
#![cfg_attr(not(unix), allow(dead_code))]

use std::process::ExitCode;
use std::time::Duration;

/// Longest answer the helper sends, in bytes.
pub const MAX_ANSWER: usize = 8 * 1024 * 1024;
/// Longest time one command may run, and one client may take to send its line.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest request line (without the newline).
const MAX_REQUEST: usize = 32;
const DEFAULT_SOCKET: &str = "/run/pfarm/helper.sock";
const ERROR_PREFIX: &str = "error: ";

const NFT: &str = "/usr/sbin/nft";
/// Byte counters in this output need `net.netfilter.nf_conntrack_acct=1` on the router;
/// the helper never changes that setting.
const CONNTRACK: &str = "/usr/sbin/conntrack";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Ruleset,
    Conntrack,
}

impl Request {
    /// Exact match on the whole line; anything else is not a request.
    pub fn parse(line: &str) -> Option<Request> {
        match line.strip_suffix('\r').unwrap_or(line) {
            "ruleset" => Some(Request::Ruleset),
            "conntrack" => Some(Request::Conntrack),
            _ => None,
        }
    }

    /// Fixed program and arguments for each request; nothing comes from the client.
    pub fn command(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Request::Ruleset => (NFT, &["-j", "list", "ruleset"]),
            Request::Conntrack => (CONNTRACK, &["-L", "-o", "extended"]),
        }
    }
}

fn error_line(msg: &str) -> Vec<u8> {
    format!("{ERROR_PREFIX}{msg}\n").into_bytes()
}

/// Turns a request line into the bytes to send back.
pub fn answer(line: Option<&[u8]>, run: &dyn Fn(Request) -> Result<Vec<u8>, String>) -> Vec<u8> {
    let request = line
        .and_then(|l| std::str::from_utf8(l).ok())
        .and_then(Request::parse);
    let Some(request) = request else {
        return error_line("unknown request");
    };
    match run(request) {
        Ok(out) if out.len() > MAX_ANSWER => error_line("answer too large"),
        Ok(out) if out.starts_with(ERROR_PREFIX.as_bytes()) => error_line("bad command output"),
        Ok(out) => out,
        Err(msg) => error_line(&msg),
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Instant;

    /// Runs `program` with `args` (no shell), keeps at most `limit` bytes of its output and
    /// stops it after `timeout`.
    pub fn run_command(
        program: &str,
        args: &[&str],
        timeout: Duration,
        limit: usize,
    ) -> Result<Vec<u8>, String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "cannot start command".to_string())?;
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cannot read command output".to_string());
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let result = stdout
                .take(limit as u64 + 1)
                .read_to_end(&mut buf)
                .map(|_| buf);
            let _ = tx.send(result);
        });
        match rx.recv_timeout(timeout) {
            Ok(Ok(buf)) if buf.len() <= limit => match child.wait() {
                Ok(status) if status.success() => Ok(buf),
                _ => Err("command failed".to_string()),
            },
            Ok(Ok(_)) => {
                let _ = child.kill();
                let _ = child.wait();
                Err("answer too large".to_string())
            }
            Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                Err("cannot read command output".to_string())
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                Err("command timed out".to_string())
            }
        }
    }

    pub fn run_request(request: Request) -> Result<Vec<u8>, String> {
        let (program, args) = request.command();
        run_command(program, args, COMMAND_TIMEOUT, MAX_ANSWER)
    }

    /// Reads one line (without its newline), within `timeout` in total and `MAX_REQUEST` bytes.
    fn read_request(stream: &mut UnixStream, timeout: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut line = Vec::new();
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            if left.is_zero() {
                return None;
            }
            stream.set_read_timeout(Some(left)).ok()?;
            let mut byte = [0u8; 1];
            match stream.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => return Some(line),
                Ok(1) if line.len() < MAX_REQUEST => line.push(byte[0]),
                _ => return None,
            }
        }
    }

    /// One request, one answer, then the connection is closed (dropped by the caller).
    pub fn serve_connection(
        stream: &mut UnixStream,
        run: &dyn Fn(Request) -> Result<Vec<u8>, String>,
    ) {
        let line = read_request(stream, COMMAND_TIMEOUT);
        let out = answer(line.as_deref(), run);
        let _ = stream.set_write_timeout(Some(COMMAND_TIMEOUT));
        let _ = stream.write_all(&out);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }

    pub fn bind(path: &Path) -> Result<UnixListener, String> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(path);
            }
        }
        let listener = UnixListener::bind(path)
            .map_err(|e| format!("cannot listen on {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| format!("cannot set socket mode: {e}"))?;
        Ok(listener)
    }

    /// Serves one connection at a time, forever. An accept error is logged and
    /// followed by a short pause, so a persistent one (EMFILE) cannot spin the CPU.
    pub fn serve(listener: &UnixListener) {
        for incoming in listener.incoming() {
            match incoming {
                Ok(mut stream) => serve_connection(&mut stream, &run_request),
                Err(e) => {
                    eprintln!("pfarm-helper: accept failed: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn fake(request: Request) -> Result<Vec<u8>, String> {
            match request {
                Request::Ruleset => Ok(b"{\"nftables\":[]}".to_vec()),
                Request::Conntrack => Ok(b"tcp 6 ESTABLISHED\n".to_vec()),
            }
        }

        fn exchange(input: &[u8]) -> Vec<u8> {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            client.write_all(input).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let t = std::thread::spawn(move || serve_connection(&mut server, &fake));
            let mut out = Vec::new();
            client.read_to_end(&mut out).unwrap();
            t.join().unwrap();
            out
        }

        #[test]
        fn answers_both_requests_and_closes() {
            assert_eq!(exchange(b"ruleset\n"), b"{\"nftables\":[]}");
            assert_eq!(exchange(b"conntrack\n"), b"tcp 6 ESTABLISHED\n");
        }

        #[test]
        fn other_requests_get_an_error_line() {
            for input in [
                &b"ls\n"[..],
                b"ruleset extra\n",
                b"; reboot\n",
                b"Ruleset\n",
                b"\n",
                b"ruleset", // no newline: connection closes
            ] {
                let out = exchange(input);
                assert!(out.starts_with(b"error: "), "{input:?}");
                assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 1);
            }
        }

        #[test]
        fn over_long_request_line_is_refused() {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            client.write_all(&[b'a'; 100]).unwrap();
            assert_eq!(read_request(&mut server, COMMAND_TIMEOUT), None);
        }

        #[test]
        fn silent_client_times_out() {
            let (mut server, _client) = UnixStream::pair().unwrap();
            assert_eq!(read_request(&mut server, Duration::from_millis(100)), None);
        }

        #[test]
        fn command_output_is_capped() {
            let out = run_command(
                "sh",
                &["-c", "head -c 5000 /dev/zero"],
                COMMAND_TIMEOUT,
                100,
            );
            assert_eq!(out, Err("answer too large".to_string()));
            let out = run_command("sh", &["-c", "printf abc"], COMMAND_TIMEOUT, 100);
            assert_eq!(out, Ok(b"abc".to_vec()));
        }

        #[test]
        fn slow_command_is_stopped() {
            let started = Instant::now();
            let out = run_command("sh", &["-c", "sleep 30"], Duration::from_millis(200), 100);
            assert_eq!(out, Err("command timed out".to_string()));
            assert!(started.elapsed() < Duration::from_secs(10));
        }

        #[test]
        fn failing_or_missing_command_is_an_error() {
            assert!(run_command("sh", &["-c", "exit 3"], COMMAND_TIMEOUT, 100).is_err());
            assert!(run_command("/nonexistent/pfarm-x", &[], COMMAND_TIMEOUT, 100).is_err());
        }

        #[test]
        fn socket_is_bound_and_replaced() {
            let dir = std::env::temp_dir().join(format!("pfarm-helper-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("h.sock");
            drop(bind(&path).unwrap());
            // A stale socket file from an earlier run is replaced.
            let listener = bind(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o660);
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = match args.as_slice() {
        [] => DEFAULT_SOCKET.to_string(),
        [p] => p.clone(),
        _ => {
            eprintln!("usage: pfarm-helper [SOCKET_PATH]");
            return ExitCode::FAILURE;
        }
    };
    match unix::bind(std::path::Path::new(&path)) {
        Ok(listener) => {
            unix::serve(&listener);
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("pfarm-helper: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("pfarm-helper: runs on Unix systems only");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(r: Request) -> Result<Vec<u8>, String> {
        Ok(format!("{r:?}").into_bytes())
    }

    #[test]
    fn only_two_exact_words_parse() {
        assert_eq!(Request::parse("ruleset"), Some(Request::Ruleset));
        assert_eq!(Request::parse("conntrack"), Some(Request::Conntrack));
        assert_eq!(Request::parse("ruleset\r"), Some(Request::Ruleset));
        for bad in [
            "",
            " ruleset",
            "ruleset ",
            "RULESET",
            "ruleset;id",
            "ruleset conntrack",
            "-L",
            "$(id)",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn commands_are_fixed() {
        assert_eq!(
            Request::Ruleset.command(),
            ("/usr/sbin/nft", &["-j", "list", "ruleset"][..])
        );
        assert_eq!(
            Request::Conntrack.command(),
            ("/usr/sbin/conntrack", &["-L", "-o", "extended"][..])
        );
    }

    #[test]
    fn unknown_request_never_runs_anything() {
        let never = |_: Request| -> Result<Vec<u8>, String> { panic!("must not run") };
        for line in [Some(&b"rm -rf /"[..]), Some(b"\xff\xfe"), None] {
            assert_eq!(answer(line, &never), b"error: unknown request\n");
        }
    }

    #[test]
    fn answers_and_errors() {
        assert_eq!(answer(Some(b"ruleset"), &ok), b"Ruleset");
        assert_eq!(
            answer(Some(b"conntrack"), &|_| Err("command failed".to_string())),
            b"error: command failed\n"
        );
    }

    #[test]
    fn answer_is_limited_to_8_mib() {
        let big = |_: Request| Ok(vec![b'x'; MAX_ANSWER + 1]);
        assert_eq!(answer(Some(b"ruleset"), &big), b"error: answer too large\n");
        let exact = |_: Request| Ok(vec![b'x'; MAX_ANSWER]);
        assert_eq!(answer(Some(b"ruleset"), &exact).len(), MAX_ANSWER);
        assert_eq!(MAX_ANSWER, 8_388_608);
        assert_eq!(COMMAND_TIMEOUT, Duration::from_secs(5));
    }
}
