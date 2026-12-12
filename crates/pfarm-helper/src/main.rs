//! pfarm-helper: the small privileged process. It listens on a Unix socket, reads one line and
//! answers only three fixed requests. The request text never reaches a command line.
//! pfArm comes with ABSOLUTELY NO WARRANTY.
//!
//! Usage: `pfarm-helper [--capture-if <IF>] [SOCKET_PATH]`.
//!
//! Protocol: the client sends `ruleset\n`, `conntrack\n` or `handshakes\n`. The answer is the
//! output of `nft -j list ruleset`, or the text of /proc/net/nf_conntrack (the `conntrack`
//! command only when that file does not exist), or the handshake packets captured since the
//! last `handshakes` answer, or one line starting with `error: `. The connection is closed after
//! the answer.
//!
//! Socket: SOCKET_PATH (default `/run/pfarm/helper.sock`) is created with mode 0660 and the
//! group of its directory. The deploy unit makes that directory owned by root and the pfarm
//! service's group, mode 0750 (or 0770), so only root and pfarm can reach the socket. The
//! helper refuses to start when the directory is readable or writable by others (o+r or o+w).
//!
//! `handshakes` answer (text): a header line `handshakes capture=<on|off|failed> packets=<N>
//! dropped=<D> evicted=<E>`, then N lines, each one captured IP packet (at most 1500 bytes,
//! from the IP header on, cleartext payloads trimmed to what the classifier needs) in lower-case
//! hex, oldest first. At most 2048 packets are held; when full, the oldest is dropped and
//! counted in D (drops since the last answer). At most 4 packets of one flow are held between
//! two answers; the rest are counted in E. Capture runs only with
//! `--capture-if <IF>` (it needs CAP_NET_RAW): a packet socket on IF with a kernel filter that
//! passes only the first-packet signatures pfarm's classifier reads (TLS ClientHellos, HTTP
//! request lines, SSH banners, WireGuard handshakes, OpenVPN hard resets, QUIC long headers,
//! IKEv2, STUN, one RTP header in 256, BitTorrent handshakes, uTP SYNs and DHT queries, RDP
//! connection requests, SMB negotiation, MQTT CONNECT; see `capture.rs`). Without it the answer
//! is always `capture=off` with no packets. A full answer is at most about 6.2 MB, under
//! `MAX_ANSWER` (a test checks it). The helper never parses or logs packet contents; pfarm
//! parses them, unprivileged.

// On non-Unix targets only the pure parts are built (so the laptop can test them).
#![cfg_attr(not(unix), allow(dead_code))]

mod capture;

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
/// The kernel's conntrack table (root only). Byte counters in it need
/// `net.netfilter.nf_conntrack_acct=1` on the router; the helper never changes that setting.
pub const CONNTRACK_PROC: &str = "/proc/net/nf_conntrack";
/// Used only when `CONNTRACK_PROC` does not exist; it prints the same line layout.
const CONNTRACK: &str = "/usr/sbin/conntrack";
/// Last line of a `conntrack` answer that was cut at `MAX_ANSWER`. It is not a flow line, so
/// parsers skip it; pfarm shows the sample as partial.
pub const TRUNCATED_MARKER: &str = "# pfarm-helper: truncated\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Ruleset,
    Conntrack,
    Handshakes,
}

impl Request {
    /// Exact match on the whole line; anything else is not a request.
    pub fn parse(line: &str) -> Option<Request> {
        match line.strip_suffix('\r').unwrap_or(line) {
            "ruleset" => Some(Request::Ruleset),
            "conntrack" => Some(Request::Conntrack),
            "handshakes" => Some(Request::Handshakes),
            _ => None,
        }
    }

    /// Fixed program and arguments for each request that runs one; nothing comes from the
    /// client. `handshakes` runs no command.
    pub fn command(self) -> Option<(&'static str, &'static [&'static str])> {
        match self {
            Request::Ruleset => Some((NFT, &["-j", "list", "ruleset"])),
            Request::Conntrack => Some((CONNTRACK, &["-L", "-o", "extended"])),
            Request::Handshakes => None,
        }
    }
}

/// Command-line options.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub socket: String,
    /// Capture handshakes on this interface.
    pub capture_if: Option<String>,
}

const USAGE: &str = "usage: pfarm-helper [--capture-if <IF>] [SOCKET_PATH]";

pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut socket = None;
    let mut capture_if = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--capture-if" if capture_if.is_none() => match it.next() {
                Some(name) if capture::valid_if_name(name) => capture_if = Some(name.clone()),
                _ => return Err(USAGE.to_string()),
            },
            s if !s.starts_with('-') && socket.is_none() => socket = Some(s.to_string()),
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(Args {
        socket: socket.unwrap_or_else(|| DEFAULT_SOCKET.to_string()),
        capture_if,
    })
}

/// The answer to `conntrack`: the fixed file `CONNTRACK_PROC`, read through `read` (path, limit),
/// or, only when that file does not exist, the fixed command through `run_command`.
pub fn conntrack_answer(
    read: &dyn Fn(&str, usize) -> std::io::Result<Vec<u8>>,
    run_command: &dyn Fn() -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let bytes = match read(CONNTRACK_PROC, MAX_ANSWER) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => run_command()?,
        Err(_) => return Err("cannot read the conntrack table".to_string()),
    };
    Ok(truncate_lines(bytes))
}

/// Text longer than `MAX_ANSWER` is cut after its last whole line that fits together with
/// `TRUNCATED_MARKER`, and the marker is appended. Shorter text is unchanged.
pub fn truncate_lines(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() <= MAX_ANSWER {
        return bytes;
    }
    bytes.truncate(MAX_ANSWER - TRUNCATED_MARKER.len());
    let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    bytes.truncate(keep);
    bytes.extend_from_slice(TRUNCATED_MARKER.as_bytes());
    bytes
}

/// The socket directory's mode is safe: others can neither read nor write it (so they cannot
/// list, replace or remove the socket). Search (o+x) alone is allowed; the socket's own mode
/// 0660 keeps others from connecting.
pub fn socket_dir_mode_ok(mode: u32) -> bool {
    mode & 0o006 == 0
}

/// Reads at most `limit + 1` bytes of `path`, so an over-large file is detected without
/// reading all of it.
pub fn read_capped(path: &str, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    std::fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut out)?;
    Ok(out)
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
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Instant;

    /// Runs `program` with `args` (no shell), keeps at most `limit` bytes of its output and
    /// stops it after `timeout`. Longer output is an error, or with `keep_partial` the first
    /// `limit + 1` bytes (the command is stopped).
    pub fn run_command(
        program: &str,
        args: &[&str],
        timeout: Duration,
        limit: usize,
        keep_partial: bool,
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
            Ok(Ok(buf)) => {
                let _ = child.kill();
                let _ = child.wait();
                if keep_partial {
                    Ok(buf)
                } else {
                    Err("answer too large".to_string())
                }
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

    pub fn run_request(request: Request, capture: &capture::Capture) -> Result<Vec<u8>, String> {
        let Some((program, args)) = request.command() else {
            return Ok(capture.answer()); // handshakes
        };
        match request {
            Request::Ruleset => run_command(program, args, COMMAND_TIMEOUT, MAX_ANSWER, false),
            _ => conntrack_answer(&read_capped, &|| {
                run_command(program, args, COMMAND_TIMEOUT, MAX_ANSWER, true)
            }),
        }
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

    /// The group of the socket's directory, after checking the directory: refused when others
    /// may read or write it (see [`socket_dir_mode_ok`]).
    pub fn socket_dir_group(path: &Path) -> Result<u32, String> {
        use std::os::unix::fs::MetadataExt;
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let meta = std::fs::metadata(dir)
            .map_err(|e| format!("cannot read the socket directory {}: {e}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!("{} is not a directory", dir.display()));
        }
        if !socket_dir_mode_ok(meta.mode()) {
            return Err(format!(
                "the socket directory {} is readable or writable by others (mode {:o}); \
                 refusing to start",
                dir.display(),
                meta.mode() & 0o7777
            ));
        }
        Ok(meta.gid())
    }

    /// Listens on `path`: mode 0660, group the socket directory's group (pfarm's), and only in
    /// a directory others cannot read or write.
    pub fn bind(path: &Path) -> Result<UnixListener, String> {
        let gid = socket_dir_group(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(path);
            }
        }
        // The mode comes from the bind itself (0o666 & !0o117 = 0o660), so there is no moment
        // when the socket has another mode and no path-based chmod that could follow a link.
        let bound = {
            // umask is process-wide: hold it for the bind call only, restore it at once, and
            // serialise the span so two binds in one process (tests) cannot restore a wrong
            // value. The helper binds in `main` before it starts any thread of its own.
            let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: umask only swaps the process file-mode creation mask; it cannot fail.
            let old = unsafe { libc::umask(0o117) };
            let bound = UnixListener::bind(path);
            // SAFETY: as above.
            unsafe { libc::umask(old) };
            bound
        };
        let listener = bound.map_err(|e| format!("cannot listen on {}: {e}", path.display()))?;
        set_group_no_follow(path, gid).map_err(|e| format!("cannot set socket group: {e}"))?;
        Ok(listener)
    }

    /// Serialises the short umask change in [`bind`].
    static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Sets the group of `path` itself, never of the file a symbolic link points to (lchown).
    pub fn set_group_no_follow(path: &Path, gid: u32) -> std::io::Result<()> {
        std::os::unix::fs::lchown(path, None, Some(gid))
    }

    /// Serves one connection at a time, forever. An accept error is logged and
    /// followed by a short pause, so a persistent one (EMFILE) cannot spin the CPU.
    pub fn serve(listener: &UnixListener, capture: &capture::Capture) {
        let run = |r: Request| run_request(r, capture);
        for incoming in listener.incoming() {
            match incoming {
                Ok(mut stream) => serve_connection(&mut stream, &run),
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
        use std::os::unix::fs::PermissionsExt;

        fn fake(request: Request) -> Result<Vec<u8>, String> {
            match request {
                Request::Ruleset => Ok(b"{\"nftables\":[]}".to_vec()),
                Request::Conntrack => Ok(b"tcp 6 ESTABLISHED\n".to_vec()),
                Request::Handshakes => {
                    Ok(b"handshakes capture=off packets=0 dropped=0 evicted=0\n".to_vec())
                }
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
            assert_eq!(
                exchange(b"handshakes\n"),
                b"handshakes capture=off packets=0 dropped=0 evicted=0\n"
            );
        }

        #[test]
        fn handshakes_runs_no_command_and_drains_the_ring() {
            let capture = capture::Capture::new(capture::State::On);
            capture.ring.lock().unwrap().push(&[0x45, 0, 0, 20]);
            let out = run_request(Request::Handshakes, &capture).unwrap();
            assert_eq!(
                out,
                b"handshakes capture=on packets=1 dropped=0 evicted=0\n45000014\n"
            );
            let out = run_request(Request::Handshakes, &capture).unwrap();
            assert_eq!(
                out,
                b"handshakes capture=on packets=0 dropped=0 evicted=0\n"
            );
            let off = capture::Capture::new(capture::State::Off);
            let out = run_request(Request::Handshakes, &off).unwrap();
            assert_eq!(
                out,
                b"handshakes capture=off packets=0 dropped=0 evicted=0\n"
            );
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
                false,
            );
            assert_eq!(out, Err("answer too large".to_string()));
            let out = run_command(
                "sh",
                &["-c", "head -c 5000 /dev/zero"],
                COMMAND_TIMEOUT,
                100,
                true,
            );
            assert_eq!(out.map(|b| b.len()), Ok(101));
            let out = run_command("sh", &["-c", "printf abc"], COMMAND_TIMEOUT, 100, false);
            assert_eq!(out, Ok(b"abc".to_vec()));
        }

        #[test]
        fn slow_command_is_stopped() {
            let started = Instant::now();
            let out = run_command(
                "sh",
                &["-c", "sleep 30"],
                Duration::from_millis(200),
                100,
                false,
            );
            assert_eq!(out, Err("command timed out".to_string()));
            assert!(started.elapsed() < Duration::from_secs(10));
        }

        #[test]
        fn failing_or_missing_command_is_an_error() {
            assert!(run_command("sh", &["-c", "exit 3"], COMMAND_TIMEOUT, 100, false).is_err());
            assert!(run_command("/nonexistent/pfarm-x", &[], COMMAND_TIMEOUT, 100, false).is_err());
        }

        fn private_dir(name: &str, mode: u32) -> std::path::PathBuf {
            let dir =
                std::env::temp_dir().join(format!("pfarm-helper-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            dir
        }

        #[test]
        fn socket_is_bound_and_replaced() {
            use std::os::unix::fs::MetadataExt;
            let dir = private_dir("bind", 0o750);
            let path = dir.join("h.sock");
            drop(bind(&path).unwrap());
            // A stale socket file from an earlier run is replaced.
            let listener = bind(&path).unwrap();
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o660);
            // The socket's group is the directory's group (pfarm's, set by the deploy unit).
            assert_eq!(meta.gid(), std::fs::metadata(&dir).unwrap().gid());
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn bind_restores_the_umask() {
            let dir = private_dir("umask", 0o750);
            // SAFETY: reads the mask by swapping it; held under the same lock as `bind`.
            let read_umask = || {
                let _g = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                unsafe {
                    let m = libc::umask(0o022);
                    libc::umask(m);
                    m
                }
            };
            let before = read_umask();
            drop(bind(&dir.join("h.sock")).unwrap());
            assert_eq!(read_umask(), before);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn group_step_does_not_follow_a_symbolic_link() {
            use std::os::unix::fs::MetadataExt;
            let dir = private_dir("lchown", 0o700);
            let target = dir.join("other");
            std::fs::write(&target, b"x").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
            let link = dir.join("h.sock");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let before = std::fs::metadata(&target).unwrap();
            // A group other than the target's, if this process may use one.
            let mut gid = before.gid();
            let mut groups = [0 as libc::gid_t; 64];
            // SAFETY: the buffer holds 64 entries, as told to getgroups.
            let n = unsafe { libc::getgroups(64, groups.as_mut_ptr()) };
            if let Some(g) = groups[..n.max(0) as usize].iter().find(|g| **g != gid) {
                gid = *g;
            } else if unsafe { libc::geteuid() } == 0 {
                gid = gid.wrapping_add(1);
            }
            let _ = set_group_no_follow(&link, gid);
            let after = std::fs::metadata(&target).unwrap();
            assert_eq!(after.gid(), before.gid());
            assert_eq!(after.uid(), before.uid());
            assert_eq!(after.mode(), before.mode());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn refuses_a_socket_directory_open_to_others() {
            for (i, mode) in [0o755, 0o757, 0o752, 0o1777, 0o704].into_iter().enumerate() {
                let dir = private_dir(&format!("open{i}"), mode);
                let path = dir.join("h.sock");
                let err = bind(&path).unwrap_err();
                assert!(err.contains("refusing to start"), "{mode:o}: {err}");
                // Nothing was created.
                assert!(std::fs::symlink_metadata(&path).is_err(), "{mode:o}");
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                let _ = std::fs::remove_dir_all(&dir);
            }
            for (i, mode) in [0o700, 0o750, 0o770, 0o751].into_iter().enumerate() {
                let dir = private_dir(&format!("ok{i}"), mode);
                assert!(bind(&dir.join("h.sock")).is_ok(), "{mode:o}");
                let _ = std::fs::remove_dir_all(&dir);
            }
            // A missing directory is an error too.
            assert!(bind(Path::new("/nonexistent/pfarm/h.sock")).is_err());
        }
    }
}

#[cfg(unix)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::FAILURE;
        }
    };
    // The socket first: a directory others can read or write stops the helper before capture.
    let listener = match unix::bind(std::path::Path::new(&args.socket)) {
        Ok(listener) => listener,
        Err(msg) => {
            eprintln!("pfarm-helper: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let capture = match &args.capture_if {
        Some(name) => capture::start(name),
        None => capture::Capture::new(capture::State::Off),
    };
    unix::serve(&listener, &capture);
    ExitCode::SUCCESS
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
    fn only_three_exact_words_parse() {
        assert_eq!(Request::parse("ruleset"), Some(Request::Ruleset));
        assert_eq!(Request::parse("conntrack"), Some(Request::Conntrack));
        assert_eq!(Request::parse("handshakes"), Some(Request::Handshakes));
        assert_eq!(Request::parse("handshakes\r"), Some(Request::Handshakes));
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
            "handshake",
            "handshakes ",
            "Handshakes",
            "handshakes eth0",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn commands_are_fixed() {
        assert_eq!(
            Request::Ruleset.command(),
            Some(("/usr/sbin/nft", &["-j", "list", "ruleset"][..]))
        );
        assert_eq!(
            Request::Conntrack.command(),
            Some(("/usr/sbin/conntrack", &["-L", "-o", "extended"][..]))
        );
        assert_eq!(Request::Handshakes.command(), None);
    }

    #[test]
    fn capture_only_with_capture_if() {
        let args = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            args(&[]),
            Ok(Args {
                socket: DEFAULT_SOCKET.to_string(),
                capture_if: None
            })
        );
        assert_eq!(
            args(&["/tmp/h.sock"]),
            Ok(Args {
                socket: "/tmp/h.sock".to_string(),
                capture_if: None
            })
        );
        assert_eq!(
            args(&["--capture-if", "br-lan", "/tmp/h.sock"]),
            Ok(Args {
                socket: "/tmp/h.sock".to_string(),
                capture_if: Some("br-lan".to_string())
            })
        );
        assert_eq!(
            args(&["/tmp/h.sock", "--capture-if", "eth1"]).map(|a| a.capture_if),
            Ok(Some("eth1".to_string()))
        );
        for bad in [
            &["--capture-if"][..],
            &["--capture-if", "bad name"],
            &["--capture-if", "eth0;id"],
            &["--capture-if", "eth0", "--capture-if", "eth1"],
            &["a.sock", "b.sock"],
            &["--other"],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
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

    const CONNTRACK_FIXTURE: &str = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=51000 dport=443 packets=10 bytes=1200 src=203.0.113.5 dst=198.51.100.2 sport=443 dport=51000 packets=12 bytes=15000 [ASSURED] mark=0 zone=0 use=2\n";

    #[test]
    fn conntrack_reads_the_fixed_proc_file() {
        let seen = std::cell::RefCell::new(Vec::new());
        let read = |path: &str, limit: usize| {
            seen.borrow_mut().push((path.to_string(), limit));
            Ok(CONNTRACK_FIXTURE.as_bytes().to_vec())
        };
        let never = || -> Result<Vec<u8>, String> { panic!("command must not run") };
        let run = |r: Request| match r {
            Request::Conntrack => conntrack_answer(&read, &never),
            _ => panic!("wrong request"),
        };
        assert_eq!(
            answer(Some(b"conntrack"), &run),
            CONNTRACK_FIXTURE.as_bytes()
        );
        assert_eq!(
            *seen.borrow(),
            vec![("/proc/net/nf_conntrack".to_string(), MAX_ANSWER)]
        );
    }

    #[test]
    fn conntrack_command_runs_only_when_the_file_is_missing() {
        let missing = |_: &str, _: usize| -> std::io::Result<Vec<u8>> {
            Err(std::io::ErrorKind::NotFound.into())
        };
        let ran = std::cell::Cell::new(0);
        let cmd = || {
            ran.set(ran.get() + 1);
            Ok(CONNTRACK_FIXTURE.as_bytes().to_vec())
        };
        assert_eq!(
            conntrack_answer(&missing, &cmd),
            Ok(CONNTRACK_FIXTURE.as_bytes().to_vec())
        );
        assert_eq!(ran.get(), 1);
        // Any other read error is reported; the command does not run.
        let denied = |_: &str, _: usize| -> std::io::Result<Vec<u8>> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        };
        assert_eq!(
            conntrack_answer(&denied, &cmd),
            Err("cannot read the conntrack table".to_string())
        );
        assert_eq!(ran.get(), 1);
        let run = |_: Request| conntrack_answer(&denied, &cmd);
        assert_eq!(
            answer(Some(b"conntrack"), &run),
            b"error: cannot read the conntrack table\n"
        );
    }

    #[test]
    fn conntrack_file_is_capped() {
        // An over-large table is cut at a line boundary and marked, not refused.
        let line = CONNTRACK_FIXTURE.as_bytes();
        let big = |_: &str, limit: usize| {
            Ok(line
                .iter()
                .copied()
                .cycle()
                .take(limit + 1)
                .collect::<Vec<u8>>())
        };
        let never = || -> Result<Vec<u8>, String> { panic!("command must not run") };
        let out = conntrack_answer(&big, &never).unwrap();
        assert!(out.len() <= MAX_ANSWER);
        assert!(out.ends_with(TRUNCATED_MARKER.as_bytes()));
        let body = &out[..out.len() - TRUNCATED_MARKER.len()];
        assert_eq!(body.len() % line.len(), 0, "cut inside a line");
        assert!(body.chunks(line.len()).all(|c| c == line));
        let run = |_: Request| conntrack_answer(&big, &never);
        assert_eq!(answer(Some(b"conntrack"), &run), out);
        // The command's output is cut the same way.
        let missing = |_: &str, _: usize| -> std::io::Result<Vec<u8>> {
            Err(std::io::ErrorKind::NotFound.into())
        };
        let big_cmd = || Ok(line.iter().copied().cycle().take(MAX_ANSWER + 1).collect());
        assert_eq!(conntrack_answer(&missing, &big_cmd).unwrap(), out);
        // Text that fits is unchanged.
        assert_eq!(truncate_lines(line.to_vec()), line);
        let dir = tempdir();
        let path = dir.join("ct");
        std::fs::write(&path, vec![b'y'; 100]).unwrap();
        let p = path.to_str().unwrap();
        assert_eq!(read_capped(p, 10).unwrap().len(), 11);
        assert_eq!(read_capped(p, 1000).unwrap().len(), 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempdir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pfarm-helper-ct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn socket_directory_must_be_closed_to_others() {
        for ok in [0o40700, 0o40750, 0o40770, 0o40751, 0o42750] {
            assert!(socket_dir_mode_ok(ok), "{ok:o}");
        }
        for bad in [0o40755, 0o40757, 0o40752, 0o41777, 0o40704, 0o40702] {
            assert!(!socket_dir_mode_ok(bad), "{bad:o}");
        }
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
