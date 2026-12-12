//! Client for pfarm-helper: one request word per connection, one answer, 5 s in total.
//! The socket exists on Unix only; elsewhere every request reports "unavailable".

#![cfg_attr(not(unix), allow(dead_code))]

use std::path::Path;
use std::time::Duration;

/// Total time allowed for one request, connect to last byte.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Largest answer accepted (the helper sends at most the same).
pub const MAX_ANSWER: usize = 8 * 1024 * 1024;
const ERROR_PREFIX: &str = "error: ";

/// Turns the raw answer bytes into text, or the helper's error line into an error.
#[cfg_attr(not(unix), allow(dead_code))]
fn decode(bytes: Vec<u8>) -> Result<String, String> {
    let text = String::from_utf8(bytes).map_err(|_| "helper sent invalid text".to_string())?;
    match text.strip_prefix(ERROR_PREFIX) {
        Some(msg) => Err(format!("helper: {}", msg.trim_end())),
        None => Ok(text),
    }
}

#[cfg(unix)]
pub fn request(socket: &Path, word: &str) -> Result<String, String> {
    let start = std::time::Instant::now();
    let mut stream = connect_within(socket, TIMEOUT)?;
    let left = TIMEOUT.saturating_sub(start.elapsed());
    exchange(&mut stream, word, left, MAX_ANSWER)
}

/// Connects under a deadline: connect() on a full backlog can block, so it runs in
/// a thread and the caller stops waiting after `timeout`.
#[cfg(unix)]
fn connect_within(
    socket: &Path,
    timeout: Duration,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::net::UnixStream;
    let (tx, rx) = std::sync::mpsc::channel();
    let path = socket.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(UnixStream::connect(path));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(format!("cannot reach the helper ({})", e.kind())),
        Err(_) => Err("the helper did not answer in time".to_string()),
    }
}

#[cfg(not(unix))]
pub fn request(_socket: &Path, _word: &str) -> Result<String, String> {
    Err("the helper is unavailable on this system".to_string())
}

#[cfg(unix)]
fn exchange(
    stream: &mut std::os::unix::net::UnixStream,
    word: &str,
    timeout: Duration,
    limit: usize,
) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::time::Instant;
    let deadline = Instant::now() + timeout;
    let timed_out = || "the helper did not answer in time".to_string();
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{word}\n").as_bytes())
        .map_err(|e| format!("cannot talk to the helper ({})", e.kind()))?;
    let mut answer = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(timed_out)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                answer.extend_from_slice(&buf[..n]);
                if answer.len() > limit {
                    return Err("the helper's answer is too large".to_string());
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timed_out())
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read from the helper ({})", e.kind())),
        }
    }
    decode(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_line_becomes_error() {
        assert_eq!(decode(b"{}".to_vec()), Ok("{}".to_string()));
        assert_eq!(
            decode(b"error: unknown request\n".to_vec()),
            Err("helper: unknown request".to_string())
        );
        assert!(decode(vec![0xff, 0xfe]).is_err());
    }

    #[cfg(not(unix))]
    #[test]
    fn unavailable_off_unix() {
        assert!(request(Path::new("x"), "ruleset").is_err());
    }

    #[cfg(unix)]
    mod unix {
        use super::super::*;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        /// A stand-in helper that reads the request line and sends `reply`.
        fn serve(reply: Vec<u8>, hold_open: bool) -> UnixStream {
            let (client, mut server) = UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                let mut line = [0u8; 16];
                let n = server.read(&mut line).unwrap();
                assert_eq!(&line[..n], b"ruleset\n");
                server.write_all(&reply).unwrap();
                if hold_open {
                    std::thread::sleep(Duration::from_secs(2));
                }
            });
            client
        }

        #[test]
        fn reads_the_answer() {
            let mut c = serve(b"{\"nftables\":[]}".to_vec(), false);
            let out = exchange(&mut c, "ruleset", TIMEOUT, MAX_ANSWER).unwrap();
            assert_eq!(out, "{\"nftables\":[]}");
        }

        #[test]
        fn helper_error_is_reported() {
            let mut c = serve(b"error: command failed\n".to_vec(), false);
            let e = exchange(&mut c, "ruleset", TIMEOUT, MAX_ANSWER).unwrap_err();
            assert_eq!(e, "helper: command failed");
        }

        #[test]
        fn silent_helper_times_out() {
            let mut c = serve(Vec::new(), true);
            let started = std::time::Instant::now();
            let e = exchange(&mut c, "ruleset", Duration::from_millis(200), MAX_ANSWER);
            assert_eq!(e, Err("the helper did not answer in time".to_string()));
            assert!(started.elapsed() < Duration::from_secs(2));
        }

        #[test]
        fn oversize_answer_is_refused() {
            let mut c = serve(vec![b'x'; 5000], false);
            assert!(exchange(&mut c, "ruleset", TIMEOUT, 1000).is_err());
        }

        #[test]
        fn missing_socket_is_an_error() {
            let e = request(Path::new("/nonexistent/pfarm.sock"), "ruleset").unwrap_err();
            assert!(e.starts_with("cannot reach the helper"));
        }
    }
}
