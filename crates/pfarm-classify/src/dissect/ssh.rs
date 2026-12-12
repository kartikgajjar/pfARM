//! SSH: the identification string at the start of a TCP stream, from either side (RFC 4253
//! section 4.2): `SSH-protoversion-softwareversion SP comments CR LF`, at most 255 characters
//! with the CR LF. The protocol version is `2.0`, or `1.99` from a server that also speaks the
//! old protocol (section 5.1). The software version is printable US-ASCII without spaces or
//! minus signs. A bare LF ends the line too (some old implementations send it).

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "SSH",
    transport: &[Transport::Tcp],
    detect,
};

/// Longest identification line, with its CR LF.
const MAX_LINE: usize = 255;

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    match prefix(p, b"SSH-") {
        Answer::Yes => {}
        other => return other,
    }
    let rest = &p[4..];
    let version = match (prefix(rest, b"2.0-"), prefix(rest, b"1.99-")) {
        (Answer::Yes, _) => 4,
        (_, Answer::Yes) => 5,
        (Answer::More, _) | (_, Answer::More) => return Answer::More,
        _ => return Answer::No,
    };
    let line = &rest[version..];
    let software = line
        .iter()
        .take_while(|b| (0x21..=0x7e).contains(*b) && **b != b'-')
        .count();
    let used = 4 + version + software;
    let tail = &line[software..];
    let Some(&stop) = tail.first() else {
        return if used < MAX_LINE {
            Answer::More
        } else {
            Answer::No
        };
    };
    if software == 0 {
        return Answer::No;
    }
    // After the software version: CR LF, LF, or a space and comments up to CR LF.
    let end = match stop {
        b' ' => tail.iter().position(|b| *b == b'\n'),
        b'\r' | b'\n' => {
            let i = usize::from(stop == b'\r');
            (tail.len() > i).then_some(i)
        }
        _ => return Answer::No,
    };
    match end {
        Some(i) if used + i < MAX_LINE => {
            let line_end = &tail[..i];
            let printable = line_end
                .iter()
                .enumerate()
                .all(|(j, b)| (0x20..=0x7e).contains(b) || (*b == b'\r' && j + 1 == i));
            if printable && tail[i] == b'\n' {
                Answer::Yes
            } else {
                Answer::No
            }
        }
        Some(_) => Answer::No,
        None if used + tail.len() < MAX_LINE => Answer::More,
        None => Answer::No,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Flow {
        Flow {
            transport: Transport::Tcp,
            client_port: 50000,
            server_port: 22,
            server: "198.51.100.1".parse().unwrap(),
        }
    }

    #[test]
    fn identification_strings_are_ssh() {
        for ok in [
            &b"SSH-2.0-OpenSSH_9.6\r\n"[..],
            b"SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n",
            b"SSH-1.99-Example_1.0\r\n",
            b"SSH-2.0-dropbear_2022.83\n",
            b"SSH-2.0-x\r\n\x00\x00\x01\x14\x0a\x14",
        ] {
            assert_eq!(
                detect(&flow(), ok),
                Answer::Yes,
                "{:?}",
                String::from_utf8_lossy(ok)
            );
        }
        let line = b"SSH-2.0-OpenSSH_9.6 comment\r\n";
        for cut in 0..line.len() {
            assert_eq!(detect(&flow(), &line[..cut]), Answer::More, "{cut}");
        }
    }

    #[test]
    fn near_misses_are_not_ssh() {
        for bad in [
            // The old protocol only; no software version; a minus in it; a control byte; a
            // lower-case start; CR without LF.
            &b"SSH-1.5-OldServer\r\n"[..],
            b"SSH-2.0-\r\n",
            b"SSH-2.0OpenSSH\r\n",
            b"SSH-2.0-Open-SSH\r\n",
            b"SSH-2.0-a\x01b\r\n",
            b"ssh-2.0-OpenSSH_9.6\r\n",
            b"SSH-2.0-OpenSSH\rX",
            b"SSH-2.0-x comment\x07\r\n",
            b"GET / HTTP/1.1\r\n",
        ] {
            assert_eq!(
                detect(&flow(), bad),
                Answer::No,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // Longer than 255 characters.
        let mut long = b"SSH-2.0-".to_vec();
        long.resize(300, b'a');
        long.extend_from_slice(b"\r\n");
        assert_eq!(detect(&flow(), &long), Answer::No);
        let mut long_comment = b"SSH-2.0-x ".to_vec();
        long_comment.resize(300, b'c');
        assert_eq!(detect(&flow(), &long_comment), Answer::No);
    }
}
