//! HTTP/1.x: a request line at the start of a TCP stream, on any port (RFC 9112 section 3):
//! `method SP request-target SP HTTP-version CRLF`, with a method from RFC 9110 section 9 (and
//! PATCH, RFC 5789), a target of visible characters and the version `HTTP/1.` and a digit.
//! A bare LF ends the line too (RFC 9112 section 2.2 lets a recipient accept it).

use super::{prefix, Answer, Dissector};
use crate::engine::{Flow, Transport};

pub const DISSECTOR: Dissector = Dissector {
    name: "HTTP",
    transport: &[Transport::Tcp],
    detect,
};

/// Methods, each with its space.
const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"HEAD ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"CONNECT ",
    b"OPTIONS ",
    b"TRACE ",
    b"PATCH ",
];
/// Longest request line read before giving up.
const MAX_LINE: usize = 8192;

pub fn detect(_flow: &Flow, p: &[u8]) -> Answer {
    let mut more = false;
    for m in METHODS {
        match prefix(p, m) {
            Answer::Yes => return after_method(&p[m.len()..], m.len()),
            Answer::More => more = true,
            Answer::No => {}
        }
    }
    if more {
        Answer::More
    } else {
        Answer::No
    }
}

fn after_method(rest: &[u8], used: usize) -> Answer {
    let visible = |b: &u8| (0x21..=0x7e).contains(b);
    let target = rest.iter().take_while(|b| visible(b)).count();
    let Some(&stop) = rest.get(target) else {
        // The line goes on past the payload.
        return if used + target < MAX_LINE {
            Answer::More
        } else {
            Answer::No
        };
    };
    if target == 0 || stop != b' ' {
        return Answer::No;
    }
    let version = &rest[target + 1..];
    let want = b"HTTP/1.";
    match prefix(version, want) {
        Answer::Yes => {}
        other => return other,
    }
    match version.get(want.len()) {
        None => return Answer::More,
        Some(d) if d.is_ascii_digit() => {}
        Some(_) => return Answer::No,
    }
    match &version[want.len() + 1..] {
        [] | [b'\r'] => Answer::More,
        [b'\r', b'\n', ..] | [b'\n', ..] => Answer::Yes,
        _ => Answer::No,
    }
}

/// The payload starts with a whole HTTP/1.x request line.
pub fn is_request(p: &[u8]) -> bool {
    detect(&any_flow(), p) == Answer::Yes
}

fn any_flow() -> Flow {
    Flow {
        transport: Transport::Tcp,
        client_port: 0,
        server_port: 0,
        server: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines_are_http() {
        let f = any_flow();
        for ok in [
            &b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"[..],
            b"POST /api/v1/items?x=1 HTTP/1.0\r\n",
            b"OPTIONS * HTTP/1.1\r\n",
            b"CONNECT www.example.com:443 HTTP/1.1\r\n",
            b"HEAD /index.html HTTP/1.1\n",
            b"PATCH /a HTTP/1.1\r\n",
        ] {
            assert_eq!(
                detect(&f, ok),
                Answer::Yes,
                "{:?}",
                String::from_utf8_lossy(ok)
            );
            assert!(is_request(ok));
        }
        // Every cut of a request line before its end needs more.
        let line = b"GET /path HTTP/1.1\r\n";
        for cut in 1..line.len() {
            assert_eq!(detect(&f, &line[..cut]), Answer::More, "{cut}");
        }
    }

    #[test]
    fn the_trimmed_request_line_is_http() {
        // What the capture keeps: the request line up to its LF, no header lines.
        let f = any_flow();
        for line in [
            &b"GET /index.html HTTP/1.1\r\n"[..],
            b"POST /login HTTP/1.1\r\n",
            b"HEAD / HTTP/1.0\n",
        ] {
            assert_eq!(detect(&f, line), Answer::Yes);
            assert!(is_request(line));
        }
    }

    #[test]
    fn near_misses_are_not_http() {
        let f = any_flow();
        for bad in [
            // HTTP/2 has no request line; a lower-case method; a response; no target.
            &b"GET / HTTP/2.0\r\n"[..],
            b"get / HTTP/1.1\r\n",
            b"HTTP/1.1 200 OK\r\n",
            b"GET  HTTP/1.1\r\n",
            b"GET / HTTP/1.x\r\n",
            b"GET / HTTP/1.1 extra\r\n",
            b"GET /a\tb HTTP/1.1\r\n",
            b"GETX / HTTP/1.1\r\n",
            b"\x16\x03\x01",
        ] {
            assert_eq!(
                detect(&f, bad),
                Answer::No,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // A target that never ends.
        let mut long = b"GET /".to_vec();
        long.resize(MAX_LINE + 10, b'a');
        assert_eq!(detect(&f, &long), Answer::No);
    }
}
