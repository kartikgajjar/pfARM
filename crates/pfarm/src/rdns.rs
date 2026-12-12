//! Reverse DNS (PTR) names for destinations with no DNS answer in the query log: a minimal
//! UDP client for the router's own resolver, at most `MAX_PER_SAMPLE` names per sample within
//! one 1 s deadline, and a bounded cache (failures are cached too).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Most lookups in one sample.
pub const MAX_PER_SAMPLE: usize = 50;
/// Time allowed for all the lookups of one sample.
pub const TIMEOUT: Duration = Duration::from_secs(1);
/// The resolver on the router (Pi-hole).
pub const RESOLVER: &str = "127.0.0.1:53";
/// Most cached results (two halves of this size each at most).
pub const MAX_CACHE: usize = 4096;
const PTR: u16 = 12;

/// `d.c.b.a.in-addr.arpa` or the nibble form under `ip6.arpa`.
pub fn ptr_name(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let mut s = String::with_capacity(72);
            for b in a.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// A recursive PTR query for `ip` with message id `id`.
pub fn query(id: u16, ip: &IpAddr) -> Vec<u8> {
    let mut q = Vec::with_capacity(96);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in ptr_name(ip).split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&PTR.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// Reads a (possibly compressed) name at `at`. Returns the name and the offset after it.
fn read_name(m: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *m.get(at)? as usize;
        if len & 0xc0 == 0xc0 {
            let ptr = (u16_at(m, at)? & 0x3fff) as usize;
            end.get_or_insert(at + 2);
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            at = ptr;
        } else if len == 0 {
            return Some((name, end.unwrap_or(at + 1)));
        } else {
            let label = m.get(at + 1..at + 1 + len)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(std::str::from_utf8(label).ok()?);
            if name.len() > 255 {
                return None;
            }
            at += 1 + len;
        }
    }
}

/// The id and the first PTR name of an answer; `Some((id, None))` for an answer without one.
pub fn parse_answer(m: &[u8]) -> Option<(u16, Option<String>)> {
    let id = u16_at(m, 0)?;
    let flags = u16_at(m, 2)?;
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    let qd = u16_at(m, 4)?;
    let an = u16_at(m, 6)?;
    if flags & 0x000f != 0 {
        return Some((id, None));
    }
    let mut at = 12;
    for _ in 0..qd {
        at = read_name(m, at)?.1 + 4;
    }
    for _ in 0..an {
        let next = read_name(m, at)?.1;
        let rtype = u16_at(m, next)?;
        let rdlen = u16_at(m, next + 8)? as usize;
        let data = next + 10;
        if rtype == PTR {
            let (name, _) = read_name(m, data)?;
            return Some((id, Some(name.to_ascii_lowercase())));
        }
        at = data + rdlen;
    }
    Some((id, None))
}

/// Asks `resolver` for the PTR names of `ips` at once and waits until all answered or `timeout`.
/// Addresses with no answer in time come back as None.
pub fn resolve(
    resolver: SocketAddr,
    ips: &[IpAddr],
    timeout: Duration,
) -> Vec<(IpAddr, Option<String>)> {
    let mut out: Vec<(IpAddr, Option<String>)> = ips.iter().map(|ip| (*ip, None)).collect();
    let bind: SocketAddr = if resolver.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let Ok(sock) = UdpSocket::bind(bind) else {
        return out;
    };
    if sock.connect(resolver).is_err() {
        return out;
    }
    let base: u16 = {
        let mut b = [0u8; 2];
        let _ = getrandom::fill(&mut b);
        u16::from_be_bytes(b)
    };
    for (i, ip) in ips.iter().enumerate() {
        let _ = sock.send(&query(base.wrapping_add(i as u16), ip));
    }
    let deadline = Instant::now() + timeout;
    let mut left = ips.len();
    let mut done = vec![false; ips.len()];
    let mut buf = [0u8; 1500];
    while left > 0 {
        let Some(wait) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        if sock.set_read_timeout(Some(wait)).is_err() {
            break;
        }
        let Ok(n) = sock.recv(&mut buf) else {
            break;
        };
        if let Some((id, name)) = parse_answer(&buf[..n]) {
            let i = id.wrapping_sub(base) as usize;
            if i < out.len() && !done[i] {
                done[i] = true;
                out[i].1 = name;
                left -= 1;
            }
        }
    }
    out
}

/// Results of earlier lookups, bounded like the DNS answer map.
#[derive(Debug, Default)]
pub struct RdnsCache {
    new: HashMap<IpAddr, Option<String>>,
    old: HashMap<IpAddr, Option<String>>,
}

impl RdnsCache {
    /// Some(result) when looked up before.
    pub fn get(&self, ip: &IpAddr) -> Option<Option<&str>> {
        self.new
            .get(ip)
            .or_else(|| self.old.get(ip))
            .map(|r| r.as_deref())
    }

    pub fn insert(&mut self, ip: IpAddr, name: Option<String>) {
        if !self.new.contains_key(&ip) && self.new.len() >= MAX_CACHE / 2 {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(ip, name);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.new.len() + self.old.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ptr_names() {
        assert_eq!(ptr_name(&ip("203.0.113.5")), "5.113.0.203.in-addr.arpa");
        let v6 = ptr_name(&ip("2001:db8::1"));
        assert!(v6.starts_with("1.0.0.0.0.0.0.0."));
        assert!(v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
        assert_eq!(v6.split('.').count(), 34);
    }

    /// A response to `query(id, ip)` with one PTR answer, the owner name compressed.
    fn response(id: u16, ip: &IpAddr, target: &str) -> Vec<u8> {
        let mut m = query(id, ip);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1; // one answer
        m.extend_from_slice(&[0xc0, 12]); // name: pointer to the question
        m.extend_from_slice(&PTR.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        for l in target.split('.') {
            rdata.push(l.len() as u8);
            rdata.extend_from_slice(l.as_bytes());
        }
        rdata.push(0);
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(&rdata);
        m
    }

    #[test]
    fn query_and_answer_round_trip() {
        let a = ip("203.0.113.5");
        let q = query(0x1234, &a);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[q.len() - 4..], &[0, 12, 0, 1]);
        let r = response(0x1234, &a, "Host-5.Example.Net");
        assert_eq!(
            parse_answer(&r),
            Some((0x1234, Some("host-5.example.net".to_string())))
        );
    }

    #[test]
    fn bad_or_empty_answers() {
        let a = ip("203.0.113.5");
        // A query is not an answer.
        assert_eq!(parse_answer(&query(1, &a)), None);
        // NXDOMAIN.
        let mut r = response(2, &a, "x.example.net");
        r[3] = 0x83;
        assert_eq!(parse_answer(&r), Some((2, None)));
        // Truncated and garbage.
        let r = response(3, &a, "x.example.net");
        assert_eq!(parse_answer(&r[..r.len() - 3]), None);
        assert_eq!(parse_answer(&[0xff; 5]), None);
        // A pointer loop ends.
        let looped = [0, 4, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12];
        assert_eq!(parse_answer(&looped), None);
    }

    #[test]
    fn resolver_on_loopback_answers_and_times_out() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let answered = ip("203.0.113.5");
        let silent = ip("203.0.113.6");
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).unwrap();
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                if buf[..n] == query(id, &answered)[..] {
                    server
                        .send_to(&response(id, &answered, "a.example.net"), from)
                        .unwrap();
                }
            }
        });
        let started = Instant::now();
        let out = resolve(addr, &[answered, silent], Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(out[0], (answered, Some("a.example.net".to_string())));
        assert_eq!(out[1], (silent, None));
        t.join().unwrap();
    }

    #[test]
    fn cache_is_bounded_and_keeps_failures() {
        let mut c = RdnsCache::default();
        c.insert(ip("203.0.113.5"), None);
        assert_eq!(c.get(&ip("203.0.113.5")), Some(None));
        assert_eq!(c.get(&ip("203.0.113.6")), None);
        for i in 0..(MAX_CACHE as u32 * 3) {
            c.insert(IpAddr::V4(i.into()), Some("x.example.net".into()));
            assert!(c.len() <= MAX_CACHE);
        }
    }
}
