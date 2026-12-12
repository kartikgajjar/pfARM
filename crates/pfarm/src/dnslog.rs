//! DNS answers from the Pi-hole query log: which name each address was given for.
//!
//! The log is read incrementally in bounded chunks (as on the Devices page). Answer lines are
//! `reply <domain> is <ip>` and `cached <domain> is <ip>`. A CNAME chain
//! (`reply www.example.com is <CNAME>` then `reply cdn.example.net is 203.0.113.5`) maps the
//! address to the first name, the one the device asked for.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::sync::Arc;

/// Largest single read from the log.
const CHUNK: usize = 64 * 1024;
/// Most bytes read in one sample; also how far back the first read starts.
pub const READ_BUDGET: usize = 4 * 1024 * 1024;
/// Longest log line kept while waiting for its end; longer lines are skipped.
const MAX_LINE: usize = 4096;
/// Most addresses mapped to a name (two halves of this size each at most).
pub const MAX_ANSWERS: usize = 20_000;

/// Incremental reader: remembers where it stopped and the start of a cut line.
#[derive(Debug, Default)]
pub struct LogTail {
    offset: u64,
    ident: Option<u64>,
    carry: Vec<u8>,
    skipping: bool,
}

impl LogTail {
    /// Starts `READ_BUDGET` bytes before the end of a log of `len` bytes, so recent answers are
    /// known at once. A start inside a line skips to the next one.
    pub fn near_end(len: u64, ident: Option<u64>) -> LogTail {
        let offset = len.saturating_sub(READ_BUDGET as u64);
        LogTail {
            offset,
            ident,
            carry: Vec::new(),
            skipping: offset > 0,
        }
    }

    /// Reads what was appended since the last call, in chunks of at most `CHUNK` bytes and at
    /// most `READ_BUDGET` bytes, and calls `on_line` for each whole line. A smaller file or a
    /// different identity (rotation) restarts at offset 0.
    pub fn advance<R: Read + Seek>(
        &mut self,
        src: &mut R,
        len: u64,
        ident: Option<u64>,
        on_line: &mut dyn FnMut(&str),
    ) -> std::io::Result<()> {
        if len < self.offset || ident != self.ident {
            self.offset = 0;
            self.carry.clear();
            self.skipping = false;
            self.ident = ident;
        }
        if len == self.offset {
            return Ok(());
        }
        src.seek(SeekFrom::Start(self.offset))?;
        let mut buf = vec![0u8; CHUNK];
        let mut budget = READ_BUDGET;
        while budget > 0 {
            let n = src.read(&mut buf[..CHUNK.min(budget)])?;
            if n == 0 {
                break;
            }
            budget -= n;
            self.offset += n as u64;
            self.feed(&buf[..n], on_line);
        }
        Ok(())
    }

    fn feed(&mut self, mut data: &[u8], on_line: &mut dyn FnMut(&str)) {
        let mut emit = |bytes: &[u8]| {
            if let Ok(line) = std::str::from_utf8(bytes) {
                on_line(line);
            }
        };
        while let Some(pos) = data.iter().position(|b| *b == b'\n') {
            let (head, rest) = data.split_at(pos);
            data = &rest[1..];
            if self.skipping {
                self.skipping = false;
            } else if self.carry.is_empty() {
                emit(head);
            } else {
                self.carry.extend_from_slice(head);
                let line = std::mem::take(&mut self.carry);
                if line.len() <= MAX_LINE {
                    emit(&line);
                }
            }
        }
        if !self.skipping {
            if self.carry.len() + data.len() > MAX_LINE {
                self.carry = Vec::new();
                self.skipping = true;
            } else {
                self.carry.extend_from_slice(data);
            }
        }
    }
}

/// Address -> name map, bounded: when the newer half is full it becomes the older half and the
/// old one is dropped, so recent answers stay and the total is at most `MAX_ANSWERS`.
#[derive(Debug, Default)]
pub struct DnsAnswers {
    new: HashMap<IpAddr, Arc<str>>,
    old: HashMap<IpAddr, Arc<str>>,
    /// The CNAME chain being answered.
    chain: Option<Chain>,
}

/// dnsmasq logs a chain as `reply a is <CNAME>`, `reply b is <CNAME>`, `reply c is <ip>`...:
/// the line after a CNAME line names its target.
#[derive(Debug)]
struct Chain {
    /// The name the device asked for.
    first: Arc<str>,
    /// Domain of the chain's last line.
    current: String,
    /// The last line was a CNAME, so the next domain is its target.
    open: bool,
}

impl Chain {
    /// True when a line for `domain` continues the chain.
    fn takes(&self, domain: &str) -> bool {
        self.open || self.current == domain
    }
}

impl DnsAnswers {
    pub fn lookup(&self, ip: &IpAddr) -> Option<&str> {
        self.new.get(ip).or_else(|| self.old.get(ip)).map(|s| &**s)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.new.len() + self.old.len()
    }

    fn insert(&mut self, ip: IpAddr, name: Arc<str>) {
        if !self.new.contains_key(&ip) && self.new.len() >= MAX_ANSWERS / 2 {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(ip, name);
    }

    /// Takes one log line.
    pub fn line(&mut self, line: &str) {
        let Some((_, msg)) = line.split_once("]: ") else {
            return;
        };
        let mut w = msg.split_whitespace();
        let (Some(kind), Some(domain), Some("is"), Some(value)) =
            (w.next(), w.next(), w.next(), w.next())
        else {
            self.chain = None;
            return;
        };
        if kind != "reply" && kind != "cached" {
            self.chain = None;
            return;
        }
        let domain = domain.to_ascii_lowercase();
        if value == "<CNAME>" {
            match &mut self.chain {
                Some(c) if c.takes(&domain) => {
                    c.current = domain;
                    c.open = true;
                }
                _ => {
                    self.chain = Some(Chain {
                        first: Arc::from(domain.as_str()),
                        current: domain,
                        open: true,
                    });
                }
            }
            return;
        }
        let Ok(ip) = value.parse::<IpAddr>() else {
            self.chain = None;
            return;
        };
        let name = match &mut self.chain {
            Some(c) if c.takes(&domain) => {
                c.current = domain;
                c.open = false;
                c.first.clone()
            }
            _ => {
                // Not the last CNAME target: a new answer, the chain is over.
                self.chain = None;
                Arc::from(domain.as_str())
            }
        };
        self.insert(ip, name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const LOG: &str = "\
Dec 11 10:00:00 dnsmasq[1]: query[A] www.example.com from 192.0.2.10
Dec 11 10:00:00 dnsmasq[1]: forwarded www.example.com to 198.51.100.1
Dec 11 10:00:00 dnsmasq[1]: reply www.example.com is <CNAME>
Dec 11 10:00:00 dnsmasq[1]: reply edge.cdn.example.net is 203.0.113.5
Dec 11 10:00:00 dnsmasq[1]: reply edge.cdn.example.net is 203.0.113.6
Dec 11 10:00:01 dnsmasq[1]: query[AAAA] video.example.org from 192.0.2.11
Dec 11 10:00:01 dnsmasq[1]: cached video.example.org is 2001:db8::50
Dec 11 10:00:02 dnsmasq[1]: query[A] none.example.com from 192.0.2.11
Dec 11 10:00:02 dnsmasq[1]: reply none.example.com is NXDOMAIN
Dec 11 10:00:03 dnsmasq[1]: query[A] Mail.Example.Net from 192.0.2.12
Dec 11 10:00:03 dnsmasq[1]: reply Mail.Example.Net is 198.51.100.25
";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn read_all(text: &str) -> DnsAnswers {
        let mut d = DnsAnswers::default();
        let mut t = LogTail::default();
        t.advance(
            &mut Cursor::new(text.as_bytes().to_vec()),
            text.len() as u64,
            None,
            &mut |l| d.line(l),
        )
        .unwrap();
        d
    }

    #[test]
    fn answers_map_addresses_to_the_asked_name() {
        let d = read_all(LOG);
        // Through the CDN the address still shows the name the device asked for.
        assert_eq!(d.lookup(&ip("203.0.113.5")), Some("www.example.com"));
        assert_eq!(d.lookup(&ip("203.0.113.6")), Some("www.example.com"));
        assert_eq!(d.lookup(&ip("2001:db8::50")), Some("video.example.org"));
        assert_eq!(d.lookup(&ip("198.51.100.25")), Some("mail.example.net"));
        assert_eq!(d.lookup(&ip("198.51.100.1")), None);
        assert_eq!(d.len(), 4);
    }

    #[test]
    fn cname_chain_ends_at_an_answer_for_another_domain() {
        let d = read_all(
            "\
Dec 11 10:00:00 dnsmasq[1]: reply www.example.com is <CNAME>
Dec 11 10:00:00 dnsmasq[1]: reply mid.example.net is <CNAME>
Dec 11 10:00:00 dnsmasq[1]: reply edge.example.net is 203.0.113.5
Dec 11 10:00:00 dnsmasq[1]: reply edge.example.net is 203.0.113.6
Dec 11 10:00:01 dnsmasq[1]: reply other.example.org is 203.0.113.7
Dec 11 10:00:01 dnsmasq[1]: reply other.example.org is 203.0.113.8
Dec 11 10:00:02 dnsmasq[1]: reply a.example.com is <CNAME>
Dec 11 10:00:02 dnsmasq[1]: reply b.example.net is 203.0.113.9
Dec 11 10:00:02 dnsmasq[1]: reply c.example.org is <CNAME>
Dec 11 10:00:02 dnsmasq[1]: reply d.example.org is 203.0.113.10
Dec 11 10:00:03 dnsmasq[1]: reply e.example.com is <CNAME>
Dec 11 10:00:03 dnsmasq[1]: reply f.example.net is NODATA
Dec 11 10:00:03 dnsmasq[1]: reply g.example.org is 203.0.113.11
",
        );
        assert_eq!(d.lookup(&ip("203.0.113.5")), Some("www.example.com"));
        assert_eq!(d.lookup(&ip("203.0.113.6")), Some("www.example.com"));
        // A reply for a domain that is not the last CNAME target starts afresh.
        assert_eq!(d.lookup(&ip("203.0.113.7")), Some("other.example.org"));
        assert_eq!(d.lookup(&ip("203.0.113.8")), Some("other.example.org"));
        assert_eq!(d.lookup(&ip("203.0.113.9")), Some("a.example.com"));
        // A CNAME for another domain after an answer is a new chain.
        assert_eq!(d.lookup(&ip("203.0.113.10")), Some("c.example.org"));
        assert_eq!(d.lookup(&ip("203.0.113.11")), Some("g.example.org"));
    }

    #[test]
    fn read_is_incremental_across_cuts() {
        let mut d = DnsAnswers::default();
        let mut t = LogTail::default();
        let bytes = LOG.as_bytes();
        let cut = 200;
        t.advance(
            &mut Cursor::new(bytes[..cut].to_vec()),
            cut as u64,
            None,
            &mut |l| d.line(l),
        )
        .unwrap();
        assert_eq!(d.lookup(&ip("203.0.113.5")), None);
        t.advance(
            &mut Cursor::new(bytes.to_vec()),
            bytes.len() as u64,
            None,
            &mut |l| d.line(l),
        )
        .unwrap();
        assert_eq!(d.lookup(&ip("203.0.113.5")), Some("www.example.com"));
    }

    #[test]
    fn first_read_starts_near_the_end_on_a_line_boundary() {
        let line = "Dec 11 10:00:00 dnsmasq[1]: reply a.example.com is 192.0.2.200\n";
        let text = line.repeat(READ_BUDGET / line.len() + 10);
        let len = text.len() as u64;
        let mut t = LogTail::near_end(len, None);
        let mut whole = 0;
        let mut seen = 0;
        t.advance(&mut Cursor::new(text.into_bytes()), len, None, &mut |l| {
            seen += 1;
            if l == line.trim_end() {
                whole += 1;
            }
        })
        .unwrap();
        assert!(seen > 0);
        assert_eq!(seen, whole, "a partial first line is skipped");
    }

    #[test]
    fn map_is_capped() {
        let mut d = DnsAnswers::default();
        for i in 0..(MAX_ANSWERS as u32 * 2) {
            let a = std::net::Ipv4Addr::from(0xC000_0200u32.wrapping_add(i));
            d.line(&format!(
                "Dec 11 10:00:00 dnsmasq[1]: reply n{i}.example.com is {a}"
            ));
            assert!(d.len() <= MAX_ANSWERS);
        }
        let last = std::net::Ipv4Addr::from(0xC000_0200u32 + MAX_ANSWERS as u32 * 2 - 1);
        assert!(d.lookup(&IpAddr::V4(last)).is_some());
    }
}
