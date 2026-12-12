//! A captured IP packet (from the network header on, as a packet socket of type SOCK_DGRAM
//! gives it): its flow and the server name in its TLS or QUIC handshake. TCP payloads are read
//! as TLS, UDP payloads as QUIC; IPv6 extension headers and IPv4 fragments after the first are
//! not followed.

use crate::{quic, tls, Cur, Error, ServerName};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// A flow in the direction the client opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowId {
    /// IP protocol number: 6 TCP, 17 UDP.
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

/// One handshake packet: its flow and the name in it (None: a hello without a server name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub flow: FlowId,
    pub name: Option<ServerName>,
}

fn v4(b: &[u8]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

fn v6(b: &[u8]) -> IpAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(b);
    IpAddr::V6(Ipv6Addr::from(a))
}

/// The flow and server name of one captured IP packet.
pub fn inspect(packet: &[u8]) -> Result<Seen, Error> {
    let (flow, payload) = split(packet)?;
    let name = match flow.proto {
        TCP => tls::server_name(payload)?,
        _ => quic::server_name(payload)?,
    };
    Ok(Seen { flow, name })
}

/// The flow of one captured IP packet and its TCP or UDP payload (empty when it has none).
pub fn split(packet: &[u8]) -> Result<(FlowId, &[u8]), Error> {
    let mut c = Cur::open(packet);
    let first = *packet.first().ok_or(Error::Truncated)?;
    let (proto, src, dst, l4) = match first >> 4 {
        4 => {
            let header = usize::from(first & 0x0f) * 4;
            if header < 20 {
                return Err(Error::Malformed);
            }
            c.take(2)?;
            let total = usize::from(c.u16()?);
            c.take(2)?; // identification
            if c.u16()? & 0x1fff != 0 {
                return Err(Error::Other); // a later fragment
            }
            c.take(1)?; // ttl
            let proto = c.u8()?;
            c.take(2)?; // checksum
            let src = v4(c.take(4)?);
            let dst = v4(c.take(4)?);
            c.take(header - 20)?; // options
            if total < header {
                return Err(Error::Malformed);
            }
            (proto, src, dst, &packet[header..total.min(packet.len())])
        }
        6 => {
            c.take(4)?;
            let len = usize::from(c.u16()?);
            let next = c.u8()?;
            c.take(1)?; // hop limit
            let src = v6(c.take(16)?);
            let dst = v6(c.take(16)?);
            (next, src, dst, &packet[40..(40 + len).min(packet.len())])
        }
        _ => return Err(Error::Other),
    };
    let mut c = Cur::open(l4);
    let sport = c.u16()?;
    let dport = c.u16()?;
    let payload = match proto {
        TCP => {
            c.take(8)?; // sequence and acknowledgement numbers
            let offset = usize::from(c.u8()? >> 4) * 4;
            if offset < 20 {
                return Err(Error::Malformed);
            }
            l4.get(offset..).ok_or(Error::Truncated)?
        }
        UDP => {
            c.take(4)?; // length and checksum
            &l4[8..]
        }
        _ => return Err(Error::Other),
    };
    let flow = FlowId {
        proto,
        src,
        dst,
        sport,
        dport,
    };
    Ok((flow, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{self, hello, ipv4, ipv6, record, unhex, v6 as addr6, Hello};
    use crate::rfc_vectors::V1_CLIENT_INITIAL;

    fn named(n: &str) -> Option<ServerName> {
        Some(ServerName {
            name: n.to_string(),
            ech: false,
        })
    }

    #[test]
    fn tls_over_ipv4_and_ipv6() {
        let rec = record(&hello(&Hello::named("www.example.com")));
        let p = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            51000,
            443,
            &rec,
        );
        let seen = inspect(&p).unwrap();
        assert_eq!(seen.name, named("www.example.com"));
        assert_eq!(
            seen.flow,
            FlowId {
                proto: TCP,
                src: "192.0.2.10".parse().unwrap(),
                dst: "203.0.113.5".parse().unwrap(),
                sport: 51000,
                dport: 443,
            }
        );
        let p = ipv6(fixtures::TCP, addr6(0xa), addr6(0x50), 50000, 443, &rec);
        let seen = inspect(&p).unwrap();
        assert_eq!(seen.flow.src, "2001:db8::a".parse::<IpAddr>().unwrap());
        assert_eq!(seen.flow.dst, "2001:db8::50".parse::<IpAddr>().unwrap());
        assert_eq!(seen.name, named("www.example.com"));
    }

    #[test]
    fn split_gives_the_flow_and_payload() {
        let banner = b"SSH-2.0-Example_1.0\r\n";
        let p = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            2222,
            51000,
            banner,
        );
        let (flow, payload) = split(&p).unwrap();
        assert_eq!(payload, banner);
        assert_eq!((flow.proto, flow.sport, flow.dport), (TCP, 2222, 51000));
        let p = ipv6(fixtures::UDP, addr6(0xa), addr6(0x50), 40000, 51820, &[]);
        let (flow, payload) = split(&p).unwrap();
        assert!(payload.is_empty());
        assert_eq!(flow.dst, "2001:db8::50".parse::<IpAddr>().unwrap());
        // A payload that is not TLS still splits; inspect refuses it.
        let p = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            51000,
            80,
            b"GET / HTTP/1.1\r\n",
        );
        assert!(split(&p).is_ok());
        assert!(inspect(&p).is_err());
        assert_eq!(split(&[]), Err(Error::Truncated));
    }

    #[test]
    fn quic_over_ipv4_and_ipv6() {
        let initial = unhex(V1_CLIENT_INITIAL);
        let p = ipv4(
            fixtures::UDP,
            [192, 0, 2, 11],
            [198, 51, 100, 7],
            40000,
            443,
            &initial,
        );
        let seen = inspect(&p).unwrap();
        assert_eq!(seen.flow.proto, UDP);
        assert_eq!(seen.name, named("example.com"));
        let p = ipv6(fixtures::UDP, addr6(0xb), addr6(0x51), 40000, 443, &initial);
        assert_eq!(inspect(&p).unwrap().name, named("example.com"));
    }

    #[test]
    fn other_packets_are_refused() {
        let rec = record(&hello(&Hello::named("www.example.com")));
        let mut p = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            1,
            443,
            &rec,
        );
        p[9] = 1; // ICMP
        assert_eq!(inspect(&p), Err(Error::Other));
        let mut frag = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            1,
            443,
            &rec,
        );
        frag[7] = 8; // fragment offset 64
        assert_eq!(inspect(&frag), Err(Error::Other));
        let mut bad = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            1,
            443,
            &rec,
        );
        bad[0] = 0x44; // header length 16
        assert_eq!(inspect(&bad), Err(Error::Malformed));
        assert_eq!(inspect(&[]), Err(Error::Truncated));
        assert_eq!(inspect(&[0x45, 0]), Err(Error::Truncated));
        assert_eq!(inspect(&[0x75; 40]), Err(Error::Other));
        // A packet cut inside the TCP header.
        let ok = ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            1,
            443,
            &rec,
        );
        assert_eq!(inspect(&ok[..30]), Err(Error::Truncated));
    }
}
