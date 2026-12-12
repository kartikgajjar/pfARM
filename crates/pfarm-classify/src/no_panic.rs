//! No input panics the classifier: every entry point gets random bytes and mutations of valid
//! packets (bit flips, random bytes, cuts, insertions, deletions, length fields set to edge
//! values). A panic fails the test; the seed is fixed so a failure repeats.

use crate::engine::{self, Flow, Known, Transport};
use crate::fixtures::{
    self, crypto, hello, ipv4, ipv6, record, seal_initial, unhex, v6, Hello, Rng,
};
use crate::rfc_vectors::{CRYPTO_FRAME, V1_CLIENT_INITIAL, V2_CLIENT_INITIAL};
use crate::{dissect, packet, quic, tls};

/// Inputs per entry point.
const RUNS: usize = 12_000;

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(b.len().max(1));
        match rng.below(8) {
            0 if !b.is_empty() => b[at] ^= 1 << rng.below(8),
            1 if !b.is_empty() => b[at] = rng.next_u64() as u8,
            2 => b.truncate(at),
            3 => {
                let n = 1 + rng.below(40);
                let extra = rng.bytes(n);
                let at = at.min(b.len());
                b.splice(at..at, extra);
            }
            4 if !b.is_empty() => {
                let end = (at + 1 + rng.below(30)).min(b.len());
                b.drain(at..end);
            }
            5 if b.len() > at + 1 => {
                // A length-like field set to an edge value.
                let v: [u8; 2] = match rng.below(4) {
                    0 => [0, 0],
                    1 => [0xff, 0xff],
                    2 => [0x40, 0x00],
                    _ => [0x00, 0x01],
                };
                b[at..at + 2].copy_from_slice(&v);
            }
            6 if !b.is_empty() => {
                // Repeat a slice.
                let end = (at + 1 + rng.below(60)).min(b.len());
                let copy = b[at..end].to_vec();
                b.extend_from_slice(&copy);
            }
            _ => {
                let n = rng.below(8);
                b.extend(rng.bytes(n));
            }
        }
    }
    b
}

/// Random bytes or a mutated seed, half and half.
fn input(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    if rng.below(2) == 0 {
        let len = rng.below(1600);
        let mut b = rng.bytes(len);
        // Sometimes start like the real thing, so the parsers get further in.
        if !b.is_empty() && rng.below(2) == 0 {
            let seed = &seeds[rng.below(seeds.len())];
            let keep = rng.below(seed.len().min(b.len()) + 1);
            b[..keep].copy_from_slice(&seed[..keep]);
        }
        b
    } else {
        let i = rng.below(seeds.len());
        mutate(rng, &seeds[i])
    }
}

fn run(name: &str, seed: u64, seeds: &[Vec<u8>], f: &dyn Fn(&[u8])) -> usize {
    let mut rng = Rng::new(seed);
    let mut n = 0;
    for _ in 0..RUNS {
        let b = input(&mut rng, seeds);
        f(&b);
        n += 1;
    }
    assert!(n >= 10_000, "{name}: {n}");
    n
}

fn hellos() -> Vec<Vec<u8>> {
    vec![
        hello(&Hello::named("www.example.com")),
        hello(&Hello::default()),
        hello(&Hello {
            ech: true,
            padding: 100,
            ..Hello::named("public.example.net")
        }),
        hello(&Hello {
            no_extensions: true,
            ..Hello::default()
        }),
    ]
}

#[test]
fn tls_entry_points_never_panic() {
    let msgs = hellos();
    let records: Vec<Vec<u8>> = msgs.iter().map(|m| record(m)).collect();
    run("tls::client_hello", 1, &msgs, &|b| {
        let _ = tls::client_hello(b);
    });
    run("tls::server_name", 2, &records, &|b| {
        let _ = tls::server_name(b);
    });
}

#[test]
fn quic_entry_points_never_panic() {
    let msg = hello(&Hello::named("video.example.org"));
    let mut frames = crypto(0, &msg);
    frames.extend_from_slice(&[0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00]);
    let plain = vec![unhex(CRYPTO_FRAME), frames.clone()];
    run("quic::crypto_name", 3, &plain, &|b| {
        let _ = quic::crypto_name(b);
    });
    let packets = vec![
        unhex(V1_CLIENT_INITIAL),
        unhex(V2_CLIENT_INITIAL),
        seal_initial(quic::V1, &[7; 8], 0, &frames, 1162),
    ];
    run("quic::server_name", 4, &packets, &|b| {
        let _ = quic::server_name(b);
    });
    run("quic::decrypt_initial", 5, &packets, &|b| {
        let _ = quic::decrypt_initial(b);
    });
    // Mutated frames inside a valid protection, so the frame parser runs behind the decryption.
    let mut rng = Rng::new(6);
    for i in 0..RUNS {
        let f = input(&mut rng, &plain);
        let version = if i % 2 == 0 { quic::V1 } else { quic::V2 };
        let _ = quic::server_name(&seal_initial(version, &[9; 8], i as u32, &f, 0));
    }
}

#[test]
fn packet_entry_point_never_panics() {
    let rec = record(&hello(&Hello::named("www.example.com")));
    let initial = unhex(V1_CLIENT_INITIAL);
    let seeds = vec![
        ipv4(
            fixtures::TCP,
            [192, 0, 2, 10],
            [203, 0, 113, 5],
            51000,
            443,
            &rec,
        ),
        ipv6(fixtures::TCP, v6(0xa), v6(0x50), 50000, 443, &rec),
        ipv4(
            fixtures::UDP,
            [192, 0, 2, 11],
            [198, 51, 100, 7],
            40000,
            443,
            &initial,
        ),
        ipv6(fixtures::UDP, v6(0xb), v6(0x51), 40000, 443, &initial),
    ];
    run("packet::inspect", 7, &seeds, &|b| {
        let _ = packet::inspect(b);
    });
    run("packet::split", 8, &seeds, &|b| {
        let _ = packet::split(b);
    });
}

/// First payloads of every protocol the engine knows, valid, to mutate.
fn first_payloads() -> Vec<Vec<u8>> {
    let mut wg_init = vec![1, 0, 0, 0];
    wg_init.resize(148, 0x5a);
    let mut wg_resp = vec![2, 0, 0, 0];
    wg_resp.resize(92, 0x5a);
    let ovpn = vec![0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0];
    let mut ovpn_tcp = (ovpn.len() as u16).to_be_bytes().to_vec();
    ovpn_tcp.extend_from_slice(&ovpn);
    let dns = fixtures::dns_query("www.example.com");
    let mut dns_tcp = (dns.len() as u16).to_be_bytes().to_vec();
    dns_tcp.extend_from_slice(&dns);
    let mut ntp = vec![0x23];
    ntp.resize(48, 0);
    vec![
        record(&hello(&Hello::named("www.example.com"))),
        unhex(V1_CLIENT_INITIAL),
        unhex(V2_CLIENT_INITIAL),
        b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\r\n".to_vec(),
        b"SSH-2.0-Example_1.0 comment\r\n".to_vec(),
        wg_init,
        wg_resp,
        ovpn,
        ovpn_tcp,
        dns,
        dns_tcp,
        ntp,
    ]
}

fn flows() -> Vec<Flow> {
    let mut flows = Vec::new();
    for transport in [Transport::Tcp, Transport::Udp] {
        for port in [443, 80, 22, 53, 123, 853, 1194, 51820, 50000] {
            for server in ["198.51.100.1", "2001:db8::1"] {
                flows.push(Flow {
                    transport,
                    client_port: 50001,
                    server_port: port,
                    server: server.parse().unwrap(),
                });
            }
        }
    }
    flows
}

fn known() -> Known {
    let mut k = Known::default();
    k.add_doh_addr("198.51.100.1".parse().unwrap());
    k.add_doh_name("dns.example.com");
    k
}

#[test]
fn dissectors_never_panic() {
    let seeds = first_payloads();
    let flows = flows();
    for (i, d) in dissect::DISSECTORS.iter().enumerate() {
        let n = run(d.name, 100 + i as u64, &seeds, &|b| {
            for f in &flows {
                let _ = (d.detect)(f, b);
            }
        });
        assert!(n >= 10_000);
    }
    run("engine::sender", 9, &seeds, &|b| {
        let _ = engine::sender(Transport::Tcp, b);
        let _ = engine::sender(Transport::Udp, b);
    });
}

#[test]
fn engine_never_panics() {
    let seeds = first_payloads();
    let flows = flows();
    let known = known();
    let mut rng = Rng::new(10);
    for i in 0..RUNS {
        // A flow with 0 to 6 random or mutated payloads (more than the engine reads).
        let flow = &flows[rng.below(flows.len())];
        let count = rng.below(7);
        let payloads: Vec<Vec<u8>> = (0..count).map(|_| input(&mut rng, &seeds)).collect();
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let name = match i % 3 {
            0 => None,
            1 => Some("dns.example.com"),
            _ => Some("www.example.org"),
        };
        let _ = engine::classify(flow, &refs, name, &known);
        let mut state = engine::FlowState::default();
        for p in &refs {
            let _ = state.feed(flow, p);
            let _ = state.verdict(flow, name, &known);
        }
        assert!(state.payloads() <= engine::MAX_PAYLOADS);
        let _ = engine::guess(flow, &known);
    }
}
