# Brief PF-2 R1: site names from TLS and QUIC handshakes

Fact: docs/design/PF-2.md: `CAP_NET_RAW`; no firewall change. The helper only collects packet bytes; all parsing of untrusted bytes happens
Fact: docs/design/PF-2.md: Helper CPU under 1% at home traffic levels; flow table capped (oldest dropped, count shown); payload bytes never
Fact: crates/pfarm-helper/src/main.rs: "conntrack" => Some(Request::Conntrack),
Fact: crates/pfarm-helper/src/main.rs: pub const MAX_ANSWER: usize = 8 * 1024 * 1024;
Fact: crates/pfarm/src/traffic.rs: .or_else(|| self.rdns.get(&f.dst).flatten());
Fact: Cargo.toml: members = ["crates/pfarm", "crates/pfarm-helper"]

Interface: crates/pfarm/src/helper_client.rs: pub fn request(socket: &Path, word: &str) -> Result<String, String> (from PF-1 R3)
Interface: crates/pfarm/src/traffic.rs: Core::prepare / Core::finish, the two halves of one sample (from PF-1 R5)

## Notes for the author

- Read docs/design/PF-2.md first. Decisions U28 to U31 in docs/DECISIONS.md. Clean-room: no code from any LGPL or
  GPL classifier; work from RFC 8446 (TLS 1.3 ClientHello), RFC 6066 (SNI), RFC 9000/9001 (QUIC v1 Initial),
  RFC 9369 (QUIC v2) and our own fixtures.
- Untrusted bytes are parsed only in pfarm (unprivileged) through crates/pfarm-classify. The helper (root) opens the
  AF_PACKET socket, attaches the classic BPF filter (SO_ATTACH_FILTER), reads into a bounded ring on its own
  thread, and hands raw bytes over on the `handshakes` word (a simple length-prefixed or hex line format is fine;
  document it in the helper's header comment). Add the `libc` crate to the helper for the socket calls; keep any
  unsafe small, commented and inside cfg(target_os = "linux").
- QUIC Initial decryption: HKDF-SHA256 and AES-128-GCM plus the AES header-protection mask. Use ring (already in
  the tree through rustls); ring::aead::quic has header protection. Check the ring API with Context7 before coding.
  QUIC v2 uses a different salt and labels (RFC 9369). A ClientHello may span several CRYPTO frames in the first
  Initial: reassemble by offset within that one packet; giving up on hellos spread over several packets is fine.
- The systemd unit and install script are not in the repo; the lead adds CAP_NET_RAW and --capture-if at deploy.
- Proof runs on the Windows laptop; the product runs on aarch64 Linux. Capture code is behind
  cfg(target_os = "linux"); everything else (parsers, filter program, ring, joins) is tested on any OS.
- Efficiency first (U20): filtering happens in the kernel; the helper does no per-packet parsing; pfarm parses only
  what the helper hands over once per sample. No new heavy crates.
- Fixtures: build ClientHellos and Initials in the tests (or use the RFC vectors). Addresses from 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32; names like example.com. Nothing from background/.

## Bar

Bar: A new crate crates/pfarm-classify (no I/O, no unsafe) returns the server name from a TLS ClientHello; tests cover a normal hello, no SNI, ECH (outer name only, marked), truncated and malformed lengths
Bar: pfarm-classify decrypts QUIC v1 (RFC 9001) and v2 (RFC 9369) client Initial packets with the public initial keys and returns the server name from the CRYPTO frames; the RFC Appendix A test vectors pass
Bar: No input panics pfarm-classify: a test feeds at least 10000 random and mutated packets to every entry point
Bar: pfarm-helper answers the exact word handshakes with the packets captured since the last answer; at most 512 packets of at most 1500 bytes are held, oldest dropped, and the count of dropped packets is in the answer
Bar: pfarm-helper captures only when started with --capture-if <IF>; without it handshakes answers an empty list; the helper never parses or logs packet contents
Bar: The kernel filter passes only TCP to port 443 whose payload starts with a TLS handshake record and UDP to port 443 with a QUIC long header, over IPv4 and IPv6; a test runs the filter program over sample frames with a small cBPF interpreter in the test code
Bar: pfarm asks for handshakes on each sample, parses them, keeps flow-to-name in a table capped at 4096 entries that expire after 10 minutes, and names a flow by handshake name first, then DNS log, then reverse DNS
Bar: A device that uses outside DNS gets its websites named when its handshakes are captured; a test shows it with fixtures
Bar: Fixtures use documentation addresses and example names only
