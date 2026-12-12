# Brief PF-2 R5: capture privacy

Answers the PF-2 security review (findings PF2-S1, PF2-S2, PF2-S3). The user chose to fix these before the release.

Fact: crates/pfarm-helper/src/capture.rs: pub const MAX_PACKET: usize = 1500;
Fact: crates/pfarm-helper/src/capture.rs: const ACCEPT: u32 = MAX_PACKET as u32;
Fact: crates/pfarm-helper/src/capture.rs: pub const MAX_PACKETS: usize = 2048;
Fact: crates/pfarm-helper/src/main.rs: std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
Fact: crates/pfarm-classify/src/fixtures.rs: rest.extend_from_slice(b"Cookie: mstshash=example\r\n");

Interface: crates/pfarm-helper/src/capture.rs: filter(), Ring, the cBPF test interpreter (from PF-2 R1 to R3)
Interface: crates/pfarm/src/handshakes.rs: Names (from PF-2 R1)
Interface: crates/pfarm-classify/src/dissect/*: each dissector's minimum bytes (from PF-2 R2, R3)

## The findings

- PF2-S1 (Medium): every filter branch accepts up to 1500 bytes, so the first cleartext packet of a flow sits in the
  root helper's ring and goes to pfarm: HTTP Cookie and Authorization headers, MQTT CONNECT client id, user name and
  password, the RDP mstshash cookie (a user name), BitTorrent info hash and peer id, DHT node ids.
- PF2-S2 (Low-Medium): the filter is stateless, so any LAN host can send matching packets without end and push real
  handshakes out of the 2048-packet ring.
- PF2-S3 (Low): a forged packet with a flow's addresses and ports can replace that flow's website name.

## Notes for the author

- Keep only what each dissector needs. Plain HTTP names never come from the Host header (only TLS SNI and QUIC
  names are used), so the request line is enough for HTTP. TLS ClientHello and QUIC Initial stay whole.
- Prefer the kernel: a cBPF branch can return a smaller accept length (RET k), or compute one in A from the IP and
  TCP header lengths (RET A). Where that is not possible, trim in the helper with fixed-offset header arithmetic
  only. Write down in capture.rs, per protocol, how many payload bytes are kept and why.
- Per-flow cap: a small bounded table in the helper keyed by the addresses, ports and protocol taken from fixed
  header offsets, keeping at most a few packets per flow per answer, with an eviction count reported in the answer
  next to the drop count. Do not grow memory without bound.
- Socket: keep mode 0660; set the group explicitly (an option such as --socket-group, resolved without a shell)
  and refuse to start when the socket directory grants access to others. Update the module doc so the deploy unit
  can follow it. pfarm itself does not change apart from reading any new answer field.
- First name wins: in handshakes::Names, a fresh entry for a flow is not replaced by a later, different name until
  it expires; a test shows it.
- Fixtures: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example names,
  and an obviously fake password such as "example-password".

## Bar

Bar: Cleartext payloads are trimmed before they enter the helper's ring: for HTTP only the request line is kept (no headers, so no Cookie or Authorization), for MQTT CONNECT only the fixed header, protocol name and level (no client id, user name or password), for RDP only the TPKT and X.224 fixed header (no mstshash cookie), for BitTorrent only the 20-byte protocol string, for DHT only the bytes the dissector needs; TLS ClientHellos and QUIC Initials stay whole because the name lookup needs them. A test feeds a packet with a Cookie, an Authorization header and an MQTT password and shows none of those bytes in the ring or the answer.
Bar: The trim is done in the kernel filter's accept length where the protocol allows it, otherwise in the helper with only fixed-offset header arithmetic (no parsing of payload structure beyond what the filter already matched); the helper still never logs packet contents.
Bar: Every dissector still classifies its protocol from the trimmed bytes: the existing positive tests pass on trimmed input, and each trimmed protocol has a test built from the trimmed form.
Bar: A flood of matching packets cannot push other flows' handshakes out of the ring: the helper keeps at most a small number of packets per flow (bounded table, counted evictions) and a test shows one flow sending 10000 matching packets while another flow's ClientHello still reaches pfarm.
Bar: The helper socket is mode 0660 and its group is the pfarm service's group (a --socket-group option or the owning group of the socket directory); the helper refuses to start if the socket directory is writable or readable by others, with a test.
Bar: A forged packet on an existing flow cannot replace that flow's website name while the name is fresh: the first handshake name for a flow wins until it expires, with a test.
Bar: The security review findings PF2-S1, PF2-S2 and PF2-S3 are answered in docs/security/reviews/PF-2.md (written by the lead) and nothing else in pfarm-classify, handshakes.rs or the page changes behaviour.
