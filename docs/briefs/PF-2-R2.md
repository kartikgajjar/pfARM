# Brief PF-2 R2: classifier engine and the first 10 protocols

Fact: docs/design/PF-2.md: answers yes, no or "need another packet". After a yes, or after N packets, the flow is done and
Fact: docs/design/PF-2.md: 4. **Guessing.** When no dissector decides, the port and known address lists give a guess, marked as a guess.
Fact: crates/pfarm-classify/src/packet.rs: pub fn inspect(packet: &[u8]) -> Result<Seen, Error> {
Fact: crates/pfarm-helper/src/capture.rs: pub const MAX_PACKETS: usize = 512;
Fact: crates/pfarm-helper/src/capture.rs: pub fn filter() -> Vec<Insn> {
Fact: crates/pfarm/src/handshakes.rs: pub const MAX_NAMES: usize = 4096;

Interface: crates/pfarm-classify/src/tls.rs: tls::server_name, tls::client_hello (from PF-2 R1)
Interface: crates/pfarm-classify/src/quic.rs: quic::server_name (from PF-2 R1)
Interface: crates/pfarm/src/handshakes.rs: Names table, parse_answer, key (from PF-2 R1)
Interface: crates/pfarm/src/apps.rs: embedded apps.toml with public DoH resolver addresses (from PF-1 R5)

## Notes for the author

- Read docs/design/PF-2.md ("How classifiers of this kind work"). Decisions U28 to U31. Clean-room from public specs
  only: RFC 9112 (HTTP/1.1 request line), RFC 4253 (SSH banner), the WireGuard whitepaper (message types 1 to 4 and
  their fixed sizes), the OpenVPN protocol docs (opcodes, TCP length prefix), RFC 7858 (DoT), RFC 8484 (DoH).
  No code or tables from any LGPL or GPL classifier.
- This row ends at data: protocol per flow and bytes per protocol in the traffic sample. The page (Protocol column,
  Traffic by protocol table) is R4; do not change templates except where a type change forces it.
- R3 adds 10 more dissectors (IPsec/IKE, STUN/WebRTC, RTP, mDNS, SSDP, DHCP, BitTorrent, RDP, SMB, MQTT) to the same
  engine: make adding one a new module plus a TOML entry.
- Untrusted bytes are parsed only in pfarm (U29). The helper only gets a wider kernel filter and a bigger ring.
- Efficiency first (U20): the filter must still drop bulk traffic in the kernel. A flow is decided after at most 4
  payloads and then costs nothing more.
- Fixtures: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example names.
- Use Context7 before coding against any crate API (for example the TOML crate already used by pfarm).

## Bar

Bar: pfarm-classify has a protocol engine: given a flow (transport, ports, server address) and up to its first 4 captured payloads it returns a protocol and how it knew: detected from the payload, or guessed from port or address; guesses are always marked as guesses
Bar: The protocol list (name, category, transport, usual ports) is an embedded TOML file in pfarm-classify; a test checks every entry parses and every dissector has an entry
Bar: Dissectors detect TLS (ClientHello on any TCP port), QUIC (long header with a known version), HTTP/1.x (request line), SSH (banner), WireGuard (handshake initiation and response by type and exact size), OpenVPN (hard reset opcode over UDP and over TCP with its length prefix); each has a positive test and a near-miss negative test from public specs
Bar: DoT is TLS to port 853; DoH is TLS or QUIC to a known DoH resolver (by server name or address from apps.toml); DNS and NTP are named by port 53 and 123 and marked as guesses unless a payload confirms them
Bar: The kernel filter also passes the first-packet signatures the dissectors need (TLS ClientHello and HTTP request lines on any TCP port, SSH banners, WireGuard handshakes, OpenVPN hard resets, QUIC long headers on any UDP port); the cBPF test interpreter shows each passes and that bulk data (TCP payload mid-stream, WireGuard data packets) is dropped
Bar: The helper ring holds at most 2048 packets of at most 1500 bytes; memory stays bounded and drops are counted
Bar: pfarm keeps each flow's protocol with its name (same 4096-entry table and expiry), and the traffic sample totals bytes per protocol with a bounded map, ready for the R4 page
Bar: No input panics the engine or any dissector: the no_panic tests cover every new entry point with at least 10000 random and mutated payloads
Bar: Fixtures use documentation addresses and example names only; no code from any LGPL or GPL classifier
