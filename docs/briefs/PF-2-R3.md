# Brief PF-2 R3: classifier, the other 10 protocols

Fact: crates/pfarm-classify/src/engine.rs: //! Each dissector (`crate::dissect`) answers yes, no or "need another payload" for one payload.
Fact: crates/pfarm-classify/src/engine.rs: pub const MAX_PAYLOADS: usize = 4;
Fact: crates/pfarm-classify/src/lib.rs: pub mod dissect;
Fact: crates/pfarm-helper/src/capture.rs: pub const MAX_PACKETS: usize = 2048;
Fact: docs/design/PF-2.md: SSDP, DHCP, BitTorrent, RDP, SMB, MQTT.

Interface: crates/pfarm-classify/src/engine.rs: classify, guess, Flow, Verdict, How, protocols() (from PF-2 R2)
Interface: crates/pfarm-classify/src/dissect/mod.rs: one module per dissector (from PF-2 R2)
Interface: crates/pfarm-helper/src/capture.rs: filter() and the cBPF test interpreter (from PF-2 R1, R2)

## Notes for the author

- Same engine, same rules as R2: one module per protocol under dissect/, one entry in protocols.toml, a positive and a
  near-miss negative test each, no_panic coverage. Clean-room from public specs only: RFC 7296 (IKEv2) and RFC 3948
  (UDP encapsulation, non-ESP marker), RFC 8489 (STUN), RFC 3550 (RTP), RFC 6762 (mDNS), UPnP Device Architecture
  (SSDP), RFC 2131 (DHCP), BEP 3, 5 and 29 (BitTorrent, DHT, uTP), MS-RDPBCGR (TPKT, X.224), MS-SMB2 (and the SMB1
  magic), MQTT 3.1.1 and 5.0 (CONNECT). No code or tables from any LGPL or GPL classifier.
- Fix two loose points the R2 verifier noted, since they belong to the same filter:
  - the UDP OpenVPN branch of the kernel filter passes any 14..1024-byte UDP payload starting 0x08, 0x10 or 0x38 on
    any port; tighten it (for example require the hard-reset opcode 0x38 and the session-id layout, or the usual
    port 1194) so arbitrary UDP does not fill the ring; add a bulk-UDP test;
  - a full ring answer (2048 x 1500 bytes as hex) is about 8.19 MB against MAX_ANSWER 8 MiB: lower the bytes kept
    per packet (the dissectors need at most the first few hundred bytes; QUIC Initial needs the whole datagram up to
    1500, so keep that) or raise the headroom with a test that the largest answer fits.
- Protocols between two LAN devices (mDNS, SSDP, DHCP) do not cross the router's forwarding path: count them only
  when the router itself sees them, and say so in the module doc.
- This row ends at data; the page is R4.
- Fixtures: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example names.

## Bar

Bar: Dissectors on the R2 engine detect IPsec/IKE (IKEv2 header on UDP 500 and 4500 with the non-ESP marker; ESP as IP protocol 50 by conntrack), STUN (magic cookie 0x2112A442) and WebRTC calls (STUN followed by media on the same flow), RTP (version 2, payload type in range, on a flow that STUN or SIP-free heuristics marked as media; otherwise a guess), mDNS (UDP 5353), SSDP (M-SEARCH and NOTIFY request lines on UDP 1900), DHCP (BOOTP header with the magic cookie on UDP 67 and 68), BitTorrent (TCP handshake string, uTP and DHT on UDP), RDP (TPKT and X.224 connection request), SMB (SMB2 and SMB1 magic after the NetBIOS length), MQTT (CONNECT packet with protocol name MQTT)
Bar: Each new protocol has an entry in the embedded protocol TOML and a positive test plus a near-miss negative test built from public specs
Bar: The kernel filter passes the first-packet signatures these dissectors need and still drops bulk traffic (RTP media after the first packets, BitTorrent piece data, SMB reads); the cBPF interpreter test shows both
Bar: Protocols that never cross the router (mDNS, SSDP, DHCP between LAN devices) are counted only when seen by the router itself and the module says so
Bar: No input panics any new dissector: the no_panic tests cover every new entry point with at least 10000 random and mutated payloads
Bar: Fixtures use documentation addresses and example names only; no code from any LGPL or GPL classifier
