# Security review: PF-2 (protocol classifier)

Date: 2026-12-12. Reviewer: an independent review agent (read-only, no network), separate from the authors and the
row verifiers. Scope: crates/pfarm-helper (capture.rs, main.rs), crates/pfarm-classify (all), crates/pfarm
handshakes.rs and the PF-2 parts of traffic.rs, history.rs and templates/traffic.html; intent from
docs/design/PF-2.md and docs/DECISIONS.md U29 to U31.

Method: code reading against hostile input (length fields, slicing, integer overflow, allocation), memory bounds of
every table, privilege split (root helper copies bytes, unprivileged pfarm parses), the helper socket protocol,
HTML escaping and CSP of packet-derived strings, privacy of stored data, unsafe code, and the kernel filter.

Verdict: ship, after PF2-S1 is fixed (the user chose to fix S1 to S3 first, row PF-2 R5).

## Findings

| Id | Severity | Where | Finding | Status |
|---|---|---|---|---|
| PF2-S1 | Medium | crates/pfarm-helper/src/capture.rs | Every filter branch kept up to 1500 bytes, so the first cleartext packet of a flow (HTTP Cookie and Authorization headers, MQTT CONNECT credentials, the RDP mstshash cookie, BitTorrent and DHT ids) sat in the root helper's ring and was handed to pfarm. | Fixed in PF-2 R5 (trim cleartext payloads to what the dissector needs). |
| PF2-S2 | Low-Medium | crates/pfarm-helper/src/capture.rs | The stateless filter let any LAN host flood the ring with matching packets and push real handshakes out. | Fixed in PF-2 R5 (per-flow cap in the helper, evictions counted). |
| PF2-S3 | Low | crates/pfarm/src/handshakes.rs | A forged packet on a flow's addresses and ports could replace that flow's website name. | Fixed in PF-2 R5 (the first fresh name wins). |
| PF2-S4 | Low | crates/pfarm/src/handshakes.rs | Inserting into a full name table scans the table (4096 entries) to evict, a CPU cost under a flood. | Accepted: bounded (4096), and S2 limits the input rate. |
| PF2-S5 | Low | crates/pfarm-helper/src/capture.rs | After R5: an HTTP request line with no line end in the packet is kept whole (up to 1500 bytes) and can carry query-string values. | Accepted: rare; the page never shows payloads. |
| PF2-S6 | Low | crates/pfarm-helper/src/capture.rs | After R5: S2 is only partly mitigated. A LAN host that varies its source port (2048 or more flows of up to 4 packets each) can still push other flows' handshakes out of the ring or fill the flow table until the next answer. | Accepted: drops and evictions are counted and shown on the Traffic page. |
| PF2-S7 | Low | crates/pfarm/src/handshakes.rs | After R5: first-name-wins means a forged hello that arrives before the real one fixes the wrong name until it expires. | Accepted under S3's Low rating: names are labels only. |
| PF2-S8 | Info | crates/pfarm-classify/src/dissect/rdp.rs | After R5: RDP is judged from the 11-byte trimmed header, so other ISO transport (RFC 1006) connection requests are labelled RDP. | Follow-up: keep one more non-personal byte, or exclude port 102. |
| Info | Info | various | Five minor points, none reachable as a fault. | Noted. |

## STRIDE (PF-2)

- Spoofing: names and protocols come from packets a LAN host controls; they are labels on a read-only page, never
  used for a decision. S3 limits name replacement.
- Tampering: no write path; the helper's socket words are fixed and the classifier has no I/O.
- Repudiation: not applicable (no actions); logins are logged by PF-1.
- Information disclosure: website names per device are personal data, kept on the router only (U31, same as PF-1
  R5); S1 removes cleartext credentials from the capture path.
- Denial of service: every table is bounded (ring 2048 packets, names 4096, payloads per flow 4); S2 stops one flow
  filling the ring; dissectors are fuzzed with arbitrary bytes (no_panic tests).
- Elevation: the root helper copies bytes and never parses payload structure; all parsing is in the unprivileged
  pfarm process, `#![forbid(unsafe_code)]` in pfarm-classify.

## Supply chain

`cargo audit`: no vulnerabilities; one allowed warning (basic-toml unmaintained, RUSTSEC-2026-0374, pulled in by
askama's derive at build time, no fixed upgrade). `cargo deny check`: policy in deny.toml (permissive licenses only,
crates.io only).
