# PF-2 design: Rust traffic classifier (top 20 protocols)

Status: decided (U29 to U31). Item: PF-2 in `docs/prd/backlog.json` (decision U28).
Builds on PF-1 R5 (Traffic page: conntrack flows, DNS-log names, apps and categories).

## Goal

Name the site, app and protocol of every connection through the router, in pure Rust, also for devices that
bypass Pi-hole DNS. Reimplemented clean-room from public specs and our own captures: no code from the LGPL C
classifier is copied or translated (U28).

## How classifiers of this kind work (what we reimplement)

1. **Flow table.** Packets are grouped by 5-tuple into flows; each flow keeps a small state and a packet count.
2. **Dissectors on the first packets.** Each protocol has a dissector that looks at the first few payloads of a
   flow (usually 1 to 4) for fixed bytes, lengths and fields: a TLS record header and ClientHello, a QUIC long
   header and version, an SSH banner, a WireGuard message type and size, a BitTorrent handshake string.
   A dissector answers yes, no or "need another packet". After a yes, or after N packets, the flow is done and
   costs nothing more.
3. **Names from the handshake.** For TLS and QUIC the server name (SNI) comes from the ClientHello; QUIC Initial
   packets are decrypted with keys that are public by design (RFC 9001). HTTP gives the Host header.
4. **Guessing.** When no dissector decides, the port and known address lists give a guess, marked as a guess.
5. **App mapping.** Names map to apps and categories (PF-1 R5 `apps.toml` already does this for DNS names).

## Proposed shape

| Part | Where | Does |
|---|---|---|
| Capture | `pfarm-helper` | reads only the first packets of each new flow (see D1), keeps no payload beyond them |
| Classifier | new crate `pfarm-classify` (no I/O, fuzzable) | dissectors for the 20 protocols, SNI and QUIC Initial parsing, protocol list in embedded TOML |
| Join | `pfarm` | flow results joined to the R5 conntrack sample by 5-tuple; site name from SNI wins over DNS log, DNS log over PTR |
| Page | `/traffic` | a Protocol column and "Traffic by protocol"; websites seen through SNI count even with outside DNS |

Top 20 (U28): TLS, QUIC, HTTP, DNS, DoT, DoH, NTP, SSH, WireGuard, OpenVPN, IPsec/IKE, STUN/WebRTC, RTP, mDNS,
SSDP, DHCP, BitTorrent, RDP, SMB, MQTT.

## Limits (U20)

Helper CPU under 1% at home traffic levels; flow table capped (oldest dropped, count shown); payload bytes never
stored or logged, only the verdict and the name; parsers bounded and fuzzed, no panics on any input.

## Decisions

- **D1 capture (U29).** AF_PACKET socket with a classic BPF filter on the LAN interface; the helper gains
  `CAP_NET_RAW`; no firewall change. The helper only collects packet bytes; all parsing of untrusted bytes happens
  in the unprivileged `pfarm` process. Protocols that a port already identifies (DNS, NTP, mDNS, SSDP, DHCP) need
  no capture.
- **D2 and D3 rows (U30).** R1 site names from TLS and QUIC handshakes; R2 classifier engine and the first 10
  protocols; R3 the other 10; R4 the Traffic page. Device fingerprinting is a later item.
- **D4 privacy (U31).** Same rules as PF-1 R5: per device on the page, hourly totals on disk, packet bytes never
  stored or logged.
