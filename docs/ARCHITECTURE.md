# Architecture

A short map for new contributors. The design records ([docs/design/](design)), the decisions
([DECISIONS.md](DECISIONS.md), cited as U-numbers) and the threat model
([security/THREAT-MODEL.md](security/THREAT-MODEL.md)) are the authority; this page points into them.

## Shape

pfArm runs on the router as two small static processes (U20, U25):

```
 browser on the LAN ──HTTPS──> pfarm (user pfarm, no capabilities)
                                 │  reads: DHCP lease file, DNS query log, /proc, /sys
                                 │  Unix socket, three fixed requests
                                 ▼
                               pfarm-helper (privileged: CAP_NET_ADMIN, CAP_NET_RAW when capturing)
                                 │  nft -j list ruleset, conntrack table, handshake packets from a packet socket
                                 ▼
                               kernel (nftables, conntrack, the LAN interface)
```

- **`pfarm`** serves the console: server-rendered HTML, no JavaScript (U21), HTTPS with a self-signed certificate
  (U22), one admin login with an Argon2id hash and in-memory sessions (U23). It parses everything untrusted
  (packets, logs, rule sets) and holds no privilege.
- **`pfarm-helper`** is the only privileged code. It answers `ruleset`, `conntrack` and `handshakes` and nothing
  else; request text never reaches a command line; it never parses or logs packet contents (U25, U29).
- The first milestone is read-only: nothing writes to the firewall, DHCP or DNS configuration.

## Crates

| Crate | What | Notes |
|---|---|---|
| `crates/pfarm` | the web console and CLI (`serve`, `passwd`, `--version`) | axum, Askama templates, rustls, tokio current-thread runtime |
| `crates/pfarm-helper` | the privileged helper | Unix only; the pure parts build everywhere so they can be tested on a laptop |
| `crates/pfarm-classify` | parsers for untrusted packet bytes: TLS and QUIC site names, 20 protocols | no I/O, `#![forbid(unsafe_code)]`, written clean-room from public specifications (U28) |

## Pages and their data

| Page | Source | Doc |
|---|---|---|
| Rules | the nftables rule set as JSON, through the helper | [features/rules.md](features/rules.md) |
| Devices | the DHCP lease file and the DNS query log | [features/devices.md](features/devices.md) |
| Traffic | conntrack accounting and classified handshakes, through the helper | [features/traffic.md](features/traffic.md) |
| Health | the kernel's own counters | [features/health.md](features/health.md) |

## Constraints that shape the code

- **Small.** Target: under 20 MB resident memory in total and under 1% CPU at idle; no database, no JS build (U20).
- **Bounded.** Every table fed by the network has a cap, and tests feed more keys than the cap
  ([INVARIANTS.md](INVARIANTS.md)).
- **Private.** Packet contents are never stored or logged; only hourly totals reach the disk (U26, U31).
- **Static.** Built for `aarch64-unknown-linux-musl` with cargo-zigbuild; nothing is compiled on the router (U24).

## Configuration

One TOML file, every key optional: `listen`, `state_dir`, `hash_file`, `leases_file`, `query_log`,
`helper_socket`, `wan_if`, `lan_if` (`crates/pfarm/src/config.rs`). Unknown keys are refused.

## Repository layout

| Path | What |
|---|---|
| `crates/`, `Cargo.toml`, `deny.toml`, `packaging/` | the product |
| `tools/`, `config/`, `.claude/` | the factory: scripts, profile, agents ([ENGINEERING.md](ENGINEERING.md)) |
| `lab/` | the Docker lab used to verify changes (U14) |
| `.github/` | workflows, issue forms, community files ([SDLC.md](SDLC.md)) |
| `docs/prd/` | backlog, verdicts, approvals, event log |
