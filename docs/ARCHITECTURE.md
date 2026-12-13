# Architecture

A short map for new contributors. The design records ([docs/design/](design)), the decisions
([DECISIONS.md](DECISIONS.md), cited as U-numbers) and the threat model
([security/THREAT-MODEL.md](security/THREAT-MODEL.md)) are the authority; this page points into them.

## Product boundaries

**Mission.** Let the owner of a small ARM router see, and later change, what the router does, without trusting
a cloud service or a large stack (vision: U18).

**For whom.** Someone who runs a Debian, nftables and Pi-hole router on an arm64 board at home or in a small
office, and can use a command line to install it. Not (today) an appliance for people who cannot.

**What it does today.** A read-only console: Rules, Devices, Traffic, Health, behind a login, from the LAN.

**Will not become** (each can only change by a recorded decision):

- a cloud-managed or remotely reachable service: the console is for the LAN (invariant 3);
- a product that needs JavaScript in the browser, a database or a build step on the router (U20, U21, U24);
- a store of packet contents or browsing history: only hourly totals reach the disk (U26, U31);
- a translation of someone else's classifier: protocol parsers are written from public specifications (U28);
- something that changes a router it was not installed on, or changes anything while a feature is read-only.

**Compatibility.** pfARM is pre-alpha and promises none yet. What already holds: a released version is never
republished (tags and assets are fixed); the config file refuses unknown keys, so a renamed key fails loudly
instead of being ignored; a change to config keys, pages or the command line is labelled `breaking` and named in
the changelog. Versions follow semantic versioning; before 1.0 a breaking change raises the minor number.

**Limits today.** arm64 Linux only; one admin account; no install procedure; no editing of rules.

### Who can change what

| Area | Class | Why |
|---|---|---|
| Docs, examples, the lab, factory tools, tests | open | a mistake is cheap and visible |
| Console pages, parsers, configuration, packaging (`crates/`, Cargo files, `packaging/`) | governed | it runs on someone's router: verified by a second party against written acceptance lines |
| Login and sessions, the privileged helper's requests, firewall code, workflows, the gate and its config, dependency policy (`deny.toml`) | restricted | a mistake here is a security hole or a broken release: the maintainer approves each change on record |

Natural places to extend pfARM: a protocol in `crates/pfarm-classify` (a parser with hostile-input tests), a
console page fed by an existing data source, a board or OS test report. A new privileged helper request, a new
listening socket, a new dependency or anything that writes to the firewall is a design question first: open an
issue. The rules that must always hold are in [INVARIANTS.md](INVARIANTS.md); what each class must carry is in
[CONTRIBUTING](../.github/CONTRIBUTING.md#what-each-kind-of-change-needs).

## Shape

pfARM runs on the router as two small static processes (U20, U25):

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
| `docs/prd/` | the work breakdown of accepted issues (`backlog.json`), verdicts, approvals, event log |
