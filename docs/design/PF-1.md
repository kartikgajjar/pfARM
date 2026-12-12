# PF-1 design: read-only router console

Status: design (decisions U20 to U27). Item: PF-1 in `docs/prd/backlog.json`. Threat model: `docs/security/THREAT-MODEL.md`.

## Goal

A read-only web console on a Debian 13 + nftables + Pi-hole v6 arm64 router (first target: SolidRun ClearFog
CN9130, 4 GB RAM, eMMC). Four pages: Rules, Devices, Traffic, Health. Behind a login, reachable from the LAN only.
Editing anything is out of scope (a later item, approved separately).

## Constraints

- Efficiency first (U20): under 20 MB RSS for both processes together, under 1% CPU at idle, no eMMC write more
  often than hourly. Work happens when a page is requested or on a slow timer, never in a tight loop.
- All Rust, no JavaScript, no Node, nothing fancy (U21). Plain HTML and one CSS file, embedded in the binary.
- Nothing on the live router changes without the user's separate approval (hard rule 2). Installing is a deploy.

## Processes (U25)

| Process | User | Privilege | Does |
|---|---|---|---|
| `pfarm` | `pfarm` | none; group `pihole` (read leases and query log) | HTTPS server, login, pages, sampling, history |
| `pfarm-helper` | root, capabilities reduced to `CAP_NET_ADMIN` | read only | answers fixed queries on `/run/pfarm/helper.sock` |

The helper takes a one-word request (`ruleset`, `conntrack`) and returns JSON: `nft -j list ruleset` and the
conntrack table with byte accounting. It accepts no arguments and has no write path. The socket is 0660, group
`pfarm`. Both units use systemd sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`,
`RestrictAddressFamilies`, `CapabilityBoundingSet`, `MemoryMax`).

## Web (U21, U22, U23)

- axum on a tokio current-thread runtime, rustls, HTTPS on `<LAN_ADDR>:8443`. Self-signed certificate made on
  first start (rcgen), kept in `/var/lib/pfarm/`.
- Askama templates compiled into the binary. Pages: `/login`, `/rules`, `/devices`, `/traffic`, `/health`.
  `/traffic` refreshes itself every 5 s with a meta tag.
- One admin account. `pfarm passwd` (run by the user on the router) stores an Argon2id hash in
  `/etc/pfarm/admin.hash` (0600, owner pfarm). Sessions in memory, random 256-bit ids, cookie `HttpOnly; Secure;
  SameSite=Strict`, 12 h expiry, 5 failed logins per minute per client address.
- Headers: CSP `default-src 'self'` (no scripts at all), `X-Frame-Options: DENY`, no caching of pages.

## Data sources

| Page | Source | How often |
|---|---|---|
| Rules | helper `ruleset` (nft JSON) turned into plain sentences per chain, raw rule shown under each | on request, cached 10 s |
| Devices | Pi-hole leases file, `/proc/net/arp`, Pi-hole query log (queries and blocked per client) | leases on request; log tailed incrementally |
| Traffic | `/proc/net/dev` (WAN and LAN speed); helper `conntrack` (bytes per device); DNS answers from the query log joined to conntrack destination addresses, mapped through a domain-to-app list | sampled every 60 s, speed every 5 s while `/traffic` is open |
| Health | `/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/sys/class/thermal`, `/sys/class/net/*/operstate` and statistics, eMMC life from `/sys/block/mmcblk*/device/life_time`, `systemctl is-active` for nftables and pihole-FTL | on request |

The domain-to-app list is a small TOML file embedded in the binary (YouTube, Netflix, games and so on), with an
optional override in `/etc/pfarm/apps.toml`.

## History (U26)

In memory: ring buffers of 1-minute samples for 24 h (per device, per app, WAN, LAN). Fixed capacity, so memory
is bounded by the number of devices and apps (capped; extra ones fold into "other"). Hourly totals are appended to
`/var/lib/pfarm/history/YYYY-MM-DD.jsonl` once an hour; files older than 30 days are deleted.

## Build and install (U24, U27)

- Workspace at the repo root: `crates/pfarm`, `crates/pfarm-helper`, `packaging/` (systemd units, install
  script, default config).
- Cross-compile on the laptop: `cargo zigbuild --release --target aarch64-unknown-linux-musl`. Release profile:
  `opt-level = "s"`, LTO, `panic = "abort"`, stripped.
- Install (a deploy, with the user's approval): copy the two binaries and the packaging files, create the
  `pfarm` user, enable the two units, then the user runs `pfarm passwd`. Uninstall removes all of it.

## Verification

Docker lab (U14): a router container with nftables, conntrack and fake Pi-hole files; a LAN client fetches the
pages over HTTPS and checks login, the four pages and the security headers. Memory and CPU are measured in the lab
against the U20 targets. Web pages get a human look before integrate.

## Rows (planned)

1. Workspace, server, TLS, login and sessions, empty pages, `pfarm passwd`.
2. Health page.
3. Helper and the Rules page in plain words.
4. Devices page.
5. Traffic: live speed, per-device usage, app identification, history.
6. Packaging: cross-build, systemd units, install and uninstall scripts, lab check of the resource targets.
