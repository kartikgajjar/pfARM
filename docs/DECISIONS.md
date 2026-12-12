# Decisions

Each decision has an id, the date, the user's words where they gave them, and what it means. Newer decisions
win over older ones; a changed decision gets a new id that names the one it replaces.

| Id | Date | Decision | User's words |
|---|---|---|---|
| U1 | 2026-12-11 | Install mode: fresh. The repo held only LICENSE and README. | (discovery) |
| U2 | 2026-12-11 | Purpose: a pfSense-type firewall and router system written in Rust, Apache-2.0, open source. | "this is a fresh, public repo to create pfsense type solution using rust, this will be apache 2 license and open source" |
| U3 | 2026-12-11 | Agent prefix `pf`: pf-dev, pf-runner, pf-verifier, skills pf-lead and verify-pfarm. | "pf is fine" |
| U4 | 2026-12-11 | Background notes are copied (not moved) into a git-ignored `background/` folder; the source folder is untouched; installer images are skipped. Nothing from it is copied verbatim into tracked files; tracked docs use placeholders such as `<LAN_CIDR>`, `<WAN_IF>`, `<ROUTER_HOST>`. A private scan list in `.factory/` blocks home-network values from tracked files. | "a, don't expose any private information out. change the documents as needed." |
| U5 | 2026-12-11 | Lifetime: kept. | "kpt" |
| U6 | 2026-12-11 | Exposure: public. README gets a "No warranty" section, the repo a NOTICE file, and the product a banner line (Apache 2.0 sections 7 and 8, Debian-style wording). | "public, and safe guard us with something like comes with ABSOLUTELY NO WARRANTY, to the extent permitted by applicable law." |
| U7 | 2026-12-11 | Data: personal (device names, addresses, traffic of a home network). | "personal" |
| U8 | 2026-12-11 | Transactions: money, auth or customer-facing writes (login; later, firewall changes). | "money, auth or customer-facing writes" |
| U9 | 2026-12-11 | Availability: always on (a router). | "always on" |
| U10 | 2026-12-11 | Regulation: none. Revisit the EU Cyber Resilience Act if pfArm is sold or offered commercially. | "none" |
| U11 | 2026-12-11 | Autonomy ceiling A1. Tier T3 caps at A1; the working level is A0 until the Phase 3 proof is accepted. A2 thresholds are not asked because the ceiling and the cap are A1. | "A1 is fine, however I do not want to confirm curl, git, basic commonds" |
| U12 | 2026-12-11 | Permission model: basic shell, routine git, cargo, factory status commands and fetches from approved hosts are allowed without a prompt. Ask: git push, integrate, ship, curl to an unlisted host. Deny: force-push, edits to factory state, profile, hooks and agent sources from inside a packet. The project sets `defaultMode: default` so ask rules prompt instead of being auto-denied. Approved hosts: crates.io, static.rust-lang.org, docs.rs, github.com, api.github.com, raw.githubusercontent.com, deb.debian.org. | "accept the recommended permission model, if needed we will change." |
| U13 | 2026-12-11 | Model map: strong = Opus 5.5 (`claude-opus-5-5`), standard = Sonnet 5.5 (`claude-sonnet-5-5`), cheap = Haiku 5.5 (`claude-haiku-5-5`). | "accept the model map" |
| U14 | 2026-12-11 | Verification surface: a Docker lab of three containers (wan, pfarm router with nftables and a DNS/DHCP stand-in with fake data, lan client) on two bridge networks, driven through pfArm's CLI and HTTP API. Evidence: API responses, `nft list ruleset`, traffic tests, logs, per run. Web pages are a human look. arm64 is proven later under QEMU. | "accept the Docker lab as the surface" |
| U15 | 2026-12-11 | Branches: factory work on `factory-install`; rehearsals on `factory-rehearsal/*`; packets on `pf/<item>-<row>`. | "use factory-install as proposed" |
| U16 | 2026-12-11 | Extension triggers: X1 planner (more than 8 open rows, or two replans in a release); X2 dev-quick (a third of packets are fully specified edits); X3 lanes (on request; no-build mode); X4 tester (first release v0.1.0); X5 docs (first reader-facing doc set); X6 improve (second ship, or a lesson seen twice). | "accept the extension triggers" |
| U17 | 2026-12-11 | No Anthropic API key in GitHub secrets for now. The CI-run verifier is a Gap at T3; the gate trusts the verdict records written by the local launcher. | "b" |
| U18 | 2026-12-11 | Scope: pfArm's vision is a full pfSense-type system for ARM routers that owns firewall, DHCP and DNS configuration. The first milestone and backlog item 1 is a read-only router console (rules, devices, traffic, health) behind a login, LAN only. | "b" |
| U19 | 2026-12-11 | Commits and pushes are pre-approved as needed (no per-commit ask). Once real development starts, the user's checkout stays on `main`: the factory branch merges to `main` after the install, and packet branches live only in side worktrees and are merged back to `main` by integrate. Commits carry no AI co-author trailer. | "commit and push as needed, and try to stay on main branch once we are on real development." |

Derived: tier T3 (public exposure, auth writes, always on). Max parallel agents: 3.
Budgets: AGENTS.md 24,000 bytes; 10 minutes per check; 7 days stale; no suite cap.
