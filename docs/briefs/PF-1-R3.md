# Brief PF-1 R3: pfarm-helper and Rules page

Fact: docs/design/PF-1.md: The helper takes a one-word request (`ruleset`, `conntrack`) and returns JSON
Fact: docs/design/PF-1.md: | Rules | helper `ruleset` (nft JSON) turned into plain sentences per chain, raw rule shown under each
Fact: docs/features/rules.md: Show the firewall rules in force
Fact: docs/DECISIONS.md: Least privilege: two processes.

Interface: crates/pfarm/src/web.rs: pub fn router(state: AppState) -> axum::Router (from R1)

## Notes for the author

- Builds on R1 (server, login, base template, Config). Pages need a valid session like the R1 placeholders.
- Proof runs on the Windows laptop; the product runs on aarch64 Linux. Read OS files through small functions that
  take the file text as input, so parsing is tested on the laptop with fixture text; the file reads themselves are
  behind cfg(unix) or return "unavailable" elsewhere.
- Efficiency first (U20): read only when the page is requested, no background tasks in this row, no new heavy
  crates. No JavaScript (U21).
- Fixtures use placeholders only: addresses from 192.0.2.0/24, MACs from 00:00:5e:00:53:00/24, names like
  host-a. Nothing from background/.
- Use Context7 before coding against any crate API.

## Bar

Bar: New workspace member crates/pfarm-helper (binary pfarm-helper) listens on a Unix socket (path from its argument, default /run/pfarm/helper.sock), reads one line, and answers only "ruleset" (output of nft -j list ruleset) or "conntrack" (conntrack -L -o extended with byte counters, as text); any other request gets an error line; it never runs a command built from the request text. Unix-only code is behind cfg(unix) and the crate builds on the laptop.
Bar: The helper limits each answer to 8 MiB and each command to 5 s, serves one request at a time, and closes the connection after the answer.
Bar: crates/pfarm has a helper client (cfg(unix)) with a 5 s timeout, used by /rules, and a 10 s cache of the ruleset.
Bar: A pure function turns nft JSON into plain sentences per table and chain, for example "input on <LAN_IF>: accept", "policy drop: anything else coming in is blocked", "masquerade traffic leaving <WAN_IF>", "forward from <LAN_IF> to <WAN_IF>: allowed", "established and related: allowed"; unknown expressions fall back to the raw rule text. Tests cover a fixture ruleset with an inet filter table (policy drop, iif accept, ct state established,related accept, forward lan to wan) and an ip nat table with masquerade.
Bar: /rules lists each table and chain with its policy, the plain sentences, and the raw rule shown under each sentence in a <details> element (no JavaScript); when the helper is not reachable the page says so instead of failing.
Bar: cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop; cross-build.py builds both binaries.
