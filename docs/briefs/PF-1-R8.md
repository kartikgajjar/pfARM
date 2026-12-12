# Brief PF-1 R8: Version 0.3.0

Fact: Cargo.toml: version = "0.2.0"
Fact: docs/MAINTAINING.md: The item is `built`; the Cargo workspace version was bumped to the new version in a packet.

Interface: Cargo.toml: [workspace.package] version, inherited by crates/pfarm, crates/pfarm-classify and crates/pfarm-helper

## Notes for the author

- The user asked: "mark PF-1 as built, then ship v0.3.0." `tools/ship.py` refuses a version the Cargo workspace does
  not already carry, because `pfarm --version` and the page footer report the Cargo version.
- Change the one version line in the root Cargo.toml, then let Cargo rewrite the three workspace entries in
  Cargo.lock (`cargo check --workspace --offline` or `cargo update --workspace --offline`). No dependency may move.
- Touch nothing else: no source, template, test or doc change.

## Bar

Bar: The workspace version in Cargo.toml is 0.3.0 and Cargo.lock names 0.3.0 for the three workspace crates (pfarm, pfarm-classify, pfarm-helper); no dependency version changes in Cargo.lock.
Bar: No other file changes: the diff of the packet is Cargo.toml and Cargo.lock only.
Bar: python tools/dev.py check passes (cargo fmt --all --check, cargo clippy --all-targets -- -D warnings, cargo test --all), including the existing test that the footer and --version carry the crate version.
