<!-- Read .github/CONTRIBUTING.md first. Keep one change per pull request. -->

## What and why

<!-- What this changes and the problem it solves. Link the issue: "Closes #123". -->

## How it was checked

<!-- Commands you ran and what they showed (cargo fmt, clippy, test; anything you tried by hand). -->

## Checklist

- [ ] No private network details and no secrets (MACs, internal IPs, hostnames, tokens); placeholders only
- [ ] `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test --all` pass (for code changes)
- [ ] Tests added or changed for the behaviour this changes
- [ ] Docs updated where behaviour, setup or a decision changed
- [ ] I wrote or reviewed every line myself, including lines an AI tool suggested, and I can explain them

<!-- Changes under crates/, Cargo files, deny.toml or packaging/ are product changes: the maintainer takes them
through the independent verification step before they reach main, so the factory-gate check stays red on the
pull request until then. That is expected; you do not need to fix it. -->
