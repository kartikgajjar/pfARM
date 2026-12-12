# Engineering

## Product

- Rust, stable toolchain, edition 2021+, a cargo workspace at the repo root once PF-1 starts.
- Targets: `x86_64` for development and the lab, `aarch64-unknown-linux-gnu` for routers (cross-compile path is an
  open PF-1 decision).
- Proof commands (config/factory-profile.yaml): `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test --all`. Before a release also `cargo audit` and `cargo deny check`.
- Safe defaults: listen on the LAN only, read-only unless a row says otherwise, auth on every route, no shell
  string building (pass argument vectors to nft and friends), least privilege.
- The banner and `--version` output carry the no-warranty line.

## Factory

- Tools are Python 3 standard library under `tools/`; config is JSON-style YAML under `config/`.
- File classes: product (everything not listed), support (`tools/`, `.claude/`, `.github/`, `config/`, `docs/`, `lab/`,
  top-level docs) and records (verdicts, events, backlog, approvals, factory docs). The gate needs verdicts for product
  files; high-risk paths (config/risk-paths.yaml) need an approval record `docs/prd/approvals/<item>.json`
  (`{"approved_by": "user", "decision": "U<n>", "paths": [...]}`).
- CI: `.github/workflows/factory-gate.yml` runs the self-tests and the default branch's copy of the gate.
- Verification surface: the Docker lab (U14), see the verify-pfarm skill.
