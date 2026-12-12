# Contributing to pfArm

Thank you for helping. pfArm is pre-alpha and has one maintainer, so this guide is short and the process is light.
pfArm comes with ABSOLUTELY NO WARRANTY.

## Ground rules

- **Public repo, private networks.** Never put real network details in an issue, a pull request, a commit or a file:
  MAC addresses, internal IPs, IPv6 prefixes, hostnames, serials, account names. Use `<LAN_CIDR>`, `<WAN_IF>`,
  `<ROUTER_HOST>`, MACs from `00:00:5e:00:53:00/24`, IPs from `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24` and `2001:db8::/32`.
- **No secrets** in code, logs or screenshots.
- **Security problems** go to the private form, not to an issue: see [SECURITY.md](SECURITY.md).
- Be kind: see the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help

| You have | Do this |
|---|---|
| A bug | Open a **Bug report** issue |
| An idea | Open a **Feature request** or **Improvement** issue before writing code, so the design can be agreed first |
| A docs fix | Open a pull request directly, or a **Documentation** issue |
| A question | Open an issue (blank issues are allowed) |

The maintainer triages new issues (label `needs-triage`). An accepted issue gets the label `accepted` and an item
in the backlog, `docs/prd/backlog.json`, which is the plan of record. Issues are not closed for being old.

## Set up

You need Rust (the version in [`.github/rust-version`](rust-version)) and Python 3.11 or newer for the tools.

```sh
git clone https://github.com/kartikgajjar/pfArm
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all
python tools/githooks/setup.py     # once per clone: the privacy and secret scan before each commit
```

The tests run on Linux, macOS and Windows; the product itself runs on Linux (arm64). To cross-build the router
binaries see `packaging/cross-build.py`. The layout and the design are in
[docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

## Pull requests

1. Fork, branch from `main`, keep one change per pull request.
2. Add or change tests with the behaviour. Parsers of untrusted bytes need tests with hostile input.
3. Keep the product small: no new dependency without a reason in the pull request (licenses and sources are checked
   by `cargo deny`), no JavaScript, no database (see [docs/DECISIONS.md](../docs/DECISIONS.md)).
4. Fill in the pull request template. The checks that run:

| Check | What it proves | Who fixes a failure |
|---|---|---|
| `ci` | format, clippy, tests on Linux, licenses and sources, the aarch64 build, the built binary starts on arm64 | you |
| `factory-gate` | privacy scan; product changes carry an independent verification record; high-risk paths carry the maintainer's approval | you for the privacy scan, the maintainer for the rest |

**Docs and tooling** pull requests are squash-merged by the maintainer when `ci` and `factory-gate` pass.

**Product** pull requests (`crates/`, Cargo files, `deny.toml`, `packaging/`) are never merged directly. pfArm is a
firewall, so every product change is checked by an independent verifier against written acceptance lines before it
reaches `main` ([docs/ENGINEERING.md](../docs/ENGINEERING.md)). The maintainer does this with your commits, keeping
you as the author; `factory-gate` stays red on your pull request until then. Your branch is not changed without
asking you.

**High-risk paths** (`.github/workflows/`, `config/`, `tools/gate.py`, hooks, anything under an `auth` or
`firewall` directory, `deny.toml`) need the maintainer's recorded approval. Say why the change is needed.

## AI-assisted contributions

AI tools are welcome; the contributor is responsible. Review every line, say in the pull request if a large part was
generated, and do not paste private data into prompts. Agents working in this repo follow [AGENTS.md](../AGENTS.md).
Pull requests that the author cannot explain are closed.

## Commits and license

Write commit subjects that say what changed (`Traffic: show QUIC site names`). No AI co-author trailers. By
contributing you agree that your contribution is licensed under the Apache License 2.0 (section 5 of the
[LICENSE](../LICENSE)); there is no separate contributor agreement.
