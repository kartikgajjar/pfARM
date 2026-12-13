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

You do not need to write code to help. A report from a real router is worth as much as a patch.

| You have | Do this |
|---|---|
| A use case, feedback, a question, a test report from your board | Open a **Use case, feedback or question** issue |
| A bug | Open a **Bug report** issue |
| An idea | Open a **Feature request** or **Improvement** issue before writing code, so the design can be agreed first |
| A docs fix | Open a pull request directly, or a **Documentation** issue |
| Time, and no idea where to start | Look at the issues labelled `good first issue` and `help wanted`, or review an open pull request |

The issues are the project's backlog. The maintainer triages new ones (label `needs-triage`); an accepted issue
gets the label `accepted` and is closed when its change is on `main`; the release that carries it leaves a
comment. A declined issue is closed with the reason. Issues are not closed for being old. What pfArm is meant to
be, and what it will not become, is in [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md#product-boundaries): read
it before proposing something large.

## Set up

You need Rust (the version in [`.github/rust-version`](rust-version)) and Python 3.11 or newer for the tools.

```sh
git clone https://github.com/kartikgajjar/pfARM
python tools/githooks/setup.py     # once per clone: the privacy and secret scan before each commit
python tools/dev.py check          # format, clippy, tests: the same commands the ci check runs
```

`python tools/dev.py` lists the other commands (`fmt`, `lint`, `test`, `factory`, `all`). When a step fails it
prints the exact command to run again. If `ci` fails on your pull request, the run's summary page names the job
and the command that reproduces it.

The tests run on Linux, macOS and Windows; the product itself runs on Linux (arm64). To cross-build the router
binaries see `packaging/cross-build.py`. The layout and the design are in
[docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

## Pull requests

1. Fork, branch from `main`, keep one change per pull request.
2. Add or change tests with the behaviour. Parsers of untrusted bytes need tests with hostile input.
3. Keep the product small: no new dependency without a reason in the pull request (licenses and sources are checked
   by `cargo deny`), no JavaScript, no database (see [docs/DECISIONS.md](../docs/DECISIONS.md)).
4. Fill in the pull request template, including the compatibility, security and migration lines. The checks
   that run:

| Check | What it proves | Who fixes a failure |
|---|---|---|
| `ci` | format, clippy, tests on Linux, licenses and sources, the aarch64 build, the built binary starts on arm64 | you |
| `factory-gate` | privacy scan; product changes carry an independent verification record; high-risk paths carry the maintainer's approval | you for the privacy scan, the maintainer for the rest |

### What each kind of change needs

The class comes from the files a pull request changes, not from what its description says, and the labels on
the pull request show it. A pull request in two classes needs both.

| Class | Files | What it must carry | How it reaches `main` |
|---|---|---|---|
| **Open** | docs, `tools/` (except the files below), tests of the tools, `lab/`, community files | green `ci` and `factory-gate`; resolved review threads | the maintainer squash-merges it |
| **Governed** (label `area: product`) | `crates/`, Cargo files, `packaging/` | the above, plus tests for the behaviour, plus an independent verifier's verdict against written acceptance lines | never merged directly: the maintainer takes your commits through the verification step, keeping you as the author. `factory-gate` stays red on your pull request until then; that is expected |
| **Restricted** (label `restricted`) | `.github/workflows/`, `config/`, `tools/gate.py`, `tools/dev.py`, hooks, anything under an `auth` or `firewall` directory, `deny.toml` | the above, plus the reason in the pull request, plus the maintainer's recorded approval | the maintainer adds the approval record, then merges or verifies as the files require |

pfArm is a firewall, which is why product changes are checked by a second party before they land
([docs/ENGINEERING.md](../docs/ENGINEERING.md)). The rules a pull request is judged by are taken from `main`, not
from the pull request, so a change cannot relax its own checks. Your branch is not changed without asking you.
Review apps may comment on your pull request; their comments are advice, and the maintainer decides.

## AI-assisted contributions

AI tools are welcome; the contributor is responsible. Review every line, say in the pull request if a large part was
generated, and do not paste private data into prompts. Agents working in this repo follow [AGENTS.md](../AGENTS.md).
Pull requests that the author cannot explain are closed.

## Commits and license

Write commit subjects that say what changed (`Traffic: show QUIC site names`). No AI co-author trailers. By
contributing you agree that your contribution is licensed under the Apache License 2.0 (section 5 of the
[LICENSE](../LICENSE)); there is no separate contributor agreement.
