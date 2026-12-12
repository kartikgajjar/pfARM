# Software development lifecycle

How pfArm takes a change from an idea to a verified release, what is automated, and what a person decides.
Decision U36. Day-to-day steps are in [MAINTAINING.md](MAINTAINING.md); contributor steps in
[CONTRIBUTING](../.github/CONTRIBUTING.md).

## Starting point (assessed 2026-12-12)

pfArm already had a strict internal process and almost no public one.

| Capability | State before | Now |
|---|---|---|
| License, NOTICE, no-warranty notice | existing | unchanged |
| Plan of record (backlog, design records, Bar lines) | existing | unchanged; accepted issues link to it |
| Independent verification of product changes (verdicts, gate) | existing | unchanged |
| Release gate (`ship.py`: verdicts, security review, threat model, rollback note, audit) | existing | also refuses when the Cargo version is not the version shipped |
| Privacy and secret scan (guard, pre-commit, gate; GitHub secret scanning and push protection) | existing | unchanged |
| CI | **broken**: `factory-gate` failed on every push to `main` (generated files depended on the Python version) | fixed at the cause; self-tested |
| Rust checks in CI (fmt, clippy, tests) | missing: run only on the maintainer's laptop | `ci` on Linux |
| Proof that the arm64 binary builds and starts | missing in CI | `ci`: cross-build and a run on an arm64 runner |
| License and source policy, advisories in CI | laptop only, at ship time | `ci` on every change; advisories on `main` and weekly |
| Workflow hardening (pinned actions, least privilege) | action pinned by tag | all actions pinned by commit; self-tested |
| Release assets, checksums, SBOM, provenance | missing (backlog R020-1) | `release` workflow, from the next release on |
| README for users and contributors | thin | install, verify, build, docs map |
| CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, architecture, maintainer guide | missing | added |
| Issue forms, pull request template, CODEOWNERS, labels | missing | added |
| Dependency updates | missing | Dependabot (monthly, grouped, 7-day cooldown) |
| Failure reporting | missing: a red `main` went unnoticed | one self-closing issue |
| Repository settings (rulesets, security features) | none; `main` unprotected | as code in `tools/repo_settings.py`; **applying waits for the maintainer** |
| AI contributor rules | existing (AGENTS.md) | extended to pull requests and settings |
| AI review or triage in CI | not applicable for now (U17: no API key in CI) | deferred |

## Operating model

```
 issue (form) ──triage──> accepted ──> backlog item ──> design record, rows with Bar lines
                                                             │
        outside pull request ───────────────┐                ▼
                                            ├──> packet ──> independent verifier ──> integrate ──> main
        docs or tooling pull request ──> ci + factory-gate ──> squash-merge ─────────────────────> main
                                                                                                    │
                                 ship.py (the maintainer says yes) ──> tag vX.Y.Z ──> release workflow
                                                                        build, arm64 run, attest, publish
```

| Step | Automated | A person decides |
|---|---|---|
| Intake | forms, labels | accept or decline |
| Build and test | `ci`, `factory-gate` | nothing |
| Product change | packets, verifier, gate | Bar lines, the human look |
| Merge | checks | the maintainer merges; nothing merges on its own |
| Release | build, attest, publish, notes | `ship.py` (always asks) |
| Dependencies | pull requests, advisories | which updates to take |
| Deploy to a router | nothing | always the user |

Single sources of truth: the version is `VERSION` (CI fails when Cargo.toml disagrees); the plan is the backlog;
release notes are `CHANGELOG.md`; the Rust version is `.github/rust-version`; settings are
`tools/repo_settings.py`; file classes and risk paths are `config/`.

## Workflows

| Workflow | Trigger | Token | Does |
|---|---|---|---|
| `ci.yml` | pull request, push to `main`, weekly, manual | read; `issues: write` in the report job only | fmt, clippy, tests; cargo-deny; calls `build.yml`; one result `ci`; reports a red `main` |
| `build.yml` | called | read | cross-build aarch64 musl with hash-pinned tools, tarball, SBOM, SHA-256 sums; runs the artifact on arm64 |
| `factory-gate.yml` | pull request, push to `main` | read | factory self-tests, generated-file drift, the gate judged with the base's copy |
| `pr-labels.yml` | `pull_request_target` | `pull-requests: write` | path labels; no checkout, no code from the pull request |
| `release.yml` | tag `vX.Y.Z`, manual with a tag | read; write, id-token and attestations in the publish job only | tag checks, clean build, attestation, GitHub release |

Code from a fork only ever runs with a read-only token and no secrets. The job that can publish runs no code from
the repository: it receives the built files, checks their sums and uploads them.

## Decisions and trade-offs

- **Keep the factory, add a front door.** The gate and verifier are stricter than a normal review and stay the
  only way product code reaches `main`. Cost: an outside product pull request is not merged with a click; the
  maintainer carries it through a packet. For a firewall that is the right cost.
- **No new changelog or version tool.** `ship.py` already writes the changelog from the backlog and is where the
  maintainer authorizes a release. Release-please or commit-message conventions would be a second source of truth.
- **`ci` proves, the gate judges.** The gate's proof commands assume the laptop; in CI the gate runs with
  `--no-proof` and `ci` runs fmt, clippy and tests on Linux plus the real cross-build. Clippy for the aarch64
  target stays in the laptop proof (`tools/linux_proof.py`).
- **Advisories do not block pull requests.** A new advisory would fail unrelated changes. They are checked on
  `main`, weekly and at ship time, and open the `ci-failure` issue.
- **Community files live in `.github/`.** Root-level files other than the listed ones count as product in the
  factory profile; `.github/` is support, and GitHub reads community files from there.
- **Rulesets with a maintainer bypass.** `integrate` and `ship.py` push to `main` directly, so the pull-request
  rule lets the admin role through. History rules (no force-push, no deletion) and release tags have no bypass.
- **Labels: nine new ones, GitHub's defaults kept.** No priority labels: the backlog order is the priority.
- **Dependabot proposes, the factory disposes.** Cargo and workflow updates touch product or high-risk paths, so
  no update merges automatically.
- **The SBOM is made from `Cargo.lock`**, so it also lists build-time and other-platform crates. It is a superset
  of what is in the binary.

## Repository settings

In `tools/repo_settings.py`. Applying them needs the admin role and the maintainer's go-ahead:

| Section | Setting | Why | Apply |
|---|---|---|---|
| labels | 9 labels used by the forms, the labeler and CI | classification | `--apply labels` |
| repo | description, topics, wiki off, delete merged branches | findable; docs in one place | `--apply repo` |
| security | Dependabot alerts and security updates, CodeQL default setup | known-vulnerable dependencies and code scanning at no cost | `--apply security` |
| rulesets | `main: history`; `main: pull request and checks` (`ci`, `factory-gate`); `release tags: fixed`; `release tags: maintainer creates` | `main` and release tags cannot be rewritten; outside changes need green checks | `--apply rulesets` (after the first green `ci` on `main`) |

Already on: secret scanning, push protection, private vulnerability reporting, read-only default workflow token.
Optional, in the web UI: immutable releases (Settings, General), which the release workflow is compatible with.

## Validation

VALIDATION_PLACEHOLDER

## Deferred

| Capability | Why not now | Revisit when |
|---|---|---|
| AI triage or review in CI | U17: no API key in CI; every check must work without a paid AI service | the maintainer accepts a key and a budget |
| A second maintainer, required approvals | one maintainer today; a required approval would block every merge | a second person has merge rights |
| Discussions | issues are enough at this volume | questions crowd out the issue list |
| Binaries for the v0.2.0 release | that tag predates the build files the workflow needs | not planned; the next release carries assets |
| `rust-toolchain.toml` at the root | a product path: needs a packet | the next packet that touches the build |
| crates.io, containers, package repositories | `publish = false`; no install procedure yet | pfArm has a supported install |
| Coverage, fuzzing in CI, link checking | no decision today depends on them; parser tests already feed hostile input | a parser bug escapes the tests |
| Merge queue, auto-merge | one maintainer, low volume | pull requests queue up |
| Stale-issue bot | unwanted: issues are not closed for age | never, unless the maintainer asks |
| Release environment with a required reviewer | `ship.py` is already the human authorization | more than one person can push tags |
