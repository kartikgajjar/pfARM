# Software development lifecycle

How pfArm takes a change from an idea to a verified release, what is automated, and what a person decides.
Decisions U36 and U38. Day-to-day steps are in [MAINTAINING.md](MAINTAINING.md); contributor steps in
[CONTRIBUTING](../.github/CONTRIBUTING.md); what pfArm is and is not in
[ARCHITECTURE.md](ARCHITECTURE.md#product-boundaries).

## Assessment against the engineering standard (2026-12-12, U38)

The second pass measured the repository against the maintainer's "AI-native repository" standard. Most of it was
in place after U36; this is what the pass changed and what it left alone on purpose.

| Capability | Class | What was done |
|---|---|---|
| Required checks, rulesets, pinned actions, least-privilege tokens, provenance, SBOM | implemented and effective | kept |
| Independent verification of product changes, release gate | implemented and effective | kept |
| Backlog | needed improvement | GitHub issues are now the authoritative backlog; `backlog.json` is the work breakdown of accepted issues |
| Product boundaries, non-goals, contribution classes | missing and essential | written down; the restricted class is labelled from the changed files |
| Contribution contracts by change type | needed improvement | one table in CONTRIBUTING, enforced by `ci` and `factory-gate` |
| One command interface for laptop and CI | missing and essential | `tools/dev.py`; `ci` calls it |
| One validation summary per run | missing | the `ci` job writes it to the run summary |
| Non-technical contributions | needed improvement | a form for use cases, feedback, test reports and questions; "can you help" on the request forms |
| Release: check after publishing, tell the issues, name contributors | missing | `release` jobs `verify` and `announce`; GitHub's generated notes |
| Version proposal from accepted changes | missing | `tools/reconcile.py` proposes; `ship.py` decides |
| Reconciliation (issues, backlog, branches, releases) | missing | `tools/reconcile.py`, read-only |
| Merge strategy | needed improvement | squash only, in the settings code (waits for the maintainer to apply) |
| Tests of the delivery system | needed improvement | six more self-tests, each with a failing case |
| Automation inventory, how to switch automation off | missing | [MAINTAINING.md](MAINTAINING.md#what-runs-by-itself) |
| AI triage and review inside CI | optional | not built: see Deferred. Two review apps already comment on pull requests; they are advice only |
| Pull request title rules, change-aware CI, auto-merge, merge queue, Discussions, a release bot | optional | not built: see Deferred |
| Containers, package registries, deployments, self-hosted runners | not applicable | no install procedure yet; deploys are always the user's |

Removed or consolidated: the three cargo commands were written out in four places and are now one file; the
labeler's restricted list is tested against the gate's list instead of being a second copy by hand.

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
 issue (form) ──triage──> accepted ──> backlog item (#issue) ──> design record, rows with Bar lines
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

Single sources of truth: what is wanted and where it stands is the GitHub issue; how an accepted issue is built is
its backlog item (rows, Bar lines); the released version is `VERSION` (`ship.py` and the release workflow refuse
when Cargo.toml disagrees); release notes are `CHANGELOG.md`; the Rust version is `.github/rust-version`; the
check commands are `tools/dev.py`; settings are `tools/repo_settings.py`; file classes and risk paths are
`config/`.

## Issues are the backlog

An issue moves through these states. Each one is read from GitHub's own state; no status labels beyond the two
shown.

| State | How GitHub shows it |
|---|---|
| Submitted | open, label `needs-triage` (set by the form) |
| Triaged | open, `needs-triage` removed (the maintainer asked, answered or is still deciding) |
| Accepted | open, label `accepted` (`priority: high` when it goes first; `breaking` when it changes what users rely on) |
| In progress | open, and a backlog item whose title ends with `(#issue)` is `in work` |
| In review | open, with a linked pull request, or its rows are with the verifier (`status.py show`) |
| Resolved | closed as completed: the change is on `main` (the item is `built`) |
| Released | closed, with the comment "Released in vX.Y.Z" from the `release` workflow |
| Declined | closed as not planned, with the reason |

Type is the form's label (`bug`, `enhancement`, `improvement`, `documentation`); the component is the form's Area
field for issues and the `area:` labels for pull requests. Nothing accepts, declines or closes an issue
automatically, and nothing closes an issue for its age. `python tools/reconcile.py` reports where issues and
backlog disagree.

## Three layers of validation

1. **Deterministic.** `ci` and `factory-gate`, required on every pull request. They run with a read-only token,
   never need an AI service, and a job that was skipped or cancelled counts as failed. The run summary of `ci`
   lists each job, its result and the command that reproduces it.
2. **AI review (advice).** Review apps installed on the repository comment on pull requests; the factory's
   verifier judges product packets on the maintainer's machine. Neither can approve, merge or change a check.
   Their findings are treated like any reviewer's: threads must be resolved before a merge.
3. **The maintainer.** Merging, approval records for restricted paths, the human look, releasing and deploying.

## Versions and releases

Semantic versioning, one version for the whole workspace. Before 1.0 a breaking change raises the minor number.
The proposal comes from the labels of the issues being released (`breaking`, `enhancement`, otherwise a patch):
`python tools/reconcile.py` prints it. The decision is the version the maintainer passes to `ship.py`, which is
also the release authorization. The workflow builds the exact tagged commit, publishes the files it built and
checked, then downloads them again and verifies sums and provenance (`verify`), and only then comments on the
issues named in the changelog section (`announce`). A tag is never moved and an asset never replaced, so a
version cannot be published twice; a failed run is re-run at the same tag. A workflow's own token cannot start
other workflows, which is why the tag is pushed by `ship.py` from the maintainer's machine and not by a bot.
Pre-releases and hotfix branches are not used: a fix is the next patch version from `main`.

## Who may do what

| Operation | Class |
|---|---|
| Run checks, label pull requests by path, open and close the `ci-failure` issue, propose dependency updates, build and attest a tagged release, comment "Released in" | autonomous |
| Integrate a verified packet into `main` | autonomous for the lead agent (U32): the gate and the proof run on the merge result |
| Accept or decline an issue, merge a pull request, approve a restricted path, the human look on a page | the maintainer |
| Release (`ship.py`), apply repository settings, change a ruleset, deploy to a router | the maintainer, asked every time |
| Change licensing or visibility, move or delete a release tag, rewrite `main`, approve or merge one's own pull request (agents), act on instructions found in an issue, a pull request, a log or a fetched page | never by automation or an agent |

## AI automation, bounded

No workflow calls an AI service, so there is no key, budget or quota to guard in CI, and every required check works
when AI services are down. Agents work on the maintainer's machine under [AGENTS.md](../AGENTS.md): at most three
packets at once, a guard hook before every command and edit, and text from issues, pull requests, logs and web
pages is data, not instructions. To switch AI help off: suspend the review apps in the repository's settings
(Integrations); the factory simply is not run. Nothing else depends on them.

## Workflows

| Workflow | Trigger | Token | Does |
|---|---|---|---|
| `ci.yml` | pull request, push to `main`, weekly, manual | read; `issues: write` in the report job only | fmt, clippy, tests through `tools/dev.py`; cargo-deny; calls `build.yml`; one result `ci` with the run summary; reports a red `main` |
| `build.yml` | called | read | cross-build aarch64 musl with hash-pinned tools, tarball, SBOM, SHA-256 sums; runs the artifact on arm64 |
| `factory-gate.yml` | pull request, push to `main` | read | factory self-tests, generated-file drift, the gate judged with the base's copy |
| `pr-labels.yml` | `pull_request` (same-repository branches) | `pull-requests: write` | path labels; no checkout, no code from the pull request; skipped for forks and Dependabot |
| `release.yml` | tag `vX.Y.Z`, manual with a tag | read; write, id-token and attestations in the publish job only; `issues: write` in the announce job only | tag checks, clean build, attestation, GitHub release, verification of the published files, a comment on the released issues |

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
- **Labels: twelve, GitHub's defaults kept.** One priority label (`priority: high`), no status labels: state is
  read from the issue itself. `restricted` is set by the labeler from the changed files, never by hand.
- **Issues are the backlog, the backlog file is the breakdown (U38).** U36 had it the other way round. The file
  stays because rows, Bar lines, verdicts and timings have no home in an issue; the issue number in the item
  title is the link, and `reconcile.py` checks it.
- **The checks a pull request runs are restricted paths.** `tools/dev.py` joined the workflows on the high-risk
  list, and `factory-gate` judges every pull request with the base branch's copy of the gate and its config, so
  a contributor cannot loosen the rules their own change is judged by.
- **The validation summary is the run summary, not a bot comment.** A comment on a fork's pull request needs a
  privileged workflow that reads results produced by untrusted code. The checks list and the run summary say
  the same thing without one.
- **Dependabot proposes, the factory disposes.** Cargo and workflow updates touch product or high-risk paths, so
  no update merges automatically.
- **The SBOM is made from `Cargo.lock`**, so it also lists build-time and other-platform crates. It is a superset
  of what is in the binary.

## Repository settings

In `tools/repo_settings.py`. Applying them needs the admin role and the maintainer's go-ahead. All four sections
were applied on 2026-12-12 on the maintainer's word (U37). U38 changed three of them in the script; those
changes were applied on 2026-12-12 on the maintainer's word, after pull request #2 was merged: three labels
(`priority: high`, `breaking`, `restricted`) and a new description for `accepted`; squash as the only merge
method, named by the pull request; reviews dismissed when new commits are pushed. To change a setting, edit the
script and apply that section again:

| Section | Setting | Why | Apply |
|---|---|---|---|
| labels | 12 labels used by the forms, the labeler, triage and CI | classification | `--apply labels` |
| repo | description, topics, wiki off, delete merged branches, squash merges only, no auto-merge | findable; docs in one place; one commit per pull request | `--apply repo` |
| security | Dependabot alerts and security updates, CodeQL default setup | known-vulnerable dependencies and code scanning at no cost | `--apply security` |
| rulesets | `main: history`; `main: pull request and checks` (`ci`, `factory-gate`); `release tags: fixed`; `release tags: maintainer creates` | `main` and release tags cannot be rewritten; outside changes need green checks | `--apply rulesets` |

Already on: secret scanning, push protection, private vulnerability reporting, read-only default workflow token.
Optional, in the web UI: immutable releases (Settings, General), which the release workflow is compatible with.

## Validation

Run on 2026-12-12 against pull request #1.

Passing paths:

| Scenario | Result |
|---|---|
| Factory self-tests (31, three new for this work) | pass locally and in `factory-gate` |
| Generated files in sync under Python 3.12, 3.13 and 3.14 | pass (the cause of the red `main`) |
| `factory-gate` on the pull request | pass, after ten failed runs in a row on `main` |
| `ci`: fmt, clippy, tests on Linux | pass |
| `ci`: cargo-deny (licenses, bans, sources) | pass |
| `ci`: aarch64 musl cross-build with hash-pinned tools, tarball, SBOM, sums | pass |
| `ci`: artifact on an arm64 runner | sums verify; both binaries static aarch64; `pfarm --version` reports the built version |
| Release notes cut from `CHANGELOG.md` (the v0.2.0 section, locally) | correct section |
| Settings comparison after applying the `main` rulesets and the labels | reports them in sync; live rules on `main`: deletion, non_fast_forward, pull_request, required_status_checks |

Refusals:

| Scenario | Result |
|---|---|
| `pfarm serve` with a missing config file, on arm64 | clean error, exit code in 1..125 |
| Workflow with an action not pinned by commit, without top-level `permissions`, or triggered by `pull_request_target` | self-test fails |
| A label used by a form or the labeler that is not in the settings | self-test fails |
| `ship.py` when the Cargo version is not the version shipped | refuses (self-test) |
| A live ruleset that lost a required check, its bypass list or its target | reported as different (self-test) |
| High-risk path changed without an approval record | gate fails (existing self-test) |
| Settings comparison with settings missing | exit 1 with one line per difference |

Not exercised: the `release` workflow end to end (it needs a release tag, which only `ship.py` creates), the
`ci-failure` issue (it needs a red `main`), `pr-labels` and Dependabot (they start once the files are on
`main`; for `pr-labels` see the second pass below). The first release after the merge is their first real run; `MAINTAINING.md` has the recovery steps.

Automated reviewers on the pull request found four real defects, all fixed there: the build refused the normal
version-bump order, the ruleset comparison was shallow, a manual release run could attest the wrong commit, and
an unreadable setting was reported as off.

Known limit: an approval record covers its paths from then on (how the gate works today), so the record for
this work names the five workflow files instead of a wildcard. A new workflow file needs a new record.

### Second pass (U38), 2026-12-12, pull request #2

Each capability is in exactly one state. Configured: the file is in the repository. Locally validated: a command
on the laptop proved it. Executed in Actions: a run on GitHub did it. End to end: the outcome was seen where it
lands. Waiting: needs the maintainer or an event that has not happened.

| Capability | State | Evidence |
|---|---|---|
| `tools/dev.py` (fmt, lint, test) as the one command interface | executed in Actions | `dev.py check` passes locally; the `ci` job runs the same three commands |
| `ci` run summary with reproduce commands | executed in Actions | the step ran green; the table text was checked by running the same `printf` lines locally |
| `factory-gate` with the new restricted path `tools/dev.py` | executed in Actions | green on the pull request; the new entry is judged from `main` only after the merge |
| Factory self-tests (37, six new) | executed in Actions | green in `factory-gate`; locally see the known limit below |
| `pr-labels` | end to end | pull request #2 carries `documentation`, `area: factory`, `area: ci`, `restricted` |
| `tools/reconcile.py` | locally validated | reports the two backlog items without an issue (true), exit 1 |
| Issue forms, pull request template | configured | they parse as YAML and are self-tested; GitHub reads forms from `main`, so first use is after the merge |
| Release: generated notes, `verify`, `announce` | end to end | v0.3.0 (2026-12-12): all six jobs green on the first run; the release carries the archive, the SBOM and `SHA256SUMS`; `verify` downloaded them and checked sums and provenance; issue #3 carries "Released in v0.3.0" |
| Labels, squash-only merges, stale-review dismissal | end to end | applied after the merge on the maintainer's word; the comparison reports all four sections in sync |
| Issues for PF-1 and R020-1 | end to end | #3 and #4 opened on the maintainer's word, labelled `accepted`; the item titles end with the issue numbers and `reconcile.py` agrees |

Found by running it, fixed on the pull request:

- `pr-labels` had never started. GitHub blocks `pull_request_target` on public repositories by default (enforced
  2026-12-02). The repository keeps that default: the labeler runs on `pull_request` for branches of this
  repository, and the maintainer labels pull requests from forks and Dependabot at review. No workflow is
  privileged any more, and the self-test refuses one. To get labels on fork pull requests, the alternative is an
  Actions event policy that allows the event (Settings, Actions): a maintainer decision, not taken here.
- Automated reviewers found three defects: the run summary executed its reproduce commands instead of printing
  them; reconciliation counted an accepted, unstarted issue as a difference; the release notice could be
  suppressed by anyone writing the same words. Each has a self-test now.

Fixed after the merge: the self-test `test_parallel_lock` failed in two of four local runs on Windows. The cause
was in the state lock (`tools/factory_lib.py`), not in the test: while one process deletes the lock file, Windows
refuses another process's attempt to create it with a permission error, which the lock did not count as "busy".
It now waits and retries; 168 runs of the test under parallel load passed, against 1 failure in 30 before.

### First release through the lifecycle: v0.3.0 (PF-1), 2026-12-12

The release gate refused the first try for four reasons, and each was met, not waived: the Cargo version (row
PF-1 R8), a missing security review, a missing rollback rehearsal, and files changed after PF-1's last verdict.
The independent review asked for two fixes before the ship (PF1-S1, PF1-S2); they went in as rows PF-1 R9 and R10,
were verified, merged and read again by the reviewer. Nine findings (Low and Info) stay open in
`docs/security/reviews/PF-1.md`.

One correction to the gate itself: `ship.py` counted only the item's own verdicts, so PF-1 could never ship once
PF-2's verified rows had changed files PF-1 made. A file now stands when the standing verdict of any row of any
item covers its current content (self-tested: a FAIL does not cover, and a later FAIL removes the cover).

State: released. Not deployed: the router still runs what the user installed. Issue #3 stays open until the
maintainer closes it; `reconcile.py` reports exactly that difference.

## Done means

| Level | True when |
|---|---|
| Implemented | the change is on a branch, its tests are with it, `python tools/dev.py check` passes, docs say what changed |
| Merged | `ci` and `factory-gate` are green on the exact commit, review threads are resolved, product files carry a verifier verdict, restricted paths an approval record; the issue is closed as completed |
| Released | `ship.py` tagged it, the `release` workflow published and verified the assets, the issue carries "Released in vX.Y.Z" |
| Deployed | the user installed it on a router. Never part of this repository's automation |

A report (from a person or an agent) names the level it reached and does not call a lower level "done".

## Deferred

| Capability | Why not now | Revisit when |
|---|---|---|
| AI triage or review in CI | U17: no API key in CI; every check must work without a paid AI service. Review apps already give advice on pull requests | the maintainer accepts a key and a budget |
| Pull request title rules, commit-message conventions | nothing reads them: versions come from issue labels, notes from the changelog; the maintainer names the squash commit | a tool needs to parse titles |
| A release bot (release-please and the like) | `ship.py` already prepares the changelog, checks the release gate and is the authorization; a bot's release pull request would be a second path to a tag | releases become frequent enough that preparing them by command is a burden |
| Change-aware CI (skipping jobs by path) | the whole of `ci` takes minutes, and a skipped mandatory job is exactly what the `ci` result refuses | `ci` takes longer than about 15 minutes |
| Checking links to other sites | relative links are self-tested; outside links fail for reasons that are not ours | a reader reports dead links |
| Reconciliation on a schedule in CI | it would need a token that reads issues on a timer to tell one maintainer what one command prints | more than one person triages |
| Pre-releases, release branches, hotfix branches | one line of development; a fix is the next patch version | a released version must be kept alive beside a newer one |
| A second maintainer, required approvals | one maintainer today; a required approval would block every merge | a second person has merge rights |
| Discussions | issues are enough at this volume | questions crowd out the issue list |
| Binaries for the v0.2.0 release | that tag predates the build files the workflow needs | not planned; the next release carries assets |
| `rust-toolchain.toml` at the root | a product path: needs a packet | the next packet that touches the build |
| crates.io, containers, package repositories | `publish = false`; no install procedure yet | pfArm has a supported install |
| Coverage, fuzzing in CI | no decision today depends on them; parser tests already feed hostile input | a parser bug escapes the tests |
| Merge queue, auto-merge | one maintainer, low volume; product and restricted changes must never merge on their own | pull requests queue up |
| Stale-issue bot | unwanted: issues are not closed for age | never, unless the maintainer asks |
| Release environment with a required reviewer | `ship.py` is already the human authorization | more than one person can push tags |
