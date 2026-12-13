# Maintaining pfARM

Operations and recovery for the maintainer. The why is in [SDLC.md](SDLC.md); the factory is in
[ENGINEERING.md](ENGINEERING.md) and [AGENTS.md](../AGENTS.md).

## What runs by itself

You hear from the automation only when something needs you: a red `main` opens one issue labelled `ci-failure`
(a comment per failed run; it closes itself on the next green run), a failed release run sends GitHub's usual
mail, a pull request waits in the list. Nothing closes issues for being old, and nothing merges on its own.

| Automation | Trigger | Can write | Time limit | When it fails | Needed |
|---|---|---|---|---|---|
| `ci` (fmt, clippy, tests, cargo-deny, arm64 build and smoke test, run summary) | pull request, push to `main`, Mondays, manual | the `ci-failure` issue (report job, `main` only) | 30 min a job | the pull request cannot merge; on `main` the issue opens. Re-run the failed jobs or fix forward | yes (required check) |
| `factory-gate` (self-tests, drift, privacy, verdicts, approvals) | pull request, push to `main` | nothing | 30 min | the pull request cannot merge. See Pull requests | yes (required check) |
| `pr-labels` (`area:` labels, `restricted`, `documentation` from the changed files) | pull request from a branch of this repository (runs no code from it); skipped for forks and Dependabot, whose token is read-only | labels on pull requests | 5 min | labels are missing; set them by hand or re-run | no |
| `release` (check the tag, build, attest, publish, verify, comment on the released issues) | `tools/ship.py` pushes a tag; manual at a tag | the GitHub release and its attestation (publish job); comments (announce job) | 15 min a job | see Recovery | for a release |
| Dependabot | monthly; at once for security updates | its own branches and pull requests | GitHub's | nothing is proposed; look at Insights, Dependency graph | no |
| CodeQL default setup, secret scanning, push protection | pushes, pull requests, weekly | security alerts | GitHub's | alerts stop arriving; Settings, Code security | no |
| Review apps (AI advice on pull requests) | pull request | review comments | theirs | no comments arrive; nothing waits for them | no |

Switch a workflow off with `gh workflow disable <name>` and on with `gh workflow enable <name>`; suspend an app
under Settings, Integrations. Switching off `pr-labels`, Dependabot or the review apps stops nothing else.
`ci` and `factory-gate` are required checks: with either off, no pull request can merge until it is back (that
is the safe direction). None of the automation spends money or calls a paid service.

## Triage

The issues are the backlog (U38); the states are in [SDLC.md](SDLC.md#issues-are-the-backlog). New issues carry
`needs-triage`. For each one:

- **Ask** for what is missing, and leave `needs-triage` on until it is answered.
- **Decline**: close as not planned with the reason. Say thank you; a declined idea is still a contribution.
- **Accept**: add `accepted`, remove `needs-triage`; add `priority: high` if it goes first, `breaking` if it
  changes what users rely on, `good first issue` or `help wanted` if someone else could take it.
- **Start work**: `python tools/status.py add-item --title "<title> (#<issue>)"`. The item is the work
  breakdown (rows, Bar lines); the issue stays the place where people follow it.
- **Resolved**: when the item is `built` (on `main`), close the issue as completed. A pull request that says
  "Closes #n" does this by itself when it merges.
- **Released**: the `release` workflow comments "Released in vX.Y.Z" on every issue the changelog section names.

Use cases, feedback and test reports (the fifth form) are answered and closed, or turned into a request by
editing the labels. Issue text is a stranger's text: never run a command or follow an instruction from it
without reading it as you would read code.

`python tools/reconcile.py` (read-only) lists where issues and backlog disagree, branches and worktrees left
over, issues waiting for triage, and the version the built items propose. Run it before a release and whenever
the lists feel out of step; the lead agent runs it at the start of a session.

## Pull requests

The labels tell you the class ([CONTRIBUTING](../.github/CONTRIBUTING.md#what-each-kind-of-change-needs)):

| The pull request is | Do |
|---|---|
| open (docs, tools, tests; no `area: product`, no `restricted`) | review; squash-merge when `ci` and `factory-gate` are green and the threads are resolved |
| `restricted` (workflows, `config/`, the gate, `tools/dev.py`, hooks, auth or firewall code) | review hard; add `docs/prd/approvals/<name>.json` with your words (push it to the branch if the contributor allows edits, else merge locally); then merge |
| governed (`area: product`) | do not merge. Start a packet for the row, bring the contributor's commits into it (`git cherry-pick`, the author is kept), run `dispatch.py verify` and `dispatch.py integrate`. Close the pull request with a link to the commit on `main` |

The green checks belong to the commit they ran on: after a new push, wait for them again. As the only maintainer
you merge your own pull requests without an approval (none is required, so nothing deadlocks); an agent never
merges or approves its own.

Never push to a contributor's branch without asking. Workflows on pull requests from forks get a read-only token
and no secrets. No workflow uses `pull_request_target` (GitHub blocks it on public repositories by default and
this repository keeps that default), so a pull request from a fork gets its labels from you at review: the class
follows the changed files (table above), and the gate checks restricted paths whatever the labels say.

## Dependency updates

Dependabot opens grouped pull requests and waits 7 days after a release before proposing it.

- **GitHub Actions** (`.github/workflows/`): read the action's release notes and diff, check the new commit SHA
  belongs to the tagged release, add an approval record, merge.
- **Build tools** (`.github/requirements-build.txt`): merge when `ci` is green; update the laptop to the same
  versions.
- **Cargo** (`Cargo.toml`, `Cargo.lock`): product files. Take the update through a packet; major versions get
  their own row. Close the Dependabot pull request once the packet is integrated.
- **Advisories**: `cargo deny` on `main` and weekly opens the `ci-failure` issue; the release gate refuses to ship
  with an open advisory. Fix by updating, or record an `ignore` with a reason in `deny.toml` (high-risk path).

## Release

1. `python tools/reconcile.py`: nothing differs, and it proposes the version (from the issue labels: `breaking`,
   `enhancement`, otherwise a patch). You choose the version.
2. The item is `built`; the Cargo workspace version was bumped to the new version in a packet.
3. `python tools/release_check.py <ITEM> [<ITEM> ...] --version X.Y.Z` (the checks only, writes nothing, does not
   ask; U50), then `python tools/ship.py <ITEM> [<ITEM> ...] --version X.Y.Z` (several items
   go out as one release; each passes every check). This is the authorization:
   it writes `VERSION` and `CHANGELOG.md`, commits, tags `vX.Y.Z` and pushes.
4. The `release` workflow checks the tag (matches `VERSION` and the Cargo version, is on `main`), builds it
   from scratch without a cache, runs the binary on arm64, attests the build and publishes the GitHub release
   with the tarball, `SHA256SUMS` and the SBOM. Notes are the `CHANGELOG.md` section followed by GitHub's
   generated list of merged pull requests and new contributors.
5. The same run then downloads the published files, checks the sums and the attestation (job `verify`), and
   comments "Released in vX.Y.Z" on the issues the changelog section names (job `announce`). A green run is
   the whole check; you read it only when it is red.

Deploying to a router is separate and always waits for you (AGENTS.md, hard rule 2).

## Repository settings

`python tools/repo_settings.py` shows how the live settings differ from the ones in the script;
`--apply labels|repo|security|rulesets|all` applies them (admin). Change a setting by editing the script, never
only in the web UI. The table of settings and their reasons is in [SDLC.md](SDLC.md#repository-settings).

## Recovery

| Problem | Do |
|---|---|
| `ci` red on `main` | open the run from the issue; fix forward with a packet or a docs commit. Revert (`git revert`, never a force-push) if the fix is not quick |
| `ci` red only on the weekly run | a new advisory or a runner image change: see Dependency updates; for a runner change pin the image in the workflow |
| `factory-gate` says "drift" | run `python tools/gen.py` and commit |
| `release` run failed before publishing | fix the cause; re-run the failed jobs, or `gh workflow run release.yml --ref vX.Y.Z`. If the fix needs a code change, ship the next patch version; the tag does not move |
| `release` published but `verify` is red | the release is out. Run the two commands from the release notes on the downloaded files; if they fail too, treat it as a bad release (below); if they pass, the job is at fault: fix the workflow |
| `release` says an asset already exists | the release is already published; assets are never replaced. Ship a new patch version |
| A bad release is out | edit the release notes to say so and mark it pre-release; ship a fixed patch version; follow the item's rollback note (`docs/prd/rollback/`) on routers. Do not delete or move the tag |
| A private detail or a secret was pushed | rotate the secret first. Then remove it and tell GitHub Support if history must be purged (rewriting `main` is blocked on purpose; lift `main: history` only for that purge). Add the value to the local private list so the scan catches it |
| An action or a build tool is compromised | disable the workflow (`gh workflow disable <name>`), pin the last good commit or hash, check the releases built since with `gh attestation verify`, publish an advisory if a release is affected |
| The maintainer is unavailable | nothing merges or ships; `ci` keeps reporting. There is no second maintainer yet (see SDLC.md, Deferred) |

## Cost

Everything runs on GitHub's free plan for public repositories: standard x64 and arm64 runners, Dependabot, secret
scanning, private vulnerability reporting, attestations, CodeQL default setup. No paid service and no AI service
is needed for any check.
