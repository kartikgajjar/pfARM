# Maintaining pfArm

Operations and recovery for the maintainer. The why is in [SDLC.md](SDLC.md); the factory is in
[ENGINEERING.md](ENGINEERING.md) and [AGENTS.md](../AGENTS.md).

## What runs by itself

| Automation | When | You act when |
|---|---|---|
| `ci` (fmt, clippy, tests, cargo-deny, arm64 build and smoke test) | every pull request, every push to `main`, Mondays | the issue "CI is failing on main" is open |
| `factory-gate` (privacy, verdicts, approvals) | every pull request and push to `main` | it is red on a pull request you want to merge |
| `pr-labels` | every pull request | never |
| `release` | `tools/ship.py` pushes a tag | the run fails |
| Dependabot | monthly; at once for security updates | a pull request is open |

A red `main` opens one issue labelled `ci-failure` and adds a comment per failed run; the issue closes itself on
the next green run. Nothing closes issues for being old, and nothing merges on its own.

## Triage

New issues carry `needs-triage`. For each: ask for what is missing, or close with a reason, or accept. To accept:
`python tools/status.py add-item --title "<title> (#<issue>)"`, then label the issue `accepted` and remove
`needs-triage`. The backlog is the plan of record; the issue is the public conversation. Close the issue with the
release that ships the item.

## Pull requests

| The pull request changes | Do |
|---|---|
| docs, tools, tests only | review; squash-merge when `ci` and `factory-gate` are green |
| a high-risk path (workflows, `config/`, gate, hooks) | review hard; add `docs/prd/approvals/<name>.json` with your words (push it to the branch if the contributor allows edits, else merge locally); then merge |
| product code | do not merge. Start a packet for the row, bring the contributor's commits into it (`git cherry-pick`, the author is kept), run `dispatch.py verify` and `dispatch.py integrate`. Close the pull request with a link to the commit on `main` |

Never push to a contributor's branch without asking. Workflows on pull requests from forks get a read-only token
and no secrets; `pr-labels` is the only `pull_request_target` workflow and it runs no code from the pull request.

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

1. The item is `built`; the Cargo workspace version was bumped to the new version in a packet.
2. `python tools/ship.py <ITEM> --version X.Y.Z --dry-run`, then without `--dry-run`. This is the authorization:
   it writes `VERSION` and `CHANGELOG.md`, commits, tags `vX.Y.Z` and pushes.
3. The `release` workflow checks the tag (matches `VERSION` and the Cargo version, is on `main`), builds it
   from scratch without a cache, runs the binary on arm64, attests the build and publishes the GitHub release with the tarball,
   `SHA256SUMS` and the SBOM. Notes come from `CHANGELOG.md`.
4. Check: `gh release view vX.Y.Z` and `gh attestation verify <tarball> -R kartikgajjar/pfArm`.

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
| `release` says an asset already exists | the release is already published; assets are never replaced. Ship a new patch version |
| A bad release is out | edit the release notes to say so and mark it pre-release; ship a fixed patch version; follow the item's rollback note (`docs/prd/rollback/`) on routers. Do not delete or move the tag |
| A private detail or a secret was pushed | rotate the secret first. Then remove it and tell GitHub Support if history must be purged (rewriting `main` is blocked on purpose; lift `main: history` only for that purge). Add the value to the local private list so the scan catches it |
| An action or a build tool is compromised | disable the workflow (`gh workflow disable <name>`), pin the last good commit or hash, check the releases built since with `gh attestation verify`, publish an advisory if a release is affected |
| The maintainer is unavailable | nothing merges or ships; `ci` keeps reporting. There is no second maintainer yet (see SDLC.md, Deferred) |

## Cost

Everything runs on GitHub's free plan for public repositories: standard x64 and arm64 runners, Dependabot, secret
scanning, private vulnerability reporting, attestations, CodeQL default setup. No paid service and no AI service
is needed for any check.
