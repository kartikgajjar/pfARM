<!-- Read .github/CONTRIBUTING.md first. Keep one change per pull request. -->

## What and why

<!-- What this changes and the problem it solves. Link the issue: "Closes #123". -->

## How it was checked

<!-- Commands you ran and what they showed (python tools/dev.py check; anything you tried by hand). -->

## Compatibility, security, migration

<!-- One line each; "none" is a fine answer.
Compatibility: does a config key, a page, the command line or a release asset change for existing users?
Security: does this touch login, sessions, the privileged helper, parsing of untrusted bytes, or a workflow?
Migration: what must someone who runs pfArm today do after this change? -->

## Checklist

- [ ] No private network details and no secrets (MACs, internal IPs, hostnames, tokens); placeholders only
- [ ] `python tools/dev.py check` passes (for code changes)
- [ ] Tests added or changed for the behaviour this changes
- [ ] Docs updated where behaviour, setup or a decision changed
- [ ] I wrote or reviewed every line myself, including lines an AI tool suggested, and I can explain them

<!-- The labels on this pull request come from the files it changes. "area: product" (crates/, Cargo files,
deny.toml, packaging/): the maintainer takes the change through the independent verification step before it
reaches main, so the factory-gate check stays red until then; you do not need to fix it. "restricted" (workflows,
config/, the gate, hooks, auth or firewall code): it also needs the maintainer's recorded approval. -->
