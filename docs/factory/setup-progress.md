# Factory setup progress (bootstrap v2.8)

Phase: 2 (core install), branch `factory-install`, uncommitted. Updated after every numbered step.

| Step | What | State |
|---|---|---|
| 0 | Branch, held writes: .gitignore, .gitattributes, background copy (git-ignored), private scan list | done |
| 1 | README "No warranty", NOTICE | done |
| 2 | docs/DECISIONS.md (U1-U18), backlog item 1 | in work |
| 3 | config: factory profile, risk paths | todo |
| 4 | tools/factory_lib.py | done (tests pending) |
| 5 | guard hook, settings, git hooks | todo |
| 6 | status, schemas, events | todo |
| 7 | dispatch (start, verify, integrate) | todo |
| 8 | gate, ship, CI workflow | todo |
| 9 | profile, autonomy, generator, agents, skills | todo |
| 10 | AGENTS.md, CLAUDE.md, engineering docs, features, path map | todo |
| 11 | tests: each check failed once, then passed | todo |
| 12 | setup report, bootstrap_version last | todo |

Open decisions for the user: branch protection on `main` (required check `factory-gate`); docker hub registry for the lab.
Unknowns: whether hooks fire for the REPL tool.
