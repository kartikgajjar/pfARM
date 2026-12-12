# Learning log

One line per lesson: date, what happened, cause class, the change made (to a brief, bar, agent, tool or rule).
A lesson seen twice triggers the improve extension (X6).

| Date | What happened | Cause | Change |
|---|---|---|---|
| 2026-12-11 | `claude -p --json-schema` ignores the schema when `--agent` is given (seen in an earlier project) | tooling | dispatch.py passes the agent body with `--append-system-prompt` and strips `$schema` |
| 2026-12-11 | PF-1 R6: the console could not be opened from an iPhone; the self-signed certificate (1975-4096, no extended key usage) is refused by iOS with no way to continue | product | R6: certificate with serverAuth, at most 398 days validity, P-256, router names; renewed on start |
| 2026-12-11 | REPL `.env()` prefixes commands with `export VAR=...;`, so allow rules such as `wsl:*` stop matching and the user gets prompts | tooling | MSYS_NO_PATHCONV set once in local settings env; no per-call env |
| 2026-12-11 | PF-1 R5: a merge round was sent although status showed no conflicts with main; it cost an author round and a verify run (about 4 min) | harness | Lead rule: merge main into a packet only when status shows conflicts or the integrate gate fails |
| 2026-12-11 | PF-1 R5 verify run 1 FAIL: a per-device map grew without bound (IPv6 privacy addresses); the Bar said "memory stays bounded" but the test fed too few addresses | brief | Bars on bounded memory name the hostile input (more keys than any cap) the test must feed |
| 2026-12-11 | status show said "author at work" while verify ran: timed steps were only recorded at the end | harness | factory_lib.timed writes a running marker; status shows running verify, look and integrate |
| 2026-12-11 | The WSL lab cannot show per-device traffic (no LAN clients behind it); the real look for Traffic happens on the router after deploy | lab | Traffic looks: lab for rendering only, the router for data |
| 2026-12-12 | status.py ready --brief did not store the brief on the row, so the verifier checked PF-2 R1 and R2 without their brief | harness | status.py ready records the brief path; tested |
| 2026-12-12 | The release gate (security review, threat model, rollback note, cargo-audit and cargo-deny) was first checked at ship time; the tools were not installed and the documents did not exist, adding about 25 min at the end | harness | Lead runs ship.py --dry-run when an item starts and puts the missing pieces on its rows |
| 2026-12-12 | The security review ran after PF-2 was deployed and found a Medium privacy issue in live code (cleartext packets kept in the root helper) | harness | For T3 items with privileged code, the security review runs before the deploy, not at ship |
| 2026-12-12 | deny.toml is a product and high-risk path: a direct commit on main was refused and integrate needed a user approval record | harness | High-risk paths go in a packet with the approval asked up front, in the same question as the change |
| 2026-12-12 | A copy to the router waited 2 h on a permission prompt while the user was away; a status check waited 38 min the same way | lead | Before a step that may prompt, tell the user it is coming; do not queue prompting commands when the user has gone quiet |
| 2026-12-12 | Author time dominates PF-2: opus rows took 1080 to 1190 s against 250 s for the sonnet row (R4) and about 120 s for PF-1 rows; verify is 100 to 170 s; integrate fell from 40 to 55 s to 8 to 15 s after proof reuse | harness | Use the standard model for rows without hostile-input parsing; keep opus for parsers and security rows |
