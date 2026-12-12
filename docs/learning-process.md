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
