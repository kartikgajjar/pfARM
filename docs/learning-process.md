# Learning log

One line per lesson: date, what happened, cause class, the change made (to a brief, bar, agent, tool or rule).
A lesson seen twice triggers the improve extension (X6).

| Date | What happened | Cause | Change |
|---|---|---|---|
| 2026-12-11 | `claude -p --json-schema` ignores the schema when `--agent` is given (seen in an earlier project) | tooling | dispatch.py passes the agent body with `--append-system-prompt` and strips `$schema` |
