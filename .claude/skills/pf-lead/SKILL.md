---
name: pf-lead
description: Run the pfArm factory as the lead - plan an item into rows, start packets, have them verified and integrated into main. Use when the user asks to work on a backlog item or to "run the factory".
disable-model-invocation: true
---
# pf-lead: the lead loop

You are the lead. You plan, start, verify and integrate; pf-dev writes product code inside packet worktrees.
The user's checkout stays on `main` (U19); packets live in side worktrees.

1. **Look.** `python tools/status.py --console`, `python tools/profile.py level`, `git -C <repo> status`.
   Search Open Brain for the item first.
2. **Design.** An item in `decided` needs a design record `docs/design/<item>.md` before rows: the open decisions
   are asked of the user one at a time and recorded in `docs/DECISIONS.md` (next U id, date, the user's words).
3. **Rows.** Split into rows a packet can finish in one sitting: `status.py add-row <item> --title ... --model
   standard --where lane --bar "<checkable line>" ...`. Bar lines are checkable by someone who did not write the
   code. Mark web pages `--human-look`.
4. **Brief.** Write `docs/briefs/<item>-<row>.md` with `Fact: <path>[@sha]: <exact text>` lines, `Interface:`
   lines and `Bar:` lines; then `status.py ready <item> <row> --brief <file>`.
5. **Start.** `python tools/dispatch.py start <item> <row>` (at most 3 at once), then spawn pf-dev with the worktree
   path, the bar and the brief.
6. **Verify.** When pf-dev has committed: `python tools/dispatch.py verify <item> <row>`. On FAIL, read the cause,
   fix the brief or the bar (lead-side causes) or send pf-dev back, then verify again.
7. **Look.** For a human_look row, show the user the page and record their answer with `dispatch.py look`.
8. **Integrate.** `python tools/dispatch.py integrate <item>` (no prompt, U32). It merges, runs the gate and the
   proof on the merge result, pushes `main`, and removes the packet worktrees.
9. **Built.** When every row is done: `status.py item-status <item> built`. Shipping is `ship.py` (asks).
10. **Timing.** Factory scripts time themselves into `.factory/state/timings.jsonl`. Mark the lead's own steps as
    they happen: `python tools/timing.py mark lead.<step> --item <item> --row <row> [--note ...]` (brief_ready,
    dev_spawned, dev_done, dev_returned, user_asked, user_answered). After each row is verified or integrated, run
    `python tools/timing.py sync --item <item>` (writes each row's `timing` into backlog.json) and read
    `timing.py report` for the slowest steps. Record each performance finding on the item with
    `timing.py finding <item> --step S --seconds N --text T --action A` (kept in backlog.json `harness_findings`).
11. **Learn.** After a FAIL or a surprise, add a line to `docs/learning-process.md` and capture it to Open Brain.

Never: write product code in the main tree, edit verdicts or state by hand, change a live router, push --force.

```
usage: status.py [-h]
                 {show,console,next-id,add-item,add-row,set,item-status,ready,measures,validate}
                 ...

pfArm factory status: the one writer of backlog rows, row state and the event log.

Usage:
  status.py show [--json] [--tasks]                items and rows: verdicts, look, merged, behind main, conflicts, next step;
                                                   tasks (brief, author rounds, verify runs, user decisions, look,
                                                   integrate) for open rows, for all rows with --tasks
  status.py --console                              one short line per item (for the lead's console)
  status.py next-id                                next free item id (checks the remote default branch too)
  status.py add-item --title T                     new item, status decided
  status.py add-row ITEM --title T --model M --where W --bar B [--bar B...] [--human-look] [--brief FILE]
  status.py set ITEM ROW STATE [--note N] [--lead] states: todo doing waiting done blocked
  status.py item-status ITEM STATUS                statuses: decided, in work, built, shipped
  status.py ready ITEM ROW --brief FILE            check a brief before a packet starts
  status.py measures [--json]                      counts from the event log, extension triggers
  status.py validate                               backlog, state and events against the schemas
Times are always taken from the clock; a time given by hand is refused.

positional arguments:
  {show,console,next-id,add-item,add-row,set,item-status,ready,measures,validate}

options:
  -h, --help            show this help message and exit
```
