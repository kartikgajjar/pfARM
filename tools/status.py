#!/usr/bin/env python3
"""pfArm factory status: the one writer of backlog rows, row state and the event log.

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
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import factory_lib as fl  # noqa: E402

MOVES = {"todo": {"doing", "blocked"}, "doing": {"waiting", "done", "blocked", "todo"},
         "waiting": {"doing", "done", "blocked"}, "blocked": {"todo", "doing"}, "done": {"doing"}}


class Store:
    def __init__(self, ctx: fl.Ctx):
        self.ctx = ctx
        self.rows_file = ctx.state / "rows.json"
        self.events_dir = ctx.state / "events"

    def backlog(self):
        p = self.ctx.backlog_path()
        return fl.read_json(p) if p.exists() else {"items": []}

    def save_backlog(self, b):
        errs = fl.validate(b, fl.schema("backlog"))
        if errs:
            fl.refuse("backlog would be invalid: " + "; ".join(errs[:5]))
        fl.write_json(self.ctx.backlog_path(), b)

    def rows(self):
        return fl.read_json(self.rows_file) if self.rows_file.exists() else {}

    def save_rows(self, r):
        fl.write_json(self.rows_file, r)

    def event(self, item, kind, **kw):
        ev = {"time": fl.now(), "item": item, "kind": kind, **{k: v for k, v in kw.items() if v is not None}}
        errs = fl.validate(ev, fl.schema("event"))
        if errs:
            fl.refuse("event invalid: " + "; ".join(errs))
        self.events_dir.mkdir(parents=True, exist_ok=True)
        with open(self.events_dir / f"{item}.jsonl", "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        return ev

    def events(self, item=None):
        out = []
        if not self.events_dir.exists():
            return out
        for p in sorted(self.events_dir.glob("*.jsonl")):
            if item and p.stem != item:
                continue
            for line in fl.read_text(p).split("\n"):
                if line.strip():
                    out.append(json.loads(line))
        return out


def find_item(b, item):
    for it in b["items"]:
        if it["id"] == item:
            return it
    fl.refuse(f"no item {item}")


def find_row(it, row):
    for r in it["rows"]:
        if r["id"] == row:
            return r
    fl.refuse(f"no row {row} in {it['id']}")


def require_main_tree(ctx):
    if fl.is_linked_worktree(ctx.root):
        fl.refuse("backlog changes are made by the lead in the main tree, not inside a packet")


def _fmt_s(s):
    if s is None:
        return "-"
    s = int(round(s))
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else (f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s")


def _git_rc(ctx, *args):
    import subprocess
    p = subprocess.run(["git", "-C", str(ctx.main), *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p.returncode, p.stdout


def row_insight(st, item, r, state, evs, looks):
    """Where a row really is: verdict runs, look, merged or not, how far behind main, merge conflicts, next step."""
    ctx, rid = st.ctx, r["id"]
    br = f"pf/{item}-{rid}"
    mine = [e for e in evs if e.get("row") == rid]
    verdicts = [e["verdict"] for e in mine if e["kind"] == "verdict"]
    merged = any(e["kind"] == "merged" for e in mine)
    info = {"verdicts": verdicts, "merged": merged, "branch": br, "behind": None, "conflicts": None,
            "look": None, "wall_s": (r.get("timing") or {}).get("wall_s")}
    rc, head = _git_rc(ctx, "rev-parse", "--verify", "-q", br)
    head = head.strip() if rc == 0 else ""
    if head and not merged:
        rc, out = _git_rc(ctx, "rev-list", "--count", f"{br}..{ctx.default}")
        info["behind"] = int(out.strip()) if rc == 0 and out.strip().isdigit() else None
        rc, out = _git_rc(ctx, "merge-tree", "--write-tree", "--name-only", ctx.default, br)
        if rc == 1:
            info["conflicts"] = [ln for ln in out.splitlines()[1:] if ln.strip() and not ln.startswith("Auto-merging")
                                 and not ln.startswith("CONFLICT")]
        elif rc == 0:
            info["conflicts"] = []
    lk = looks.get(f"{item}/{rid}")
    if r.get("human_look"):
        info["look"] = "none" if not lk else ("current" if head and lk.get("head") == head else "stale")
    if merged:
        nxt = "on main"
    elif state != "done":
        nxt = {"todo": "start the packet", "doing": "author at work", "waiting": "waiting on the user",
               "blocked": "blocked"}.get(state, state)
    elif info["conflicts"]:
        nxt = "merge main into the packet and resolve conflicts, then re-verify"
    elif info["look"] in ("none", "stale"):
        nxt = "user look needed" + (" (head moved since the look)" if info["look"] == "stale" else "")
    else:
        nxt = "ready to integrate"
    info["next"] = nxt
    return info


def _ts(s):
    from datetime import datetime, timezone
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, AttributeError):
        return None


def row_tasks(st, item, rid, evs):
    """The row's tasks in time order, from timing records and events: what ran, when, how long, how it ended.
    A task that has started but not ended (author at work, user not answered yet) is 'running'."""
    from datetime import datetime, timezone
    p = st.ctx.state / "timings.jsonl"
    recs = []
    if p.exists():
        for line in fl.read_text(p).split("\n"):
            if line.strip():
                try:
                    t = json.loads(line)
                except ValueError:
                    continue
                if t.get("item") == item and t.get("row") == rid and _ts(t.get("time")):
                    recs.append(t)
    recs.sort(key=lambda t: _ts(t["time"]))
    verdicts = [e.get("verdict") for e in evs if e.get("row") == rid and e["kind"] == "verdict"]
    now = datetime.now(timezone.utc)
    tasks, open_dev, open_ask, nv, ndev = [], None, None, 0, 0

    def add(name, start, secs, outcome, note=""):
        tasks.append({"task": name, "start": start, "seconds": secs, "outcome": outcome, "note": note or ""})

    for t in recs:
        s, at = t["step"], _ts(t["time"])
        if s == "lead.brief_ready":
            add("brief", t["time"], 0, "done", t.get("note"))
        elif s == "dispatch.start":
            add("start packet", t["time"], t.get("seconds"), "done" if t.get("ok") else "failed")
        elif s == "lead.dev_spawned":
            ndev += 1
            open_dev = (t, ndev)
        elif s in ("lead.dev_done", "lead.dev_returned") and open_dev:
            st0, n = open_dev
            add(f"author round {n}", st0["time"], (at - _ts(st0["time"])).total_seconds(), "done",
                t.get("note") or st0.get("note"))
            open_dev = None
        elif s == "dispatch.verify":
            v = verdicts[nv] if nv < len(verdicts) else ("failed" if not t.get("ok") else "?")
            nv += 1
            add(f"verify run {nv}", t["time"], t.get("seconds"), v)
        elif s == "lead.user_asked":
            open_ask = t
        elif s == "lead.user_answered" and open_ask:
            add("user decision", open_ask["time"], (at - _ts(open_ask["time"])).total_seconds(), "answered",
                t.get("note") or open_ask.get("note"))
            open_ask = None
        elif s == "dispatch.look":
            add("human look", t["time"], t.get("seconds"), "recorded")
        elif s == "dispatch.integrate":
            add("integrate", t["time"], t.get("seconds"), "done" if t.get("ok") else "failed")
    if open_dev:
        st0, n = open_dev
        add(f"author round {n}", st0["time"], (now - _ts(st0["time"])).total_seconds(), "running", st0.get("note"))
    if open_ask:
        add("user decision", open_ask["time"], (now - _ts(open_ask["time"])).total_seconds(), "waiting",
            open_ask.get("note"))
    names = {"dispatch.verify":"verify run", "dispatch.integrate":"integrate", "dispatch.look":"human look", "dispatch.start":"start packet"}
    rdir = st.ctx.state / "running"
    if rdir.exists():
        for m in sorted(rdir.glob(f"{item}-{rid}-*.json")):
            try:
                mk = json.loads(fl.read_text(m))
            except ValueError:
                continue
            at = _ts(mk.get("time"))
            if mk.get("step") not in names or not at:
                continue
            age = (now - at).total_seconds()
            if age > 2 * 3600:  # left behind by a killed run
                continue
            label = names[mk["step"]] + (f" {nv + 1}" if mk["step"] == "dispatch.verify" else "")
            add(label, mk["time"], age, "running")
    tasks.sort(key=lambda x: _ts(x["start"]))
    return tasks


def _local_hm(s):
    t = _ts(s)
    return t.astimezone().strftime("%m-%d %H:%M") if t else "?"


def print_tasks(tasks, indent="        "):
    if not tasks:
        print(f"{indent}tasks: none recorded yet")
        return
    print(f"{indent}{'task':<16}{'started':<13}{'took':<9}{'outcome':<12}note")
    for t in tasks:
        note = (t["note"] or "")[:60]
        print(f"{indent}{t['task']:<16}{_local_hm(t['start']):<13}{_fmt_s(t['seconds']):<9}{t['outcome']:<12}{note}")


def cmd_show(st, a):
    b, rows = st.backlog(), st.rows()
    looks_p = st.ctx.state / "looks.json"
    looks = fl.read_json(looks_p) if looks_p.exists() else {}
    data = []
    for it in b["items"]:
        evs = st.events(it["id"])
        out_rows = []
        for r in it["rows"]:
            rs = rows.get(f"{it['id']}/{r['id']}", {})
            state = rs.get("state", "todo")
            ins = row_insight(st, it["id"], r, state, evs, looks)
            tasks = row_tasks(st, it["id"], r["id"], evs)
            running = [t for t in tasks if t["outcome"] in ("running", "waiting")]
            if running and not ins["merged"]:
                cur = running[-1]
                ins["next"] = f"{ins['next']} ({cur['task']} {cur['outcome']} for {_fmt_s(cur['seconds'])})"
            out_rows.append({**r, "state": state, "updated": rs.get("updated"), "insight": ins, "tasks": tasks})
        data.append({**it, "rows": out_rows})
    if a.json:
        print(json.dumps({"items": data}, indent=2))
        return 0
    for it in data:
        rs = it["rows"]
        on_main = sum(1 for r in rs if r["insight"]["merged"])
        walls = [r["insight"]["wall_s"] for r in rs if r["insight"]["wall_s"]]
        runs = sum(len(r["insight"]["verdicts"]) for r in rs)
        fails = sum(r["insight"]["verdicts"].count("FAIL") for r in rs)
        print(f"{it['id']} [{it['status']}] {it['title']}")
        print(f"  progress: {on_main}/{len(rs)} rows on {st.ctx.default}"
              f" | verify runs {runs} ({fails} FAIL) | row time {_fmt_s(sum(walls) if walls else None)}"
              f" | harness findings {len(it.get('harness_findings', []))}")
        print(f"  {'row':<4}{'state':<8}{'model':<9}{'verdicts':<26}{'look':<9}{'behind':<8}{'time':<8}title")
        for r in rs:
            ins = r["insight"]
            v = " > ".join(ins["verdicts"]) or "-"
            look = "ok" if ins["merged"] and ins["look"] else (ins["look"] or "n/a")
            behind = "-" if ins["merged"] or ins["behind"] is None else str(ins["behind"])
            state = "merged" if ins["merged"] else r["state"]
            print(f"  {r['id']:<4}{state:<8}{r['model']:<9}{v:<25} {look:<9}{behind:<8}{_fmt_s(ins['wall_s']):<8}"
                  f"{r['title']}")
            if ins["conflicts"]:
                print(f"        conflicts with {st.ctx.default}: {', '.join(ins['conflicts'])}")
            if not ins["merged"]:
                print(f"        next: {ins['next']}")
            if a.tasks or (not ins["merged"] and r["state"] != "todo"):
                print_tasks(r["tasks"])
        print()
    return 0


def cmd_console(st, a):
    b, rows = st.backlog(), st.rows()
    for it in b["items"]:
        counts = {}
        for r in it["rows"]:
            s = rows.get(f"{it['id']}/{r['id']}", {}).get("state", "todo")
            counts[s] = counts.get(s, 0) + 1
        lead = [k for k, v in rows.items() if k.startswith(it["id"] + "/") and v.get("lead") and v.get("state") == "doing"]
        dead = [k for k in lead if not fl.pid_alive(rows[k].get("pid"))]
        c = " ".join(f"{k}:{v}" for k, v in sorted(counts.items())) or "no rows"
        print(f"{it['id']} {it['status']}: {c}" + (f" | lead row with no live process: {', '.join(dead)}" if dead else ""))
    return 0


def all_ids(text):
    try:
        return [i["id"] for i in json.loads(text)["items"]]
    except Exception:
        return []


def release_prefix(root) -> str:
    """R + the current release (VERSION) without dots: 0.2.0 -> R020."""
    p = Path(root) / "VERSION"
    v = fl.read_text(p).strip() if p.exists() else "0.0.0"
    return "R" + v.replace(".", "")


def next_item_id(ids, prefix: str) -> str:
    """The next running number within the release: R020-1, R020-2, ..."""
    ns = [int(i.rsplit("-", 1)[1]) for i in ids if i.startswith(prefix + "-")]
    return f"{prefix}-{max(ns, default=0) + 1}"


def cmd_next_id(st, a):
    ctx = st.ctx
    ids = all_ids(json.dumps(st.backlog()))
    if fl.has_remote(ctx.root):
        fl.git("fetch", "--quiet", "origin", ctx.default, cwd=ctx.root, check=False)
        remote = fl.show_file(f"origin/{ctx.default}", "docs/prd/backlog.json", ctx.root)
        if remote:
            ids += all_ids(remote)
    print(next_item_id(ids, release_prefix(ctx.root)))
    return 0


def cmd_add_item(st, a):
    require_main_tree(st.ctx)
    with fl.Lock(st.ctx.state):
        b = st.backlog()
        item = next_item_id(all_ids(json.dumps(b)), release_prefix(st.ctx.root))
        b["items"].append({"id": item, "title": a.title, "status": "decided", "created": fl.now()[:10], "rows": []})
        st.save_backlog(b)
        st.event(item, "item-added", note=a.title)
    print(item)
    return 0


def cmd_add_row(st, a):
    require_main_tree(st.ctx)
    if not a.bar:
        fl.refuse("a row needs at least one --bar line (what the verifier checks)")
    with fl.Lock(st.ctx.state):
        b = st.backlog()
        it = find_item(b, a.item)
        if it["status"] in ("built", "shipped"):
            fl.refuse(f"{a.item} is {it['status']}; open a new item")
        n = max((int(r["id"][1:]) for r in it["rows"]), default=0) + 1
        row = {"id": f"R{n}", "title": a.title, "model": a.model, "where": a.where, "bar": a.bar,
               "human_look": bool(a.human_look)}
        if a.brief:
            row["brief"] = a.brief
        it["rows"].append(row)
        if it["status"] == "decided":
            it["status"] = "in work"
        st.save_backlog(b)
        rows = st.rows()
        rows[f"{a.item}/R{n}"] = {"state": "todo", "updated": fl.now()}
        st.save_rows(rows)
        st.event(a.item, "row-added", row=f"R{n}", note=a.title)
    print(f"{a.item} R{n}")
    return 0


def cmd_set(st, a):
    if a.state not in MOVES:
        fl.refuse(f"unknown state {a.state}")
    with fl.Lock(st.ctx.state):
        b = st.backlog()
        it = find_item(b, a.item)
        find_row(it, a.row)
        rows = st.rows()
        key = f"{a.item}/{a.row}"
        cur = rows.get(key, {}).get("state", "todo")
        if a.state != cur and a.state not in MOVES[cur]:
            fl.refuse(f"{key} cannot move {cur} -> {a.state}")
        if cur == "done" and a.state == "doing" and not a.note:
            fl.refuse("reopening a done row needs --note with the reason")
        rec = {"state": a.state, "updated": fl.now()}
        if a.note:
            rec["note"] = a.note
        if a.lead:
            rec["lead"] = True
            rec["pid"] = os.getppid()
        rows[key] = rec
        st.save_rows(rows)
        st.event(a.item, "row-state", row=a.row, **{"from": cur, "to": a.state}, note=a.note,
                 pid=rec.get("pid"))
    print(f"{key} {cur} -> {a.state}")
    return 0


def cmd_item_status(st, a):
    require_main_tree(st.ctx)
    with fl.Lock(st.ctx.state):
        b = st.backlog()
        it = find_item(b, a.item)
        if a.status not in fl.ITEM_STATES:
            fl.refuse(f"unknown item status {a.status}")
        if a.status == "built":
            rows = st.rows()
            open_ = [r["id"] for r in it["rows"] if rows.get(f"{a.item}/{r['id']}", {}).get("state") != "done"]
            if not it["rows"] or open_:
                fl.refuse(f"{a.item} cannot be built: rows not done: {', '.join(open_) or 'no rows'}")
        if a.status == "shipped" and it["status"] != "built":
            fl.refuse("only a built item ships (ship.py sets it)")
        old = it["status"]
        it["status"] = a.status
        st.save_backlog(b)
        st.event(a.item, "item-status", **{"from": old, "to": a.status})
    print(f"{a.item} {old} -> {a.status}")
    return 0


def cmd_ready(st, a):
    ctx = st.ctx
    b = st.backlog()
    it = find_item(b, a.item)
    row = find_row(it, a.row)
    text = fl.read_text(a.brief)
    problems = []
    for m in re.finditer(r"^Fact:\s*(\S+?)(?:@([0-9a-f]{7,40}))?:\s*(.+)$", text, re.M):
        path, sha, claim = m.group(1), m.group(2), m.group(3).strip()
        if not (ctx.root / path).exists():
            problems.append(f"Fact file missing: {path}")
            continue
        if not fl.git_ok("grep", "-q", "-F", claim, "--", path, cwd=ctx.root):
            if claim not in fl.read_text(ctx.root / path):
                problems.append(f"Fact not found in {path}: {claim[:60]}")
        if sha and fl.git("diff", "--name-only", sha, "HEAD", "--", path, cwd=ctx.root, check=False):
            problems.append(f"Fact {path}@{sha} is stale: the file changed since")
    for m in re.finditer(r"^Interface:\s*(\S+).*\bunresolved\b", text, re.M | re.I):
        problems.append(f"Interface {m.group(1)} is unresolved")
    if not re.search(r"^Bar:", text, re.M):
        problems.append("no Bar: line (what done means, checkable by the verifier)")
    lvl = level_info(ctx)
    if lvl["working"] == "A0" and row.get("where") != "review-build":
        pass
    if problems:
        print("NOT READY\n  " + "\n  ".join(problems))
        return 1
    # Record the brief on the row, so dispatch.py start checks it again and verify hands it to the verifier.
    rel = Path(a.brief).resolve()
    try:
        rel = rel.relative_to(ctx.root.resolve()).as_posix()
    except ValueError:
        rel = None
    if rel and row.get("brief") != rel:
        with fl.Lock(ctx.state):
            b = st.backlog()
            find_row(find_item(b, a.item), a.row)["brief"] = rel
            st.save_backlog(b)
    print(f"READY {a.item} {a.row} (working level {lvl['working']})")
    return 0


def level_info(ctx, on_risk=True):
    p = ctx.profile
    facts = p["facts"]
    tier = fl.derive_tier(facts)
    au = p["autonomy"]
    return {"tier": tier, **fl.working_level(au["ceiling"], tier, au["earned"], on_risk, au.get("blocking_gate", False))}


def cmd_measures(st, a):
    evs = st.events()
    b = st.backlog()
    rows = st.rows()
    open_rows = sum(1 for it in b["items"] for r in it["rows"]
                    if rows.get(f"{it['id']}/{r['id']}", {}).get("state", "todo") != "done")
    verdicts = [e for e in evs if e["kind"] == "verdict"]
    fails = [e for e in verdicts if e.get("verdict") == "FAIL"]
    causes = {}
    for e in fails:
        causes[e.get("cause", "unknown")] = causes.get(e.get("cause", "unknown"), 0) + 1
    replans = sum(1 for e in evs if e["kind"] == "replan")
    ships = sum(1 for e in evs if e["kind"] == "item-status" and e.get("to") == "shipped")
    specified = sum(1 for e in evs if e["kind"] == "packet-start" and e.get("note") == "fully-specified")
    starts = sum(1 for e in evs if e["kind"] == "packet-start")
    m = {"open_rows": open_rows, "verdicts": len(verdicts), "fails": len(fails), "fail_causes": causes,
         "replans": replans, "ships": ships, "packets": starts,
         "triggers": {"X1": open_rows > 8 or replans >= 2, "X2": starts > 0 and specified * 3 >= starts,
                      "X4": any(it["status"] == "built" for it in b["items"]),
                      "X6": ships >= 2 or any(v >= 2 for v in causes.values())}}
    print(json.dumps(m, indent=2) if a.json else "\n".join(f"{k}: {v}" for k, v in m.items()))
    return 0


def cmd_validate(st, a):
    errs = fl.validate(st.backlog(), fl.schema("backlog"))
    es = fl.schema("event")
    for i, e in enumerate(st.events()):
        errs += [f"event {i}: {x}" for x in fl.validate(e, es)]
    for k, v in st.rows().items():
        if v.get("state") not in MOVES:
            errs.append(f"row {k}: bad state {v.get('state')}")
    vd = st.ctx.root / "docs" / "prd" / "verdicts"
    vs = fl.schema("verdict")
    for p in sorted(vd.glob("*.json")) if vd.exists() else []:
        errs += [f"{p.name}: {x}" for x in fl.validate(fl.read_json(p), vs)]
    print("\n".join(errs) if errs else "valid")
    return 1 if errs else 0


def main():
    argv = sys.argv[1:]
    if any(x in ("--time", "--at", "--when", "--date") or x.startswith(("--time=", "--at=", "--date=")) for x in argv):
        fl.refuse("times come from the clock, never by hand")
    if argv[:1] == ["--console"]:
        argv = ["console"]
    ap = argparse.ArgumentParser(prog="status.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("show"); p.add_argument("--json", action="store_true")
    p.add_argument("--tasks", action="store_true", help="list every row's tasks, merged rows too")
    sp.add_parser("console")
    sp.add_parser("next-id")
    p = sp.add_parser("add-item"); p.add_argument("--title", required=True)
    p = sp.add_parser("add-row"); p.add_argument("item"); p.add_argument("--title", required=True)
    p.add_argument("--model", choices=fl.MODEL_CLASSES, required=True); p.add_argument("--where", choices=fl.WHERE, required=True)
    p.add_argument("--bar", action="append"); p.add_argument("--human-look", action="store_true"); p.add_argument("--brief")
    p = sp.add_parser("set"); p.add_argument("item"); p.add_argument("row"); p.add_argument("state")
    p.add_argument("--note"); p.add_argument("--lead", action="store_true")
    p = sp.add_parser("item-status"); p.add_argument("item"); p.add_argument("status")
    p = sp.add_parser("ready"); p.add_argument("item"); p.add_argument("row"); p.add_argument("--brief", required=True)
    p = sp.add_parser("measures"); p.add_argument("--json", action="store_true")
    sp.add_parser("validate")
    a = ap.parse_args(argv)
    st = Store(fl.Ctx())
    fn = {"show": cmd_show, "console": cmd_console, "next-id": cmd_next_id, "add-item": cmd_add_item, "add-row": cmd_add_row,
          "set": cmd_set, "item-status": cmd_item_status, "ready": cmd_ready, "measures": cmd_measures,
          "validate": cmd_validate}[a.cmd]
    return fn(st, a)


if __name__ == "__main__":
    fl.run_main(main)
