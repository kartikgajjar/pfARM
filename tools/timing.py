#!/usr/bin/env python3
"""pfARM factory timings: where does the time go between a row's brief and main?

  timing.py mark STEP [--item ITEM] [--row ROW] [--note N]   record a lead milestone now (brief written, agent
                                                              started, agent done, user asked, user answered...)
  timing.py sync [--item ITEM]                               write each row's timing summary into backlog.json
  timing.py finding ITEM --step S --seconds N --text T --action A
                                                              record a harness performance finding on the item
  timing.py summary ITEM [--json]                            per row: author, verify, integrate, user-wait, wall s
  timing.py compare BEFORE AFTER [--json]                    two items' summaries and the change in the means
  timing.py report [--item ITEM] [--json]                    per step: count, total, mean, max seconds; then the
                                                              lead timeline per row with the gap between marks

Factory scripts time themselves (every status/dispatch/gate/ship run, and the inner steps of verify and
integrate); this tool adds the lead's steps, which no script can see. Data: .factory/state/timings.jsonl.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import factory_lib as fl  # noqa: E402


def load(cwd=None) -> list[dict]:
    p = fl.main_tree(cwd) / ".factory" / "state" / "timings.jsonl"
    if not p.exists():
        return []
    out = []
    for line in fl.read_text(p).split("\n"):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def parse_time(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def report(recs: list[dict], item: str = "") -> dict:
    recs = [r for r in recs if not item or r.get("item") in (item, "")]
    steps: dict[str, list[float]] = {}
    for r in recs:
        if r.get("kind") != "mark" and not r["step"].startswith("timing."):
            steps.setdefault(r["step"], []).append(float(r.get("seconds", 0)))
    table = sorted(({"step": k, "count": len(v), "total": round(sum(v), 1), "mean": round(sum(v) / len(v), 2),
                     "max": round(max(v), 1)} for k, v in steps.items()), key=lambda x: -x["total"])
    timeline: dict[str, list[dict]] = {}
    for r in recs:
        if r.get("kind") == "mark":
            timeline.setdefault(f"{r.get('item', '')} {r.get('row', '')}".strip() or "-", []).append(r)
    lines = {}
    for key, ms in timeline.items():
        ms.sort(key=lambda r: parse_time(r["time"]))
        out, prev = [], None
        for m in ms:
            gap = round((parse_time(m["time"]) - parse_time(prev["time"])).total_seconds()) if prev else 0
            out.append({"step": m["step"], "time": m["time"], "since_previous_s": gap, "note": m.get("note", "")})
            prev = m
        lines[key] = out
    return {"steps": table, "timeline": lines}


def row_summary(recs: list[dict], item: str, row: str) -> dict | None:
    """Timing for one row: wall time from its first to last record, seconds per step, lead marks in order."""
    mine = [r for r in recs if r.get("item") == item and r.get("row") == row and not r["step"].startswith("timing.")]
    if not mine:
        return None
    mine.sort(key=lambda r: parse_time(r["time"]))
    steps: dict[str, float] = {}
    for r in mine:
        if r.get("kind") != "mark":
            steps[r["step"]] = round(steps.get(r["step"], 0) + float(r.get("seconds", 0)), 1)
    first, last = parse_time(mine[0]["time"]), parse_time(mine[-1]["time"])
    return {"wall_s": round((last - first).total_seconds()), "first": mine[0]["time"], "last": mine[-1]["time"],
            "steps": steps, "marks": [m["step"] for m in mine if m.get("kind") == "mark"]}


def _pairs(marks: list[dict], start: str, end: str) -> float:
    """Seconds between each start mark and the next end mark (author time, user wait)."""
    total, t0 = 0.0, None
    for m in marks:
        if m["step"] == start and t0 is None:
            t0 = parse_time(m["time"])
        elif m["step"] == end and t0 is not None:
            total, t0 = total + (parse_time(m["time"]) - t0).total_seconds(), None
    return round(total)


def _author(rs: list[dict], marks: list[dict]) -> int:
    """Author seconds: between the lead's dev_spawned and dev_done marks. Without those marks: from the packet's
    start to the start of its first verify (first round only; it includes any time the author sat waiting)."""
    if any(m["step"] == "lead.dev_spawned" for m in marks):
        return _pairs(marks, "lead.dev_spawned", "lead.dev_done")
    starts = [parse_time(r["time"]) for r in rs if r["step"] in ("dispatch.start", "start.worktree_add")]
    verifies = [parse_time(r["time"]) - dt.timedelta(seconds=float(r.get("seconds", 0))) for r in rs
                if r["step"] in ("dispatch.verify", "verify.proof")]
    if not starts or not verifies:
        return 0
    return max(0, round((min(verifies) - min(starts)).total_seconds()))


def item_summary(recs: list[dict], item: str) -> dict:
    """Per row of the item: author, verify, integrate, user-wait and wall seconds; then the item means."""
    rows: dict[str, list[dict]] = {}
    for r in recs:
        if r.get("item") == item and r.get("row") and not r["step"].startswith("timing."):
            rows.setdefault(r["row"], []).append(r)
    out = []
    for row in sorted(rows, key=lambda x: (len(x), x)):
        rs = sorted(rows[row], key=lambda r: parse_time(r["time"]))
        marks = [r for r in rs if r.get("kind") == "mark"]
        step = lambda s: round(sum(float(r.get("seconds", 0)) for r in rs if r["step"] == s and r.get("kind") != "mark"))
        inner = lambda p: round(sum(float(r.get("seconds", 0)) for r in rs if r["step"].startswith(p)
                                    and r["step"].count(".") == 1 and r.get("kind") != "mark"))
        # the whole-command records are the measure; the inner steps stand in where the command record has no row
        out.append({"row": row, "author_s": _author(rs, marks),
                    "verify_s": step("dispatch.verify") or inner("verify."),
                    "integrate_s": step("dispatch.integrate") or inner("integrate."),
                    "user_wait_s": _pairs(marks, "lead.user_asked", "lead.user_answered"),
                    "wall_s": round((parse_time(rs[-1]["time"]) - parse_time(rs[0]["time"])).total_seconds())})
    keys = ["author_s", "verify_s", "integrate_s", "user_wait_s", "wall_s"]
    mean = {k: round(sum(o[k] for o in out) / len(out)) for k in keys} if out else {}
    return {"item": item, "rows": out, "mean": mean}


def compare(recs: list[dict], before: str, after: str) -> dict:
    a, b = item_summary(recs, before), item_summary(recs, after)
    delta = {k: b["mean"].get(k, 0) - a["mean"].get(k, 0) for k in a["mean"]} if a["mean"] and b["mean"] else {}
    return {"before": a, "after": b, "delta_mean_s": delta}


def _print_summary(s: dict) -> None:
    print(f"{s['item']}: {'row':6} {'author':>7} {'verify':>7} {'integr':>7} {'wait':>7} {'wall':>7}")
    for o in s["rows"] + ([{"row": "mean", **s["mean"]}] if s["mean"] else []):
        print(f"{'':{len(s['item']) + 2}}{o['row']:6} {o['author_s']:>7} {o['verify_s']:>7} {o['integrate_s']:>7} "
              f"{o['user_wait_s']:>7} {o['wall_s']:>7}")


def _backlog_path(cwd=None) -> Path:
    root = fl.main_tree(cwd)
    if Path(fl.git("rev-parse", "--show-toplevel", cwd=cwd).strip()).resolve() != root.resolve():
        fl.refuse("timing writes backlog.json and runs in the main tree only")
    return root / "docs" / "prd" / "backlog.json"


def _save(path: Path, b: dict) -> None:
    errs = fl.validate(b, fl.schema("backlog"))
    if errs:
        fl.refuse("backlog would be invalid: " + "; ".join(errs[:5]))
    path.write_text(json.dumps(b, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def add_finding(item: str, finding: dict, cwd=None) -> None:
    """Append one harness performance finding to the item's harness_findings in backlog.json."""
    path = _backlog_path(cwd)
    b = json.loads(fl.read_text(path))
    it = next((i for i in b["items"] if i["id"] == item), None)
    if it is None:
        fl.refuse(f"no item {item}")
    it.setdefault("harness_findings", []).append(finding)
    _save(path, b)


def sync(item: str = "", cwd=None) -> int:
    """Copy row timing summaries into docs/prd/backlog.json (main tree only; the file stays schema-valid)."""
    path = _backlog_path(cwd)
    b = json.loads(fl.read_text(path))
    recs, n = load(cwd), 0
    for it in b["items"]:
        if item and it["id"] != item:
            continue
        for r in it["rows"]:
            t = row_summary(recs, it["id"], r["id"])
            if t and r.get("timing") != t:
                r["timing"], n = t, n + 1
    if n:
        _save(path, b)
    return n


def main():
    ap = argparse.ArgumentParser(prog="timing.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("mark")
    m.add_argument("step")
    m.add_argument("--item", default="")
    m.add_argument("--row", default="")
    m.add_argument("--note", default="")
    m.add_argument("--at", default="", help="ISO time the step happened, when recorded afterwards")
    sm = sub.add_parser("summary")
    sm.add_argument("item")
    sm.add_argument("--json", action="store_true")
    cp = sub.add_parser("compare")
    cp.add_argument("before")
    cp.add_argument("after")
    cp.add_argument("--json", action="store_true")
    fd = sub.add_parser("finding")
    fd.add_argument("item")
    fd.add_argument("--step", required=True)
    fd.add_argument("--seconds", type=float, required=True)
    fd.add_argument("--text", required=True)
    fd.add_argument("--action", required=True)
    s = sub.add_parser("sync")
    s.add_argument("--item", default="")
    r = sub.add_parser("report")
    r.add_argument("--item", default="")
    r.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.cmd == "mark":
        p = fl.main_tree() / ".factory" / "state" / "timings.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        rec = {"time": a.at or fl.now(), "kind": "mark", "step": a.step, "item": a.item, "row": a.row, "seconds": 0, "ok": True}
        if a.note:
            rec["note"] = a.note
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec) + "\n")
        return 0
    if a.cmd == "finding":
        add_finding(a.item, {"date": fl.now()[:10], "step": a.step, "seconds": a.seconds, "finding": a.text,
                             "action": a.action})
        print(f"timing: finding added to {a.item}")
        return 0
    if a.cmd == "sync":
        n = sync(a.item)
        print(f"timing: {n} row(s) updated in docs/prd/backlog.json")
        return 0
    if a.cmd in ("summary", "compare"):
        out = item_summary(load(), a.item) if a.cmd == "summary" else compare(load(), a.before, a.after)
        if a.json:
            print(json.dumps(out, indent=2))
        elif a.cmd == "summary":
            _print_summary(out)
        else:
            _print_summary(out["before"])
            _print_summary(out["after"])
            print("change in the means (after - before): " + ", ".join(f"{k} {v:+}" for k, v in out["delta_mean_s"].items()))
        return 0
    rep = report(load(), a.item)
    if a.json:
        print(json.dumps(rep, indent=2))
        return 0
    print(f"{'step':40} {'n':>4} {'total s':>9} {'mean s':>8} {'max s':>8}")
    for s in rep["steps"]:
        print(f"{s['step']:40} {s['count']:>4} {s['total']:>9} {s['mean']:>8} {s['max']:>8}")
    for key, ms in rep["timeline"].items():
        print(f"\n{key}")
        for x in ms:
            print(f"  +{x['since_previous_s']:>6}s  {x['step']}  {x['note']}")
    return 0


if __name__ == "__main__":
    fl.run_main(main)
