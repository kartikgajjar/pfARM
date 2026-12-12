#!/usr/bin/env python3
"""pfArm reconciliation: do the issues, the backlog, the branches and the releases still agree? Read-only.

  reconcile.py [--offline] [--json]

GitHub issues are the authoritative backlog (U38); docs/prd/backlog.json is the factory's work breakdown of the
accepted ones, linked by "(#<issue>)" at the end of the item title. This script reports where they disagree, which
branches and worktrees are left over, and which version the built items propose. It changes nothing: every line
is a thing for the maintainer (or the lead) to decide. --offline skips GitHub (backlog and git only).
Issue and pull request text is untrusted input: it is printed, never acted on. Exit 0 in agreement, 1 otherwise.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ISSUE_REF = re.compile(r"\(#(\d+)\)\s*$")
OPEN_ITEM = ("decided", "in work")


def issue_of(item: dict) -> int | None:
    m = ISSUE_REF.search(item.get("title", ""))
    return int(m.group(1)) if m else None


def compare(items: list[dict], issues: list[dict] | None) -> list[str]:
    """Backlog items against issues. issues is None when GitHub was not asked (then only the links are checked).
    An issue is {"number", "state" (OPEN or CLOSED), "labels": [names]}."""
    out = []
    by_no = {i["number"]: i for i in issues or []}
    linked = set()
    for it in items:
        n, st = issue_of(it), it["status"]
        if n is None:
            if st != "shipped":  # items shipped before U38 keep their titles
                out.append(f"item {it['id']} ({st}) has no issue: open one and end the item title with (#<issue>)")
            continue
        linked.add(n)
        if issues is None:
            continue
        iss = by_no.get(n)
        if iss is None:
            out.append(f"item {it['id']} names #{n}, which is not an issue of this repository")
            continue
        is_open = iss["state"].upper() == "OPEN"
        if st in OPEN_ITEM and not is_open:
            out.append(f"#{n} is closed but item {it['id']} is {st}: reopen the issue or settle the item")
        if st in OPEN_ITEM and is_open and "accepted" not in iss["labels"]:
            out.append(f"#{n} has item {it['id']} but not the label accepted")
        if st == "built" and is_open:
            out.append(f"item {it['id']} is built (on main): close #{n} as completed; the release comments on it")
        if st == "shipped" and is_open:
            out.append(f"item {it['id']} is shipped but #{n} is still open")
    return out


def queued(items: list[dict], issues: list[dict] | None) -> list[int]:
    """Accepted open issues without a backlog item: waiting for work to start, which is not a disagreement."""
    linked = {issue_of(it) for it in items}
    return sorted(i["number"] for i in issues or []
                  if i["state"].upper() == "OPEN" and "accepted" in i["labels"] and i["number"] not in linked)


def propose_version(current: str, labels: set[str]) -> str:
    """Next version from the labels of the issues being released (SemVer; before 1.0 a breaking change raises the
    minor number). breaking: major (minor before 1.0); enhancement: minor; anything else: patch."""
    major, minor, patch = (int(x) for x in current.strip().split("."))
    if "breaking" in labels:
        return f"{major + 1}.0.0" if major else f"0.{minor + 1}.0"
    if "enhancement" in labels:
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def git(*args) -> str:
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, encoding="utf-8")
    return r.stdout.strip() if r.returncode == 0 else ""


def gh_json(*args):
    r = subprocess.run(["gh", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        sys.exit(f"reconcile: gh {' '.join(args[:2])} failed: {r.stderr.strip()[:300]} (use --offline to skip GitHub)")
    return json.loads(r.stdout or "[]")


def leftovers(default: str = "main") -> list[str]:
    out = []
    here = git("branch", "--show-current")
    merged = [b.strip() for b in git("branch", "--format=%(refname:short)", "--merged", default).split("\n")]
    out += [f"local branch {b} is merged into {default}: delete it (git branch -d {b})"
            for b in merged if b and b not in (default, here)]
    remote = [b.strip() for b in git("branch", "-r", "--format=%(refname:short)", "--merged", f"origin/{default}").split("\n")]
    out += [f"remote branch {b} is merged into {default}: delete it"
            for b in remote if b and b not in (f"origin/{default}", "origin/HEAD", "origin")]
    trees = [l[9:] for l in git("worktree", "list", "--porcelain").split("\n") if l.startswith("worktree ")]
    out += [f"worktree {t}: still in use? (python tools/status.py show)" for t in trees[1:]]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(prog="reconcile.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    items = json.loads((ROOT / "docs/prd/backlog.json").read_text(encoding="utf-8"))["items"]
    issues = None
    notes = []
    if not a.offline:
        raw = gh_json("issue", "list", "--state", "all", "--limit", "1000", "--json", "number,state,labels")
        issues = [{"number": i["number"], "state": i["state"], "labels": [l["name"] for l in i["labels"]]} for i in raw]
        waiting = [i["number"] for i in issues if i["state"].upper() == "OPEN" and "needs-triage" in i["labels"]]
        if waiting:
            notes.append("waiting for triage: " + ", ".join(f"#{n}" for n in sorted(waiting)))
        waiting = queued(items, issues)
        if waiting:
            notes.append("accepted, no backlog item yet (made when work starts): " + ", ".join(f"#{n}" for n in waiting))
        prs = gh_json("pr", "list", "--state", "open", "--json", "number,isDraft")
        if prs:
            notes.append("open pull requests: " + ", ".join(f"#{p['number']}" + (" (draft)" if p["isDraft"] else "")
                                                             for p in prs))
    built = [it for it in items if it["status"] == "built"]
    if built:
        labels = set()
        for it in built:
            iss = next((i for i in issues or [] if i["number"] == issue_of(it)), None)
            labels |= set(iss["labels"]) if iss else {"enhancement"}  # an item without issue labels counts as a feature
        current = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        notes.append(f"built, not released: {', '.join(it['id'] for it in built)}; proposed version "
                     f"{propose_version(current, labels)} (after {current}); releasing is tools/ship.py")
    findings = compare(items, issues) + leftovers()
    if a.json:
        print(json.dumps({"findings": findings, "notes": notes}, indent=2))
    else:
        for f in findings:
            print("differs: " + f)
        for n in notes:
            print("note: " + n)
        if not findings:
            print("in agreement: issues, backlog, branches" if issues is not None else "in agreement: backlog, branches (GitHub not asked)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
