#!/usr/bin/env python3
"""pfARM factory dispatch: packets from start to merge.

  dispatch.py fingerprint ITEM ROW      product and support fingerprints of the packet branch
  dispatch.py start ITEM ROW            branch pf/ITEM-ROW from the default branch, in a side worktree
  dispatch.py worktree ITEM ROW         print the packet's worktree path
  dispatch.py verify ITEM ROW           run the verifier headless; write and commit the verdict on the packet branch
  dispatch.py stalled [--minutes N]     running packets and the minutes since a file last changed in each worktree;
                                        exit 1 when one is quiet for more than N minutes (default 10)
  dispatch.py look ITEM ROW --note N    record the user's human look (asks the user: on the ask list)
  dispatch.py deploy-check ITEM         refuse a deploy when privileged or risk paths changed without a current
                                        security review (docs/security/reviews/ITEM.md committed after the change)
  dispatch.py integrate ITEM [--rows R3,R2]  merge the item's verified rows (or only these, in this order) into
                                        the default branch (asks the user)

Env: FACTORY_VERIFIER_CMD replaces the claude command in tests (reads the prompt on stdin, prints the verdict JSON).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import factory_lib as fl  # noqa: E402
import status as stmod  # noqa: E402

SCRIPT_ENV = {"FACTORY_SCRIPT": "1"}


def branch_of(item, row):
    return f"pf/{item}-{row}"


def wt_path(ctx, item, row) -> Path:
    return ctx.main.parent / f"{ctx.main.name}-wt" / f"{item}-{row}"


def load(item, row=None):
    ctx = fl.Ctx()
    st = stmod.Store(ctx)
    b = st.backlog()
    it = stmod.find_item(b, item)
    r = stmod.find_row(it, row) if row else None
    return ctx, st, it, r


def need_main_tree(ctx):
    if fl.is_linked_worktree(ctx.root):
        fl.refuse("run dispatch from the main tree")


def cmd_fingerprint(a):
    ctx, st, it, r = load(a.item, a.row)
    print(json.dumps(fl.packet_fingerprints(ctx, branch_of(a.item, a.row)), indent=2))
    return 0


def cmd_start(a):
    ctx, st, it, r = load(a.item, a.row)
    need_main_tree(ctx)
    br = branch_of(a.item, a.row)
    rows = st.rows()
    doing = [k for k, v in rows.items() if v.get("state") == "doing" and not v.get("lead")]
    if len(doing) >= ctx.profile.get("max_parallel", 3):
        fl.refuse(f"{len(doing)} packets already running (max {ctx.profile.get('max_parallel', 3)})")
    if fl.git_ok("rev-parse", "--verify", "--quiet", br, cwd=ctx.root):
        fl.refuse(f"branch {br} already exists")
    if r.get("brief"):
        rc = subprocess.run([sys.executable, str(fl.TOOLS / "status.py"), "ready", a.item, a.row, "--brief", r["brief"]],
                            cwd=ctx.root)
        if rc.returncode:
            fl.refuse("brief not ready")
    path = wt_path(ctx, a.item, a.row)
    path.parent.mkdir(parents=True, exist_ok=True)
    with fl.timed("start.worktree_add", a.item, a.row, ctx.root):
        fl.git("worktree", "add", "-b", br, str(path), ctx.default, cwd=ctx.root)
    with fl.Lock(st.ctx.state):
        rows = st.rows()
        cur = rows.get(f"{a.item}/{a.row}", {}).get("state", "todo")
        if cur not in ("todo", "blocked"):
            fl.refuse(f"{a.item}/{a.row} is {cur}")
        rows[f"{a.item}/{a.row}"] = {"state": "doing", "updated": fl.now(), "worktree": str(path)}
        st.save_rows(rows)
        st.event(a.item, "packet-start", row=a.row, note=a.kind)
    for w in release_warnings(ctx, a.item):  # learning 2026-12-12: find release gaps when work starts, not at ship
        print(f"release gate (warning, needed by ship): {w}", file=sys.stderr)
    print(str(path))
    return 0


def last_change(path: Path) -> float:
    """Newest modification time of a file in the worktree (build output and git data left out); 0 when none."""
    newest = 0.0
    for d, dirs, files in os.walk(path):
        dirs[:] = [x for x in dirs if x not in (".git", "target", "__pycache__")]
        for f in files:
            try:
                newest = max(newest, os.stat(os.path.join(d, f)).st_mtime)
            except OSError:
                pass
    return newest


def stall_state(started: float, newest: float, now: float, minutes: float) -> tuple[bool, str]:
    """Is a running packet quiet for too long? Returns (stalled, one line for the lead)."""
    age, touched = (now - started) / 60, newest > started + 5
    quiet = (now - (newest if touched else started)) / 60
    what = f"last file change {quiet:.0f} min ago" if touched else "no file changed since the start"
    return quiet > minutes, f"running {age:.0f} min, {what}"


def cmd_stalled(a):
    """A packet whose author waits on a permission prompt changes no file. Two authors sat that way for 2 h and
    1 h before anyone looked (learning 2026-12-13); this is the look, run a few minutes after each start."""
    ctx = fl.Ctx()
    need_main_tree(ctx)
    rows, bad, now = stmod.Store(ctx).rows(), 0, dt.datetime.now().timestamp()
    for key, v in sorted(rows.items()):
        if v.get("state") != "doing" or not v.get("worktree"):
            continue
        wt = Path(v["worktree"])
        if not wt.exists():
            print(f"{key}: worktree {wt} is missing")
            bad += 1
            continue
        stalled, line = stall_state(fl.parse_time(v["updated"]).timestamp(), last_change(wt), now, a.minutes)
        print(f"{key}: {line}" + ("  <-- STALLED: read the author's last command; stop and restart it" if stalled else ""))
        bad += stalled
    if not any(v.get("state") == "doing" and v.get("worktree") for v in rows.values()):
        print("no packet is running")
    return 1 if bad else 0


PRIVILEGED = ["crates/pfarm-helper/**", "**/*.service", "**/install.sh"]


def changed_by_item(ctx, item: str) -> tuple[dict[str, list[str]], set[str]]:
    """Files the item changed: per open packet branch (diff from the default branch), and from its verdicts on main."""
    root = ctx.root
    per_branch = {}
    for br in [b for b in fl.git("branch", "--list", f"pf/{item}-*", "--format=%(refname:short)", cwd=root).split("\n") if b]:
        per_branch[br] = [f for f in fl.git("diff", "--name-only", f"{ctx.default}...{br}", cwd=root).split("\n") if f]
    merged = set()
    vd = root / "docs" / "prd" / "verdicts"
    for p in vd.glob(f"{item}-*.json") if vd.exists() else []:
        merged.update(fl.read_json(p).get("product_files", {}))
    return per_branch, merged


def cmd_deploy_check(a):
    """Before any deploy: a change to privileged or risk paths needs a security review committed on the default
    branch that is not older than the latest commit touching those paths (learning 2026-12-12, PF-2 S1)."""
    ctx, st, it, _ = load(a.item)
    root = ctx.root
    pats = ctx.risk.get("privileged", PRIVILEGED)
    per_branch, merged = changed_by_item(ctx, a.item)
    priv = lambda fs: sorted(f for f in fs if ctx.is_risk(f) or fl.match_any(f, pats))
    hits = {br: priv(fs) for br, fs in per_branch.items()}
    hits[ctx.default] = priv(merged)
    hits = {k: v for k, v in hits.items() if v}
    if not hits:
        print(f"deploy-check {a.item}: no privileged or risk paths changed; deploy may go ahead")
        return 0
    files = sorted({f for v in hits.values() for f in v})
    rev = f"docs/security/reviews/{a.item}.md"
    rev_t = fl.git("log", "-1", "--format=%ct", ctx.default, "--", rev, cwd=root, check=False).strip()
    if not rev_t:
        fl.refuse(f"deploy-check {a.item}: privileged or risk paths changed ({', '.join(files[:6])}) and {rev} is not "
                  f"committed on {ctx.default}; run the security review before the deploy")
    newest = max(int(fl.git("log", "-1", "--format=%ct", ref, "--", *fs, cwd=root, check=False).strip() or 0)
                 for ref, fs in hits.items())
    if int(rev_t) < newest:
        fl.refuse(f"deploy-check {a.item}: {rev} is older than the latest change to privileged or risk paths; "
                  f"update the review for the new rows before the deploy")
    print(f"deploy-check {a.item}: security review covers {len(files)} privileged or risk file(s); deploy may go ahead")
    return 0


def release_warnings(ctx, item: str) -> list[str]:
    import ship  # noqa: E402  (lazy: ship imports gen)
    return ship.release_gaps(ctx, item, run_tools=False)


def cmd_worktree(a):
    ctx, st, it, r = load(a.item, a.row)
    print(wt_path(ctx, a.item, a.row))
    return 0


def verifier_prompt(ctx, it, r, fp, diff, proof):
    brief = fl.read_text(ctx.root / r["brief"]) if r.get("brief") and (ctx.root / r["brief"]).exists() else "(no brief file)"
    bar = "\n".join(f"- {b}" for b in r["bar"])
    return (f"Verify packet {it['id']} {r['id']}: {r['title']}\n\nItem goal: {it.get('goal', it['title'])}\n\n"
            f"Bar (each line must be checked: met, not met, or human_look):\n{bar}\n\nBrief:\n{brief}\n\n"
            f"Changed product files: {', '.join(fp['product_files']) or 'none'}\n"
            f"Changed support files: {', '.join(fp['support_files']) or 'none'}\n\n"
            f"Proof results:\n{proof}\n\nDiff:\n{diff[:150000]}\n")


def run_proof(ctx, wt: Path, evdir: Path) -> str:
    if not (wt / ctx.profile["proof"]["needs"]).exists():
        return "no Cargo.toml yet: proof commands not run"
    out, all_ok = [], True
    cmds = ctx.profile["proof"]["commands"]
    tree = fl.git("rev-parse", "HEAD^{tree}", cwd=wt)
    env = fl.cargo_env(ctx.root)
    limit = 60 * (ctx.profile["budgets"]["check_minutes"] or 10)
    for i, c in enumerate(cmds):
        try:
            # Factory scripts in the proof come from the main tree, so a packet started before a proof change
            # still runs the current check against its own code.
            if len(c) > 1 and c[0] == "python" and c[1].startswith("tools/"):
                c = [sys.executable, str(ctx.root / c[1]), *c[2:]]
            with fl.timed(f"verify.proof.{Path(c[1]).stem}", cwd=ctx.root):
                p = subprocess.run(c, cwd=wt, capture_output=True, text=True, timeout=limit, env=env)
            log, code = p.stdout + p.stderr, p.returncode
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            log, code = str(e), -1
        fl.write_text(evdir / f"proof-{i}.log", log)
        out.append(f"{' '.join(c)} -> exit {code}\n{log[-2000:]}")
        all_ok = all_ok and code == 0
    # Recorded by proof key: integrate's gate skips the proof when the merge result has the same proof inputs.
    fl.write_json(fl.proof_record(tree, ctx.root), {"tree": tree, "ok": all_ok, "commands": cmds, "time": fl.now()})
    return "\n\n".join(out)


def call_verifier(ctx, prompt: str, evdir: Path) -> dict:
    model = ctx.profile["models"][ctx.profile["agents"]["pf-verifier"]]
    sch = fl.schema("verdict_model")
    sch.pop("$schema", None)
    sch.pop("title", None)
    override = os.environ.get("FACTORY_VERIFIER_CMD")
    if override:
        cmd = shlex.split(override, posix=(os.name != "nt"))
    else:
        if not shutil.which("claude"):
            fl.refuse("claude CLI not found")
        body = fl.read_text(ctx.root / ".claude" / "agents" / "pf-verifier.md")
        body = body.split("---", 2)[2] if body.startswith("---") else body
        # --agent is not combined with --json-schema: the CLI ignores the schema then (Open Brain lesson).
        cmd = ["claude", "-p", "--output-format", "json", "--json-schema", json.dumps(sch), "--model", model,
               "--append-system-prompt", body, "--no-session-persistence", "--permission-mode", "default",
               "--allowedTools", "Read,Grep,Glob"]
    fl.write_text(evdir / "prompt.txt", prompt)
    p = subprocess.run(cmd, input=prompt, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       cwd=ctx.root, timeout=60 * 30)
    fl.write_text(evdir / "verifier-raw.txt", p.stdout + "\n--- stderr ---\n" + p.stderr)
    if p.returncode != 0:
        fl.refuse(f"verifier exited {p.returncode}; see {evdir / 'verifier-raw.txt'}")
    try:
        out = json.loads(p.stdout)
    except json.JSONDecodeError:
        fl.refuse(f"verifier output is not JSON; see {evdir / 'verifier-raw.txt'}")
    if isinstance(out, dict) and "structured_output" in out:
        out = out["structured_output"]
    errs = fl.validate(out, sch)
    if errs:
        fl.refuse("verifier output does not match the schema: " + "; ".join(errs[:5]))
    return {"model": model if not override else "override", **out}


def cmd_verify(a):
    ctx, st, it, r = load(a.item, a.row)
    need_main_tree(ctx)
    br = branch_of(a.item, a.row)
    wt = wt_path(ctx, a.item, a.row)
    if not wt.exists():
        fl.refuse(f"no worktree {wt}")
    if fl.git("status", "--porcelain", "--untracked-files=no", cwd=wt):
        fl.refuse("the packet worktree has uncommitted changes; the author commits first")
    fp = fl.packet_fingerprints(ctx, br)
    if not fp["product_files"] and not fp["support_files"]:
        fl.refuse("the packet branch has no changes")
    vdir = ctx.root / "docs" / "prd" / "verdicts"
    runs = [p for p in (wt / "docs" / "prd" / "verdicts").glob(f"{a.item}-{a.row}-*.json")] if (wt / "docs/prd/verdicts").exists() else []
    run = str(len(runs) + 1)
    evdir = ctx.evidence / f"{a.item}-{a.row}-{run}"
    with fl.timed("verify.proof", a.item, a.row, ctx.root):
        proof = run_proof(ctx, wt, evdir)
    diff = fl.git("diff", f"{fp['base']}...{br}", cwd=ctx.root)
    with fl.timed("verify.verifier_call", a.item, a.row, ctx.root):
        out = call_verifier(ctx, verifier_prompt(ctx, it, r, fp, diff, proof), evdir)
    if r.get("human_look") and out["verdict"] != "FAIL":
        out["checked"].append({"bar": "human look", "result": "human_look", "evidence": "recorded by dispatch.py look"})
    pf = {f: fl.blob_id(br, f, ctx.root) for f in fp["product_files"]}
    v = {"item": a.item, "row": a.row, "run": run, "verdict": out["verdict"], "role": "verifier", "model": out["model"],
         "product_fingerprint": fp["product_fingerprint"], "support_fingerprint": fp["support_fingerprint"],
         "product_files": pf, "head": fp["head"], "checked": out["checked"], "findings": out["findings"],
         "evidence": f".factory/evidence/{evdir.name}", "time": fl.now()}
    if out.get("cause"):
        v["cause"] = out["cause"]
    errs = fl.validate(v, fl.schema("verdict"))
    if errs:
        fl.refuse("verdict invalid: " + "; ".join(errs))
    rel = f"docs/prd/verdicts/{a.item}-{a.row}-{run}.json"
    fl.write_json(wt / rel, v)
    fl.write_json(evdir / "verdict.json", v)
    fl.git("add", "--", rel, cwd=wt)
    fl.git("commit", "-q", "-m", f"{a.item} {a.row}: verdict {v['verdict']} (run {run})", cwd=wt, env=SCRIPT_ENV)
    with fl.Lock(ctx.state):
        st.event(a.item, "verdict", row=a.row, verdict=v["verdict"], cause=v.get("cause"), run=run)
        rows = st.rows()
        key = f"{a.item}/{a.row}"
        rows[key] = {**rows.get(key, {}), "state": "done" if v["verdict"] != "FAIL" else "doing", "updated": fl.now()}
        st.save_rows(rows)
    print(f"{a.item} {a.row} run {run}: {v['verdict']}")
    for f in v["findings"]:
        print(f"  {f['severity']}: {f['text']}")
    return 0 if v["verdict"] != "FAIL" else 1


def cmd_look(a):
    ctx, st, it, r = load(a.item, a.row)
    need_main_tree(ctx)
    with fl.Lock(ctx.state):
        p = ctx.state / "looks.json"
        looks = fl.read_json(p) if p.exists() else {}
        looks[f"{a.item}/{a.row}"] = {"note": a.note, "time": fl.now(),
                                      "head": fl.git("rev-parse", branch_of(a.item, a.row), cwd=ctx.root)}
        fl.write_json(p, looks)
        st.event(a.item, "human-look", row=a.row, note=a.note)
    print(f"look recorded for {a.item} {a.row}")
    return 0


def cmd_integrate(a):
    ctx, st, it, _ = load(a.item)
    need_main_tree(ctx)
    root, default = ctx.root, ctx.default
    if fl.current_branch(root) != default:
        fl.refuse(f"the main tree must be on {default}")
    if fl.git("status", "--porcelain", "--untracked-files=no", cwd=root):
        fl.refuse("the main tree has uncommitted changes")
    lvl = stmod.level_info(ctx)
    st.event(a.item, "integrate-start", pid=os.getppid(), note=f"working level {lvl['working']}")
    if fl.has_remote(root):
        with fl.timed("integrate.fetch", a.item, "", root):
            fl.git("fetch", "--quiet", "origin", default, cwd=root)
            fl.git("merge", "--ff-only", "--quiet", f"origin/{default}", cwd=root, env=SCRIPT_ENV)
    rows = st.rows()
    looks_p = ctx.state / "looks.json"
    looks = fl.read_json(looks_p) if looks_p.exists() else {}
    todo = []
    pick = [x.strip() for x in (getattr(a, "rows", "") or "").split(",") if x.strip()]
    unknown = [x for x in pick if x not in {r["id"] for r in it["rows"]}]
    if unknown:
        fl.refuse(f"{a.item} has no row {', '.join(unknown)}")
    ordered = [next(r for r in it["rows"] if r["id"] == x) for x in pick] if pick else it["rows"]
    for r in ordered:
        br = branch_of(a.item, r["id"])
        if not fl.git_ok("rev-parse", "--verify", "--quiet", br, cwd=root):
            continue
        if fl.git_ok("merge-base", "--is-ancestor", br, default, cwd=root):
            continue
        if rows.get(f"{a.item}/{r['id']}", {}).get("state") != "done":
            fl.refuse(f"{a.item} {r['id']} is not done (verified)")
        if r.get("human_look") and looks.get(f"{a.item}/{r['id']}", {}).get("head") != fl.git("rev-parse", br, cwd=root):
            fl.refuse(f"{a.item} {r['id']} needs the user's look at its current head (dispatch.py look)")
        todo.append((r, br))
    if not todo:
        fl.refuse("nothing to integrate")
    tmp = Path(tempfile.mkdtemp(prefix="pfarm-integrate-"))
    judge = tmp / "judge"
    work = tmp / "merge"
    try:
        # Judge with the pre-merge copies of the gate, its helpers and the config.
        for rel in ["tools/gate.py", "tools/factory_lib.py", "tools/hooks/guard.py", "config/factory-profile.yaml",
                    "config/risk-paths.yaml"] + [f"tools/schemas/{n}" for n in ("verdict.json", "verdict_model.json", "backlog.json", "event.json")]:
            txt = fl.show_file(default, rel, root)
            if txt is None:
                fl.refuse(f"{default} has no {rel}: integrate needs an installed factory")
            fl.write_text(judge / rel, txt)
        with fl.timed("integrate.worktree_add", a.item, "", root):
            fl.git("worktree", "add", "--detach", str(work), default, cwd=root)
        for r, br in todo:
            pre = fl.git("rev-parse", "HEAD", cwd=work)
            fl.git("merge", "--no-ff", "-q", "-m", f"Merge {br}: {a.item} {r['id']} {r['title']}", br, cwd=work, env=SCRIPT_ENV)
            with fl.timed("integrate.gate", a.item, r["id"], root):
                g = subprocess.run([sys.executable, str(judge / "tools" / "gate.py"), "--base", pre, "--head", "HEAD",
                                    "--config", str(judge / "config")], cwd=work, capture_output=True, text=True)
            fl.write_text(ctx.evidence / f"{a.item}-integrate" / f"gate-{r['id']}.txt", g.stdout + g.stderr)
            if g.returncode:
                fl.refuse(f"gate failed for {br}:\n{(g.stdout + g.stderr)[-3000:]}")
            st.event(a.item, "merged", row=r["id"])
        merged = fl.git("rev-parse", "HEAD", cwd=work)
    finally:
        fl.git("worktree", "remove", "--force", str(work), cwd=root, check=False)
        shutil.rmtree(tmp, ignore_errors=True)
    if ctx.profile["autonomy"].get("blocking_gate"):
        br = f"integrate/{a.item}"
        fl.git("branch", "-f", br, merged, cwd=root)
        fl.git("push", "-u", "origin", br, cwd=root)
        subprocess.run(["gh", "pr", "create", "--base", default, "--head", br, "--title", f"{a.item}: {it['title']}",
                        "--body", f"Verified rows of {a.item}. Gate evidence is local to the factory machine."], cwd=root)
        print(f"opened a pull request from {br}")
        return 0
    fl.git("merge", "--ff-only", "-q", merged, cwd=root, env=SCRIPT_ENV)
    evs = st.events(a.item)
    log = root / "docs" / "prd" / "events.jsonl"
    old = fl.read_text(log) if log.exists() else ""
    seen = set(old.split("\n"))
    new = [json.dumps(e, ensure_ascii=False) for e in evs if json.dumps(e, ensure_ascii=False) not in seen]
    if new:
        fl.write_text(log, old + "\n".join(new) + "\n")
        fl.git("add", "--", "docs/prd/events.jsonl", cwd=root)
        fl.git("commit", "-q", "-m", f"{a.item}: event log", cwd=root, env=SCRIPT_ENV)
    for r, br in todo:
        wt = wt_path(ctx, a.item, r["id"])
        if wt.exists():
            fl.git("worktree", "remove", "--force", str(wt), cwd=root, check=False)
        fl.git("branch", "-D", br, cwd=root, check=False)
    if fl.has_remote(root):
        with fl.timed("integrate.push", a.item, "", root):
            fl.git("push", "-q", "origin", default, cwd=root)
    print(f"integrated {len(todo)} row(s) of {a.item} into {default}")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="dispatch.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for n in ("fingerprint", "start", "worktree", "verify", "look"):
        p = sp.add_parser(n); p.add_argument("item"); p.add_argument("row")
        if n == "start":
            p.add_argument("--kind", choices=["fully-specified", "open"], default="open")
        if n == "look":
            p.add_argument("--note", required=True)
    p = sp.add_parser("deploy-check"); p.add_argument("item")
    p = sp.add_parser("stalled"); p.add_argument("--minutes", type=float, default=10)
    p = sp.add_parser("integrate"); p.add_argument("item")
    p.add_argument("--rows", default="", help="comma-separated rows to integrate, in this order (default: all)")
    a = ap.parse_args()
    return {"fingerprint": cmd_fingerprint, "start": cmd_start, "worktree": cmd_worktree, "verify": cmd_verify,
            "look": cmd_look, "integrate": cmd_integrate, "stalled": cmd_stalled, "deploy-check": cmd_deploy_check}[a.cmd](a)


if __name__ == "__main__":
    fl.run_main(main)
