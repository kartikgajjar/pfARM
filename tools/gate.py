#!/usr/bin/env python3
"""pfArm factory gate: may this change reach the default branch?

  gate.py [--base REF] [--head REF] [--config DIR] [--no-proof] [--report]

Checks, on the files changed between base and head (three-dot diff):
  1. every changed product file is covered by a standing verdict: the verdict's recorded blob for the file is the
     blob at head, its own fingerprint is intact, the verdict is PASS or PASS+NOTES, and at T3 it came from the
     verifier role (U17: the CI trusts the verdict records written by the local launcher);
  2. the proof commands pass (when a Cargo.toml exists);
  3. no private or secret value in changed text files (public repo, U4);
  4. a changed high-risk path has an approval record in docs/prd/approvals/.
Bootstrap: when base has no tools/gate.py, only check 3 runs.
Commits by a listed automated pusher are skipped. Exit 0 pass, 1 fail.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "hooks"))
import factory_lib as fl  # noqa: E402
import guard  # noqa: E402


def verdicts_at(ref, cwd):
    out = fl.git("ls-tree", "-r", "--name-only", ref, "--", "docs/prd/verdicts", cwd=cwd, check=False)
    res = []
    blobs = fl.read_blobs(ref, [p for p in out.split("\n") if p.endswith(".json")], cwd)
    for p, b in blobs.items():
        try:
            res.append((p, json.loads((b or b"{}").decode("utf-8"))))
        except (json.JSONDecodeError, UnicodeDecodeError):
            res.append((p, None))
    return res


def approvals_at(ref, cwd):
    out = fl.git("ls-tree", "-r", "--name-only", ref, "--", "docs/prd/approvals", cwd=cwd, check=False)
    paths = set()
    blobs = fl.read_blobs(ref, [p for p in out.split("\n") if p.endswith(".json")], cwd)
    for p in out.split("\n"):
        if p.endswith(".json"):
            try:
                a = json.loads((blobs.get(p) or b"{}").decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if a.get("approved_by") == "user" and a.get("decision"):
                paths.update(a.get("paths", []))
    return paths


def run(argv=None) -> dict:
    ap = argparse.ArgumentParser(prog="gate.py")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--config")
    ap.add_argument("--no-proof", action="store_true")
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args(argv)
    ctx = fl.Ctx(config_dir=a.config)
    cwd = ctx.root
    base = a.base or (f"origin/{ctx.default}" if fl.git_ok("rev-parse", "--verify", f"origin/{ctx.default}", cwd=cwd) else ctx.default)
    head = a.head
    rep = {"base": fl.git("rev-parse", base, cwd=cwd), "head": fl.git("rev-parse", head, cwd=cwd), "checks": {}, "problems": []}
    P = rep["problems"]

    author = fl.git("log", "-1", "--format=%ae", head, cwd=cwd)
    if author and author in ctx.profile.get("automated_pushers", []):
        rep["skipped"] = f"automated pusher {author}"
        return rep

    files = fl.changed_files(base, head, cwd)
    rep["changed"] = len(files)
    bootstrap = fl.show_file(base, "tools/gate.py", cwd) is None
    rep["bootstrap"] = bootstrap

    # 3. privacy and secrets
    values = guard.private_values(cwd)
    hits = []
    for f, data in fl.read_blobs(head, files, cwd).items():
        if data is None or b"\0" in data[:8000]:
            continue
        h = guard.scan_text(data.decode("utf-8", "replace"), values)
        if h:
            hits.append(f"{f}: {'; '.join(h)}")
    rep["checks"]["privacy"] = "fail" if hits else "pass"
    P += [f"privacy: {h}" for h in hits]
    if bootstrap:
        rep["checks"]["verdicts"] = rep["checks"]["approvals"] = rep["checks"]["proof"] = "bootstrap: not run"
        return rep

    # 1. verdicts
    tier = fl.derive_tier(ctx.profile["facts"])
    product = [f for f in files if ctx.kind(f) == "product"]
    vs = verdicts_at(head, cwd)
    good = []
    for p, v in vs:
        if v is None or fl.validate(v, fl.schema("verdict")):
            P.append(f"verdict {p} does not match the schema")
            continue
        pf = v["product_files"]
        h = __import__("hashlib").sha256()
        for k in sorted(pf):
            h.update(f"{k}\0{pf[k]}\n".encode())
        if h.hexdigest() != v["product_fingerprint"]:
            P.append(f"verdict {p}: fingerprint does not match its file list (edited by hand?)")
            continue
        if v["verdict"] in ("PASS", "PASS+NOTES"):
            good.append(v)
    uncovered = []
    head_blobs = fl.blob_ids(head, product, cwd)
    for f in product:
        blob = head_blobs[f]
        ok = [v for v in good if v["product_files"].get(f) == blob]
        need = fl.required_role(tier, ctx.is_risk(f), False, ctx.profile["autonomy"]["earned"])
        if need == "verifier":
            ok = [v for v in ok if v["role"] == "verifier"]
        if not ok:
            uncovered.append(f)
    rep["checks"]["verdicts"] = "fail" if uncovered else "pass"
    P += [f"no standing {('verifier ' if tier == 'T3' else '')}verdict covers {f} at its current content" for f in uncovered]

    # 4. approvals for high-risk paths
    approved = approvals_at(head, cwd)
    missing = [f for f in files if ctx.is_high_risk(f) and not any(fl.glob_match(f, g) for g in approved)]
    rep["checks"]["approvals"] = "fail" if missing else "pass"
    P += [f"high-risk change without a user approval record: {f}" for f in missing]

    # 2. proof
    if a.no_proof:
        rep["checks"]["proof"] = "not run (--no-proof)"
    elif (ctx.root / ctx.profile["proof"]["needs"]).exists() and product and fl.proof_passed_for(
            fl.git("rev-parse", f"{head}^{{tree}}", cwd=cwd), ctx.profile["proof"]["commands"], cwd):
        rep["checks"]["proof"] = "pass (reused: the proof already passed on the same proof inputs)"
    elif (ctx.root / ctx.profile["proof"]["needs"]).exists() and product:
        limit = 60 * (ctx.profile["budgets"]["check_minutes"] or 10)
        for c in ctx.profile["proof"]["commands"]:
            t0 = time.monotonic()
            try:
                r = subprocess.run(c, cwd=cwd, capture_output=True, text=True, timeout=limit, env=fl.cargo_env(cwd))
                ok = r.returncode == 0
                tail = (r.stdout + r.stderr)[-1500:]
            except (subprocess.TimeoutExpired, FileNotFoundError) as e:
                ok, tail = False, str(e)
            if not ok:
                P.append(f"proof failed: {' '.join(c)}\n{tail}")
                rep["checks"]["proof"] = "fail"
                break
            rep.setdefault("proof_seconds", {})[" ".join(c)] = round(time.monotonic() - t0, 1)
        else:
            rep["checks"]["proof"] = "pass"
    else:
        rep["checks"]["proof"] = "not needed (no product change or no Cargo.toml)"
    return rep


def main():
    rep = run(sys.argv[1:])
    if "--report" in sys.argv:
        print(json.dumps(rep, indent=2))
    else:
        for k, v in rep["checks"].items():
            print(f"{k}: {v}")
        for p in rep["problems"]:
            print(f"FAIL {p}")
        print("gate: " + ("skipped, " + rep["skipped"] if rep.get("skipped") else "FAIL" if rep["problems"] else "PASS"))
    return 1 if rep["problems"] else 0


if __name__ == "__main__":
    fl.run_main(main)
