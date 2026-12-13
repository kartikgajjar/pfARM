#!/usr/bin/env python3
"""pfARM factory ship: release a built item.  (On the ask list: the user confirms every ship.)

  ship.py ITEM [ITEM ...] --version X.Y.Z [--dry-run]

Several items go out as one release (user 2026-12-13: "one release, v0.5.0, for both"): every item passes every
check below, and the changelog entry names each of them.

Refuses when: the main tree is not on the default branch or is dirty; the item is not built; a packet worktree or
branch of the item is left over; a row has no standing PASS verdict; feedback is untriaged
(docs/prd/feedback/*.json with "triaged": false); the version tag already exists locally or on the remote;
the security review (docs/security/reviews/ITEM.md), the threat model entry (docs/security/THREAT-MODEL.md
naming ITEM), the rollback rehearsal (docs/prd/rollback/ITEM.md) or a passing cargo audit and cargo deny result
is missing. Lists passed 'until' rules. Writes VERSION and CHANGELOG.md, marks the item shipped, commits, tags.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import factory_lib as fl  # noqa: E402
import gen  # noqa: E402
import status as stmod  # noqa: E402

ENV = {"FACTORY_SCRIPT": "1"}


def release_gaps(ctx, iid: str, run_tools: bool = True) -> list[str]:
    """The release pieces ship needs besides verdicts: security review, threat model entry, rollback note, and a
    passing cargo audit and cargo deny. run_tools=False only checks the tools are installed (fast; used by
    dispatch.py start to warn early)."""
    root, P = ctx.root, []
    if not (root / f"docs/security/reviews/{iid}.md").exists():
        P.append(f"no security review docs/security/reviews/{iid}.md")
    tm = root / "docs/security/THREAT-MODEL.md"
    if not tm.exists() or iid not in fl.read_text(tm):
        P.append(f"the threat model does not cover {iid}")
    if not (root / f"docs/prd/rollback/{iid}.md").exists():
        P.append(f"no rollback rehearsal docs/prd/rollback/{iid}.md")
    if (root / "Cargo.toml").exists():
        for c in (["cargo", "audit"], ["cargo", "deny", "check"]):
            if not run_tools:
                if not shutil.which(f"cargo-{c[1]}"):
                    P.append(f"{' '.join(c)} is not installed")
                continue
            try:
                r = subprocess.run(c, cwd=root, capture_output=True, text=True, timeout=600)
                fl.write_text(ctx.evidence / f"{iid}-ship" / f"{c[1]}.txt", r.stdout + r.stderr)
                if r.returncode:
                    P.append(f"{' '.join(c)} failed")
            except FileNotFoundError:
                P.append(f"{' '.join(c)} is not installed")
    return P


CONSOLE_PATHS = ("crates/pfarm/templates/", "crates/pfarm/static/", "crates/pfarm/src/web.rs", "crates/pfarm/src/web/",
                 "crates/pfarm/src/server.rs")


def browser_gap(root, files, version: str) -> str | None:
    """A release that changes a console page, or the file that sets the response headers, needs a run of the forms
    in a real browser (tools/browser_check.py writes the record). v0.5.0 shipped a login no browser could pass:
    the tests set the request headers by hand (issue #8)."""
    hit = sorted(f for f in files if f.startswith(CONSOLE_PATHS))
    if not hit:
        return None
    rec = Path(root) / f"docs/prd/browser/v{version}.md"
    why = f"(console files changed: {', '.join(hit[:3])}{' ...' if len(hit) > 3 else ''}); run tools/browser_check.py --version {version}"
    if not rec.exists():
        return f"no browser run docs/prd/browser/v{version}.md {why}"
    if "Result: pass" not in fl.read_text(rec):
        return f"the browser run docs/prd/browser/v{version}.md is not a pass {why}"
    return None


def version_gap(root, version: str) -> str | None:
    """pfarm --version reports the Cargo workspace version, so it must already be the version being shipped."""
    cargo = Path(root) / "Cargo.toml"
    if not cargo.exists():
        return None
    try:
        import tomllib
        have = tomllib.loads(fl.read_text(cargo))["workspace"]["package"]["version"]
    except (ImportError, KeyError, ValueError):
        return None
    if have != version:
        return f"the Cargo.toml workspace version is {have}, not {version} (bump it in a packet before the ship)"
    return None


def standing_blobs(vd) -> dict[str, set]:
    """{file: blobs} covered by the last verdict of every row of every item, when that verdict is not a FAIL."""
    last: dict[str, dict] = {}
    for p in sorted(vd.glob("*.json")) if vd.exists() else []:
        v = fl.read_json(p)
        key = p.stem.rsplit("-", 1)[0]
        if key not in last or int(v["run"]) > int(last[key]["run"]):
            last[key] = v
    out: dict[str, set] = {}
    for v in last.values():
        if v["verdict"] != "FAIL":
            for f, b in v.get("product_files", {}).items():
                out.setdefault(f, set()).add(b)
    return out


def problems(ctx, st, it, version) -> list[str]:
    root, P = ctx.root, []
    if fl.current_branch(root) != ctx.default:
        P.append(f"main tree is not on {ctx.default}")
    if fl.git("status", "--porcelain", "--untracked-files=no", cwd=root):
        P.append("main tree has uncommitted changes")
    if it["status"] != "built":
        P.append(f"{it['id']} is {it['status']}, not built")
    left = [b for b in fl.git("branch", "--list", f"pf/{it['id']}-*", "--format=%(refname:short)", cwd=root).split("\n") if b]
    if left:
        P.append(f"leftover packet branches: {', '.join(left)}")
    vd = root / "docs/prd/verdicts"
    covered: dict[str, set] = {}  # file -> blobs covered by any standing verdict of this item
    for r in it["rows"]:
        vs = [fl.read_json(p) for p in vd.glob(f"{it['id']}-{r['id']}-*.json")] if vd.exists() else []
        last = max(vs, key=lambda v: int(v["run"]), default=None)
        if not last or last["verdict"] == "FAIL":
            P.append(f"{it['id']} {r['id']} has no standing PASS verdict")
        else:
            for f, b in last["product_files"].items():
                covered.setdefault(f, set()).add(b)
    # A later row may change a file an earlier row touched; the file stands if some row verified its current blob.
    # That row may belong to another item (PF-2 changed files PF-1 made): what counts is that the content that
    # ships was verified, so the standing verdict of any row covers a file.
    elsewhere = standing_blobs(vd)
    now_blobs = fl.blob_ids("HEAD", sorted(covered), root)
    for f, blobs in sorted(covered.items()):
        cur = now_blobs[f]
        if cur != "deleted" and cur not in blobs and cur not in elsewhere.get(f, ()):
            P.append(f"{it['id']}: {f} changed after its last verdict (re-verify)")
    gap = browser_gap(root, covered, version)
    if gap:
        P.append(gap)
    fb = root / "docs/prd/feedback"
    for p in sorted(fb.glob("*.json")) if fb.exists() else []:
        if not fl.read_json(p).get("triaged"):
            P.append(f"untriaged feedback {p.name}")
    tag = f"v{version}"
    if fl.git_ok("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}", cwd=root):
        P.append(f"tag {tag} exists")
    if fl.has_remote(root) and fl.git("ls-remote", "--tags", "origin", tag, cwd=root, check=False):
        P.append(f"tag {tag} exists on the remote")
    gap = version_gap(root, version)
    if gap:
        P.append(gap)
    P += release_gaps(ctx, it["id"])
    return P


def main():
    ap = argparse.ArgumentParser(prog="ship.py")
    ap.add_argument("item", nargs="+")
    ap.add_argument("--version", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", a.version):
        fl.refuse("version must be X.Y.Z")
    ctx = fl.Ctx()
    st = stmod.Store(ctx)
    b = st.backlog()
    items = [stmod.find_item(b, i) for i in dict.fromkeys(a.item)]
    passed = [r for r in gen.until_rules(ctx.root) if r["passed"]]
    for r in passed:
        print(f"note: until-rule passed {r['until']} {r['file']}:{r['line']}")
    P: list[str] = []
    for it in items:
        P += [p for p in problems(ctx, st, it, a.version) if p not in P]
    names = ", ".join(it["id"] for it in items)
    if P:
        fl.refuse("cannot ship:\n  " + "\n  ".join(P))
    if a.dry_run:
        print(f"{names} can ship as v{a.version}")
        return 0
    root = ctx.root
    fl.write_text(root / "VERSION", a.version + "\n")
    cl = root / "CHANGELOG.md"
    old = fl.read_text(cl) if cl.exists() else "# Changelog\n"
    head, _, rest = old.partition("\n")
    parts = [f"{it['id']}: {it['title']}\n\n" + "\n".join(f"- {r['title']}" for r in it["rows"]) for it in items]
    entry = f"\n## v{a.version} ({fl.now()[:10]})\n\n" + "\n\n".join(parts) + "\n"
    fl.write_text(cl, head + "\n" + entry + rest)
    for it in items:
        it["status"] = "shipped"
    st.save_backlog(b)
    for it in items:
        st.event(it["id"], "item-status", **{"from": "built", "to": "shipped"}, note=f"v{a.version}")
    fl.git("add", "--", "VERSION", "CHANGELOG.md", "docs/prd/backlog.json", cwd=root)
    fl.git("commit", "-q", "-m", f"Release v{a.version}: " + (f"{items[0]['id']} {items[0]['title']}" if len(items) == 1 else names), cwd=root, env=ENV)
    fl.git("tag", "-a", f"v{a.version}", "-m", f"pfARM v{a.version}", cwd=root)
    if fl.has_remote(root):
        fl.git("push", "-q", "origin", ctx.default, f"v{a.version}", cwd=root)
    print(f"shipped {names} as v{a.version}")
    return 0


if __name__ == "__main__":
    fl.run_main(main)
