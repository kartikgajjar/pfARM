#!/usr/bin/env python3
"""pfARM repository settings as code: labels, repository options, security features and rulesets.

  repo_settings.py                      compare the live settings with the ones below (read-only)
  repo_settings.py --apply SECTION...   apply sections: labels, repo, security, rulesets (or: all)

Uses the gh CLI (`gh auth login` first). Applying repo, security and rulesets needs the admin role and is the
maintainer's decision: an agent runs the comparison only. Nothing is ever deleted: labels, rulesets and options
that are not listed here are left alone. See docs/MAINTAINING.md.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECTIONS = ("labels", "repo", "security", "rulesets")

# name, colour, description. GitHub's default labels (bug, enhancement, documentation, good first issue,
# help wanted, question, duplicate, invalid, wontfix) are used as they are.
LABELS = [
    ("improvement", "a2eeef", "Something that works but should work better"),
    ("needs-triage", "fbca04", "New, not yet looked at by the maintainer"),
    ("accepted", "0e8a16", "Accepted by the maintainer: it will be worked on"),
    ("priority: high", "d93f0b", "Ahead of the other accepted issues"),
    ("breaking", "b60205", "Changes something existing users rely on (config, pages, CLI)"),
    ("restricted", "b60205", "Touches a high-risk path: needs the maintainer's recorded approval"),
    ("security", "b60205", "Security hardening (vulnerabilities go to the private form)"),
    ("dependencies", "0366d6", "Dependency update"),
    ("ci-failure", "b60205", "CI is red on main"),
    ("area: product", "5319e7", "Changes product code: needs the verification step"),
    ("area: factory", "c5def5", "Factory tools, config, agents"),
    ("area: ci", "c5def5", "Workflows and GitHub configuration"),
]

REPO = {
    "description": "Open-source pfSense-type firewall and router system for ARM boards, written in Rust (pre-alpha)",
    "has_wiki": False,  # docs live in the repo
    "delete_branch_on_merge": True,
    # One commit per pull request on main, named by the pull request (trunk-based; docs/SDLC.md).
    "allow_squash_merge": True,
    "allow_merge_commit": False,
    "allow_rebase_merge": False,
    "squash_merge_commit_title": "PR_TITLE",
    "squash_merge_commit_message": "PR_BODY",
    "allow_auto_merge": False,  # nothing merges on its own (U36)
}
TOPICS = ["firewall", "router", "rust", "nftables", "arm64"]

ADMIN = {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}  # the admin repository role
MAIN = {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}
TAGS = {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}}
RULESETS = [
    # Nobody rewrites or deletes main, the maintainer included.
    {"name": "main: history", "target": "branch", "enforcement": "active", "bypass_actors": [], "conditions": MAIN,
     "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]},
    # Everyone but the maintainer reaches main through a pull request with green checks. The maintainer bypasses,
    # because tools/dispatch.py integrate and tools/ship.py push verified work to main directly (AGENTS.md).
    {"name": "main: pull request and checks", "target": "branch", "enforcement": "active", "bypass_actors": [ADMIN],
     "conditions": MAIN,
     "rules": [
         {"type": "pull_request", "parameters": {
             "required_approving_review_count": 0, "dismiss_stale_reviews_on_push": True,
             "require_code_owner_review": False, "require_last_push_approval": False,
             "required_review_thread_resolution": True}},
         {"type": "required_status_checks", "parameters": {
             "strict_required_status_checks_policy": False,
             "required_status_checks": [{"context": "ci"}, {"context": "factory-gate"}]}},
     ]},
    # A release tag never moves and is never deleted, so a published version always means the same commit.
    {"name": "release tags: fixed", "target": "tag", "enforcement": "active", "bypass_actors": [], "conditions": TAGS,
     "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "update"}]},
    # Only the maintainer creates release tags (tools/ship.py).
    {"name": "release tags: maintainer creates", "target": "tag", "enforcement": "active", "bypass_actors": [ADMIN],
     "conditions": TAGS, "rules": [{"type": "creation"}]},
]


UNREADABLE = object()


def repo_name() -> str:
    url = subprocess.run(["git", "-C", str(ROOT), "remote", "get-url", "origin"], capture_output=True, text=True).stdout
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?\s*$", url)
    if not m:
        sys.exit("repo_settings: origin is not a GitHub repository")
    return m.group(1)


def gh(method: str, path: str, body: dict | None = None, ok_missing: bool = False):
    cmd = ["gh", "api", "-X", method, path, "-H", "Accept: application/vnd.github+json"]
    if method == "GET":
        cmd.append("--paginate")
    if body is not None:
        cmd += ["--input", "-"]
    r = subprocess.run(cmd, input=json.dumps(body) if body is not None else None, capture_output=True, text=True,
                       encoding="utf-8")
    if r.returncode:
        if ok_missing and "HTTP 404" in r.stderr:
            return None
        if ok_missing and "HTTP 403" in r.stderr:
            return UNREADABLE  # no answer is not "off"
        sys.exit(f"repo_settings: gh api {method} {path} failed: {r.stderr.strip()[:300]}")
    return json.loads(r.stdout) if r.stdout.strip() else {}


def labels(repo: str, apply: bool) -> list[str]:
    live = {x["name"]: x for x in gh("GET", f"repos/{repo}/labels?per_page=100")}
    diff = []
    for name, colour, text in LABELS:
        have = live.get(name)
        if have and have["color"].lower() == colour and (have.get("description") or "") == text:
            continue
        diff.append(f"label {name!r}: {'differs' if have else 'missing'}")
        if apply:
            body = {"new_name" if have else "name": name, "color": colour, "description": text}
            gh("PATCH" if have else "POST", f"repos/{repo}/labels" + (f"/{name.replace(' ', '%20')}" if have else ""), body)
    return diff


def repo_options(repo: str, apply: bool) -> list[str]:
    live = gh("GET", f"repos/{repo}")
    want = {k: v for k, v in REPO.items() if live.get(k) != v}
    diff = [f"repo {k}: {live.get(k)!r} -> {v!r}" for k, v in want.items()]
    if apply and want:
        gh("PATCH", f"repos/{repo}", want)
    if sorted(live.get("topics") or []) != sorted(TOPICS):
        diff.append(f"repo topics: {live.get('topics')} -> {TOPICS}")
        if apply:
            gh("PUT", f"repos/{repo}/topics", {"names": TOPICS})
    return diff


def security(repo: str, apply: bool) -> list[str]:
    diff = []
    checks = [  # what, read path, is-on test, write method, write path, body
        ("Dependabot alerts", f"repos/{repo}/vulnerability-alerts", lambda r: r is not None,
         "PUT", f"repos/{repo}/vulnerability-alerts", None),
        ("Dependabot security updates", f"repos/{repo}/automated-security-fixes", lambda r: bool(r and r.get("enabled")),
         "PUT", f"repos/{repo}/automated-security-fixes", None),
        ("private vulnerability reporting", f"repos/{repo}/private-vulnerability-reporting",
         lambda r: bool(r and r.get("enabled")), "PUT", f"repos/{repo}/private-vulnerability-reporting", None),
        ("code scanning default setup (CodeQL)", f"repos/{repo}/code-scanning/default-setup",
         lambda r: bool(r and r.get("state") == "configured"), "PATCH", f"repos/{repo}/code-scanning/default-setup",
         {"state": "configured"}),
    ]
    for what, read, is_on, method, write, body in checks:  # in this order: updates need alerts
        got = gh("GET", read, ok_missing=True)
        if got is UNREADABLE:
            if apply:
                sys.exit(f"repo_settings: {what} cannot be read with this token (needs the admin role); not applied")
            diff.append(f"security {what}: cannot be read with this token (needs the admin role)")
            continue
        if is_on(got):
            continue
        diff.append(f"security {what}: off")
        if apply:
            gh(method, write, body)
    sa = (gh("GET", f"repos/{repo}").get("security_and_analysis") or {})
    for key in ("secret_scanning", "secret_scanning_push_protection"):
        if (sa.get(key) or {}).get("status") != "enabled":
            diff.append(f"security {key}: off")
            if apply:
                gh("PATCH", f"repos/{repo}", {"security_and_analysis": {key: {"status": "enabled"}}})
    return diff


def covers(have, want) -> bool:
    """True when the live value has everything the wanted one asks for. GitHub adds default fields to what it
    returns, so dicts are compared on the wanted keys; lists must match item for item, in any order."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(covers(have.get(k), v) for k, v in want.items())
    if isinstance(want, list):
        if not isinstance(have, list) or len(have) != len(want):
            return False
        rest = list(have)
        for w in want:
            hit = next((h for h in rest if covers(h, w)), None)
            if hit is None:
                return False
            rest.remove(hit)
        return True
    return have == want


def rulesets(repo: str, apply: bool) -> list[str]:
    live = {x["name"]: x for x in gh("GET", f"repos/{repo}/rulesets?per_page=100")}
    diff = []
    for want in RULESETS:
        have = live.get(want["name"])
        full = gh("GET", f"repos/{repo}/rulesets/{have['id']}") if have else None
        # GitHub leaves bypass_actors out for a token that cannot edit the ruleset: then it is not compared.
        skip = {"name"} | (set() if full is None or "bypass_actors" in full else {"bypass_actors"})
        if full and covers(full, {k: v for k, v in want.items() if k not in skip}):
            continue
        diff.append(f"ruleset {want['name']!r}: {'differs' if have else 'missing'}")
        if apply:
            gh("PUT" if have else "POST", f"repos/{repo}/rulesets" + (f"/{have['id']}" if have else ""), want)
    return diff


RUN = {"labels": labels, "repo": repo_options, "security": security, "rulesets": rulesets}


def main() -> int:
    ap = argparse.ArgumentParser(prog="repo_settings.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", nargs="+", choices=SECTIONS + ("all",), metavar="SECTION")
    a = ap.parse_args()
    todo = SECTIONS if a.apply and "all" in a.apply else tuple(a.apply or ())
    repo = repo_name()
    total = 0
    for name in SECTIONS:
        diff = RUN[name](repo, name in todo)
        total += len(diff) if name not in todo else 0
        for d in diff:
            print(("applied: " if name in todo else "differs: ") + d)
        if not diff:
            print(f"in sync: {name}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
