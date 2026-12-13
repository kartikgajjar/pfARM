#!/usr/bin/env python3
"""pfARM factory profile: tier, autonomy level and the generated Claude Code settings.

  profile.py tier                 derived tier and the facts behind it
  profile.py level                ceiling, tier cap, earned level, working level
  profile.py settings [--write | --check]   .claude/settings.json from the profile (U12, U19)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import factory_lib as fl  # noqa: E402

BASIC = ["ls", "cat", "head", "tail", "wc", "grep", "rg", "find", "echo", "pwd", "mkdir", "cp", "mv", "diff", "sort",
         "uniq", "which", "where", "file", "stat", "du", "df", "date", "env", "printf", "tr", "cut", "sed -n", "awk",
         "touch", "basename", "dirname", "realpath", "jq", "tree", "python", "py", "gh pr view", "gh pr list",
         "gh run list", "gh run view", "gh api repos"]
GIT = ["status", "log", "diff", "show", "add", "fetch", "switch", "branch", "worktree", "rev-parse", "merge-base",
       "ls-files", "ls-tree", "grep", "blame", "remote -v", "check-ignore", "commit", "push", "tag", "restore", "pull --ff-only"]
CARGO = ["build", "test", "clippy", "fmt", "check", "fetch", "tree", "metadata", "doc", "run", "audit", "deny"]
PS = ["Get-ChildItem", "Get-Content", "Select-String", "Get-Item", "Test-Path", "Get-Location", "Measure-Object"]


def settings(ctx) -> dict:
    allow = [f"Bash({c} *)" for c in BASIC] + [f"Bash({c})" for c in ("ls", "pwd", "date", "env")]
    allow += [f"Bash(git {g}*)" for g in GIT] + [f"Bash(git -C * {g}*)" for g in GIT]
    allow += [f"Bash(cargo {c}*)" for c in CARGO] + ["Bash(rustc --version*)", "Bash(rustup show*)"]
    allow += ["Bash(curl *)", "Bash(python tools/status.py*)", "Bash(python tools/profile.py*)",
              "Bash(python tools/gen.py*)", "Bash(python tools/gate.py*)", "Bash(python tools/dispatch.py *)"]
    allow += [f"PowerShell({c}*)" for c in PS]
    # The patterns match the whole command line: they start at the command, so that a commit message or a note
    # that names the script does not prompt. The guard asks too, for any python call of ship.py or dispatch.py look.
    ask = ["Bash(python tools/dispatch.py look*)", "Bash(python */dispatch.py look*)", "Bash(py *dispatch.py look*)",
           "Bash(python3 *dispatch.py look*)", "Bash(python tools/ship.py*)", "Bash(python */ship.py*)",
           "Bash(py *ship.py*)", "Bash(python3 *ship.py*)", "Bash(docker *)",
           "Bash(wsl *)", "Bash(ssh *)", "Bash(scp *)", "Bash(plink*)", "Bash(pscp*)", "Bash(sudo *)",
           "Bash(rustup *)", "Bash(cargo install*)", "Bash(winget *)", "Bash(apt*)", "Bash(pip install*)",
           "Bash(git reset --hard*)", "Bash(git -C * reset --hard*)", "Bash(gh pr merge*)", "Bash(gh repo *)"]
    deny = ["Bash(git push --force*)", "Bash(git push -f*)", "Bash(git -C * push --force*)", "Bash(git -C * push -f*)",
            "Bash(git push *--force*)", "Bash(git -C * push *--force*)", "Bash(git push * -f*)",
            "Bash(git remote set-url*)", "Bash(git remote add*)", "Bash(git -C * remote set-url*)",
            "Bash(*--no-verify*)", "Bash(gh api * -X DELETE*)", "Bash(gh api * --method DELETE*)",
            "Edit(/.factory/state/**)", "Edit(/docs/prd/verdicts/**)", "Edit(/background/**)",
            "Read(/.factory/private-values.txt)"]
    guard = 'python "${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.py"'
    return {
        "$schema": "https://json.schemastore.org/claude-code-settings.json",
        "permissions": {"defaultMode": "default", "allow": allow, "ask": ask, "deny": deny},
        "hooks": {
            "PreToolUse": [{"matcher": "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit",
                            "hooks": [{"type": "command", "command": f"{guard} pretool", "timeout": 30}]}],
            "Stop": [{"hooks": [{"type": "command", "command": f"{guard} stop", "timeout": 15}]}],
            "SubagentStop": [{"hooks": [{"type": "command", "command": f"{guard} stop", "timeout": 15}]}],
        },
    }


def main():
    ap = argparse.ArgumentParser(prog="profile.py")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("tier"); sp.add_parser("level")
    p = sp.add_parser("settings"); g = p.add_mutually_exclusive_group(); g.add_argument("--write", action="store_true"); g.add_argument("--check", action="store_true")
    a = ap.parse_args()
    ctx = fl.Ctx()
    if a.cmd == "tier":
        facts = {k: v["value"] for k, v in ctx.profile["facts"].items()}
        print(json.dumps({"tier": fl.derive_tier(ctx.profile["facts"]), "facts": facts}, indent=2))
        return 0
    if a.cmd == "level":
        au = ctx.profile["autonomy"]
        tier = fl.derive_tier(ctx.profile["facts"])
        print(json.dumps({"tier": tier, "off_risk": fl.working_level(au["ceiling"], tier, au["earned"], False, au.get("blocking_gate", False)),
                          "on_risk": fl.working_level(au["ceiling"], tier, au["earned"], True, au.get("blocking_gate", False))}, indent=2))
        return 0
    text = json.dumps(settings(ctx), indent=2) + "\n"
    path = ctx.root / ".claude" / "settings.json"
    if a.write:
        fl.write_text(path, text)
        print(f"wrote {path}")
        return 0
    if a.check:
        if not path.exists() or fl.read_text(path) != text:
            print(".claude/settings.json differs from the profile: run profile.py settings --write")
            return 1
        print("settings: in sync")
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    fl.run_main(main)
