#!/usr/bin/env python3
"""pfARM developer commands: the same checks on a laptop and in CI (.github/workflows/ci.yml calls this file).

  dev.py fmt        cargo fmt --all --check
  dev.py lint       cargo clippy --all-targets --locked -- -D warnings
  dev.py test       cargo test --all --locked
  dev.py check      fmt, lint and test: what the `ci` check runs on the Rust code
  dev.py factory    factory self-tests and the generated-file drift checks: what `factory-gate` runs
  dev.py all        check, then factory

Never interactive. The first failing step stops the run and prints the command that reproduces it. Exit 0 pass,
1 fail, 2 when a tool is missing.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable or "python3"

STEPS = {
    "fmt": [["cargo", "fmt", "--all", "--check"]],
    "lint": [["cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings"]],
    "test": [["cargo", "test", "--all", "--locked"]],
    "factory": [[PY, "-m", "unittest", "discover", "-s", "tools/tests"],
                [PY, "tools/gen.py", "--check"],
                [PY, "tools/profile.py", "settings", "--check"]],
}
GROUPS = {"check": ["fmt", "lint", "test"], "all": ["fmt", "lint", "test", "factory"]}
FIX = {"fmt": "cargo fmt --all", "factory": "python tools/gen.py (when the failure says drift)"}


def shown(cmd) -> str:
    return " ".join("python" if c == PY else c for c in cmd)


def run_step(name: str) -> int:
    for cmd in STEPS[name]:
        print(f"dev: {name}: {shown(cmd)}", flush=True)
        t0 = time.monotonic()
        try:
            code = subprocess.run(cmd, cwd=ROOT).returncode
        except FileNotFoundError:
            print(f"dev: {name}: {cmd[0]} is not installed (see .github/CONTRIBUTING.md, Set up)", file=sys.stderr)
            return 2
        if code:
            print(f"dev: FAIL {name} ({time.monotonic() - t0:.0f} s)\n  reproduce: {shown(cmd)}"
                  + (f"\n  fix: {FIX[name]}" if name in FIX else ""), file=sys.stderr)
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(f"::error title={name} failed::reproduce locally with: {shown(cmd)}")
            return 1
    return 0


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in {**STEPS, **GROUPS}:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    for name in GROUPS.get(args[0], [args[0]]):
        code = run_step(name)
        if code:
            return code
    print(f"dev: PASS {args[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
