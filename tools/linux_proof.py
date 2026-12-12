#!/usr/bin/env python3
"""pfArm proof step for Linux-only code (U24: the product runs on aarch64 Linux, the proof runs on the laptop).

On Linux the ordinary proof commands already compile and test cfg(unix) code, so this step only builds for the
router target. On Windows it:
  1. runs clippy (-D warnings) for aarch64-unknown-linux-musl through cargo-zigbuild (zig from the pip ziglang
     package), so cfg(unix) code is compiled and linted for the router;
  2. builds the test binaries for x86_64-unknown-linux-musl (static, so they run anywhere) and runs each one in
     WSL, so the cfg(unix) tests execute on a real Linux kernel.
Usage: linux_proof.py [TREE] (default: the current directory). Exit 0 when everything passed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROUTER = "aarch64-unknown-linux-musl"
LINUX_TEST = "x86_64-unknown-linux-musl"


def zig_env() -> dict:
    env = dict(os.environ)
    try:
        import ziglang  # type: ignore
        exe = "zig.exe" if os.name == "nt" else "zig"
        env.setdefault("CARGO_ZIGBUILD_ZIG_PATH", str(Path(ziglang.__file__).parent / exe))
    except ImportError:
        pass
    return env


def wsl_path(p: str) -> str:
    p = str(Path(p).resolve())
    if len(p) > 1 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:].replace("\\", "/")
    return p.replace("\\", "/")


TREE = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()


def run(cmd: list[str], env=None) -> int:
    print("$ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, env=env, cwd=TREE).returncode


def main() -> int:
    env = zig_env()
    if sys.platform.startswith("linux"):
        return run(["cargo", "clippy", "--target", ROUTER, "--all-targets", "--", "-D", "warnings"], env)
    if run(["cargo-zigbuild", "clippy", "--target", ROUTER, "--all-targets", "--", "-D", "warnings"], env):
        print("linux_proof: clippy for the router target failed")
        return 1
    build = subprocess.run(["cargo-zigbuild", "test", "--all", "--no-run", "--target", LINUX_TEST,
                            "--message-format=json"], env=env, capture_output=True, text=True, cwd=TREE)
    bins = []
    for line in build.stdout.splitlines():
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
            bins.append((m["executable"], str(Path(m["manifest_path"]).parent)))
    if build.returncode != 0:
        print(build.stderr[-4000:])
        print("linux_proof: building Linux test binaries failed")
        return 1
    if not bins:
        print("linux_proof: no test binaries found")
        return 1
    failed = 0
    for b, pkg in bins:
        # Like cargo test: the package dir is the working dir and CARGO_MANIFEST_DIR is set at run time
        # (tests must read it with std::env::var, since env!() holds the Windows path).
        code = run(["wsl", "--cd", wsl_path(pkg), "-e", "env", f"CARGO_MANIFEST_DIR={wsl_path(pkg)}", wsl_path(b)])
        failed += code != 0
    print(f"linux_proof: {len(bins)} Linux test binaries, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
