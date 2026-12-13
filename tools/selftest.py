#!/usr/bin/env python3
"""pfARM factory self-tests, one process per test class, side by side.

Why: on the Windows laptop the suite takes 90 to 105 s in one process (every test starts git and Python many times;
CI on Linux needs 18 s). The classes do not share state (each makes its own temporary repo), so they can run at
the same time: about 35 s. CI keeps the plain run: python -m unittest discover -s tools/tests.

usage: selftest.py [-k PATTERN]     exit 0 when every class passed
"""
import argparse
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TESTS = Path(__file__).resolve().parent / "tests"


def classes(pattern: str | None) -> dict[str, int]:
    """{class name: number of tests}, for the classes that have tests matching the pattern."""
    loader = unittest.TestLoader()
    if pattern:
        loader.testNamePatterns = [f"*{pattern}*"]
    out: dict[str, int] = {}

    def walk(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                walk(t)
            else:
                out[type(t).__name__] = out.get(type(t).__name__, 0) + 1
    walk(loader.discover(str(TESTS)))
    return out


def run(name: str, pattern: str | None):
    t0 = time.monotonic()
    cmd = [sys.executable, "-m", "unittest", "discover", "-s", str(TESTS), "-k", name]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=TESTS.parents[1])
    return name, r.returncode, time.monotonic() - t0, r.stdout + r.stderr


def main():
    ap = argparse.ArgumentParser(prog="selftest.py")
    ap.add_argument("-k", dest="pattern")
    a = ap.parse_args()
    cl = classes(a.pattern)
    if not cl:
        print("no tests match")
        return 1
    t0 = time.monotonic()
    bad = 0
    with ThreadPoolExecutor(max_workers=len(cl)) as ex:
        for name, rc, s, out in ex.map(lambda n: run(n, a.pattern), sorted(cl)):
            print(f"{'ok  ' if rc == 0 else 'FAIL'} {name} ({cl[name]} tests, {s:.0f} s)")
            if rc:
                bad += 1
                print(out)
    print(f"{sum(cl.values())} tests in {len(cl)} classes, {time.monotonic() - t0:.0f} s: {'FAILED' if bad else 'OK'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
