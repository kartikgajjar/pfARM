#!/usr/bin/env python3
"""Point git at tools/githooks (run once per clone): python tools/githooks/setup.py"""
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
subprocess.run(["git", "-C", str(root), "config", "core.hooksPath", "tools/githooks"], check=True)
print("core.hooksPath = tools/githooks")
sys.exit(0)
