#!/usr/bin/env python3
"""Cross-build the static pfarm and pfarm-helper binaries for aarch64 Linux (musl) with cargo-zigbuild.

zig comes from the pip package `ziglang` (pip install ziglang); its path is worked out at run time and handed to
cargo-zigbuild through CARGO_ZIGBUILD_ZIG_PATH. Prerequisites (installing them needs the user's confirmation):
rustup target add aarch64-unknown-linux-musl, cargo install cargo-zigbuild, pip install ziglang.
"""

import os
import subprocess
import sys

TARGET = "aarch64-unknown-linux-musl"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_zig():
    try:
        import ziglang
    except ImportError:
        sys.exit("cross-build: the pip package 'ziglang' is missing (pip install ziglang)")
    name = "zig.exe" if os.name == "nt" else "zig"
    path = os.path.join(os.path.dirname(ziglang.__file__), name)
    if not os.path.isfile(path):
        sys.exit(f"cross-build: {name} not found in the ziglang package")
    return path


def main():
    env = dict(os.environ, CARGO_ZIGBUILD_ZIG_PATH=find_zig())
    cmd = ["cargo", "zigbuild", "--release", "--target", TARGET, "--manifest-path", os.path.join(ROOT, "Cargo.toml")]
    print("cross-build: " + " ".join(cmd), flush=True)
    if subprocess.call(cmd, env=env) != 0:
        sys.exit("cross-build: cargo zigbuild failed")
    target_dir = env.get("CARGO_TARGET_DIR") or os.path.join(ROOT, "target")
    for name in ("pfarm", "pfarm-helper"):
        binary = os.path.join(target_dir, TARGET, "release", name)
        if not os.path.isfile(binary):
            sys.exit(f"cross-build: expected binary missing: {binary}")
        print(f"binary: {binary}")
        print(f"size: {os.path.getsize(binary)} bytes")


if __name__ == "__main__":
    main()
