"""Shared helpers for the pfARM factory scripts (bootstrap v2.8). Standard library only.

Config files under config/ and docs/path-map.yaml are YAML written in JSON flow style: full-line '#' comments
are allowed, the rest is JSON (valid YAML 1.2). load_yaml() strips the comments and parses the JSON.
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS / "hooks"))

ROW_STATES = ("todo", "doing", "waiting", "done", "blocked")
ITEM_STATES = ("decided", "in work", "built", "shipped")
MODEL_CLASSES = ("strong", "standard", "cheap")
WHERE = ("lane", "shared-rebuild", "review-build")
ROLES = ("author", "verifier")
VERDICTS = ("PASS", "PASS+NOTES", "FAIL")
CAUSES = ("brief-gap", "bar-gap", "data-fact-missing", "scope-too-wide", "cross-cutting-design", "test-harness",
          "tooling", "environment", "lead-process", "agent-definition")
# Item ids: R<current release without dots>-<running number in that release> (R020-1, user 2026-12-12);
# PF-<n> is the older form, kept for PF-1 and PF-2.
ID_RE = re.compile(r"^(PF-[1-9][0-9]*|R[0-9]{3,}-[1-9][0-9]*)$")
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?([+-]\d{2}:\d{2}|Z)$")


class Refused(Exception):
    """A refused request: printed as 'REFUSED: <reason>' with exit 1."""


def refuse(msg: str):
    raise Refused(msg)


def cli_ids(args: list[str]) -> tuple[str, str]:
    """Item and row ids among CLI arguments (both id forms: PF-1 and R040-1), for the timing record."""
    item = next((a for a in args if ID_RE.match(a)), "")
    row = next((a for a in args if re.fullmatch(r"R\d+", a)), "")
    return item, row


def run_main(fn):
    """Run a CLI main; print REFUSED and exit 1 on Refused. Every run is timed into timings.jsonl."""
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    sub = args[0] if args and re.fullmatch(r"[a-z][a-z_-]*", args[0]) else "run"
    step = Path(sys.argv[0]).stem + "." + sub
    item, row = cli_ids(args)
    t0, code = time.perf_counter(), 1
    if step.startswith("timing."):
        t0 = None
    try:
        code = fn() or 0
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        code = 1
    finally:
        if t0 is not None:
            record_timing(step, round(time.perf_counter() - t0, 3), code == 0, item, row)
    sys.exit(code)


def record_timing(step: str, seconds: float, ok: bool, item: str = "", row: str = "", note: str = "", cwd=None):
    """Append one timing line to .factory/state/timings.jsonl in the main tree; never fails the caller."""
    try:
        p = main_tree(cwd) / ".factory" / "state" / "timings.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        rec = {"time": now(), "step": step, "item": item, "row": row, "seconds": seconds, "ok": ok}
        if note:
            rec["note"] = note
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------- time, io

def now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def parse_time(s: str) -> _dt.datetime:
    return _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def read_text(p) -> str:
    return Path(p).read_text(encoding="utf-8").replace("\r\n", "\n")


def write_text(p, text: str):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def read_json(p):
    return json.loads(read_text(p))


def write_json(p, obj):
    write_text(p, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def load_yaml(p):
    lines = [l for l in read_text(p).split("\n") if not l.lstrip().startswith("#")]
    return json.loads("\n".join(lines))


def sha256_file(p) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- git

def git(*args, cwd=None, check=True, env=None) -> str:
    e = dict(os.environ)
    if env:
        e.update(env)
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=e)
    if check and r.returncode != 0:
        raise Refused(f"git {' '.join(args)} failed: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout.strip()


def git_ok(*args, cwd=None) -> bool:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True).returncode == 0


def repo_root(cwd=None) -> Path:
    return Path(git("rev-parse", "--show-toplevel", cwd=cwd))


def main_tree(cwd=None) -> Path:
    """The main worktree, resolved through the git common dir so every linked worktree shares one store."""
    common = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=cwd))
    return common.parent if common.name == ".git" else common


def is_linked_worktree(cwd=None) -> bool:
    gd = Path(git("rev-parse", "--path-format=absolute", "--git-dir", cwd=cwd))
    cd = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=cwd))
    return gd.resolve() != cd.resolve()


def current_branch(cwd=None) -> str:
    return git("rev-parse", "--abbrev-ref", "HEAD", cwd=cwd, check=False)


def has_remote(cwd=None, name="origin") -> bool:
    return name in git("remote", cwd=cwd, check=False).split()


def blob_id(ref: str, path: str, cwd=None) -> str:
    out = git("rev-parse", "--verify", "--quiet", f"{ref}:{path}", cwd=cwd, check=False)
    return out or "deleted"


def _cat_file(mode: str, ref: str, paths, cwd=None) -> list:
    """One git cat-file process for many paths (instead of one git process per path)."""
    paths = list(paths)
    if not paths:
        return []
    inp = "".join(f"{ref}:{p}\n" for p in paths).encode("utf-8")
    out = subprocess.run(["git", "cat-file", mode], input=inp, cwd=cwd, capture_output=True, check=True).stdout
    res, i = [], 0
    for _ in paths:
        nl = out.index(b"\n", i)
        head = out[i:nl].decode("utf-8", "replace").split()
        i = nl + 1
        if len(head) != 3:  # "<name> missing" / "ambiguous"
            res.append(None)
            continue
        sha, typ, size = head[0], head[1], int(head[2])
        if mode == "--batch":
            body = out[i:i + size]
            i += size + 1
            res.append(body if typ == "blob" else None)
        else:
            res.append(sha if typ == "blob" else None)
    return res


def read_blobs(ref: str, paths, cwd=None) -> dict:
    """{path: bytes or None} for many files at ref, in one process."""
    paths = list(paths)
    return dict(zip(paths, _cat_file("--batch", ref, paths, cwd)))


def blob_ids(ref: str, paths, cwd=None) -> dict:
    """{path: blob sha, or "deleted"} for many files at ref, in one process (same values as blob_id)."""
    paths = list(paths)
    return {p: (s or "deleted") for p, s in zip(paths, _cat_file("--batch-check", ref, paths, cwd))}


def changed_files(base: str, head: str, cwd=None) -> list[str]:
    out = git("diff", "--name-only", "--no-renames", f"{base}...{head}", cwd=cwd)
    return sorted(f for f in out.split("\n") if f)


def show_file(ref: str, path: str, cwd=None):
    r = subprocess.run(["git", "show", f"{ref}:{path}"], cwd=cwd, capture_output=True)
    return r.stdout.decode("utf-8", "replace").replace("\r\n", "\n") if r.returncode == 0 else None


# ---------------------------------------------------------------- paths and config

def glob_match(path: str, pattern: str) -> bool:
    """gitignore-like: '**' spans directories, '*' and '?' stay inside one segment. A pattern with no '/'
    matches the basename at any depth."""
    path = path.replace("\\", "/").lstrip("./") if path.startswith("./") else path.replace("\\", "/")
    if "/" not in pattern:
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)
    rx, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            rx += "(?:.*/)?"; i += 3; continue
        if pattern.startswith("**", i):
            rx += ".*"; i += 2; continue
        rx += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return re.fullmatch(rx, path) is not None


def match_any(path: str, patterns) -> bool:
    return any(glob_match(path, p) for p in patterns)


class Ctx:
    """Everything a script needs about the repo it runs in. config_dir lets the gate judge with the pre-merge copy."""

    def __init__(self, cwd=None, config_dir=None):
        self.root = repo_root(cwd)
        self.main = main_tree(cwd)
        self.config_dir = Path(config_dir) if config_dir else self.root / "config"
        self.profile = load_yaml(self.config_dir / "factory-profile.yaml")
        self.risk = load_yaml(self.config_dir / "risk-paths.yaml")
        self.state = self.main / ".factory" / "state"
        self.evidence = self.main / ".factory" / "evidence"
        self.default = self.profile.get("default_branch", "main")

    # file classes
    def kind(self, path: str) -> str:
        p = self.profile
        if match_any(path, p["excluded_globs"]):
            return "record"
        if match_any(path, p["support_globs"]):
            return "support"
        return "product"

    def is_risk(self, path: str) -> bool:
        return match_any(path, self.risk["risk"])

    def is_high_risk(self, path: str) -> bool:
        return match_any(path, self.risk["high_risk"])

    def backlog_path(self) -> Path:
        return self.root / "docs" / "prd" / "backlog.json"

    def path_map(self):
        p = self.root / "docs" / "path-map.yaml"
        return load_yaml(p) if p.exists() else {"entries": []}


# ---------------------------------------------------------------- tier and level

TIER_CAP = {"T0": ("A3", "A3"), "T1": ("A3", "A1"), "T2": ("A2", "A1"), "T3": ("A1", "A1")}


def derive_tier(facts: dict) -> str:
    v = {k: (x["value"] if isinstance(x, dict) else x) for k, x in facts.items()}
    lifetime, exposure, data = v["lifetime"], v["exposure"], v["data"]
    tx, avail, reg = v["transactions"], v["availability"], v.get("regulation", "none")
    if lifetime == "throwaway" and data not in ("personal", "regulated"):
        return "T0"
    t3 = (exposure == "public" or data == "regulated" or tx == "money, auth or customer-facing writes"
          or avail == "always on" or (reg and reg != "none"))
    if t3:
        return "T3"
    t2 = data == "personal" or tx == "internal writes" or exposure == "partner" or avail == "business hours"
    return "T2" if t2 else "T1"


def level_num(a: str) -> int:
    return int(a[1])


def working_level(ceiling: str, tier: str, earned: str, on_risk: bool, blocking_gate: bool) -> dict:
    cap = TIER_CAP[tier][1 if on_risk else 0]
    if tier != "T0" and not blocking_gate and level_num(cap) >= 2:
        cap = "A1"
    lvl = min((ceiling, cap, earned), key=level_num)
    return {"ceiling": ceiling, "tier_cap": cap, "earned": earned, "working": lvl}


def required_role(tier: str, risk_hit: bool, interface_change: bool, level: str = "A0") -> str:
    if level_num(level) >= 2 or tier == "T3":
        return "verifier"
    if tier == "T2" and (risk_hit or interface_change):
        return "verifier"
    if tier == "T1" and risk_hit:
        return "verifier"
    return "author"


# ---------------------------------------------------------------- fingerprints

def fingerprint(files: list[str], ref: str, cwd=None) -> str:
    h = hashlib.sha256()
    for f in sorted(files):
        h.update(f"{f}\0{blob_id(ref, f, cwd)}\n".encode())
    return h.hexdigest()


def packet_fingerprints(ctx: Ctx, branch: str, base: str | None = None) -> dict:
    cwd = ctx.root
    base = base or git("merge-base", ctx.default, branch, cwd=cwd)
    files = changed_files(base, branch, cwd)
    prod = [f for f in files if ctx.kind(f) == "product"]
    sup = [f for f in files if ctx.kind(f) == "support"]
    return {"base": base, "head": git("rev-parse", branch, cwd=cwd), "product_files": prod, "support_files": sup,
            "product_fingerprint": fingerprint(prod, branch, cwd), "support_fingerprint": fingerprint(sup, branch, cwd)}


# ---------------------------------------------------------------- schema validation (subset of JSON Schema)

def validate(obj, schema, path="$") -> list[str]:
    errs = []
    t = schema.get("type")
    types = t if isinstance(t, list) else [t] if t else []
    pymap = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}

    def is_type(x, name):
        if name == "integer":
            return isinstance(x, int) and not isinstance(x, bool)
        if name == "number":
            return isinstance(x, (int, float)) and not isinstance(x, bool)
        return isinstance(x, pymap[name])

    if types and not any(is_type(obj, n) for n in types):
        return [f"{path}: expected {t}, got {type(obj).__name__}"]
    if "enum" in schema and obj not in schema["enum"]:
        errs.append(f"{path}: {obj!r} not one of {schema['enum']}")
    if "const" in schema and obj != schema["const"]:
        errs.append(f"{path}: must be {schema['const']!r}")
    if isinstance(obj, str):
        if "pattern" in schema and not re.search(schema["pattern"], obj):
            errs.append(f"{path}: {obj!r} does not match {schema['pattern']}")
        if schema.get("format") == "date-time" and not ISO_RE.match(obj):
            errs.append(f"{path}: {obj!r} is not an ISO 8601 time with date and offset")
        if schema.get("format") == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", obj):
            errs.append(f"{path}: {obj!r} is not a date YYYY-MM-DD")
        if len(obj) < schema.get("minLength", 0):
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(obj) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        if "minimum" in schema and obj < schema["minimum"]:
            errs.append(f"{path}: below {schema['minimum']}")
    if isinstance(obj, dict):
        for k in schema.get("required", []):
            if k not in obj:
                errs.append(f"{path}: missing {k}")
        props = schema.get("properties", {})
        for k, v in obj.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unknown field {k}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errs += validate(v, schema["additionalProperties"], f"{path}.{k}")
    if isinstance(obj, list) and "items" in schema:
        for i, v in enumerate(obj):
            errs += validate(v, schema["items"], f"{path}[{i}]")
    if "oneOf" in schema:
        if sum(1 for s in schema["oneOf"] if not validate(obj, s, path)) != 1:
            errs.append(f"{path}: must match exactly one allowed form")
    return errs


def schema(name: str) -> dict:
    return read_json(TOOLS / "schemas" / f"{name}.json")


# ---------------------------------------------------------------- proof reuse

def cargo_env(cwd=None) -> dict:
    """Environment for proof commands: one shared cargo target dir in the main tree, so packet and integrate
    worktrees reuse compiled dependencies instead of building them from scratch each time."""
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(main_tree(cwd) / "target"))
    return env


# The files the proof commands read: the Cargo workspace and the Linux proof script. A change elsewhere (docs,
# factory scripts, agent sources) cannot change the proof result.
PROOF_INPUTS = ("Cargo.toml", "Cargo.lock", "crates/", "src/", "tests/", "benches/", "build.rs", ".cargo/", "rust-toolchain", "rust-toolchain.toml",
                "rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml", "tools/linux_proof.py")


def proof_key(tree: str, cwd=None) -> str:
    """Hash of the proof inputs (PROOF_INPUTS) in this tree.

    Two trees with the same key give the same proof result, so a docs or factory commit on main, or the verdict
    commit on the packet branch, does not force integrate to run the proof again on the merge result."""
    out = git("ls-tree", "-r", "--full-tree", tree, cwd=cwd)
    h = __import__("hashlib").sha256()
    for line in out.splitlines():
        meta, path = line.split("\t", 1)
        if path in PROOF_INPUTS or path.startswith(tuple(p for p in PROOF_INPUTS if p.endswith("/"))):
            h.update(f"{meta}\t{path}\n".encode())
    return h.hexdigest()


def proof_record(tree: str, cwd=None) -> Path:
    return main_tree(cwd) / ".factory" / "state" / "proofs" / f"{proof_key(tree, cwd)}.json"


def proof_passed_for(tree: str, commands, cwd=None) -> bool:
    """True when the proof commands already passed on this exact git tree (recorded by dispatch.py verify)."""
    p = proof_record(tree, cwd)
    if not p.exists():
        return False
    try:
        rec = read_json(p)
    except (ValueError, OSError):
        return False
    return rec.get("ok") is True and rec.get("commands") == commands


# ---------------------------------------------------------------- timings

class timed:
    """Time a harness step; appends to .factory/state/timings.jsonl in the main tree (for status.py measures)."""

    def __init__(self, step: str, item: str = "", row: str = "", cwd=None):
        self.step, self.item, self.row, self.cwd = step, item, row, cwd

    def __enter__(self):
        self.t0 = time.perf_counter()
        self.marker = None
        if self.item and self.row:
            # A marker while the step runs, so status can show it as running (removed on exit).
            try:
                d = main_tree(self.cwd) / ".factory" / "state" / "running"
                d.mkdir(parents=True, exist_ok=True)
                self.marker = d / f"{self.item}-{self.row}-{self.step}-{os.getpid()}.json"
                self.marker.write_text(json.dumps({"time": now(), "step": self.step, "item": self.item,
                                                   "row": self.row, "pid": os.getpid()}), encoding="utf-8")
            except Exception:
                self.marker = None
        return self

    def __exit__(self, *exc):
        if self.marker:
            try:
                self.marker.unlink()
            except Exception:
                pass
        record_timing(self.step, round(time.perf_counter() - self.t0, 3), exc[0] is None, self.item, self.row,
                      cwd=self.cwd)
        return False


# ---------------------------------------------------------------- lock

class Lock:
    """Exclusive file lock (O_EXCL), shared by every worktree through the main tree's state folder."""

    def __init__(self, state: Path, timeout=20.0):
        self.path = state / ".lock"
        self.timeout = timeout

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                return self
            except (FileExistsError, PermissionError) as e:
                # Windows: while another process is deleting the lock file, creating it, reading its age or
                # deleting it is refused with PermissionError for a moment. That is "busy", not a failure.
                denied = isinstance(e, PermissionError)
                try:
                    if time.time() - self.path.stat().st_mtime > 60:
                        self.path.unlink()
                        continue
                except FileNotFoundError:
                    continue
                except PermissionError:
                    denied = True
                if time.monotonic() > deadline:
                    raise Refused(f"state lock {'cannot be written' if denied else 'busy'}: {self.path}")
                time.sleep(0.02)

    def __exit__(self, *a):
        for _ in range(50):  # Windows can refuse the delete while another process looks at the file
            try:
                self.path.unlink()
                return
            except FileNotFoundError:
                return
            except PermissionError:
                time.sleep(0.02)


def pid_alive(pid) -> bool:
    if not pid:
        return False
    try:
        pid = int(pid)
    except ValueError:
        return False
    if os.name == "nt":
        r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
        return str(pid) in r.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False
