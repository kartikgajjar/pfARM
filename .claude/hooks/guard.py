#!/usr/bin/env python3
"""pfARM factory guard (bootstrap v2.8). Standard library only.

Modes:
  pretool            Claude Code PreToolUse hook (stdin JSON). Prints a deny/ask decision or nothing.
  stop               Claude Code Stop/SubagentStop hook. Exit 2 while background tasks still run.
  commit-msg FILE    git commit-msg hook. Exit 1 on an AI co-author trailer.
  pre-commit         git pre-commit hook. Privacy and secret scan of staged text; product changes on the
                     default branch must come through dispatch.py integrate (FACTORY_SCRIPT=1).
  privacy FILE...    scan files; exit 1 and list hits (value names are masked).

The guard matches command text: it stops mistakes, not a determined bypass.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent

CD_WORDS = {"cd", "pushd", "set-location", "sl", "chdir", "popd"}
TRAILER_RE = re.compile(r"(co-authored-by:[^\n]*(claude|anthropic))|(generated with \[?claude code)|(claude-session:)", re.I)
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])")
DOC_MAC = re.compile(r"^00:00:5e:00:53:[0-9a-f]{2}$", re.I)
SECRET_RES = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("AWS key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    # A bare "pass" counts only before "=": followed by a colon it is prose (a verdict saying the proofs pass).
    ("password value", re.compile(r"(?i)(\bpass(word|wd)\s*[=:]|\bpass\s*=)\s*['\"]?(?!\s|<|\$|\{|\*|x{3}|none|null|changeme\b)[^\s'\"]{4,}")),
]
STATE_PARTS = (".factory/state", ".factory\\state", "docs/prd/verdicts", "docs\\prd\\verdicts")
WRITE_WORDS = re.compile(r"(>|\btee\b|\brm\b|\bmv\b|\bcp\b|\bdel\b|\bremove-item\b|\bset-content\b|\bout-file\b|\badd-content\b|\bsed\s+-i|\btruncate\b|\bcopy-item\b|\bmove-item\b)", re.I)
# Commands the settings ask the user about. In a packet worktree nobody answers the prompt, so they are refused.
PROMPT_HEADS = {"wsl", "docker", "ssh", "scp", "plink", "pscp", "sudo", "winget", "apt", "apt-get", "rustup"}
URL_RE = re.compile(r"https?://[^\s'\"<>|;)]+", re.I)


# ---------------------------------------------------------------- shared

def project_dir(cwd=None) -> Path:
    d = os.environ.get("CLAUDE_PROJECT_DIR") or cwd or os.getcwd()
    return Path(d)


def git(args, cwd):
    try:
        r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def load_json_yaml(p: Path):
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return {}
    return json.loads("\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#")))


_INFO: dict = {}


def repo_info(cwd) -> dict:
    """git dir, common dir and branch from one git process, cached for this hook run."""
    key = str(cwd)
    if key not in _INFO:
        base = ["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"]
        out = git(base + ["--abbrev-ref", "HEAD"], cwd).splitlines()
        if len(out) != 3:  # unborn HEAD: no branch name from rev-parse
            out = git(base, cwd).splitlines()[:2] + [""]
        _INFO[key] = dict(zip(("git_dir", "common", "branch"), out)) if len(out) == 3 and out[0] else {}
    return _INFO[key]


def main_tree(cwd) -> Path | None:
    c = repo_info(cwd).get("common")
    if not c:
        return None
    c = Path(c)
    return c.parent if c.name == ".git" else c


def in_linked_worktree(cwd) -> bool:
    i = repo_info(cwd)
    return bool(i) and Path(i["git_dir"]).resolve() != Path(i["common"]).resolve()


def private_values(cwd) -> list[str]:
    mt = main_tree(cwd) or project_dir(cwd)
    p = mt / ".factory" / "private-values.txt"
    try:
        lines = p.read_text(encoding="utf-8").replace("\r", "").split("\n")
    except OSError:
        return []
    return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#")]


def mask(v: str) -> str:
    return v[:3] + "..." if len(v) > 4 else "..."


def scan_text(text: str, values: list[str]) -> list[str]:
    hits = []
    low = text.lower()
    for v in values:
        vl = v.lower()
        if re.fullmatch(r"[\w\-]+", vl):
            if re.search(r"(?<![\w\-])" + re.escape(vl) + r"(?![\w\-])", low):
                hits.append(f"private value {mask(v)}")
        elif vl in low:
            hits.append(f"private value {mask(v)}")
    for m in MAC_RE.finditer(text):
        mac = m.group(1)
        if not DOC_MAC.match(mac) and mac.lower() not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            hits.append(f"MAC address {mac[:8]}... (use the documentation range 00:00:5e:00:53:xx)")
    for name, rx in SECRET_RES:
        if rx.search(text):
            hits.append(name)
    return sorted(set(hits))


def is_ignored(path: Path, cwd) -> bool:
    try:
        r = subprocess.run(["git", "check-ignore", "-q", str(path)], cwd=cwd, capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def rel_to(path: Path, root: Path) -> str | None:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def glob_match(path: str, pattern: str) -> bool:
    sys.path.insert(0, str(project_dir() / "tools"))
    sys.path.insert(0, str(HERE.parent))
    try:
        from factory_lib import glob_match as gm
    except Exception:
        import fnmatch
        return fnmatch.fnmatch(path, pattern.replace("**/", "*"))
    return gm(path, pattern)


# ---------------------------------------------------------------- command parsing

def split_segments(cmd: str) -> list[str]:
    parts = re.split(r"\|\||&&|;|\||\n|\r", cmd)
    return [p.strip() for p in parts if p.strip()]


def tokens(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def prompting(toks: list[str]) -> str | None:
    """The name of a command that asks for permission (the ask list of tools/profile.py), or None."""
    i = 0
    while i < len(toks) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[i]):
        i += 1
    toks = toks[i:]
    if not toks:
        return None
    head = Path(toks[0].replace("\\", "/")).name.lower()
    head = head[:-4] if head.endswith(".exe") else head
    nxt = [t.lower() for t in toks[1:4]]
    if head in PROMPT_HEADS:
        return None if (head == "rustup" and nxt[:1] == ["show"]) else head
    if head == "cargo" and nxt[:1] == ["install"]:
        return "cargo install"
    if head in ("pip", "pip3") and nxt[:1] == ["install"]:
        return "pip install"
    if head in ("python", "python3", "py") and nxt[:3] == ["-m", "pip", "install"]:
        return "pip install"
    return None


def packet_worktrees(cwd) -> list[str]:
    """Paths of the linked worktrees of this repo, lower case, forward slashes."""
    out, first = [], True
    for line in git(["worktree", "list", "--porcelain"], cwd).splitlines():
        if line.startswith("worktree "):
            if not first:
                out.append(line[9:].strip().replace("\\", "/").lower())
            first = False
    return out


def names_packet(cmd: str, cwd) -> bool:
    low = cmd.replace("\\", "/").lower()
    return any(w and (w in low or re.sub(r"^([a-z]):", r"/mnt/\1", w) in low or re.sub(r"^([a-z]):", r"/\1", w) in low)
               for w in packet_worktrees(cwd))


def parse_git(toks: list[str], cwd: str):
    """Return (directory, subcommand, args) after git global options, or None."""
    if not toks or Path(toks[0]).name.lower() not in ("git", "git.exe"):
        return None
    d, i = cwd, 1
    while i < len(toks):
        t = toks[i]
        if t == "-C" and i + 1 < len(toks):
            d = str(Path(d, toks[i + 1])); i += 2
        elif t == "-c" and i + 1 < len(toks):
            i += 2
        elif t in ("--git-dir", "--work-tree", "--namespace") and i + 1 < len(toks):
            if t == "--work-tree":
                d = toks[i + 1]
            i += 2
        elif t.startswith("--git-dir=") or t.startswith("--namespace=") or t.startswith("--exec-path"):
            i += 1
        elif t.startswith("--work-tree="):
            d = t.split("=", 1)[1]; i += 1
        elif t in ("--no-pager", "-P", "--paginate", "-p", "--bare", "--no-replace-objects", "--literal-pathspecs",
                   "--no-optional-locks"):
            i += 1
        else:
            break
    if i >= len(toks):
        return (d, "", [])
    return (d, toks[i], toks[i + 1:])


def check_git(d: str, sub: str, args: list[str], default: str, approved: list[str]):
    """Return (decision, reason) or None."""
    linked = in_linked_worktree(d)
    branch = repo_info(d).get("branch", "")
    if "--no-verify" in args or ("-n" in args and sub == "commit"):
        return "deny", "git hooks may not be skipped (--no-verify)."
    if sub == "remote" and args and args[0] in ("add", "set-url", "remove", "rm", "rename", "set-head", "set-branches"):
        return "deny", "Remote settings are never changed by the factory."
    if sub == "config" and any(a.startswith(("remote.", "core.hookspath", "branch.")) for a in (x.lower() for x in args)):
        return "deny", "git config for remotes, branches or hooksPath is set only by tools/githooks/setup.py."
    if sub == "push":
        if any(a in ("-f", "--force", "--force-with-lease", "--mirror", "--delete", "-d") or a.startswith("--force") or
               a.startswith("+") or (":" in a and a.split(":", 1)[0] == "") for a in args):
            return "deny", "Force-push and remote branch deletion are denied."
        if linked:
            return "deny", "Packets do not push. dispatch.py integrate merges and pushes."
        return None  # U19: pushes from the main tree are pre-approved
    if linked:
        if sub == "stash":
            return "deny", "No stash in a packet worktree: commit the work on the packet branch."
        if sub == "commit" and any(a in ("-a", "--all") or re.fullmatch(r"-[b-zA-Z]*a[a-zA-Z]*", a) for a in args):
            return "deny", "No commit -a in a packet: stage the exact files."
        if sub == "rebase":
            return "deny", "No rebase in a packet worktree."
        if sub == "merge" and "--ff-only" not in args and "--abort" not in args:
            # Bringing the default branch into the packet (to resolve conflicts before integrate) is allowed;
            # merging any other branch is not. Approved by the user: docs/prd/approvals/factory-merge-main.json.
            rest = [a for a in args if a not in ("--no-edit", "--no-ff", "--continue")]
            if rest not in ([default], []) or ("--continue" not in args and rest != [default]):
                return "deny", f"In a packet worktree only git merge --ff-only or git merge {default} is allowed."
        if sub in ("switch", "checkout") and any(a in (default, f"origin/{default}") for a in args):
            return "deny", "A packet worktree stays on its packet branch."
    else:
        if branch == default and sub == "merge" and "--ff-only" not in args and "--abort" not in args:
            return "deny", f"Merges into {default} go through tools/dispatch.py integrate."
        if branch == default and sub in ("rebase",) and "--abort" not in args:
            return "deny", f"No rebase on {default}."
        if sub == "reset" and "--hard" in args and branch == default:
            return "ask", f"git reset --hard on {default} drops work."
    return None


def local_policy() -> dict:
    """Machine-local overrides in the git-ignored .factory/local-policy.json (never in the public repo).
    curl_any_host: true lets curl reach any host without a prompt (the user approved all curl commands)."""
    p = Path(__file__).resolve().parents[2] / ".factory" / "local-policy.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def check_url_hosts(seg: str, approved: list[str]):
    urls = URL_RE.findall(seg)
    if not urls:
        return "ask", "Network fetch without a readable URL: the host cannot be checked against the approved list."
    for u in urls:
        host = (urlsplit(u).hostname or "").lower()
        if not any(host == h or host.endswith("." + h) for h in approved):
            return "ask", f"Host {host} is not on the approved list (U12)."
    return None


def check_command(cmd: str, cwd: str, profile: dict):
    default = profile.get("default_branch", "main")
    approved = [h.lower() for h in profile.get("approved_hosts", [])]
    segs = split_segments(cmd)
    if segs:
        first = tokens(segs[0])
        if first and first[0].lower() in CD_WORDS:
            return "deny", "Do not start a command with cd: use absolute paths and git -C <dir>."
    if TRAILER_RE.search(cmd):
        return "deny", "No AI co-author trailer or attribution in commits or PRs (user rule)."
    low = cmd.lower()
    if re.search(r"\b(while|until|for)\b[\s\S]*\b(sleep|start-sleep)\b", low) or re.search(r"\bwatch\s+-n", low):
        return "deny", "No sleep loops or polling: wait on the command itself, or use the Monitor/Poll tools."
    m = re.search(r"(?:^|\s)(?:sleep|start-sleep(?:\s+-s(?:econds)?)?)\s+(\d+)", low)
    if m and int(m.group(1)) > 30:
        return "deny", "No long sleeps: wait on the command itself."
    if any(p in low for p in STATE_PARTS) and WRITE_WORDS.search(cmd):
        return "deny", "Factory state and verdicts are written only by tools/status.py and tools/dispatch.py."
    if re.search(r"status\.py[\"']?\s+verdict\b", low):
        return "deny", "Verdicts are written by dispatch.py verify, not by hand."
    ask = None
    for seg in segs:
        toks = tokens(seg)
        if not toks:
            continue
        head = Path(toks[0]).name.lower()
        p = prompting(toks)
        if p and (in_linked_worktree(cwd) or names_packet(cmd, cwd)):
            return "deny", (f"'{p}' asks the user for permission and nobody answers that in a packet. Linux runs go "
                            "through python tools/linux_proof.py <worktree>; for anything else stop and report to the lead.")
        if head in ("curl", "curl.exe", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"):
            r = None if (head in ("curl", "curl.exe") and local_policy().get("curl_any_host")) else \
                check_url_hosts(seg, approved)
            if r:
                ask = ask or r
        pg = parse_git(toks, cwd)
        if pg:
            r = check_git(pg[0], pg[1], pg[2], default, approved)
            if r and r[0] == "deny":
                return r
            if r:
                ask = ask or r
            if pg[1] in ("fetch", "clone", "pull", "ls-remote") and URL_RE.search(seg):
                r = check_url_hosts(seg, approved)
                if r:
                    ask = ask or r
        if head in ("python", "python3", "py") and len(toks) > 1:
            script = toks[1].replace("\\", "/")
            if script.endswith("dispatch.py") and "look" in toks[2:3]:
                ask = ask or ("ask", "A human look is recorded only when the user has looked.")
            if script.endswith("ship.py"):
                ask = ask or ("ask", "ship.py cuts a release.")
    return ask


# ---------------------------------------------------------------- edits

def edit_texts(tool: str, ti: dict) -> list[str]:
    if tool == "Write":
        return [ti.get("content", "")]
    if tool == "Edit":
        return [ti.get("new_string", "")]
    if tool == "MultiEdit":
        return [e.get("new_string", "") for e in ti.get("edits", [])]
    if tool == "NotebookEdit":
        return [ti.get("new_source", "")]
    return []


def check_edit(tool: str, ti: dict, cwd: str, risk: dict):
    fp = ti.get("file_path") or ti.get("notebook_path") or ""
    if not fp:
        return None
    path = Path(fp) if os.path.isabs(fp) else Path(cwd, fp)
    norm = str(path).replace("\\", "/")
    if "/.factory/state/" in norm or "/docs/prd/verdicts/" in norm:
        return "deny", "Factory state and verdicts are written only by the factory scripts."
    wt = git(["rev-parse", "--show-toplevel"], str(path.parent) if path.parent.exists() else cwd)
    root = Path(wt) if wt else None
    if root and in_linked_worktree(str(root)):
        rel = rel_to(path, root)
        if rel and any(glob_match(rel, g) for g in risk.get("protected_in_packet", [])):
            return "deny", f"{rel} is protected: packets may not change factory config, hooks, agents or decisions."
    if root and not is_ignored(path, str(root)):
        hits = []
        for t in edit_texts(tool, ti):
            hits += scan_text(t, private_values(str(root)))
        if hits:
            return "deny", ("This repo is public. Blocked: " + "; ".join(sorted(set(hits))) +
                            ". Use placeholders such as <LAN_CIDR>, <ROUTER_HOST>, 00:00:5e:00:53:01 (U4).")
    return None


# ---------------------------------------------------------------- modes

def decide(decision: str, reason: str):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                             "permissionDecisionReason": f"factory guard: {reason}"}}))
    return 0


def mode_pretool(data: dict) -> int:
    tool = data.get("tool_name", "")
    ti = data.get("tool_input", {}) or {}
    cwd = data.get("cwd") or os.getcwd()
    root = main_tree(cwd) or project_dir(cwd)
    profile = load_json_yaml(root / "config" / "factory-profile.yaml")
    risk = load_json_yaml(root / "config" / "risk-paths.yaml")
    r = None
    if tool in ("Bash", "PowerShell"):
        r = check_command(ti.get("command", ""), cwd, profile)
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        r = check_edit(tool, ti, cwd, risk)
    if r:
        return decide(*r)
    return 0


def mode_stop(data: dict) -> int:
    if data.get("stop_hook_active"):
        return 0
    running = [t for t in data.get("background_tasks") or [] if str(t.get("status", "")).lower() in ("running", "pending")]
    if running:
        names = ", ".join((t.get("description") or t.get("command") or t.get("id") or "?")[:60] for t in running)
        print(f"factory guard: background work is still running ({names}). Wait for it or stop it before ending.",
              file=sys.stderr)
        return 2
    return 0


def mode_commit_msg(path: str) -> int:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    body = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    if TRAILER_RE.search(body):
        print("factory guard: commit message has an AI co-author trailer or attribution; remove it (user rule).",
              file=sys.stderr)
        return 1
    return 0


def mode_pre_commit() -> int:
    cwd = os.getcwd()
    names = git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd).splitlines()
    values = private_values(cwd)
    bad = []
    for n in names:
        r = subprocess.run(["git", "show", f":{n}"], cwd=cwd, capture_output=True)
        blob = r.stdout
        if b"\0" in blob[:8000]:
            continue
        hits = scan_text(blob.decode("utf-8", "replace"), values)
        if hits:
            bad.append(f"{n}: {'; '.join(hits)}")
    if bad:
        print("factory guard: the repo is public; staged files hold private or secret values:\n  " + "\n  ".join(bad),
              file=sys.stderr)
        return 1
    root = main_tree(cwd)
    profile = load_json_yaml((root or Path(cwd)) / "config" / "factory-profile.yaml")
    default = profile.get("default_branch", "main")
    branch = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd)
    if branch == default and os.environ.get("FACTORY_SCRIPT") != "1" and profile:
        sup = profile.get("support_globs", []) + profile.get("excluded_globs", [])
        prod = [n for n in git(["diff", "--cached", "--name-only"], cwd).splitlines()
                if not any(glob_match(n, g) for g in sup)]
        if prod:
            print(f"factory guard: product files reach {default} through tools/dispatch.py integrate "
                  f"(verified packets), not a direct commit: {', '.join(prod[:5])}", file=sys.stderr)
            return 1
    return 0


def mode_privacy(paths: list[str]) -> int:
    cwd = os.getcwd()
    values = private_values(cwd)
    bad = []
    for p in paths:
        try:
            data = Path(p).read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8000]:
            continue
        hits = scan_text(data.decode("utf-8", "replace"), values)
        if hits:
            bad.append(f"{p}: {'; '.join(hits)}")
    print("\n".join(bad) if bad else "privacy: clean")
    return 1 if bad else 0


def main(argv) -> int:
    mode = argv[1] if len(argv) > 1 else ""
    if mode in ("pretool", "stop"):
        raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        try:
            data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            print("factory guard: unreadable hook input", file=sys.stderr)
            return 0
        return mode_pretool(data) if mode == "pretool" else mode_stop(data)
    if mode == "commit-msg":
        return mode_commit_msg(argv[2])
    if mode == "pre-commit":
        return mode_pre_commit()
    if mode == "privacy":
        return mode_privacy(argv[2:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
