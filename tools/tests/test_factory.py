"""Factory self-tests. Each runs in a throwaway git repo built from this checkout's factory files.

Every check is exercised both ways: once where it must fire (refuse, deny, fail) and once where it must pass.
Bad sample values (a MAC, a key header) are built at runtime so this file itself passes the privacy scan.
Run: python -m unittest discover -s tools/tests -v
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SRC / "tools"))
import factory_lib as fl  # noqa: E402

PY = sys.executable
COPY = ["tools", "config", ".gitattributes", ".gitignore", "AGENTS.md", "CLAUDE.md", "docs/DECISIONS.md",
        "docs/security/THREAT-MODEL.md", ".claude"]
PRIVATE = "# test values\nsecret-host-xyz\n10.9.8.7\n"
BAD_MAC = ":".join(["12", "34", "56", "78", "9a", "bc"])
KEY_HDR = "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
VERIFIER = ("import json,sys\nsys.stdin.read()\nv=sys.argv[1]\nprint(json.dumps({'verdict':v,'checked':[{'bar':'b',"
            "'result':'met' if v!='FAIL' else 'not met','evidence':'t'}],'findings':[] if v!='FAIL' else "
            "[{'severity':'blocker','text':'x'}],**({'cause':'brief-gap'} if v=='FAIL' else {})}))\n")


def run(args, cwd, env=None, inp=None):
    e = dict(os.environ)
    e.pop("FACTORY_SCRIPT", None)
    e.pop("CLAUDE_PROJECT_DIR", None)
    if env:
        e.update(env)
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=e, input=inp)


class Repo:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pfarm-test-"))
        self.root = self.tmp / "repo"
        self.root.mkdir()
        for c in COPY:
            s = SRC / c
            if s.is_dir():
                shutil.copytree(s, self.root / c, ignore=shutil.ignore_patterns("__pycache__", "tests"))
            elif s.exists():
                (self.root / c).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(s, self.root / c)
        for h in (self.root / "tools/githooks").iterdir():
            h.chmod(h.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        fl.write_json(self.root / "docs/prd/backlog.json", {"items": [{"id": "PF-1", "title": "Test item", "status": "decided", "rows": []}]})
        fl.write_text(self.root / ".factory/private-values.txt", PRIVATE)
        fl.write_text(self.tmp / "verifier.py", VERIFIER)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "t")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "core.autocrlf", "false")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "install factory")
        self.git("config", "core.hooksPath", "tools/githooks")

    def git(self, *a, cwd=None, env=None):
        r = run(["git", *a], cwd or self.root, env)
        if r.returncode:
            raise AssertionError(f"git {a}: {r.stdout}{r.stderr}")
        return r.stdout.strip()

    def tool(self, name, *a, env=None, cwd=None):
        return run([PY, str(self.root / "tools" / name), *a], cwd or self.root, env)

    def verifier_env(self, verdict):
        return {"FACTORY_VERIFIER_CMD": f"{Path(PY).as_posix()} {(self.tmp / 'verifier.py').as_posix()} {verdict}"}

    def write(self, rel, text, base=None):
        fl.write_text((base or self.root) / rel, text)

    def guard(self, data, mode="pretool"):
        data.setdefault("cwd", str(self.root))
        r = run([PY, str(self.root / "tools/hooks/guard.py"), mode], self.root, inp=json.dumps(data))
        if mode == "stop":
            return r.returncode
        if r.stdout.strip():
            return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"]
        return "none"

    def close(self):
        for wt in self.git("worktree", "list", "--porcelain").split("\n"):
            if wt.startswith("worktree ") and Path(wt[9:]).resolve() != self.root.resolve():
                run(["git", "worktree", "remove", "--force", wt[9:]], self.root)
        shutil.rmtree(self.tmp, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.r = Repo()

    def tearDown(self):
        self.r.close()

    def ok(self, res):
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def refused(self, res, text=""):
        self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(text, res.stdout + res.stderr)

    def start_row(self, human=False):
        r = self.r
        args = ["add-row", "PF-1", "--title", "hello", "--model", "standard", "--where", "lane", "--bar", "prints hello"]
        self.ok(r.tool("status.py", *args, *(["--human-look"] if human else [])))
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "row")
        wt = Path(self.ok(r.tool("dispatch.py", "start", "PF-1", "R1")).strip())
        r.write("src/main.rs", 'fn main() { println!("hello"); }\n', base=wt)
        r.git("add", "src/main.rs", cwd=wt)
        r.git("commit", "-q", "-m", "PF-1 R1: hello", cwd=wt)
        return wt


class TestLib(unittest.TestCase):
    def test_glob(self):
        self.assertTrue(fl.glob_match("tools/hooks/guard.py", "tools/**"))
        self.assertTrue(fl.glob_match("crates/web/src/auth/mod.rs", "**/auth/**"))
        self.assertTrue(fl.glob_match("Cargo.toml", "Cargo.toml"))
        self.assertFalse(fl.glob_match("src/main.rs", "tools/**"))

    def test_tier(self):
        base = {"lifetime": "kept", "exposure": "internal", "data": "none", "transactions": "none", "availability": "best effort"}
        self.assertEqual(fl.derive_tier(base), "T1")
        self.assertEqual(fl.derive_tier({**base, "data": "personal"}), "T2")
        self.assertEqual(fl.derive_tier({**base, "exposure": "public"}), "T3")
        self.assertEqual(fl.derive_tier({**base, "lifetime": "throwaway"}), "T0")

    def test_level(self):
        self.assertEqual(fl.working_level("A1", "T3", "A0", True, False)["working"], "A0")
        self.assertEqual(fl.working_level("A3", "T3", "A3", False, False)["working"], "A1")
        self.assertEqual(fl.required_role("T3", False, False), "verifier")
        self.assertEqual(fl.required_role("T1", False, False), "author")

    def test_validate(self):
        s = {"type": "object", "required": ["a"], "properties": {"a": {"enum": ["x"]}, "t": {"type": "string", "format": "date-time"}}}
        self.assertEqual(fl.validate({"a": "x", "t": "2026-12-11T10:00:00-08:00"}, s), [])
        self.assertTrue(fl.validate({"a": "y"}, s))
        self.assertTrue(fl.validate({"a": "x", "t": "yesterday"}, s))
        self.assertTrue(fl.validate({}, s))


class TestGuard(Base):
    def bash(self, cmd, cwd=None):
        return self.r.guard({"tool_name": "Bash", "tool_input": {"command": cmd}, **({"cwd": str(cwd)} if cwd else {})})

    def test_commands(self):
        b = self.bash
        self.assertEqual(b("cd /tmp && ls"), "deny")
        self.assertEqual(b("ls -la /tmp"), "none")
        self.assertEqual(b('git commit -m "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>"'), "deny")
        self.assertEqual(b('git commit -m "plain"'), "none")
        self.assertEqual(b("git -C . push --force origin main"), "deny")
        self.assertEqual(b("git push origin +main"), "deny")
        self.assertEqual(b("git push origin main"), "none")
        self.assertEqual(b("git -c a=b -C . merge feature"), "deny")
        self.assertEqual(b("git merge --ff-only feature"), "none")
        self.assertEqual(b("git commit --no-verify -m x"), "deny")
        self.assertEqual(b("git remote set-url origin x"), "deny")
        self.assertEqual(b("git remote -v"), "none")
        self.assertEqual(b("curl -sL https://evil.example.com/x"), "ask")
        self.assertEqual(b("curl -sL https://static.rust-lang.org/rustup.sh"), "none")
        self.assertEqual(b("curl -s https://api.github.com.evil.io/x"), "ask")
        self.assertEqual(b("while true; do sleep 5; done"), "deny")
        self.assertEqual(b("sleep 120"), "deny")
        self.assertEqual(b("sleep 2"), "none")
        self.assertEqual(b("echo x > .factory/state/rows.json"), "deny")
        self.assertEqual(b("cat .factory/state/rows.json"), "none")
        self.assertEqual(b("python tools/status.py verdict PF-1"), "deny")
        self.assertEqual(b("python tools/dispatch.py integrate PF-1"), "none")
        self.assertEqual(b("python tools/dispatch.py look PF-1 R1 --note ok"), "ask")
        self.assertEqual(b("python tools/ship.py PF-1 --version 0.1.0"), "ask")
        self.assertEqual(b("python tools/ship.py PF-1 --version 0.1.0 --dry-run"), "ask")
        self.assertEqual(b("python tools/release_check.py PF-1 --version 0.1.0"), "none")
        self.assertEqual(b("python tools/status.py show"), "none")

    def test_packet_worktree_rules(self):
        wt = self.r.tmp / "wt"
        self.r.git("worktree", "add", "-q", "-b", "pf/PF-1-R1", str(wt), "main")
        b = self.bash
        self.assertEqual(b("git stash", cwd=wt), "deny")
        self.assertEqual(b(f"git -C {wt.as_posix()} stash"), "deny")
        self.assertEqual(b("git commit -am x", cwd=wt), "deny")
        self.assertEqual(b("git commit -m x", cwd=wt), "none")
        # a command that asks for permission is refused in a packet, not asked (nobody answers there)
        for c in ("wsl -e ls", "MSYS_NO_PATHCONV=1 wsl -e ls", "ls && docker ps", "sudo ls", "ssh host ls",
                  "cargo install cargo-deb", "pip install x", "python -m pip install x", "rustup update",
                  "apt install x", "C:/Windows/System32/wsl.exe -e ls"):
            self.assertEqual(b(c, cwd=wt), "deny", c)
        self.assertEqual(b(f"wsl -e ls {wt.as_posix()}"), "deny")
        for c in ("rustup show", "cargo test", "python tools/linux_proof.py .", "git commit -m 'no wsl here'"):
            self.assertEqual(b(c, cwd=wt), "none", c)
        # in the main tree the settings decide (they ask); the guard stays out of it
        for c in ("wsl -e ls", "docker ps", "sudo ls"):
            self.assertEqual(b(c), "none", c)
        self.assertEqual(b('git commit -m "ship.py takes several items"'), "none")
        self.assertEqual(b("git push origin pf/PF-1-R1", cwd=wt), "deny")
        self.assertEqual(b("git rebase main", cwd=wt), "deny")
        self.assertEqual(b("git merge main", cwd=wt), "none")  # bringing main in is allowed (factory-merge-main)
        self.assertEqual(b("git merge pf/other", cwd=wt), "deny")
        self.assertEqual(b("git merge --ff-only main", cwd=wt), "none")
        e = lambda p: self.r.guard({"tool_name": "Write", "tool_input": {"file_path": str(wt / p), "content": "x"}, "cwd": str(wt)})
        self.assertEqual(e("config/factory-profile.yaml"), "deny")
        self.assertEqual(e("tools/hooks/guard.py"), "deny")
        self.assertEqual(e("src/main.rs"), "none")

    def test_edit_privacy_and_state(self):
        def w(p, c, tool="Write"):
            ti = {"file_path": str(self.r.root / p)}
            ti.update({"content": c} if tool == "Write" else {"old_string": "a", "new_string": c})
            return self.r.guard({"tool_name": tool, "tool_input": ti})
        self.assertEqual(w("docs/x.md", "router at 10.9.8.7"), "deny")
        self.assertEqual(w("docs/x.md", "router at <ROUTER_HOST>"), "none")
        self.assertEqual(w("docs/x.md", "name secret-host-xyz here", "Edit"), "deny")
        self.assertEqual(w("docs/x.md", "mac " + BAD_MAC), "deny")
        self.assertEqual(w("docs/x.md", "mac 00:00:5e:00:53:01"), "none")
        self.assertEqual(w("docs/x.md", "token ghp_" + "a" * 36), "deny")
        self.assertEqual(w("docs/x.md", KEY_HDR), "deny")
        for v in ("word=", "wd: ", " = "):
            self.assertEqual(w("docs/x.md", "pass" + v + "hunter2x"), "deny", v)
        self.assertEqual(w("docs/x.md", "The proofs pass" + ": fmt, clippy and tests"), "none")  # R060-1 R2 verdict
        self.assertEqual(w("background/notes.md", "router at 10.9.8.7"), "none")
        self.assertEqual(w("docs/prd/verdicts/PF-1-R1-1.json", "{}"), "deny")
        self.assertEqual(w(".factory/state/rows.json", "{}"), "deny")

    def test_stop(self):
        g = self.r.guard
        self.assertEqual(g({"background_tasks": [{"id": "1", "status": "running", "description": "build"}]}, "stop"), 2)
        self.assertEqual(g({"stop_hook_active": True, "background_tasks": [{"id": "1", "status": "running"}]}, "stop"), 0)
        self.assertEqual(g({"background_tasks": [{"id": "1", "status": "completed"}]}, "stop"), 0)
        self.assertEqual(g({}, "stop"), 0)


class TestGitHooks(Base):
    def test_commit_msg(self):
        self.r.write("docs/a.md", "a\n")
        self.r.git("add", "docs/a.md")
        self.refused(run(["git", "commit", "-q", "-m", "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>"], self.r.root), "co-author")
        self.ok(run(["git", "commit", "-q", "-m", "docs: a"], self.r.root))

    def test_pre_commit(self):
        r = self.r
        r.write("docs/b.md", "host secret-host-xyz\n")
        r.git("add", "docs/b.md")
        self.refused(run(["git", "commit", "-q", "-m", "b"], r.root), "private")
        r.write("docs/b.md", "host <ROUTER_HOST>\n")
        r.git("add", "docs/b.md")
        self.ok(run(["git", "commit", "-q", "-m", "b"], r.root))
        r.write("src/main.rs", "fn main() {}\n")
        r.git("add", "src/main.rs")
        self.refused(run(["git", "commit", "-q", "-m", "c"], r.root), "dispatch.py integrate")
        self.ok(run(["git", "commit", "-q", "-m", "c"], r.root, {"FACTORY_SCRIPT": "1"}))


class TestStatus(Base):
    def test_rows_and_states(self):
        r = self.r
        self.refused(r.tool("status.py", "add-row", "PF-1", "--title", "t", "--model", "standard", "--where", "lane"), "--bar")
        self.ok(r.tool("status.py", "add-row", "PF-1", "--title", "t", "--model", "standard", "--where", "lane", "--bar", "b"))
        self.refused(r.tool("status.py", "set", "PF-1", "R1", "done"), "cannot move")
        self.ok(r.tool("status.py", "set", "PF-1", "R1", "doing"))
        self.refused(r.tool("status.py", "set", "PF-1", "R1", "waiting", "--time", "2026-01-01T00:00:00Z"), "clock")
        self.refused(r.tool("status.py", "item-status", "PF-1", "built"), "not done")
        self.ok(r.tool("status.py", "set", "PF-1", "R1", "done"))
        self.refused(r.tool("status.py", "set", "PF-1", "R1", "doing"), "--note")
        self.ok(r.tool("status.py", "item-status", "PF-1", "built"))
        self.ok(r.tool("status.py", "validate"))
        self.assertIn("R000-1", self.ok(r.tool("status.py", "next-id")))  # no VERSION yet
        r.write("VERSION", "0.2.0\n")
        self.assertEqual(self.ok(r.tool("status.py", "next-id")).strip(), "R020-1")
        self.assertEqual(self.ok(r.tool("status.py", "add-item", "--title", "next")).strip(), "R020-1")
        self.assertEqual(self.ok(r.tool("status.py", "next-id")).strip(), "R020-2")
        self.ok(r.tool("status.py", "--console"))
        self.assertEqual(json.loads(self.ok(r.tool("status.py", "measures", "--json")))["open_rows"], 0)

    def test_ready(self):
        r = self.r
        self.ok(r.tool("status.py", "add-row", "PF-1", "--title", "t", "--model", "standard", "--where", "lane", "--bar", "b"))
        r.write("brief.md", "Fact: AGENTS.md: this text is not there\nInterface: api.v1 unresolved\n")
        out = r.tool("status.py", "ready", "PF-1", "R1", "--brief", "brief.md")
        self.refused(out, "Fact not found")
        self.assertIn("unresolved", out.stdout)
        self.assertIn("Bar:", out.stdout)
        r.write("brief.md", "Fact: AGENTS.md: # pfARM\nBar: it works\n")
        self.ok(r.tool("status.py", "ready", "PF-1", "R1", "--brief", "brief.md"))
        b = json.loads((r.root / "docs/prd/backlog.json").read_text())
        self.assertEqual(next(x for x in b["items"][0]["rows"] if x["id"] == "R1").get("brief"), "brief.md")

    def test_parallel_lock(self):
        procs = [subprocess.Popen([PY, str(self.r.root / "tools/status.py"), "add-row", "PF-1", "--title", f"t{i}",
                                   "--model", "cheap", "--where", "lane", "--bar", "b"], cwd=self.r.root,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for i in range(9)]
        errs = [p.communicate(timeout=120)[1].decode(errors="replace") for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * 9, "\n".join(e for e in errs if e))
        rows = fl.read_json(self.r.root / "docs/prd/backlog.json")["items"][0]["rows"]
        self.assertEqual(sorted(int(x["id"][1:]) for x in rows), list(range(1, 10)))
        self.assertEqual(len(fl.read_json(self.r.root / ".factory/state/rows.json")), 9)


class TestPacketFlow(Base):
    def test_verify_and_integrate(self):
        r = self.r
        wt = self.start_row()
        self.refused(r.tool("dispatch.py", "integrate", "PF-1"), "not done")
        self.refused(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("FAIL")))
        self.ok(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("PASS")))
        v = fl.read_json(wt / "docs/prd/verdicts/PF-1-R1-2.json")
        self.assertEqual(v["verdict"], "PASS")
        self.assertIn("src/main.rs", v["product_files"])
        self.ok(r.tool("dispatch.py", "integrate", "PF-1"))
        self.assertTrue((r.root / "src/main.rs").exists())
        self.assertTrue((r.root / "docs/prd/events.jsonl").exists())
        self.assertEqual(r.git("rev-parse", "--abbrev-ref", "HEAD"), "main")
        self.assertFalse(wt.exists())

    def test_start_warns_release_gaps(self):
        r = self.r
        self.ok(r.tool("status.py", "add-row", "PF-1", "--title", "hello", "--model", "standard", "--where", "lane",
                       "--bar", "prints hello"))
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "row")
        out = r.tool("dispatch.py", "start", "PF-1", "R1")
        self.ok(out)
        self.assertIn("release gate (warning", out.stderr)
        self.assertIn("security review", out.stderr)
        self.assertIn("rollback", out.stderr)

    def test_deploy_check(self):
        r = self.r
        wt = self.start_row()
        self.ok(r.tool("dispatch.py", "deploy-check", "PF-1"))  # src/main.rs is not privileged
        r.write("crates/pfarm-helper/src/lib.rs", "pub fn f() {}\n", base=wt)
        r.git("add", "-A", cwd=wt)
        r.git("commit", "-q", "-m", "PF-1 R1: helper", cwd=wt, env={"GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"})
        self.refused(r.tool("dispatch.py", "deploy-check", "PF-1"), "security review")
        r.write("docs/security/reviews/PF-1.md", "reviewed\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "review", env={"GIT_COMMITTER_DATE": "2026-01-02T00:00:00Z"})
        self.ok(r.tool("dispatch.py", "deploy-check", "PF-1"))
        r.write("crates/pfarm-helper/src/lib.rs", "pub fn g() {}\n", base=wt)
        r.git("add", "-A", cwd=wt)
        r.git("commit", "-q", "-m", "PF-1 R1: more", cwd=wt, env={"GIT_COMMITTER_DATE": "2026-01-03T00:00:00Z"})
        self.refused(r.tool("dispatch.py", "deploy-check", "PF-1"), "older")

    def test_change_after_verdict_fails_gate(self):
        r = self.r
        wt = self.start_row()
        self.ok(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("PASS")))
        r.write("src/main.rs", 'fn main() { println!("changed"); }\n', base=wt)
        r.git("add", "src/main.rs", cwd=wt)
        r.git("commit", "-q", "-m", "PF-1 R1: sneak", cwd=wt)
        self.refused(r.tool("dispatch.py", "integrate", "PF-1"), "no standing")

    def test_human_look(self):
        r = self.r
        self.start_row(human=True)
        self.ok(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("PASS+NOTES")))
        self.refused(r.tool("dispatch.py", "integrate", "PF-1"), "look")
        self.ok(r.tool("dispatch.py", "look", "PF-1", "R1", "--note", "user looked"))
        self.ok(r.tool("dispatch.py", "integrate", "PF-1"))


class TestGate(Base):
    def test_verdict_coverage(self):
        r = self.r
        base = r.git("rev-parse", "HEAD")
        r.write("src/lib.rs", "pub fn f() {}\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "x", env={"FACTORY_SCRIPT": "1"})
        self.refused(r.tool("gate.py", "--base", base), "no standing")
        blob = r.git("rev-parse", "HEAD:src/lib.rs")
        h = hashlib.sha256(f"src/lib.rs\0{blob}\n".encode()).hexdigest()
        v = {"item": "PF-1", "row": "R1", "run": "1", "verdict": "PASS", "role": "verifier", "model": "m",
             "product_fingerprint": h, "support_fingerprint": "0" * 64, "product_files": {"src/lib.rs": blob},
             "head": "0" * 40, "checked": [], "findings": [], "evidence": "e", "time": fl.now()}
        fl.write_json(r.root / "docs/prd/verdicts/PF-1-R1-1.json", v)
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "v", env={"FACTORY_SCRIPT": "1"})
        self.ok(r.tool("gate.py", "--base", base))
        v["product_files"]["src/lib.rs"] = "f" * 40
        fl.write_json(r.root / "docs/prd/verdicts/PF-1-R1-1.json", v)
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "tamper", env={"FACTORY_SCRIPT": "1"})
        self.refused(r.tool("gate.py", "--base", base), "fingerprint")

    def test_batched_blob_helpers(self):
        r = self.r
        r.write("src/a.rs", "a\n")
        r.write("src/b c.rs", "b\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "ab", env={"FACTORY_SCRIPT": "1"})
        paths = ["src/a.rs", "src/b c.rs", "src/missing.rs", "src"]
        ids = fl.blob_ids("HEAD", paths, r.root)
        self.assertEqual(ids, {p: fl.blob_id("HEAD", p, r.root) if p != "src" else "deleted" for p in paths})
        blobs = fl.read_blobs("HEAD", paths, r.root)
        self.assertEqual(blobs["src/a.rs"], b"a\n")
        self.assertEqual(blobs["src/b c.rs"], b"b\n")
        self.assertIsNone(blobs["src/missing.rs"])
        self.assertIsNone(blobs["src"])

    def test_proof_reuse_only_on_same_proof_inputs(self):
        r = self.r
        base = r.git("rev-parse", "HEAD")
        r.write("Cargo.toml", "[package]\n")
        r.write("src/lib.rs", "pub fn f() {}\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "x", env={"FACTORY_SCRIPT": "1"})
        cmds = fl.load_yaml(r.root / "config/factory-profile.yaml")["proof"]["commands"]
        tree = r.git("rev-parse", "HEAD^{tree}")
        self.assertFalse(fl.proof_passed_for(tree, cmds, r.root))
        fl.write_json(fl.proof_record(tree, r.root), {"tree": tree, "ok": False, "commands": cmds})
        self.assertFalse(fl.proof_passed_for(tree, cmds, r.root))
        fl.write_json(fl.proof_record(tree, r.root), {"tree": tree, "ok": True, "commands": cmds[:1]})
        self.assertFalse(fl.proof_passed_for(tree, cmds, r.root))
        fl.write_json(fl.proof_record(tree, r.root), {"tree": tree, "ok": True, "commands": cmds})
        self.assertTrue(fl.proof_passed_for(tree, cmds, r.root))
        rep = json.loads(r.tool("gate.py", "--base", base, "--report").stdout.split("\n", 0)[0] or "{}")
        self.assertIn("reused", rep["checks"]["proof"])
        # A docs or factory commit (as on main between verify and integrate) keeps the proof result.
        r.write("docs/learning-process.md", "a lesson\n")
        r.write("tools/status.py", r.root.joinpath("tools/status.py").read_text() + "\n# touched\n")
        r.write("docs/prd/backlog.json", "{}\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "docs", env={"FACTORY_SCRIPT": "1"})
        self.assertTrue(fl.proof_passed_for(r.git("rev-parse", "HEAD^{tree}"), cmds, r.root))
        r.write("src/lib.rs", "pub fn g() {}\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "y", env={"FACTORY_SCRIPT": "1"})
        self.assertFalse(fl.proof_passed_for(r.git("rev-parse", "HEAD^{tree}"), cmds, r.root))

    def test_ship_two_rows_same_file(self):
        r = self.r
        for row in ("R1", "R2"):
            self.ok(r.tool("status.py", "add-row", "PF-1", "--title", row, "--model", "standard", "--where", "lane",
                           "--bar", "works"))
        r.write("src/lib.rs", "one\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "r1", env={"FACTORY_SCRIPT": "1"})
        b1 = r.git("rev-parse", "HEAD:src/lib.rs")
        r.write("src/lib.rs", "two\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "r2", env={"FACTORY_SCRIPT": "1"})
        b2 = r.git("rev-parse", "HEAD:src/lib.rs")
        for row, blob in (("R1", b1), ("R2", b2)):
            fl.write_json(r.root / f"docs/prd/verdicts/PF-1-{row}-1.json",
                          {"run": "1", "verdict": "PASS", "product_files": {"src/lib.rs": blob}})
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "v", env={"FACTORY_SCRIPT": "1"})
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.assertNotIn("changed after", out.stdout + out.stderr)
        r.write("src/lib.rs", "three\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "sneak", env={"FACTORY_SCRIPT": "1"})
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.assertIn("src/lib.rs changed after its last verdict", out.stdout + out.stderr)
        # A row of another item verified the new content: the file stands. A FAIL, or a later FAIL run, does not count.
        b3 = r.git("rev-parse", "HEAD:src/lib.rs")
        other = r.root / "docs/prd/verdicts/PF-9-R1-1.json"
        fl.write_json(other, {"run": "1", "verdict": "FAIL", "product_files": {"src/lib.rs": b3}})
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "v9 fail", env={"FACTORY_SCRIPT": "1"})
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.assertIn("src/lib.rs changed after its last verdict", out.stdout + out.stderr)
        fl.write_json(r.root / "docs/prd/verdicts/PF-9-R1-2.json",
                      {"run": "2", "verdict": "PASS+NOTES", "product_files": {"src/lib.rs": b3}})
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "v9 pass", env={"FACTORY_SCRIPT": "1"})
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.assertNotIn("changed after", out.stdout + out.stderr)
        fl.write_json(r.root / "docs/prd/verdicts/PF-9-R1-3.json",
                      {"run": "3", "verdict": "FAIL", "product_files": {"src/lib.rs": b3}})
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "v9 fail again", env={"FACTORY_SCRIPT": "1"})
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.assertIn("src/lib.rs changed after its last verdict", out.stdout + out.stderr)

    def test_high_risk_and_privacy(self):
        r = self.r
        base = r.git("rev-parse", "HEAD")
        r.write("config/extra.yaml", "{}\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "cfg")
        self.refused(r.tool("gate.py", "--base", base), "approval")
        fl.write_json(r.root / "docs/prd/approvals/PF-1.json", {"approved_by": "user", "decision": "U99", "paths": ["config/extra.yaml"]})
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "approve")
        self.ok(r.tool("gate.py", "--base", base))
        (r.root / "docs/c.md").write_text("mac " + BAD_MAC + "\n", encoding="utf-8")
        r.git("add", "-A")
        run(["git", "commit", "-q", "--no-verify", "-m", "leak"], r.root)
        self.refused(r.tool("gate.py", "--base", base), "privacy")

    def test_bootstrap(self):
        r = self.r
        r.git("rm", "-q", "tools/gate.py")
        r.git("commit", "-q", "-m", "no gate")
        nogate = r.git("rev-parse", "HEAD")
        r.git("checkout", "-q", "HEAD~1", "--", "tools/gate.py")
        r.git("commit", "-q", "-m", "gate back")
        self.assertIn("bootstrap", self.ok(r.tool("gate.py", "--base", nogate)))


class TestGenProfileShip(Base):
    def test_gen_and_settings_drift(self):
        r = self.r
        self.ok(r.tool("gen.py"))
        self.ok(r.tool("gen.py", "--check"))
        p = r.root / ".claude/agents/pf-dev.md"
        p.write_text(p.read_text(encoding="utf-8") + "hand edit\n", encoding="utf-8")
        self.refused(r.tool("gen.py", "--check"), "drift")
        self.ok(r.tool("gen.py"))
        r.write("docs/temp.md", "Temporary rule until 2020-01-01: do x.\n")
        self.refused(r.tool("gen.py", "--check"), "until-rule")
        self.ok(r.tool("profile.py", "settings", "--write"))
        self.ok(r.tool("profile.py", "settings", "--check"))
        (r.root / ".claude/settings.json").write_text("{}", encoding="utf-8")
        self.refused(r.tool("profile.py", "settings", "--check"), "differs")
        st = json.loads(r.tool("profile.py", "settings").stdout)
        self.assertEqual(st["permissions"]["defaultMode"], "default")
        ask = st["permissions"]["ask"]
        self.assertIn("Bash(python tools/ship.py*)", ask)
        self.assertIn("Bash(python tools/dispatch.py look*)", ask)
        self.assertFalse([a for a in ask if a.startswith("Bash(*")], "an ask pattern that matches any command line")

    def test_ship(self):
        r = self.r
        self.start_row()
        self.refused(r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run"), "not built")
        self.refused(r.tool("release_check.py", "PF-1", "--version", "0.1.0"), "not built")
        self.ok(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("PASS")))
        self.ok(r.tool("dispatch.py", "integrate", "PF-1"))
        self.ok(r.tool("status.py", "item-status", "PF-1", "built"))
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "built")
        out = r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run")
        self.refused(out, "security review")
        self.assertIn("rollback", out.stderr)
        r.write("docs/security/reviews/PF-1.md", "reviewed\n")
        r.write("docs/prd/rollback/PF-1.md", "rehearsed\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "docs")
        self.ok(r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run"))
        head = r.git("rev-parse", "HEAD")
        out = r.tool("release_check.py", "PF-1", "--version", "0.1.0")  # the same answer, and nothing written
        self.ok(out)
        self.assertIn("can ship as v0.1.0", out.stdout)
        self.assertEqual(r.git("rev-parse", "HEAD"), head)
        self.assertEqual(r.git("status", "--porcelain").strip(), "")
        self.assertEqual(r.git("tag", "-l").strip(), "")
        self.ok(r.tool("ship.py", "PF-1", "--version", "0.1.0"))
        self.refused(r.tool("release_check.py", "PF-1", "--version", "0.1.0"), "exists")
        self.assertEqual((r.root / "VERSION").read_text(encoding="utf-8").strip(), "0.1.0")
        self.refused(r.tool("ship.py", "PF-1", "--version", "0.1.0", "--dry-run"), "exists")

    def test_ship_two_items_one_release(self):
        r = self.r
        self.start_row()
        self.ok(r.tool("dispatch.py", "verify", "PF-1", "R1", env=r.verifier_env("PASS")))
        self.ok(r.tool("dispatch.py", "integrate", "PF-1"))
        self.ok(r.tool("status.py", "item-status", "PF-1", "built"))
        bp = r.root / "docs/prd/backlog.json"
        b = fl.read_json(bp)
        b["items"].append({"id": "PF-2", "title": "Second item (#9)", "status": "in work", "rows": []})
        fl.write_json(bp, b)
        for i in ("PF-1", "PF-2"):
            r.write(f"docs/security/reviews/{i}.md", "reviewed\n")
        r.write("docs/prd/rollback/PF-1.md", "rehearsed\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "second item")
        out = r.tool("ship.py", "PF-1", "PF-2", "--version", "0.1.0", "--dry-run")   # each item passes each check
        self.refused(out, "PF-2 is in work, not built")
        self.assertIn("docs/prd/rollback/PF-2.md", out.stderr)
        b["items"][1]["status"] = "built"
        fl.write_json(bp, b)
        r.write("docs/prd/rollback/PF-2.md", "rehearsed\n")
        r.git("add", "-A")
        r.git("commit", "-q", "-m", "second item built")
        self.assertIn("PF-1, PF-2 can ship", self.ok(r.tool("ship.py", "PF-1", "PF-2", "--version", "0.1.0", "--dry-run")))
        self.ok(r.tool("ship.py", "PF-1", "PF-2", "--version", "0.1.0"))
        log = (r.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## v0.1.0", log)
        self.assertIn("PF-1: Test item", log)
        self.assertIn("PF-2: Second item (#9)", log)
        self.assertEqual([i["status"] for i in fl.read_json(bp)["items"]], ["shipped", "shipped"])
        self.assertEqual(r.git("log", "-1", "--format=%s"), "Release v0.1.0: PF-1, PF-2")



class TimingSummaryTest(unittest.TestCase):
    def test_row_summary(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import timing
        recs = [
            {"time": "2026-01-01T00:00:00Z", "kind": "mark", "step": "lead.brief_ready", "item": "PF-1", "row": "R1"},
            {"time": "2026-01-01T00:01:00Z", "step": "dispatch.verify", "item": "PF-1", "row": "R1", "seconds": 30.04},
            {"time": "2026-01-01T00:02:00Z", "step": "dispatch.verify", "item": "PF-1", "row": "R1", "seconds": 10},
            {"time": "2026-01-01T00:03:00Z", "step": "dispatch.verify", "item": "PF-1", "row": "R2", "seconds": 5},
        ]
        t = timing.row_summary(recs, "PF-1", "R1")
        self.assertEqual(t["wall_s"], 120)
        self.assertEqual(t["steps"], {"dispatch.verify": 40.0})
        self.assertEqual(t["marks"], ["lead.brief_ready"])
        self.assertIsNone(timing.row_summary(recs, "PF-1", "R9"))


    def test_item_summary_and_compare(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import timing
        def m(t, step, item, row):
            return {"time": f"2026-01-01T00:{t:02d}:00Z", "kind": "mark", "step": step, "item": item, "row": row}
        recs = [
            m(0, "lead.dev_spawned", "PF-1", "R1"), m(10, "lead.dev_done", "PF-1", "R1"),
            {"time": "2026-01-01T00:12:00Z", "step": "dispatch.verify", "item": "PF-1", "row": "R1", "seconds": 100},
            m(13, "lead.user_asked", "PF-1", "R1"), m(15, "lead.user_answered", "PF-1", "R1"),
            {"time": "2026-01-01T00:16:00Z", "step": "dispatch.integrate", "item": "PF-1", "row": "R1", "seconds": 40},
            m(20, "lead.dev_spawned", "PF-2", "R1"), m(22, "lead.dev_done", "PF-2", "R1"),
            {"time": "2026-01-01T00:23:00Z", "step": "dispatch.verify", "item": "PF-2", "row": "R1", "seconds": 60},
            {"time": "2026-01-01T00:24:00Z", "step": "dispatch.integrate", "item": "PF-2", "row": "R1", "seconds": 10},
        ]
        s = timing.item_summary(recs, "PF-1")
        self.assertEqual(s["rows"], [{"row": "R1", "author_s": 600, "verify_s": 100, "integrate_s": 40,
                                      "user_wait_s": 120, "wall_s": 960}])
        c = timing.compare(recs, "PF-1", "PF-2")
        self.assertEqual(c["delta_mean_s"], {"author_s": -480, "verify_s": -40, "integrate_s": -30,
                                             "user_wait_s": -120, "wall_s": -720})


class HarnessTimeTest(Base):
    """Learning 2026-12-13: timings without an item id, no author time without lead marks, authors that sat unseen."""

    def test_cli_ids_both_forms(self):
        self.assertEqual(fl.cli_ids(["verify", "R040-1", "R2"]), ("R040-1", "R2"))
        self.assertEqual(fl.cli_ids(["verify", "PF-1", "R12"]), ("PF-1", "R12"))
        self.assertEqual(fl.cli_ids(["integrate", "R040-2"]), ("R040-2", ""))
        self.assertEqual(fl.cli_ids(["stalled"]), ("", ""))

    def test_summary_without_lead_marks(self):
        import timing
        recs = [
            {"time": "2026-01-01T00:00:00Z", "step": "dispatch.start", "item": "R040-1", "row": "R1", "seconds": 1},
            {"time": "2026-01-01T00:12:00Z", "step": "verify.proof", "item": "R040-1", "row": "R1", "seconds": 120},
            {"time": "2026-01-01T00:13:00Z", "step": "verify.proof.test", "item": "R040-1", "row": "R1", "seconds": 50},
            {"time": "2026-01-01T00:13:00Z", "step": "verify.verifier_call", "item": "R040-1", "row": "R1", "seconds": 60},
            {"time": "2026-01-01T00:14:00Z", "step": "integrate.gate", "item": "R040-1", "row": "R1", "seconds": 2},
        ]
        row = timing.item_summary(recs, "R040-1")["rows"][0]
        self.assertEqual((row["author_s"], row["verify_s"], row["integrate_s"]), (600, 180, 2))
        marked = recs + [{"time": "2026-01-01T00:01:00Z", "kind": "mark", "step": "lead.dev_spawned", "item": "R040-1", "row": "R1"},
                         {"time": "2026-01-01T00:05:00Z", "kind": "mark", "step": "lead.dev_done", "item": "R040-1", "row": "R1"}]
        self.assertEqual(timing.item_summary(marked, "R040-1")["rows"][0]["author_s"], 240)

    def test_stall_state(self):
        sys.path.insert(0, str(SRC / "tools"))
        import dispatch
        self.assertEqual(dispatch.stall_state(0, 0, 300, 10), (False, "running 5 min, no file changed since the start"))
        self.assertTrue(dispatch.stall_state(0, 2, 900, 10)[0])       # checkout times only: nothing written
        self.assertEqual(dispatch.stall_state(0, 840, 900, 10), (False, "running 15 min, last file change 1 min ago"))
        self.assertTrue(dispatch.stall_state(0, 60, 3600, 10)[0])     # wrote once, then quiet for an hour

    def test_stalled_command(self):
        r = self.r
        self.assertIn("no packet is running", self.ok(r.tool("dispatch.py", "stalled")))
        wt = self.start_row()
        self.assertIn("PF-1/R1: running 0 min", self.ok(r.tool("dispatch.py", "stalled")))
        old = dt.datetime.now().timestamp() - 3600
        for d, dirs, files in os.walk(wt):
            dirs[:] = [x for x in dirs if x != ".git"]
            for f in files:
                os.utime(os.path.join(d, f), (old, old))
        st = r.root / ".factory/state/rows.json"
        rows = json.loads(st.read_text(encoding="utf-8"))
        rows["PF-1/R1"]["updated"] = dt.datetime.fromtimestamp(old).astimezone().isoformat(timespec="seconds")
        st.write_text(json.dumps(rows), encoding="utf-8")
        self.refused(r.tool("dispatch.py", "stalled"), "STALLED")
        self.ok(r.tool("dispatch.py", "stalled", "--minutes", "90"))


class LifecycleTest(unittest.TestCase):
    """Checks for the community and automation files (docs/SDLC.md)."""
    ROOT = Path(__file__).resolve().parents[2]

    def test_ship_version_gap(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import ship
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(ship.version_gap(d, "0.3.0"))
            (Path(d) / "Cargo.toml").write_text('[workspace.package]\nversion = "0.2.0"\n', encoding="utf-8")
            self.assertIn("is 0.2.0, not 0.3.0", ship.version_gap(d, "0.3.0"))
            self.assertIsNone(ship.version_gap(d, "0.2.0"))

    def test_ship_browser_gap(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import ship
        import browser_check as bc
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(ship.browser_gap(d, ["crates/pfarm/src/store.rs", "Cargo.toml"], "0.5.1"))
            for f in ("crates/pfarm/src/web.rs", "crates/pfarm/templates/login.html"):
                self.assertIn("no browser run", ship.browser_gap(d, [f], "0.5.1"))
            rec = Path(d) / "docs/prd/browser/v0.5.1.md"
            rec.parent.mkdir(parents=True)
            good = {"login_page": "/login | Password", "after_login": "/health | Health", "password_form": "/settings | wrong",
                    "trends_form": "/trends?range=28d&dir=both | Trends", "after_logout": "/login | Password"}
            refused = good | {"after_login": "/login | Request refused."}
            self.assertEqual(bc.judge(good), [])
            self.assertTrue(bc.judge(refused), "the v0.5.0 failure must be a fail")
            self.assertTrue(bc.judge(good | {"password_form": "/settings/password | Request refused."}))
            self.assertTrue(bc.judge({}))
            self.assertTrue(bc.judge(good | {"trends_form": "no trends form"}), "a missing Trends GET form must be a fail")
            self.assertTrue(bc.judge(good | {"trends_form": "/login | Password"}))
            dev = {"devices_page": "/devices | /devices/d1", "device_page": "/devices/d1 | Printer",
                   "device_label_before": "Printer", "device_rename": f"/devices/d1 | label={bc.RENAME_TO}",
                   "device_revert": "/devices/d1 | label=Printer"}
            self.assertEqual(bc.judge(good | dev), [], "the device steps pass")
            self.assertTrue(bc.judge(good | dev | {"devices_page": "/devices | no device"}), "no device must be a fail")
            self.assertTrue(bc.judge(good | dev | {"device_rename": "/devices/d1 | label=Printer"}))
            self.assertTrue(bc.judge(good | dev | {"device_revert": f"/devices/d1 | label={bc.RENAME_TO}"}),
                            "a revert that kept the new name must be a fail")
            self.assertTrue(bc.judge(good | dev | {"device_revert": "no revert form"}))
            self.assertTrue(bc.judge(good | {"devices_page": "/login | Password"}), "device steps present are judged")
            self.assertEqual(bc.judge(good | {"plain_http": "301 | https://127.0.0.1:18445/"}), [])
            for bad_plain in ("400 | ", "301 | http://127.0.0.1:18445/", "no HTTP answer | 7 bytes", "error | TimeoutError"):
                self.assertTrue(bc.judge(good | {"plain_http": bad_plain}), f"plain http {bad_plain!r} must be a fail")
            import socket as _s, threading
            srv = _s.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
            def answer():
                c, _ = srv.accept(); c.recv(4096)
                c.sendall(b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://192.0.2.1:8443/\r\nContent-Length: 0\r\n\r\n"); c.close()
            t = threading.Thread(target=answer); t.start()
            self.assertEqual(bc.plain_http_probe(srv.getsockname()[1]), "301 | https://192.0.2.1:8443/")
            t.join(); srv.close()
            rec.write_text(bc.record(refused, bc.judge(refused), "0.5.1"), encoding="utf-8")
            self.assertIn("not a pass", ship.browser_gap(d, ["crates/pfarm/src/web.rs"], "0.5.1"))
            rec.write_text(bc.record(good, [], "0.5.1"), encoding="utf-8")
            self.assertIsNone(ship.browser_gap(d, ["crates/pfarm/src/web.rs"], "0.5.1"))
            self.assertIn("no browser run", ship.browser_gap(d, ["crates/pfarm/src/web.rs"], "0.5.2"))

    def test_repo_settings_shape(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import repo_settings as rs
        names = [n for n, _, _ in rs.LABELS]
        self.assertEqual(len(names), len(set(names)))
        for _, colour, text in rs.LABELS:
            self.assertRegex(colour, r"^[0-9a-f]{6}$")
            self.assertLessEqual(len(text), 100)
        for r in rs.RULESETS:
            self.assertEqual(r["enforcement"], "active")
            self.assertTrue(r["rules"])
        # a live ruleset is in sync only when it has every wanted value; fields GitHub adds are ignored
        want = rs.RULESETS[1]
        live = json.loads(json.dumps(want)) | {"id": 7, "source_type": "Repository"}
        live["rules"][1]["parameters"]["do_not_enforce_on_create"] = False
        live["rules"].reverse()
        self.assertTrue(rs.covers(live, want))
        live["rules"][0]["parameters"]["required_status_checks"] = [{"context": "ci"}]
        self.assertFalse(rs.covers(live, want), "a dropped required check must be reported")
        self.assertFalse(rs.covers(json.loads(json.dumps(want)) | {"bypass_actors": []}, want))
        self.assertFalse(rs.covers(json.loads(json.dumps(want)) | {"conditions": rs.TAGS}, want))
        # the history and fixed-tag rulesets have no bypass at all
        self.assertEqual([r["name"] for r in rs.RULESETS if not r["bypass_actors"]], ["main: history", "release tags: fixed"])

    def test_workflows_pinned_and_least_privilege(self):
        wf = sorted((self.ROOT / ".github/workflows").glob("*.yml"))
        self.assertTrue(wf)
        for p in wf:
            text = p.read_text(encoding="utf-8")
            self.assertRegex(text, r"(?m)^permissions:", f"{p.name}: no top-level permissions")
            for m in re.finditer(r"(?m)^\s*(?:- )?uses:\s*(\S+)", text):
                ref = m.group(1)
                if ref.startswith("./"):
                    continue
                self.assertRegex(ref, r"@[0-9a-f]{40}$", f"{p.name}: {ref} is not pinned to a commit")
            # no privileged pull request trigger: GitHub blocks it on public repositories, and so do we
            self.assertNotRegex(text, r"(?m)^\s*pull_request_target\s*:", f"{p.name}: uses pull_request_target")
            # the write-all token is never asked for
            self.assertNotIn("write-all", text)
        # labels used by issue forms and the labeler exist in the settings (or are GitHub defaults)
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import repo_settings as rs
        known = {n for n, _, _ in rs.LABELS} | {"bug", "enhancement", "documentation"}
        used = set()
        for p in (self.ROOT / ".github/ISSUE_TEMPLATE").glob("*.yml"):
            m = re.search(r"(?m)^labels:\s*\[(.*)\]", p.read_text(encoding="utf-8"))
            if m:
                used |= {x.strip().strip('"') for x in m.group(1).split(",")}
        for line in (self.ROOT / ".github/labeler.yml").read_text(encoding="utf-8").splitlines():
            if line and not line.startswith((" ", "#")):
                used.add(line.rstrip(":").strip('"'))
        self.assertFalse(used - known, f"labels not in tools/repo_settings.py: {used - known}")

    def test_restricted_label_follows_high_risk_paths(self):
        # the labeler's "restricted" class and the gate's high-risk list are the same list
        text = (self.ROOT / ".github/labeler.yml").read_text(encoding="utf-8")
        m = re.search(r"(?ms)^restricted:.*?any-glob-to-any-file:\s*(\[.*?\])", text)
        self.assertTrue(m, "labeler.yml has no restricted class")
        risk = fl.load_yaml(self.ROOT / "config/risk-paths.yaml")["high_risk"]
        self.assertEqual(sorted(json.loads(m.group(1))), sorted(risk))
        # the command file CI runs is itself a restricted path, so a pull request cannot quietly weaken its checks
        self.assertIn("tools/dev.py", risk)
        ci = (self.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for step in ("fmt", "lint", "test"):
            self.assertIn(f"tools/dev.py {step}", ci)

    def test_dev_commands(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import contextlib
        import io
        import dev
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(dev.main(["nope"]), 2)
            self.assertEqual(dev.main([]), 2)
        self.assertIn("dev.py check", err.getvalue())
        self.assertEqual(dev.GROUPS["check"], ["fmt", "lint", "test"])
        for name in dev.GROUPS["all"]:
            self.assertIn(name, dev.STEPS)
        self.assertIn("--locked", dev.STEPS["test"][0])
        self.assertEqual(dev.STEPS["lint"][0][-2:], ["-D", "warnings"])

    def test_reconcile(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import reconcile as rc
        item = lambda title, status: {"id": "R020-9", "title": title, "status": status, "rows": []}
        issue = lambda n, state, *labels: {"number": n, "state": state, "labels": list(labels)}
        # in agreement
        self.assertEqual(rc.compare([item("Thing (#7)", "in work")], [issue(7, "OPEN", "accepted")]), [])
        self.assertEqual(rc.compare([item("Thing (#7)", "shipped")], [issue(7, "CLOSED")]), [])
        self.assertEqual(rc.compare([item("Old thing", "shipped")], []), [])
        self.assertEqual(rc.compare([item("Thing (#7)", "decided")], None), [])
        # drift, one case each
        self.assertIn("has no issue", rc.compare([item("Thing", "decided")], [])[0])
        self.assertIn("has no issue", rc.compare([item("Thing", "decided")], None)[0])
        self.assertIn("not an issue", rc.compare([item("Thing (#7)", "decided")], [])[0])
        self.assertIn("is closed", rc.compare([item("Thing (#7)", "in work")], [issue(7, "CLOSED", "accepted")])[0])
        self.assertIn("not the label accepted", rc.compare([item("Thing (#7)", "in work")], [issue(7, "OPEN")])[0])
        self.assertIn("close #7", rc.compare([item("Thing (#7)", "built")], [issue(7, "OPEN", "accepted")])[0])
        self.assertIn("still open", rc.compare([item("Thing (#7)", "shipped")], [issue(7, "OPEN", "accepted")])[0])
        # an accepted issue whose work has not started is a note, not drift
        self.assertEqual(rc.compare([], [issue(8, "OPEN", "accepted")]), [])
        self.assertEqual(rc.queued([], [issue(8, "OPEN", "accepted"), issue(9, "CLOSED", "accepted")]), [8])
        self.assertEqual(rc.queued([item("Thing (#8)", "decided")], [issue(8, "OPEN", "accepted")]), [])
        self.assertEqual(rc.queued([], None), [])
        self.assertEqual(rc.compare([], [issue(8, "OPEN", "needs-triage"), issue(9, "CLOSED", "accepted")]), [])
        # version proposal: SemVer, a breaking change before 1.0 raises the minor number
        self.assertEqual(rc.propose_version("0.2.0", {"bug"}), "0.2.1")
        self.assertEqual(rc.propose_version("0.2.3", {"enhancement", "bug"}), "0.3.0")
        self.assertEqual(rc.propose_version("0.2.3", {"breaking"}), "0.3.0")
        self.assertEqual(rc.propose_version("1.4.2", {"breaking", "enhancement"}), "2.0.0")
        self.assertEqual(rc.propose_version("1.4.2", set()), "1.4.3")

    def test_release_workflow_jobs(self):
        text = (self.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        jobs = dict(re.findall(r"(?ms)^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)", text.split("\njobs:\n", 1)[1]))
        self.assertEqual(sorted(jobs), ["announce", "build", "check", "publish", "verify"])
        # the release is checked after it is published, and issues are told only after that check
        self.assertIn("publish", re.search(r"needs: \[(.*?)\]", jobs["verify"]).group(1))
        self.assertIn("verify", re.search(r"needs: \[(.*?)\]", jobs["announce"]).group(1))
        self.assertIn("gh attestation verify", jobs["verify"])
        # only the publish job can write to the repository; jobs that write elsewhere check out no code
        for name, body in jobs.items():
            self.assertEqual("contents: write" in body, name == "publish", name)
            if name in ("verify", "announce"):
                self.assertNotIn("actions/checkout", body, name)
        self.assertNotIn("contents: write", jobs["announce"])
        # the announcement is repeated only if the workflow itself has not made it: other people's text does not count
        self.assertIn('github-actions[bot]', jobs["announce"])
        # backticks inside double quotes would run as commands in the summary step
        ci = (self.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotRegex(ci, r'echo "[^"\n]*`')

    def test_issue_forms(self):
        forms = sorted((self.ROOT / ".github/ISSUE_TEMPLATE").glob("*.yml"))
        names = [p.stem for p in forms]
        for want in ("bug", "feature", "improvement", "docs", "idea"):
            self.assertIn(want, names)
        for p in forms:
            if p.stem == "config":
                continue
            text = p.read_text(encoding="utf-8")
            self.assertIn("needs-triage", text, f"{p.name}: new issues must wait for triage")
            self.assertIn("Remove private network details", text, f"{p.name}: no privacy notice")

    def test_markdown_links_resolve(self):
        # relative links in the tracked reader-facing Markdown files point at files that exist
        r = subprocess.run(["git", "-C", str(self.ROOT), "ls-files", "*.md"], capture_output=True, text=True, encoding="utf-8")
        files = [f for f in r.stdout.split("\n") if f and not f.startswith((".claude/", "docs/briefs/", "docs/prd/", "tools/"))]
        self.assertTrue(files)
        broken = []
        for f in files:
            text = (self.ROOT / f).read_text(encoding="utf-8")
            text = re.sub(r"(?s)```.*?```", "", text)
            text = re.sub(r"`[^`\n]*`", "", text)
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z][a-z0-9+.-]*:|#", target):
                    continue
                path = target.split("#", 1)[0]
                if not (self.ROOT / f).parent.joinpath(path).exists():
                    broken.append(f"{f}: {target}")
        self.assertFalse(broken, "broken links: " + "; ".join(broken))


if __name__ == "__main__":
    unittest.main()
