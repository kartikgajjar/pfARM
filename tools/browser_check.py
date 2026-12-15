#!/usr/bin/env python3
"""A real browser through the console's forms (Chrome DevTools Protocol, standard library only).

Why: v0.5.0 shipped with a login no browser could pass (issue #8). The tests set the request headers by hand; what
a browser really sends was never looked at. ship.py asks for the record this writes when console pages changed.

usage: browser_check.py --url https://127.0.0.1:PORT --password-env NAME [--browser EXE] [--version X.Y.Z]
                        [--serve PFARM_EXE --config FILE]

Run it against a console started on this machine from the build to ship (never against a router):
  target/debug/pfarm serve --config <file with listen, state_dir and hash_file in a scratch folder>
The password is read from the environment variable named by --password-env. With --version the record
docs/prd/browser/vX.Y.Z.md is written. Exit 0 when every step passed.
"""
import argparse
import base64
import datetime as dt
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

BROWSERS = ["C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
            "C:/Program Files/Google/Chrome/Application/chrome.exe", "microsoft-edge", "google-chrome", "chromium"]


def ws_connect(url):
    rest = url[len("ws://"):]
    hostport, path = rest.split("/", 1)
    host, port = hostport.split(":")
    s = socket.create_connection((host, int(port)), timeout=20)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    if b" 101 " not in buf.split(b"\r\n")[0]:
        raise SystemExit("no websocket: " + buf[:200].decode("latin1"))
    return s

def ws_send(s, text):
    data = text.encode()
    mask = os.urandom(4)
    n = len(data)
    head = b"\x81" + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n))
    s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

def rd(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c:
            raise SystemExit("socket closed")
        out += c
    return out

def ws_recv(s):
    text = b""
    while True:
        b0, b1 = rd(s, 2)
        n = b1 & 0x7f
        if n == 126:
            n = struct.unpack(">H", rd(s, 2))[0]
        elif n == 127:
            n = struct.unpack(">Q", rd(s, 8))[0]
        text += rd(s, n)
        if b0 & 0x80:
            return text.decode("utf-8", "replace")

class Tab:
    def __init__(self, s):
        self.s, self.i = s, 0
    def call(self, method, **params):
        self.i += 1
        ws_send(self.s, json.dumps({"id": self.i, "method": method, "params": params}))
        while True:
            m = json.loads(ws_recv(self.s))
            if m.get("id") == self.i:
                return m.get("result", m)
    def js(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True)
        return r.get("result", {}).get("value")


def find_browser(given):
    for b in ([given] if given else BROWSERS):
        if b and (Path(b).exists() or shutil.which(b)):
            return b
    raise SystemExit("no Edge or Chrome found: give --browser")


def judge(res: dict) -> list[str]:
    """The steps that failed; empty when the run passed."""
    bad = []
    if not str(res.get("login_page", "")).startswith("/login"):
        bad.append("the login page did not load")
    after = str(res.get("after_login", ""))
    if after.startswith("/login") or "refused" in after.lower() or not after:
        bad.append("the login form was not accepted")
    pw = str(res.get("password_form", ""))
    if "refused" in pw.lower():
        bad.append("the password form was refused before its own checks")
    trends = str(res.get("trends_form", ""))
    if not trends.startswith("/trends?") or "refused" in trends.lower():
        bad.append("the Trends GET form (range and direction) did not load its page")
    if not str(res.get("after_logout", "")).startswith("/login"):
        bad.append("logout did not return to the login page")
    bad += judge_devices(res)
    bad += judge_plain(res)
    return bad


def plain_http_probe(port: int) -> str:
    """A plain-HTTP request on the TLS console port (#13: Safari showed "cannot parse response").
    Returns "<status code> | <Location>", or what went wrong."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 8192:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        return f"error | {e.__class__.__name__}"
    lines = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if not lines[0].startswith("HTTP/1.") or len(parts) < 2:
        return f"no HTTP answer | {len(data)} bytes"
    loc = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("location:")), "")
    return f"{parts[1]} | {loc}"


def judge_plain(res: dict) -> list[str]:
    """The plain-HTTP step (R090-1), judged when the run has it: a record from before v0.9.1 has none."""
    if "plain_http" not in res:
        return []
    code, _, loc = str(res["plain_http"]).partition(" | ")
    if code != "301" or not loc.startswith("https://"):
        return ["plain http on the console port did not redirect to https (301, Location https://)"]
    return []


RENAME_TO = "pfARM browser check"


def judge_devices(res: dict) -> list[str]:
    """The device steps (R080-1 R4), judged when the run has them: a record from before v0.9.0 has none."""
    if "devices_page" not in res:
        return []
    bad = []
    page = str(res.get("devices_page", ""))
    if not page.startswith("/devices |") or page.endswith("no device"):
        bad.append("the Devices page did not load or listed no device")
    if not str(res.get("device_page", "")).startswith("/devices/"):
        bad.append("the device detail page did not load from the Devices table")
    if not str(res.get("device_rename", "")).endswith(f"| label={RENAME_TO}"):
        bad.append("the rename form did not save the new name")
    before = str(res.get("device_label_before", ""))
    revert = str(res.get("device_revert", ""))
    if not revert.startswith("/devices/") or not revert.endswith(f"| label={before}"):
        bad.append("Revert did not give the old name back")
    return bad


def drive(exe, url, password, port=19333):
    prof = tempfile.mkdtemp(prefix="pf-browser-")
    p = subprocess.Popen([exe, "--headless=new", "--disable-gpu", "--no-first-run", "--ignore-certificate-errors",
                          f"--remote-debugging-port={port}", "--remote-allow-origins=*", f"--user-data-dir={prof}",
                          "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        tabs = []
        for _ in range(40):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=2))
                if any(t.get("type") == "page" for t in tabs):
                    break
            except OSError:
                pass
            time.sleep(0.5)
        page = next((t for t in tabs if t.get("type") == "page"), None)
        if not page:
            raise SystemExit("the browser did not start")
        t = Tab(ws_connect(page["webSocketDebuggerUrl"]))
        where = "location.pathname + ' | ' + document.body.innerText.slice(0, 200).replace(/\\s+/g, ' ')"
        res = {"browser": json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version"))["Browser"]}
        t.call("Page.enable")
        t.call("Page.navigate", url=url + "/login")
        time.sleep(2.5)
        res["login_page"] = t.js(where)
        t.js(f"document.querySelector('input[type=password]').value = {json.dumps(password)}; document.forms[0].submit(); 1")
        time.sleep(3)
        res["after_login"] = t.js(where)
        # a form behind the login, with a wrong current password: it must reach its own check, not the 403
        t.call("Page.navigate", url=url + "/settings")
        time.sleep(2)
        res["password_form"] = t.js(
            "(function(){var f=[...document.forms].find(f=>/password/.test(f.action)); if(!f) return 'no password form';"
            "f.querySelectorAll('input[type=password]').forEach(i=>i.value='wrong-value-for-the-check'); f.submit(); return 'submitted';})()")
        if res["password_form"] == "submitted":
            time.sleep(4)
            res["password_form"] = t.js(where)
        # the Trends range/direction form is a GET form: it must reach /trends with its query, behind the login
        t.call("Page.navigate", url=url + "/trends")
        time.sleep(2)
        res["trends_form"] = t.js(
            "(function(){var f=[...document.forms].find(f=>f.method=='get'&&/trends/.test(f.action)); if(!f) return 'no trends form';"
            "var s=f.querySelector('select[name=range]'); if(s&&s.options.length>1) s.selectedIndex=s.options.length-1;"
            "f.submit(); return 'submitted';})()")
        if res["trends_form"] == "submitted":
            time.sleep(2.5)
            res["trends_form"] = t.js("location.pathname + location.search + ' | ' + document.body.innerText.slice(0, 120).replace(/\\s+/g, ' ')")
        # the device pages (R080-1 R4): the first device in the table, a rename, then Revert of that rename
        t.call("Page.navigate", url=url + "/devices")
        time.sleep(2)
        res["devices_page"] = t.js(
            "(function(){var a=document.querySelector('table.devices a[href^=\"/devices/\"]');"
            "return location.pathname + ' | ' + (a ? a.getAttribute('href') : 'no device');})()")
        href = str(res["devices_page"]).split(" | ", 1)[-1]
        if href.startswith("/devices/"):
            t.js("document.querySelector('table.devices a[href^=\"/devices/\"]').click(); 1")
            time.sleep(2)
            res["device_page"] = t.js(where)
            label = "(function(){var f=[...document.forms].find(f=>/\\/rename$/.test(f.action));" \
                    "var i=f&&f.querySelector('input[type=text][name=label]'); return i ? i.value : 'no rename form';})()"
            res["device_label_before"] = t.js(label)
            t.js("(function(){var f=[...document.forms].find(f=>/\\/rename$/.test(f.action));"
                 f"f.querySelector('input[name=label]').value={json.dumps(RENAME_TO)}; f.submit(); return 1;}})()")
            time.sleep(2.5)
            res["device_rename"] = t.js(f"location.pathname + ' | label=' + {label}")
            res["device_revert"] = t.js(
                "(function(){var f=[...document.forms].find(f=>/\\/revert$/.test(f.action));"
                "if(!f) return 'no revert form'; f.submit(); return 'submitted';})()")
            if res["device_revert"] == "submitted":
                time.sleep(2.5)
                res["device_revert"] = t.js(f"location.pathname + ' | label=' + {label}")
        res["logout"] = t.js(
            "(function(){var f=[...document.forms].find(f=>/logout/.test(f.action)); if(!f) return 'no logout form';"
            "f.submit(); return 'submitted';})()")
        time.sleep(2.5)
        res["after_logout"] = t.js(where)
        return res
    finally:
        p.terminate()
        shutil.rmtree(prof, ignore_errors=True)


def record(res: dict, bad: list[str], version: str) -> str:
    rows = "\n".join(f"| {k} | {str(v).replace('|', '/')} |" for k, v in res.items())
    return (f"# Browser run v{version}\n\n"
            f"Date: {dt.date.today().isoformat()}. A console of this build, started on the lead's machine (not a router), "
            "driven by tools/browser_check.py: the browser itself sets every request header.\n\n"
            f"| Step | Seen |\n|---|---|\n{rows}\n\n"
            + ("Failed: " + "; ".join(bad) + "\n\n" if bad else "")
            + f"Result: {'fail' if bad else 'pass'}\n")


def main():
    ap = argparse.ArgumentParser(prog="browser_check.py")
    ap.add_argument("--url", required=True)
    ap.add_argument("--password-env", required=True)
    ap.add_argument("--browser")
    ap.add_argument("--version")
    ap.add_argument("--serve", help="start this pfarm program for the run and stop it afterwards")
    ap.add_argument("--config", help="config file for --serve (listen on 127.0.0.1)")
    a = ap.parse_args()
    host = a.url.split("//", 1)[-1].split(":")[0].split("/")[0]
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("browser_check.py runs against a console on this machine only (127.0.0.1)")
    srv = None
    if a.serve:
        srv = subprocess.Popen([a.serve, "serve", "--config", a.config], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port = int(a.url.rsplit(":", 1)[-1].split("/")[0])
        for _ in range(50):  # until the console listens
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.2)
    try:
        res = drive(find_browser(a.browser), a.url.rstrip("/"), os.environ[a.password_env])
        res["plain_http"] = plain_http_probe(int(a.url.rsplit(":", 1)[-1].split("/")[0]))
    finally:
        if srv:
            srv.terminate()
    bad = judge(res)
    print(json.dumps(res, indent=1))
    if a.version:
        out = Path(__file__).resolve().parents[1] / "docs/prd/browser" / f"v{a.version}.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(record(res, bad, a.version), encoding="utf-8", newline="\n")
        print(f"wrote {out}")
    for b in bad:
        print(f"FAIL: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
