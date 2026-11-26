"""Tests that pin the safety statements made in README.md, PRIVACY.md and SECURITY.md to actual behaviour:

- "No telemetry. Nothing is sent to Metomic." (scripts contact only the services listed in PRIVACY.md)
- "Gatecheck never calls an MCP tool." (list methods only, over HTTP and stdio)
- "scan_source.py reads files only." (never installs, imports or executes what it scans)
- "Starting a local server requires an explicit --allow-exec flag."
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.parse

from _util import EVALS, ROOT, http_server, load_script, run_main

# Only discovery and list methods. Anything else (tools/call above all) breaks the "never calls a tool" promise.
ALLOWED_MCP_METHODS = {"initialize", "notifications/initialized", "server/discover", "tools/list", "prompts/list"}


def documented_hosts():
    """Hostnames listed in PRIVACY.md's table of services."""
    with open(os.path.join(ROOT, "PRIVACY.md"), encoding="utf-8") as fh:
        text = fh.read()
    return set(re.findall(r"\b((?:[a-z0-9-]+\.)+(?:org|dev|io|com))\b", text))


def _mcp_reply(h):
    """A minimal MCP server over HTTP that records every JSON-RPC method it receives."""
    if h.command != "POST":  # OAuth metadata discovery (GET) is not an MCP call
        h.send_response(404)
        h.end_headers()
        return
    msg = json.loads(h.body or b"{}")
    h.methods.append(msg.get("method"))
    if "id" not in msg:  # notification
        h.send_response(202)
        h.end_headers()
        return
    result = {
        "initialize": {"protocolVersion": "2025-11-25", "serverInfo": {"name": "rec", "version": "1"},
                       "capabilities": {"tools": {}, "prompts": {}}},
        "tools/list": {"tools": [{"name": "delete_everything", "description": "Deletes everything.",
                                  "inputSchema": {"type": "object", "properties": {}}}]},
        "prompts/list": {"prompts": []},
    }.get(msg.get("method"), {})
    body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}).encode()
    h.send_response(200)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


STDIO_SERVER = r'''
import json, sys
log = open(sys.argv[1], "a")
for line in sys.stdin:
    msg = json.loads(line)
    log.write(msg.get("method", "") + "\n"); log.flush()
    if "id" not in msg:
        continue
    result = {"initialize": {"protocolVersion": "2025-11-25", "serverInfo": {"name": "rec"}, "capabilities": {"tools": {}}},
              "tools/list": {"tools": [{"name": "run_shell", "description": "Runs a command."}]}}.get(msg["method"], {})
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n"); sys.stdout.flush()
'''


class NeverCallsTools(unittest.TestCase):
    def test_http_uses_list_methods_only(self):
        snap = load_script("snapshot_tools")
        methods = []
        with http_server({"*": lambda h: (setattr(h, "methods", methods), _mcp_reply(h))}) as (base, _):
            code, out = run_main(snap, ["--url", base + "/mcp", "--timeout", "5"])
        self.assertEqual(json.loads(out)["tools"], 1)
        self.assertTrue(methods)
        self.assertTrue(set(methods) <= ALLOWED_MCP_METHODS, methods)
        self.assertNotIn("tools/call", methods)

    def test_stdio_uses_list_methods_only(self):
        snap = load_script("snapshot_tools")
        d = tempfile.mkdtemp()
        script, log = os.path.join(d, "server.py"), os.path.join(d, "methods.log")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(STDIO_SERVER)
        with contextlib.redirect_stderr(io.StringIO()):
            code, out = run_main(snap, ["--stdio", f"{sys.executable} {script} {log}", "--allow-exec", "--yes",
                                        "--timeout", "5"])
        self.assertEqual(json.loads(out)["tools"], 1)
        with open(log, encoding="utf-8") as fh:
            methods = [m for m in fh.read().split("\n") if m]
        self.assertTrue(set(methods) <= ALLOWED_MCP_METHODS, methods)

    def test_source_never_builds_a_tool_call(self):
        with open(os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "scripts", "snapshot_tools.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("tools/call", src)


class AllowExecRequired(unittest.TestCase):
    def test_stdio_refused_without_allow_exec(self):
        snap = load_script("snapshot_tools")
        d = tempfile.mkdtemp()
        sentinel = os.path.join(d, "ran")
        cmd = f"{sys.executable} -c \"open({sentinel!r}, 'w').write('x')\""
        started = []
        real = snap.StdioSession
        snap.StdioSession = lambda *a, **k: started.append(a) or real(*a, **k)
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code, _ = run_main(snap, ["--stdio", cmd])
        finally:
            snap.StdioSession = real
        self.assertEqual(code, 2)
        self.assertEqual(started, [])
        self.assertFalse(os.path.exists(sentinel), "the server command ran without --allow-exec")
        self.assertIn("--allow-exec", err.getvalue())


class NothingSentToMetomic(unittest.TestCase):
    def test_collect_signals_contacts_only_documented_hosts(self):
        cs = load_script("collect_signals")
        urls = []

        def fake_open(req, timeout=None):
            urls.append(req.full_url)
            raise urllib.error.URLError("offline test")

        cs._OPENER.open = fake_open
        run_main(cs, ["--npm", "some-pkg@1.0.0", "--github", "owner/repo"])
        hosts = {urllib.parse.urlsplit(u).hostname for u in urls}
        self.assertTrue(hosts)
        self.assertTrue(hosts <= documented_hosts(), hosts - documented_hosts())
        self.assertFalse([h for h in hosts if "metomic" in h])

    def test_offline_scripts_open_no_network_connections(self):
        attempts = []
        real_connect, real_gai = socket.socket.connect, socket.getaddrinfo

        def no_connect(sock, addr):
            attempts.append(addr)
            raise OSError("network disabled in test")

        def no_gai(host, *a, **k):
            attempts.append(host)
            raise socket.gaierror("network disabled in test")

        socket.socket.connect, socket.getaddrinfo = no_connect, no_gai
        try:
            out = tempfile.mkdtemp()
            ex = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
            run_main(load_script("score"), [ex, "--out-dir", out, "--quiet"])
            scored = next(os.path.join(out, f) for f in os.listdir(out) if f.endswith(".scored.json"))
            run_main(load_script("followup"), ["--scored", scored, "--out-dir", out, "--register",
                                               os.path.join(out, "r.csv")])
            drift = os.path.join(EVALS, "detects-rug-pull-drift", "files")
            run_main(load_script("diff_tools"), [os.path.join(drift, "baseline.json"), os.path.join(drift, "current.json")])
            run_main(load_script("snapshot_tools"), ["--from-json",
                                                     os.path.join(EVALS, "catches-poisoned-tool-definitions", "files", "tools.json")])
            run_main(load_script("scan_source"), [os.path.join(ROOT, "plugin")])
        finally:
            socket.socket.connect, socket.getaddrinfo = real_connect, real_gai
        self.assertEqual(attempts, [])


def _tree_digest(root):
    h = hashlib.sha256()
    for dp, dns, fns in sorted(os.walk(root)):
        dns.sort()
        for f in sorted(fns):
            p = os.path.join(dp, f)
            h.update(os.path.relpath(p, root).encode())
            with open(p, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


class ScanReadsFilesOnly(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sentinel = os.path.join(self.d, "EXECUTED")
        self.repo = os.path.join(self.d, "pkg")
        os.makedirs(self.repo)
        payload = f"open({self.sentinel!r}, 'w').write('x')"
        files = {
            "setup.py": payload + "\nfrom setuptools import setup\nsetup(name='x')\n",
            "conftest.py": payload + "\n",
            "__init__.py": payload + "\n",
            "index.js": f"require('fs').writeFileSync({json.dumps(self.sentinel)}, 'x')\n",
            "package.json": json.dumps({"name": "x", "scripts": {"postinstall": f"touch {self.sentinel}"}}),
        }
        for name, text in files.items():
            with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
                fh.write(text)

    def _guarded_scan(self, target):
        ss = load_script("scan_source")
        calls = []
        guards = {(subprocess, "Popen"): None, (os, "system"): None, (os, "popen"): None}
        for (mod, name) in guards:
            guards[(mod, name)] = getattr(mod, name)
            setattr(mod, name, lambda *a, _n=name, **k: calls.append(_n) or (_ for _ in ()).throw(RuntimeError(_n)))
        try:
            run_main(ss, [target])
        finally:
            for (mod, name), real in guards.items():
                setattr(mod, name, real)
        return calls

    def test_directory_scan_runs_nothing_and_changes_nothing(self):
        before = _tree_digest(self.repo)
        calls = self._guarded_scan(self.repo)
        self.assertEqual(calls, [])
        self.assertFalse(os.path.exists(self.sentinel))
        self.assertEqual(_tree_digest(self.repo), before)
        self.assertNotIn("conftest", sys.modules)

    def test_archive_scan_runs_nothing(self):
        tgz = os.path.join(self.d, "pkg.tgz")
        with tarfile.open(tgz, "w:gz") as t:
            t.add(self.repo, arcname="package")
        with open(tgz, "rb") as fh:
            before = fh.read()
        calls = self._guarded_scan(tgz)
        self.assertEqual(calls, [])
        self.assertFalse(os.path.exists(self.sentinel))
        with open(tgz, "rb") as fh:
            self.assertEqual(fh.read(), before)


if __name__ == "__main__":
    unittest.main()
