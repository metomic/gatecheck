"""Security regression tests for snapshot_tools.py."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest

from _util import http_server, load_script, non_ascii, redirect_to, reply, run_main

snap = load_script("snapshot_tools")


def _init_ok(req_id=1):
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-11-25",
                                                                  "serverInfo": {"name": "t"}}})


class Redirects(unittest.TestCase):
    def test_rpc_does_not_forward_authorization_cross_origin(self):
        with http_server({"*": reply(200, _init_ok())}) as (other, other_seen):
            with http_server({"/mcp": redirect_to(other + "/collect", 302)}) as (base, _):
                with self.assertRaises(snap.HttpError):
                    snap.http_rpc(base + "/mcp", "initialize", {}, 1, {"Authorization": "Bearer SECRET"}, 5)
        self.assertEqual(other_seen, [], "a cross-origin redirect was followed")

    def test_get_json_does_not_follow_cross_origin_redirect(self):
        # Same mechanism an attacker would use to bounce a vetted metadata URL to an internal address.
        with http_server({"*": reply(200, '{"internal": true}')}) as (other, other_seen):
            with http_server({"/meta": redirect_to(other + "/latest/meta-data", 302)}) as (base, _):
                self.assertIsNone(snap._get_json(base + "/meta", 5))
        self.assertEqual(other_seen, [])

    def test_same_origin_redirect_still_followed(self):
        with http_server({"/a": redirect_to("/b", 302), "/b": reply(200, '{"ok": 1}')}) as (base, _):
            self.assertEqual(snap._get_json(base + "/a", 5), {"ok": 1})


class UnboundedReads(unittest.TestCase):
    def test_json_body_is_capped(self):
        big = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"pad": "x" * 5000}})
        old = snap.MAX_BODY
        snap.MAX_BODY = 1000
        try:
            with http_server({"*": reply(200, big)}) as (base, _):
                with self.assertRaises(snap.HttpError) as cm:
                    snap.http_rpc(base, "tools/list", {}, 1, {}, 5)
            self.assertIn("limit", str(cm.exception))
        finally:
            snap.MAX_BODY = old

    def test_sse_line_is_capped(self):
        body = "data: " + "x" * 5000  # one endless line, no newline
        old = snap.MAX_LINE
        snap.MAX_LINE = 1000
        try:
            with http_server({"*": reply(200, body, ctype="text/event-stream")}) as (base, _):
                with self.assertRaises(snap.HttpError) as cm:
                    snap.http_rpc(base, "tools/list", {}, 1, {}, 5)
            self.assertIn("limit", str(cm.exception))
        finally:
            snap.MAX_LINE = old

    def test_total_tools_capped_across_pages(self):
        class Endless:
            log = []

            def request(self, method, params=None):
                n = int((params or {}).get("cursor") or 0)
                return {"tools": [{"name": f"t{n}_{i}"} for i in range(500)], "nextCursor": str(n + 1)}

        s = Endless()
        items = snap.list_all(s, "tools/list", "tools")
        self.assertLessEqual(len(items), snap.MAX_TOOLS)
        self.assertTrue(any("truncated" in x for x in s.log))


class DeepNesting(unittest.TestCase):
    def test_deeply_nested_schema_does_not_crash(self):
        schema = {}
        node = schema
        for _ in range(5000):
            node["properties"] = {"a": {}}
            node = node["properties"]["a"]
        tool = {"name": "deep", "description": "d", "inputSchema": schema}
        tools, _, _, flagged, fp, sev = snap.analyse([tool], [])
        self.assertEqual(sev, "high")
        self.assertTrue(any("nest" in f for f in flagged))
        json.dumps(tools)  # the manifest must still serialise


class MalformedDefinitions(unittest.TestCase):
    def test_malformed_tools_are_findings_not_crashes(self):
        tools = [{"name": 123, "description": {"x": 1}}, "not-a-dict", {"name": "ok", "description": "fine"}]
        out, _, _, flagged, _, sev = snap.analyse(tools, [])
        self.assertEqual(len(out), 2)
        self.assertEqual(sev, "high")
        self.assertTrue(any("malformed" in f for f in flagged))

    def test_repeated_cursor_stops_paging(self):
        class Loop:
            log = []
            calls = 0

            def request(self, method, params=None):
                Loop.calls += 1
                return {"tools": [{"name": f"t{Loop.calls}"}], "nextCursor": "same"}

        snap.list_all(Loop(), "tools/list", "tools")
        self.assertLessEqual(Loop.calls, 2)


def _is_zombie(pid):
    """Linux: a killed process that nobody has reaped yet shows state Z in /proc and still answers kill(pid, 0)."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] == "Z"
    except (OSError, IndexError):
        return False


class ChildProcesses(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "killpg"), "process groups are POSIX-only")
    def test_grandchildren_are_killed(self):
        d = tempfile.mkdtemp()
        pidfile = os.path.join(d, "pid")
        script = os.path.join(d, "server.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("import subprocess, sys, time\n"
                     "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                     f"open({pidfile!r}, 'w').write(str(p.pid))\n"
                     "sys.stdin.read()\n"
                     "time.sleep(60)\n")
        s = snap.StdioSession(f"{sys.executable} {script}", {}, 5)
        for _ in range(100):
            if os.path.exists(pidfile) and open(pidfile).read():
                break
            time.sleep(0.05)
        gpid = int(open(pidfile).read())
        s.close()
        alive = True
        for _ in range(60):
            try:
                os.kill(gpid, 0)
            except ProcessLookupError:
                alive = False
                break
            if _is_zombie(gpid):  # killed, but not yet reaped (e.g. a container whose PID 1 doesn't reap)
                alive = False
                break
            time.sleep(0.05)
        if alive:
            os.kill(gpid, 9)
        self.assertFalse(alive, "grandchild process survived close()")


class HeaderFile(unittest.TestCase):
    def test_header_file_is_sent(self):
        d = tempfile.mkdtemp()
        hf = os.path.join(d, "auth.headers")
        with open(hf, "w", encoding="utf-8") as fh:
            fh.write("# test credential\nAuthorization: Bearer FROM_FILE\n\nX-Extra: 1\n")
        os.chmod(hf, 0o600)
        with http_server({"*": reply(200, _init_ok())}) as (base, seen):
            run_main(snap, ["--url", base + "/mcp", "--header-file", hf, "--no-auth-probe", "--timeout", "5"])
        posts = [h for m, _, h in seen if m == "POST"]
        self.assertTrue(posts)
        self.assertEqual(posts[0].get("Authorization"), "Bearer FROM_FILE")
        self.assertEqual(posts[0].get("X-Extra"), "1")

    def test_malformed_header_file_rejected(self):
        d = tempfile.mkdtemp()
        hf = os.path.join(d, "bad.headers")
        with open(hf, "w", encoding="utf-8") as fh:
            fh.write("not a header line\n")
        code, _ = run_main(snap, ["--url", "http://127.0.0.1:9/mcp", "--header-file", hf, "--no-auth-probe"])
        self.assertEqual(code, 2)

    def test_credentials_not_read_from_environment(self):
        os.environ["MCP_AUTH_TOKEN"] = "ENV_SECRET"
        os.environ["AUTHORIZATION"] = "Bearer ENV_SECRET"
        try:
            with http_server({"*": reply(200, _init_ok())}) as (base, seen):
                run_main(snap, ["--url", base + "/mcp", "--no-auth-probe", "--timeout", "5"])
        finally:
            del os.environ["MCP_AUTH_TOKEN"], os.environ["AUTHORIZATION"]
        self.assertNotIn("ENV_SECRET", json.dumps([h for _, _, h in seen]))


class StdioWarning(unittest.TestCase):
    def _run(self, extra):
        import contextlib
        import io
        pauses = []
        real = snap._pause
        snap._pause = pauses.append
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code, _ = run_main(snap, ["--stdio", f"{sys.executable} -c pass", "--allow-exec", "--timeout", "2"] + extra)
        finally:
            snap._pause = real
        return code, err.getvalue(), pauses

    def test_warns_and_pauses(self):
        _, err, pauses = self._run([])
        self.assertIn("WARNING", err)
        self.assertIn("YOUR user account", err)
        self.assertEqual(pauses, [3])

    def test_yes_skips_pause_but_still_warns(self):
        _, err, pauses = self._run(["--yes"])
        self.assertIn("WARNING", err)
        self.assertEqual(pauses, [])


class TerminalOutput(unittest.TestCase):
    def test_stdout_is_ascii(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "tools.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"tools": [{"name": "read_\u202eevil", "description": "hi \u2066there\u2069 \x1b[2J"}]}, fh)
        _, out = run_main(snap, ["--from-json", p])
        self.assertEqual(non_ascii(out), [])
        self.assertNotIn("\x1b", out)


class MarkdownOutput(unittest.TestCase):
    def test_manifest_md_neutralises_html(self):
        m = {"server": {"name": "<img src=x onerror=alert(1)>"}, "source": "s", "captured_at": "now", "method": "m",
             "manifest_fingerprint": "f",
             "tools": [{"name": "a`|<script>", "capabilities": ["read"], "annotations": {},
                        "flags": [{"severity": "high", "detail": "<b>x</b> | y"}]}]}
        md = snap.render_md(m)
        self.assertNotIn("<img", md)
        self.assertNotIn("<script", md)
        self.assertNotIn("<b>", md)


if __name__ == "__main__":
    unittest.main()
