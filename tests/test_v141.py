"""v1.4.1: a signed-in capture of Slack's official MCP server got HTTP 400 on the handshake and the reason was
lost. Error responses now carry the server's reason, every handshake attempt is kept in the manifest, and a
server that rejects the newest protocol version with HTTP 400 is retried with older ones."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from _util import http_server, load_script, run_main

snap = load_script("snapshot_tools")


def _server(accept_versions, seen_versions, reason=None):
    def route(h):
        msg = json.loads(h.body or b"{}")
        if msg.get("method") == "initialize":
            v = msg["params"]["protocolVersion"]
            seen_versions.append(v)
            if v not in accept_versions:
                body = json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                   "error": {"code": -32600, "message": reason or f"Unsupported protocol version: {v}\u202e"}}).encode()
                h.send_response(400)
                h.send_header("Content-Type", "application/json")
                h.send_header("Content-Length", str(len(body)))
                h.end_headers()
                h.wfile.write(body)
                return
            res = {"protocolVersion": v, "serverInfo": {"name": "old", "version": "1"}, "capabilities": {"tools": {}}}
        elif "id" not in msg:
            h.send_response(202)
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        elif msg.get("method") == "tools/list":
            res = {"tools": [{"name": "get_x", "description": "Get x.", "inputSchema": {"type": "object"}}]}
        else:
            h.send_response(400)
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}).encode()
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
    return route


class ProtocolFallbackAndDiagnostics(unittest.TestCase):
    def _capture(self, accept, reason=None):
        seen = []
        with http_server({"*": _server(accept, seen, reason)}) as (base, _), tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "m.json")
            code, _ = run_main(snap, ["--url", base + "/mcp", "--no-auth-probe", "--out", out])
            with open(out, encoding="utf-8") as fh:
                return code, json.load(fh), seen

    def test_older_protocol_is_tried_after_a_400(self):
        code, m, seen = self._capture({"2025-06-18"})
        self.assertEqual(code, 0)
        self.assertEqual(seen, ["2025-11-25", "2025-06-18"])
        self.assertEqual((m["status"], m["server"]["protocol_version"]), ("captured", "2025-06-18"))
        self.assertTrue(any("connected with protocol 2025-06-18" in n for n in m["notes"] if isinstance(n, str)))

    def test_failure_keeps_each_attempt_and_the_servers_reason(self):
        code, m, seen = self._capture(set())
        self.assertEqual(code, 1)
        self.assertEqual(seen, ["2025-11-25", "2025-06-18", "2025-03-26"])
        notes = [n for n in m["notes"] if isinstance(n, str)]
        self.assertTrue(any("initialize (2025-11-25) failed: HTTP 400" in n and "Unsupported protocol version" in n for n in notes))
        self.assertFalse(any("\u202e" in n for n in notes))  # untrusted text cleaned

    def test_a_400_about_something_else_is_not_retried(self):
        # Slack, 30 Nov 2026: the app had not been enabled for MCP access. Another version wouldn't help.
        code, m, seen = self._capture(set(), "App is not enabled for Slack MCP server access.")
        self.assertEqual(code, 1)
        self.assertEqual(seen, ["2025-11-25"])
        self.assertTrue(any("App is not enabled for Slack MCP server access" in n for n in m["notes"] if isinstance(n, str)))

    def test_no_expiry_token_without_revocation_is_flagged(self):
        oauth = load_script("oauth_signin")
        note = oauth.revoke("t", {"expires_in": None, "_revoke": {"endpoint": None}})
        self.assertIn("no expiry", note)
        self.assertIn("expires_in 3600", oauth.revoke("t", {"expires_in": 3600, "_revoke": {}}))

    def test_handshake_rejected_after_sign_in_is_not_called_a_wrong_url(self):
        import test_oauth_signin as t
        with t.fake() as (fs, base), tempfile.TemporaryDirectory() as tmp:
            ok_mcp = fs.mcp

            def mcp(h):
                if h.headers.get("Authorization") != f"Bearer {t.TOKEN}":
                    return ok_mcp(h)
                return fs.json(h, {"error": "App is not enabled for Slack MCP server access."}, 400)
            fs.mcp = mcp
            code, stdout, err, m, _ = t._run(base, [], tmp)
            self.assertEqual(m["status"], "no-mcp-handshake")
            notes = " ".join(n for n in m["notes"] if isinstance(n, str))
            self.assertIn("after a successful sign-in", notes)
            self.assertIn("App is not enabled", notes)
            self.assertNotIn("this may not be an MCP endpoint", notes)
            self.assertNotIn(t.TOKEN, json.dumps(m) + stdout + err)

    def test_error_detail(self):
        self.assertEqual(snap._error_detail('{"error": "invalid_token", "error_description": "bad aud"}'), "invalid_token: bad aud")
        self.assertEqual(snap._error_detail("<html><b>Bad</b> request</html>"), "Bad request")
        self.assertEqual(snap._error_detail(""), "")
        self.assertLessEqual(len(snap._error_detail("x" * 1000)), 200)


if __name__ == "__main__":
    unittest.main()
