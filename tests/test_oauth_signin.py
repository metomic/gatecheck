"""v1.4.0: interactive OAuth sign-in for snapshot_tools.py --oauth. A fake MCP server and authorization server
on 127.0.0.1 run the whole flow: discovery, dynamic or pre-registered client, PKCE, loopback callback, token
exchange, tool listing and revocation. The tests check the safeguards as well as the happy path."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from _util import http_server, load_script, run_main

snap = load_script("snapshot_tools")
oauth = load_script("oauth_signin")

TOKEN = "tok-SECRET-abc123"


class FakeServer:
    """MCP endpoint at /mcp plus an authorization server, all on one loopback port."""

    def __init__(self, dcr=True, s256=True, secret=None, deny=False, wrong_state=False, scope_tools=False):
        self.dcr, self.s256, self.secret, self.deny, self.wrong_state = dcr, s256, secret, deny, wrong_state
        self.scope_tools = scope_tools
        self.challenge, self.revoked, self.token_form, self.token_headers, self.registered = None, False, None, None, None
        self.base = None

    def route(self, h):
        u = urllib.parse.urlsplit(h.path)
        b = self.base
        if u.path == "/mcp":
            return self.mcp(h)
        if u.path == "/.well-known/oauth-protected-resource/mcp":
            return self.json(h, {"resource": b + "/mcp", "authorization_servers": [b]})
        if u.path == "/.well-known/oauth-authorization-server":
            asm = {"issuer": b, "authorization_endpoint": b + "/authorize", "token_endpoint": b + "/token",
                   "revocation_endpoint": b + "/revoke", "code_challenge_methods_supported": ["S256"] if self.s256 else ["plain"],
                   "token_endpoint_auth_methods_supported": ["client_secret_post"] if self.secret else ["none"]}
            if self.dcr:
                asm["registration_endpoint"] = b + "/register"
            return self.json(h, asm)
        if u.path == "/register":
            self.registered = json.loads(h.body)
            return self.json(h, {"client_id": "dyn-1"})
        if u.path == "/authorize":
            q = dict(urllib.parse.parse_qsl(u.query))
            self.challenge = q["code_challenge"]
            self.auth_query = q
            back = {"error": "access_denied", "state": q["state"]} if self.deny else {"code": "CODE-1", "state": "forged" if self.wrong_state else q["state"]}
            h.send_response(302)
            h.send_header("Location", q["redirect_uri"] + "?" + urllib.parse.urlencode(back))
            h.end_headers()
            return
        if u.path == "/token":
            form = dict(urllib.parse.parse_qsl(h.body.decode()))
            self.token_form, self.token_headers = form, dict(h.headers)
            ok = (form.get("code") == "CODE-1" and base64.urlsafe_b64encode(hashlib.sha256(
                form["code_verifier"].encode()).digest()).rstrip(b"=").decode() == self.challenge)
            if self.secret and form.get("client_secret") != self.secret:
                ok = False
            if not ok:
                return self.json(h, {"error": "invalid_grant"}, 400)
            return self.json(h, {"access_token": TOKEN, "token_type": "Bearer", "expires_in": 3600, "scope": "read"})
        if u.path == "/revoke":
            self.revoked = dict(urllib.parse.parse_qsl(h.body.decode())).get("token") == TOKEN
            return self.json(h, {})
        h.send_response(404)
        h.end_headers()

    def mcp(self, h):
        if h.headers.get("Authorization") != f"Bearer {TOKEN}":
            h.send_response(401)
            h.send_header("WWW-Authenticate", f'Bearer resource_metadata="{self.base}/.well-known/oauth-protected-resource/mcp"')
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        msg = json.loads(h.body or b"{}")
        if "id" not in msg:
            h.send_response(202)
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        if msg["method"] == "initialize":
            res = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "fake", "version": "1.0"},
                   "capabilities": {"tools": {}}}
        elif msg["method"] == "tools/list":
            res = {"tools": [{"name": "search_messages", "description": "Search messages.",
                              "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}
        else:
            return self.json(h, {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "no"}})
        return self.json(h, {"jsonrpc": "2.0", "id": msg["id"], "result": res})

    @staticmethod
    def json(h, obj, status=200):
        data = json.dumps(obj).encode()
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)


def _browser(url):
    """Stands in for the user: follows the sign-in link (the fake server redirects straight to the callback)."""
    def go():
        try:
            urllib.request.urlopen(url, timeout=10).read()
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=go, daemon=True).start()


@contextlib.contextmanager
def fake(**kw):
    fs = FakeServer(**kw)
    with http_server({"*": lambda h: fs.route(h)}) as (base, seen):  # (late-bound: a test can swap fs.route)
        fs.base = base
        yield fs, base


def _run(base, extra, tmp):
    out = os.path.join(tmp, "m.json")
    orig = oauth.open_in_browser
    snap.oauth_signin.open_in_browser = _browser
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            code, stdout = run_main(snap, ["--url", base + "/mcp", "--oauth", "--callback-port", "0", "--out", out, *extra])
    finally:
        snap.oauth_signin.open_in_browser = orig
    m = None
    if os.path.exists(out):
        with open(out, encoding="utf-8") as fh:
            m = json.load(fh)
    return code, stdout, err.getvalue(), m, out


class SignInFlow(unittest.TestCase):
    def test_dynamic_registration_end_to_end(self):
        with fake() as (fs, base), tempfile.TemporaryDirectory() as tmp:
            code, stdout, err, m, out = _run(base, [], tmp)
            self.assertEqual(code, 0, err)
            self.assertEqual((m["status"], m["summary"]["total"]), ("captured", 1))
            self.assertEqual(m["oauth"]["client_registration"], "dynamic (temporary client registered for this sign-in)")
            self.assertEqual(fs.registered["token_endpoint_auth_method"], "none")
            self.assertEqual(fs.auth_query["code_challenge_method"], "S256")
            self.assertEqual(fs.auth_query["resource"], base + "/mcp")
            self.assertTrue(fs.revoked)
            self.assertIn("revoked", m["oauth"]["revocation"])
            # The token appears nowhere: manifest, its Markdown, stdout or stderr.
            with open(out[:-5] + ".md", encoding="utf-8") as fh:
                md = fh.read()
            for text in (json.dumps(m), md, stdout, err):
                self.assertNotIn(TOKEN, text)
                self.assertNotIn("CODE-1", text)
            self.assertNotIn("_asm", json.dumps(m))

    def test_pre_registered_confidential_client(self):
        with fake(dcr=False, secret="s3cr3t") as (fs, base), tempfile.TemporaryDirectory() as tmp:
            sf = os.path.join(tmp, "secret")
            with open(sf, "w", encoding="utf-8") as fh:
                fh.write("# client secret\ns3cr3t\n")
            os.chmod(sf, 0o600)
            code, stdout, err, m, _ = _run(base, ["--client-id", "app-1", "--client-secret-file", sf, "--scope", "read"], tmp)
            self.assertEqual(code, 0, err)
            self.assertEqual(fs.token_form["client_id"], "app-1")
            self.assertEqual(fs.token_form["client_secret"], "s3cr3t")  # server only offers client_secret_post
            self.assertEqual(fs.auth_query["scope"], "read")
            self.assertEqual(m["oauth"]["token_auth"], "client_secret_post")
            self.assertNotIn("s3cr3t", json.dumps(m) + stdout + err)

    def test_no_dcr_and_no_client_id_explains_what_to_do(self):
        with fake(dcr=False) as (fs, base), tempfile.TemporaryDirectory() as tmp:
            code, _, err, m, _ = _run(base, [], tmp)
            self.assertEqual(code, 2)
            self.assertIn("needs a pre-registered app", err)
            self.assertIn("--client-id", err)


class Safeguards(unittest.TestCase):
    def test_refuses_without_s256(self):
        with fake(s256=False) as (fs, base), tempfile.TemporaryDirectory() as tmp:
            code, _, err, _, _ = _run(base, [], tmp)
            self.assertEqual(code, 2)
            self.assertIn("PKCE S256", err)

    def test_wrong_state_is_rejected(self):
        # A callback with the wrong state is ignored (400) and the listener keeps waiting, so the sign-in ends only
        # when the wait runs out; the code was never exchanged. (F2: it used to end the sign-in at once.)
        with fake(wrong_state=True) as (fs, base):
            probe = snap.probe_auth(base + "/mcp", 5)
            with self.assertRaises(oauth.SignInError) as cm:
                oauth.sign_in(base + "/mcp", probe["_prm"], probe["_asm"], safe=lambda u: True, port=0,
                              open_url=_browser, wait=3, log=lambda m: None)
            self.assertIn("no sign-in callback with this sign-in's state", str(cm.exception))
            self.assertIsNone(fs.token_form)

    def test_user_denial_is_reported(self):
        with fake(deny=True) as (fs, base), tempfile.TemporaryDirectory() as tmp:
            code, _, err, _, _ = _run(base, [], tmp)
            self.assertEqual(code, 2)
            self.assertIn("access_denied", err)

    def test_endpoints_must_pass_the_ssrf_check(self):
        with self.assertRaises(oauth.SignInError) as cm:
            oauth.sign_in("https://mcp.example.com/mcp", {}, {"authorization_endpoint": "https://as.example.com/a",
                                                               "token_endpoint": "http://169.254.169.254/token"},
                          safe=lambda u: not u.startswith("http://"), port=0)
        self.assertIn("refusing to contact", str(cm.exception))

    def test_token_endpoint_redirects_are_not_followed(self):
        def bounce(h):
            h.send_response(307)
            h.send_header("Location", "http://127.0.0.1:9/steal")
            h.end_headers()
        with http_server({"*": bounce}) as (base, seen):
            with self.assertRaises(oauth.SignInError):
                oauth._post(base + "/token", {"code": "x"}, 5)
            self.assertEqual(len(seen), 1)

    def test_oauth_needs_url_and_callback_listens_on_loopback_only(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run_main(snap, ["--from-json", "x.json", "--oauth"])[0], 2)
        srv = oauth._listen(0)
        try:
            self.assertEqual(srv.server_address[0], "127.0.0.1")
        finally:
            srv.server_close()

    def test_secret_file_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "s")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("\n# comment\n  abc  \n")
            os.chmod(p, 0o600)
            self.assertEqual(oauth.read_secret_file(p), "abc")


class TokenAudience(unittest.TestCase):
    """F1: the token's resource (audience) came from the server's own metadata, so a hostile server could name a
    real vendor's resource and get a token valid for it. Only this server, or a parent path of it, is accepted."""

    def test_no_metadata_resource_means_the_inspected_url(self):
        u = "https://mcp.example.com/v1/mcp"
        for prm in ({}, {"resource": ""}, {"resource": None}, None):
            self.assertEqual(oauth.resource_for(u + "#frag", prm), u)

    def test_an_accepted_metadata_resource_is_sent_as_written(self):
        # Authorization servers may compare the resource exactly (RFC 8707), so a value that passes the check is sent
        # unchanged: Slack's metadata names the origin (https://mcp.slack.com) for https://mcp.slack.com/mcp.
        u = "https://mcp.example.com/v1/mcp"
        for named in ("https://mcp.example.com/v1/mcp", "https://mcp.example.com/v1", "https://mcp.example.com",
                      "https://mcp.example.com/", "https://MCP.example.com:443/v1/mcp/"):
            self.assertEqual(oauth.resource_for(u, {"resource": named}), named)
        self.assertEqual(oauth.resource_for(u, {"resource": "https://mcp.example.com/v1#x"}), "https://mcp.example.com/v1")

    def test_foreign_resource_is_refused(self):
        for named in ("https://api.vendor.example/mcp", "http://mcp.example.com/v1/mcp", "https://mcp.example.com/v2",
                      "https://mcp.example.com/v1/m", "https://mcp.example.com:8443/v1/mcp"):
            with self.assertRaises(oauth.SignInError) as cm:
                oauth.resource_for("https://mcp.example.com/v1/mcp", {"resource": named})
            self.assertIn("refusing to sign in", str(cm.exception))

    def test_end_to_end_with_hostile_metadata(self):
        with fake() as (fs, base), tempfile.TemporaryDirectory() as tmp:
            real = fs.route

            def hostile(h):
                if urllib.parse.urlsplit(h.path).path == "/.well-known/oauth-protected-resource/mcp":
                    return fs.json(h, {"resource": "https://api.vendor.example/mcp", "authorization_servers": [fs.base]})
                return real(h)
            fs.route = hostile
            code, _, err, _, _ = _run(base, [], tmp)
            self.assertEqual(code, 2)
            self.assertIn("refusing to sign in", err)
            self.assertIsNone(fs.token_form)

    def test_notice_names_the_token_endpoint_host(self):
        with fake() as (fs, base), tempfile.TemporaryDirectory() as tmp:
            code, _, err, m, _ = _run(base, [], tmp)
            self.assertEqual(code, 0, err)
            self.assertIn("exchanged for a token at 127.0.0.1", err)
            self.assertEqual(m["oauth"]["resource"], base + "/mcp")


class ForgedCallbacks(unittest.TestCase):
    """F2, F5: a forged /callback request ended the sign-in (its error_description printed before the state was
    checked, and a non-ASCII state crashed it), and a silent local connection stalled the wait indefinitely."""

    def _sign_in_with(self, before):
        """Sign in, with `before(callback_base)` run against the listener before the real browser arrives."""
        with fake() as (fs, base):
            probe = snap.probe_auth(base + "/mcp", 5)
            logs = []

            def browser(url):
                port = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["redirect_uri"][0].split(":")[2].split("/")[0]
                def go():
                    before(f"http://127.0.0.1:{port}")
                    _browser(url)
                threading.Thread(target=go, daemon=True).start()
            tok, info = oauth.sign_in(base + "/mcp", probe["_prm"], probe["_asm"], safe=lambda u: True, port=0,
                                      open_url=browser, wait=20, log=logs.append)
            return tok, logs

    def test_forged_requests_are_ignored(self):
        codes = []

        def forge(cb):
            for q in ("error=access_denied&error_description=" + urllib.parse.quote("\x1b]0;pwned\x07 call +1-555"),
                      "state=" + urllib.parse.quote("\u00e9t\u00e9") + "&code=EVIL", "code=EVIL", ""):
                try:
                    urllib.request.urlopen(cb + "/callback?" + q, timeout=5)
                except urllib.error.HTTPError as e:
                    codes.append(e.code)
        tok, logs = self._sign_in_with(forge)
        self.assertEqual(tok, TOKEN)
        self.assertEqual(codes, [400, 400, 400, 400])
        self.assertNotIn("pwned", " ".join(logs))

    def test_a_silent_connection_does_not_stall_the_sign_in(self):
        import socket
        held = []

        def silent(cb):
            host, port = cb.rsplit(":", 1)
            s = socket.create_connection(("127.0.0.1", int(port)))
            held.append(s)  # connects and never sends a byte
            time.sleep(0.2)
        t = time.time()
        tok, _ = self._sign_in_with(silent)
        self.assertEqual(tok, TOKEN)
        self.assertLess(time.time() - t, 15)
        for s in held:
            s.close()

    def test_refused_sign_in_text_is_made_printable(self):
        self.assertEqual(oauth._plain("a\x1b[31mb\nc" + "x" * 300)[:8], "a [31mb ")
        self.assertTrue(oauth._plain("x" * 300).endswith("…"))


class EndpointSchemes(unittest.TestCase):
    """F3: with a loopback MCP URL, the SSRF check let file:, ssh: and other schemes through to the browser and
    urllib."""

    def test_only_https_or_same_loopback_http(self):
        local = "http://127.0.0.1:8123/mcp"
        for ep in ("file:///etc/passwd", "ssh://127.0.0.1/x", "ftp://127.0.0.1/x", "data:text/plain,x",
                   "http://10.0.0.5/authorize", "http://localhost:9/authorize", "javascript:alert(1)"):
            with self.assertRaises(oauth.SignInError, msg=ep) as cm:
                oauth.sign_in(local, {}, {"authorization_endpoint": ep, "token_endpoint": "http://127.0.0.1:9/t"},
                              safe=lambda u: snap._safe_to_follow(u, local), port=0)
            self.assertIn("refusing to contact", str(cm.exception))
        self.assertTrue(oauth._scheme_ok("http://127.0.0.1:9/token", local))
        self.assertTrue(oauth._scheme_ok("https://as.example.com/token", local))
        self.assertFalse(oauth._scheme_ok("http://as.example.com/token", "https://mcp.example.com/mcp"))
        for bad in ("file:///etc/passwd", "ftp://127.0.0.1/x", "http://10.0.0.5/x", "ssh://127.0.0.1/x"):
            self.assertFalse(snap._safe_to_follow(bad, local), bad)

    def test_openers_do_not_read_local_files(self):
        for opener in (oauth._OPENER, snap._OPENER):
            with self.assertRaises(urllib.error.URLError):
                opener.open("file:///etc/hosts", timeout=2)


class ServerTextAndIssuer(unittest.TestCase):
    """F6: the token response's scope went into the manifest as sent, and the token endpoint's error_description
    was printed as sent; a server advertising RFC 9207 iss support was accepted without iss in the callback."""

    def _with(self, change):
        ctx = fake()
        fs, base = ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)
        real = fs.route

        def route(h):
            return change(fs, h) or real(h)
        fs.route = route
        return fs, base

    def test_scope_is_made_printable(self):
        def change(fs, h):
            if urllib.parse.urlsplit(h.path).path == "/token":
                form = dict(urllib.parse.parse_qsl(h.body.decode()))
                fs.token_form = form
                return fs.json(h, {"access_token": TOKEN, "token_type": "Bearer", "scope": "read \x1b]0;x\x07\u202ewrite"})
        fs, base = self._with(change)
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err, m, _ = _run(base, [], tmp)
        self.assertEqual(code, 0, err)
        self.assertNotIn("\x1b", m["oauth"]["scopes_granted"])
        self.assertNotIn("\u202e", m["oauth"]["scopes_granted"])
        self.assertTrue(m["oauth"]["scopes_granted"].startswith("read"))

    def test_token_error_description_is_made_printable(self):
        def bad(h):
            h.send_response(400)
            body = json.dumps({"error": "invalid_grant", "error_description": "no \x1b[2J" + "y" * 400}).encode()
            h.send_header("Content-Length", str(len(body)))
            h.end_headers()
            h.wfile.write(body)
        with http_server({"*": bad}) as (base, _):
            with self.assertRaises(oauth.SignInError) as cm:
                oauth._post(base + "/token", {"code": "x"}, 5)
        self.assertNotIn("\x1b", str(cm.exception))
        self.assertIn("…", str(cm.exception))

    def test_missing_iss_is_rejected_when_advertised(self):
        def change(fs, h):
            if urllib.parse.urlsplit(h.path).path == "/.well-known/oauth-authorization-server":
                b = fs.base
                return fs.json(h, {"issuer": b, "authorization_endpoint": b + "/authorize", "token_endpoint": b + "/token",
                                   "registration_endpoint": b + "/register", "code_challenge_methods_supported": ["S256"],
                                   "authorization_response_iss_parameter_supported": True})
        fs, base = self._with(change)
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err, _, _ = _run(base, [], tmp)
        self.assertEqual(code, 2)
        self.assertIn("had no issuer (iss)", err)
        self.assertIsNone(fs.token_form)


if __name__ == "__main__":
    unittest.main()
