#!/usr/bin/env python3
"""Gatecheck for MCP - interactive OAuth sign-in for listing a remote server's tools (v1.4.0; diagnostics v1.4.1).

Used by `snapshot_tools.py --url ... --oauth`. It does what a person does in an AI client's "connect" dialog,
so Gatecheck can capture the tool list of a server that only shows it after sign-in:

  1. reads the server's OAuth metadata (already discovered by snapshot_tools: RFC 9728 + RFC 8414)
  2. uses your pre-registered app (--client-id, secret from a file) or, if the server offers Dynamic Client
     Registration, registers a temporary public client for this one sign-in
  3. opens the sign-in page in your browser (or prints the link) with PKCE (S256) and a one-time state
  4. receives the code on http://127.0.0.1:<port>/callback (loopback only) and exchanges it for a token
  5. hands the token back in memory; the caller lists tools with it, then revoke() is called

The access token is never written to disk, printed or logged, and no refresh token is kept. Only list
calls are made with it. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import ipaddress
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

CLIENT_NAME = "Gatecheck for MCP (read-only tool listing)"
DEFAULT_PORT = 8765
DONE_PAGE = (b"<!doctype html><meta charset='utf-8'><title>Gatecheck</title>"
             b"<p>Gatecheck received the sign-in. You can close this tab and return to the terminal.</p>")


class SignInError(Exception):
    """A sign-in step failed. Messages never contain the token, the code or the client secret."""


def pkce_pair():
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def read_secret_file(path):
    """The client secret, from the first non-empty line of a file (never the command line or environment)."""
    if os.name == "posix":
        try:
            if os.stat(path).st_mode & 0o077:
                print(f"note: {path} is readable by other users; consider chmod 600", file=sys.stderr)
        except OSError:
            pass
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip() and not line.lstrip().startswith("#"):
                return line.strip()
    raise SignInError(f"{path} holds no client secret")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Token, registration and revocation requests carry the code, verifier or secret: never follow a redirect."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_only_opener(redirect_handler):
    """An opener that speaks http and https only. build_opener() also adds file:, ftp: and data: handlers, and the
    URLs opened here come from the server under test."""
    o = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), urllib.request.HTTPHandler(),
              urllib.request.HTTPDefaultErrorHandler(), redirect_handler, urllib.request.HTTPErrorProcessor(),
              urllib.request.HTTPSHandler()):
        o.add_handler(h)
    return o


_OPENER = http_only_opener(_NoRedirect())


def _post(url, data, timeout, headers=None, as_json=False):
    body = json.dumps(data).encode() if as_json else urllib.parse.urlencode(data).encode()
    h = {"Accept": "application/json", "User-Agent": "gatecheck-oauth",
         "Content-Type": "application/json" if as_json else "application/x-www-form-urlencoded"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as r:  # https and non-internal checked by the caller
            raw = r.read(200000)
            return r.status, (json.loads(raw.decode("utf-8", "replace")) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read(4000)
        e.close()
        try:
            err = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            err = {}
        if not isinstance(err, dict):
            err = {}
        # Only the OAuth error fields, which never echo credentials back.
        detail = {k: _plain(err.get(k)) for k in ("error", "error_description") if err.get(k)}
        raise SignInError(f"{url} returned HTTP {e.code}" + (f": {detail}" if detail else ""))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise SignInError(f"{url} could not be reached: {type(e).__name__}")


def _plain(text, limit=200):
    """Text from the callback or the token endpoint, made safe to print: control characters removed, length capped."""
    s = "".join(c if c.isprintable() else " " for c in str(text))
    return s[:limit] + ("…" if len(s) > limit else "")


class _Callback(http.server.BaseHTTPRequestHandler):
    result = None  # set per server: dict shared with the waiting thread
    state = b""    # set per sign-in: the one-time state the callback must carry
    timeout = 5    # seconds per connection: one that connects and sends nothing can't hold up the wait

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path != "/callback":
            self.send_response(404)
            self.end_headers()
            return
        q = urllib.parse.parse_qs(u.query)
        got = (q.get("state") or [""])[0].encode("utf-8", "surrogatepass")
        if not self.state or not secrets.compare_digest(got, self.state):
            # Anything on this machine (or a page in the browser) can request the callback URL. A request without
            # this sign-in's state is answered 400 and ignored: it neither ends the sign-in nor gets printed.
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.result.update({k: (v[0] if v else "") for k, v in q.items()
                            if k in ("code", "state", "error", "error_description", "iss")})
        self.result["received"] = True
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(DONE_PAGE)))
        self.end_headers()
        self.wfile.write(DONE_PAGE)


def _listen(port):
    try:
        srv = http.server.HTTPServer(("127.0.0.1", port), type("CB", (_Callback,), {"result": {}}))
    except OSError as e:
        raise SignInError(f"can't listen on 127.0.0.1:{port} for the sign-in callback ({e.strerror}); "
                          "choose another --callback-port and register that redirect URL with the app")
    return srv


def _loopback(host):
    if (host or "").lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address((host or "").strip("[]")).is_loopback
    except ValueError:
        return False


def _scheme_ok(url, mcp_url):
    """https, or plain http to the very loopback host of a local MCP server under test. Nothing else: an endpoint
    is opened in the browser and contacted with urllib, so file:, ssh: and the like must never get through."""
    try:
        u, m = urllib.parse.urlsplit(str(url)), urllib.parse.urlsplit(mcp_url)
    except ValueError:
        return False
    if u.scheme.lower() == "https" and u.hostname:
        return True
    return (u.scheme.lower() == "http" and bool(u.hostname) and _loopback(m.hostname)
            and (u.hostname or "").lower() == (m.hostname or "").lower())


def resource_for(mcp_url, prm):
    """The token audience. The protected-resource metadata comes from the server under test, so it must not choose
    the audience freely: a hostile server could name a real vendor's resource and authorization server and receive
    a token valid there. A metadata 'resource' that is not this URL (same origin, and the same path or a parent of
    it) is refused. One that passes is sent as the server wrote it (without a fragment), because authorization
    servers may check it exactly (RFC 8707): Slack's metadata names https://mcp.slack.com for .../mcp. With no
    metadata 'resource', the inspected URL is the audience."""
    u = urllib.parse.urlsplit(mcp_url)
    resource = urllib.parse.urlunsplit(u._replace(fragment=""))
    named = (prm or {}).get("resource") if isinstance(prm, dict) else None
    if named:
        r = urllib.parse.urlsplit(str(named))
        same_origin = (r.scheme.lower(), (r.hostname or "").lower(), r.port or {"http": 80, "https": 443}.get(r.scheme.lower())) == \
            (u.scheme.lower(), (u.hostname or "").lower(), u.port or {"http": 80, "https": 443}.get(u.scheme.lower()))
        rp, up = r.path.rstrip("/"), u.path.rstrip("/")
        if not same_origin or not (rp == up or up.startswith(rp + "/")):
            raise SignInError(f"the server's metadata names the resource {str(named)[:200]}, which is not the server being "
                              f"inspected ({resource}); refusing to sign in, because the token would be valid for that "
                              "other resource")
        return urllib.parse.urlunsplit(r._replace(fragment=""))
    return resource


def sign_in(mcp_url, prm, asm, *, safe, timeout=30.0, client_id=None, client_secret=None, scope=None,
            port=DEFAULT_PORT, open_url=None, wait=300.0, log=None):
    """Run the authorization-code + PKCE flow. Returns (access_token, info); info is safe to record.

    prm/asm: the protected-resource and authorization-server metadata. safe(url) -> bool: whether an
    endpoint the server advertised may be contacted (https, not an internal address: SSRF protection)."""
    log = log or (lambda m: print(m, file=sys.stderr))
    asm = asm or {}
    auth_ep, token_ep = asm.get("authorization_endpoint"), asm.get("token_endpoint")
    if not auth_ep or not token_ep:
        raise SignInError("the server's OAuth metadata has no authorization or token endpoint")
    for ep in (auth_ep, token_ep, asm.get("registration_endpoint"), asm.get("revocation_endpoint")):
        if ep and not (_scheme_ok(ep, mcp_url) and safe(ep)):
            raise SignInError(f"refusing to contact {str(ep)[:200]}: OAuth endpoints must be https and not internal "
                              "addresses (plain http only on the same loopback address as a local test server)")
    methods = asm.get("code_challenge_methods_supported")
    if methods is not None and "S256" not in methods:
        raise SignInError("the authorization server doesn't support PKCE S256; Gatecheck won't sign in without it")

    srv = _listen(port)
    redirect = f"http://127.0.0.1:{srv.server_address[1]}/callback"
    try:
        resource = resource_for(mcp_url, prm)
    except SignInError:
        srv.server_close()
        raise
    info = {"redirect_uri": redirect, "pkce": "S256", "resource": resource}
    try:
        if client_id:
            info["client_registration"] = "pre-registered app" + (" (confidential)" if client_secret else " (public)")
        elif asm.get("registration_endpoint"):
            _, reg = _post(asm["registration_endpoint"], {
                "client_name": CLIENT_NAME, "redirect_uris": [redirect], "grant_types": ["authorization_code"],
                "response_types": ["code"], "token_endpoint_auth_method": "none",
                **({"scope": scope} if scope else {})}, timeout, as_json=True)
            client_id, client_secret = reg.get("client_id"), reg.get("client_secret")
            if not client_id:
                raise SignInError("dynamic client registration returned no client_id")
            info["client_registration"] = "dynamic (temporary client registered for this sign-in)"
        else:
            raise SignInError("this server has no dynamic client registration, so it needs a pre-registered app: "
                              "register one with the vendor (redirect URL " + redirect + "), then pass --client-id "
                              "and, if the server requires one, --client-secret-file")
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(24)
        srv.RequestHandlerClass.state = state.encode("ascii")
        params = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect,
                  "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
                  "resource": info["resource"]}
        if scope:
            params["scope"] = scope
        url = auth_ep + ("&" if "?" in auth_ep else "?") + urllib.parse.urlencode(params)
        log("Sign in to the MCP server in your browser and approve access. The sign-in code will be exchanged for a "
            f"token at {urllib.parse.urlsplit(token_ep).hostname}. If no browser opens, visit:\n  " + url)
        if open_url:
            open_url(url)

        result = srv.RequestHandlerClass.result
        deadline = time.monotonic() + wait
        srv.timeout = 1.0
        while not result.get("received") and time.monotonic() < deadline:
            srv.handle_request()
        if not result.get("received"):
            raise SignInError(f"no sign-in callback with this sign-in's state within {int(wait)} seconds (requests "
                              "without it are ignored)")
        # (the handler accepted only a callback carrying this sign-in's state, so its text can now be shown)
        if result.get("error"):
            raise SignInError(f"sign-in was refused: {_plain(result.get('error'), 100)}"
                              + (f" ({_plain(result['error_description'])})" if result.get("error_description") else ""))
        if result.get("iss") and asm.get("issuer") and result["iss"] != asm["issuer"]:
            raise SignInError("sign-in callback came from an unexpected issuer; ignored")
        if asm.get("authorization_response_iss_parameter_supported") is True and not result.get("iss"):
            # RFC 9207: a server that says it returns iss always does; a callback without it may be a mix-up attack
            raise SignInError("sign-in callback had no issuer (iss), which this authorization server says it always "
                              "sends; ignored (possible mix-up attack)")
        form = {"grant_type": "authorization_code", "code": result.get("code") or "", "redirect_uri": redirect,
                "client_id": client_id, "code_verifier": verifier, "resource": info["resource"]}
        headers = {}
        if client_secret:
            auth_methods = asm.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
            if "client_secret_basic" in auth_methods:
                basic = base64.b64encode(f"{urllib.parse.quote(client_id, safe='')}:"
                                         f"{urllib.parse.quote(client_secret, safe='')}".encode()).decode()
                headers["Authorization"] = "Basic " + basic
                info["token_auth"] = "client_secret_basic"
            else:
                form["client_secret"] = client_secret
                info["token_auth"] = "client_secret_post"
        else:
            info["token_auth"] = "none (public client)"
        _, tok = _post(token_ep, form, timeout, headers)
        access = tok.get("access_token")
        if not access:
            raise SignInError("the token endpoint returned no access_token")
        info.update({"token_type": str(tok.get("token_type") or ""), "expires_in": tok.get("expires_in"),
                     "scopes_granted": _plain(tok.get("scope") or scope or "(server default)", 500)})
        info["_revoke"] = {"endpoint": asm.get("revocation_endpoint"), "client_id": client_id,
                           "client_secret": client_secret, "headers": headers}
        return access, info
    finally:
        srv.server_close()


def revoke(token, info, timeout=15.0):
    """Best-effort token revocation (RFC 7009). Returns a note for the manifest; never raises."""
    r = info.pop("_revoke", None) or {}
    if not r.get("endpoint"):
        if info.get("expires_in"):
            return f"The server advertises no revocation endpoint: the token expires on its own (expires_in {info['expires_in']} s)."
        return ("The server advertises no revocation endpoint and the token was issued with no expiry: it may stay "
                "valid until revoked by the vendor or an admin (relevant to AUT-3). Check the vendor's token rotation "
                "settings, and revoke the test app's access when you finish.")
    form = {"token": token, "token_type_hint": "access_token", "client_id": r.get("client_id") or ""}
    if r.get("client_secret") and "Authorization" not in (r.get("headers") or {}):
        form["client_secret"] = r["client_secret"]
    try:
        _post(r["endpoint"], form, timeout, r.get("headers"))
        return "The access token was revoked after the tool list was captured."
    except SignInError as e:
        return f"Token revocation failed ({e}); it expires on its own."


def open_in_browser(url):
    try:
        import webbrowser
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
    except Exception:  # noqa: BLE001 - the link is printed anyway
        pass
