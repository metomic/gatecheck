#!/usr/bin/env python3
"""Gatecheck for MCP - capture and fingerprint an MCP server's tool manifest.

Produces a normalised manifest of the server's tools (and prompts, where
available) with:
  * a SHA-256 fingerprint per tool and for the whole manifest (the baseline you
    compare against later to catch "rug pulls" / silent scope changes),
  * a heuristic capability classification per tool
    (read / write / destructive / execute / egress / admin),
  * tool-poisoning checks on every text field (hidden Unicode, instructions
    aimed at the AI, sensitive-file references, exfiltration phrasing),
  * an auth-posture probe for remote servers (does it demand auth? what does
    its OAuth protected-resource metadata advertise?).

Three ways to get the tool list, safest first:

  --from-json FILE   a saved tools/list result (or JSON-RPC response, or array)
  --url URL          a remote Streamable HTTP endpoint. Read-only calls only:
                     server/discover or initialize, tools/list, prompts/list.
                     If it needs auth, put 'Authorization: Bearer <token>' in a file
                     and pass --header-file FILE (use a low-privilege test credential,
                     never a production one). Credentials are never read from
                     environment variables, and --header puts them in your shell
                     history and the process list, so prefer the file.
  --stdio "CMD ..."  launches a LOCAL server process. This executes untrusted
                     code, so it refuses to run without --allow-exec and starts
                     the process with an empty environment (no inherited
                     secrets) in a temporary home directory. Only do this inside
                     a disposable sandbox/VM/container.

No tool is ever *called*; only list methods are used.

Usage:
  python3 snapshot_tools.py --url https://mcp.example.com/mcp --out example.manifest.json
  python3 snapshot_tools.py --url https://mcp.example.com/mcp --header-file ./mcp-auth.headers --out example.manifest.json
  python3 snapshot_tools.py --from-json tools.json --out example.manifest.json
  python3 snapshot_tools.py --stdio "npx -y @scope/server@1.2.3" --allow-exec --out x.manifest.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import ipaddress
import socket
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import library  # noqa: E402  (sibling module: shared Markdown escaping)
import oauth_signin  # noqa: E402  (sibling module: interactive sign-in for --oauth)
import provenance  # noqa: E402  (sibling module: version and where it runs from)

CLIENT_INFO = {"name": "gatecheck-snapshot", "version": provenance.VERSION}
LEGACY_VERSION = "2025-11-25"
OLDER_VERSIONS = ("2025-06-18", "2025-03-26")  # tried in turn if a server rejects a newer version with HTTP 400
MODERN_VERSION = "2026-07-28"
UA = f"gatecheck-snapshot/{provenance.VERSION} (+https://metomic.io/gatecheck)"

# Everything a server sends is untrusted. These caps stop a hostile or broken server from
# exhausting memory or the interpreter stack.
MAX_BODY = 32 * 1024 * 1024    # bytes in one HTTP response, SSE stream or stdio session
MAX_LINE = 32 * 1024 * 1024    # bytes in one SSE or stdio line
MAX_TOOLS = 2000               # tools (or prompts) kept across all pages
MAX_PAGES = 50                 # list pages followed
MAX_DEPTH = 64                 # nesting levels analysed inside one definition


def _origin(url):
    u = urllib.parse.urlsplit(url)
    return (u.scheme.lower(), (u.hostname or "").lower(), u.port or {"http": 80, "https": 443}.get(u.scheme.lower()))


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to the same scheme, host and port. urllib's default handler follows any
    redirect and re-sends every header, so a server could bounce a request (and its Authorization header)
    to another host, or bounce a vetted metadata URL to an internal address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(newurl) != _origin(req.full_url):
            n = urllib.parse.urlsplit(newurl)
            fp.close()
            raise urllib.error.HTTPError(req.full_url, code, f"refused cross-origin redirect to {n.scheme}://{n.netloc}",
                                         headers, io.BytesIO(b""))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = oauth_signin.http_only_opener(_SameOriginRedirect())  # http(s) only: no file:, ftp: or data:


def _open(req, timeout):
    return _OPENER.open(req, timeout=timeout)


def within_deadline(fn, seconds):
    """Run fn() with an overall time limit. The socket timeout only bounds each read, so a server that drips one
    byte every half second could hold a request open indefinitely. Raises TimeoutError when the limit passes; the
    abandoned request is left on a daemon thread, which ends with the process."""
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as e:  # noqa: BLE001 - re-raised in the caller's thread
            box["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise TimeoutError(f"no complete response within {seconds:g} s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _read_capped(resp, limit=None):
    limit = MAX_BODY if limit is None else limit
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise HttpError(resp.status, f"response exceeds the {limit}-byte limit")
    return data


# =========================================================================== transport: HTTP
def _error_detail(body, limit=200):
    """A short, printable reason from an error response (JSON-RPC error message, OAuth error, or plain text),
    so a rejected request says why. Untrusted server text: control characters removed, length capped."""
    text = ""
    try:
        d = json.loads(body) if body and body.strip()[:1] in "{[" else None
    except ValueError:
        d = None
    if isinstance(d, dict):
        err = d.get("error")
        if isinstance(err, dict):
            text = str(err.get("message") or err.get("code") or "")
        elif err:
            text = str(err) + (f": {d.get('error_description')}" if d.get("error_description") else "")
        text = text or str(d.get("message") or d.get("detail") or "")
    elif body:
        text = re.sub(r"<[^>]*>", " ", body)
    text = re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+", " ", text)
    return " ".join(text.split())[:limit]


class HttpError(Exception):
    def __init__(self, status, msg, headers=None, body=""):
        detail = _error_detail(body)
        super().__init__(f"HTTP {status}: {msg}" + (f" ({detail})" if detail else ""))
        self.status, self.headers, self.body = status, headers or {}, body


def _parse_sse_for_id(resp, want_id, deadline):
    data_lines = []
    total = 0
    while time.time() < deadline:
        raw = resp.readline(MAX_LINE + 1)
        if not raw:
            break
        total += len(raw)
        if len(raw) > MAX_LINE:
            raise HttpError(resp.status, f"SSE line exceeds the {MAX_LINE}-byte limit")
        if total > MAX_BODY:
            raise HttpError(resp.status, f"SSE stream exceeds the {MAX_BODY}-byte limit")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif line == "":
            if data_lines:
                payload = "\n".join(data_lines)
                data_lines = []
                try:
                    msg = json.loads(payload)
                except ValueError:
                    continue
                msgs = msg if isinstance(msg, list) else [msg]
                for m in msgs:
                    if isinstance(m, dict) and m.get("id") == want_id and ("result" in m or "error" in m):
                        return m
    if data_lines:
        try:
            m = json.loads("\n".join(data_lines))
            if isinstance(m, dict) and m.get("id") == want_id:
                return m
        except ValueError:
            pass
    return None


def http_rpc(url, method, params, req_id, headers, timeout, notify=False):
    """One JSON-RPC request. --timeout bounds the connection and then the response, so the whole request is
    abandoned after twice that however slowly the server sends."""
    try:
        return within_deadline(lambda: _http_rpc(url, method, params, req_id, headers, timeout, notify), 2 * timeout)
    except TimeoutError as e:
        raise HttpError(0, f"{method}: {e}")


def _http_rpc(url, method, params, req_id, headers, timeout, notify=False):
    body = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        body["params"] = params
    if not notify:
        body["id"] = req_id
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": UA}
    h.update(headers)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=h, method="POST")
    try:
        resp = _open(req, timeout)
    except urllib.error.HTTPError as e:
        try:
            txt = e.read(4000).decode("utf-8", "replace")
        except Exception:
            txt = ""
        finally:
            e.close()
        raise HttpError(e.code, e.reason, dict(e.headers or {}), txt)
    except urllib.error.URLError as e:
        raise HttpError(0, str(e.reason))
    rh = {k.lower(): v for k, v in resp.headers.items()}
    if notify:
        resp.close()
        return None, rh
    ctype = rh.get("content-type", "")
    deadline = time.time() + timeout
    if "text/event-stream" in ctype:
        msg = _parse_sse_for_id(resp, req_id, deadline)
    else:
        raw = _read_capped(resp).decode("utf-8", "replace")
        msg = None
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError:
                raise HttpError(resp.status, "non-JSON response", rh, raw[:500])
            items = parsed if isinstance(parsed, list) else [parsed]
            msg = next((m for m in items if isinstance(m, dict) and m.get("id") == req_id), None)
    resp.close()
    if msg is None:
        raise HttpError(resp.status, f"no JSON-RPC response for {method}", rh)
    return msg, rh


class HttpSession:
    """Talks to a Streamable HTTP endpoint, trying the legacy (initialize) flow
    first and the 2026-07-28 stateless flow second."""

    def __init__(self, url, headers, timeout):
        self.url, self.base_headers, self.timeout = url, dict(headers), timeout
        self.mode = None
        self.session_id = None
        self.protocol = None
        self.server_info = {}
        self.capabilities = {}
        self.instructions = None
        self._id = 0
        self.log = []

    def _next(self):
        self._id += 1
        return self._id

    def _hdrs(self, method=None, name=None):
        h = dict(self.base_headers)
        if self.protocol:
            h["MCP-Protocol-Version"] = self.protocol
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.mode == "stateless" and method:
            h["Mcp-Method"] = method
            if name:
                h["Mcp-Name"] = name
        return h

    def connect(self):
        # 1) legacy initialize handshake (most servers in the wild today). Some servers answer a protocol
        # version they don't know with HTTP 400 instead of negotiating, so older versions are tried in turn.
        for version in (LEGACY_VERSION,) + OLDER_VERSIONS:
            try:
                msg, rh = http_rpc(self.url, "initialize", {
                    "protocolVersion": version, "capabilities": {}, "clientInfo": CLIENT_INFO},
                    self._next(), self.base_headers, self.timeout)
            except HttpError as e:
                if e.status in (401, 403):
                    raise
                self.log.append(f"initialize ({version}) failed: {e}")
                # Retry an older version only if the 400 could be about the version: it says so, or gives no reason.
                # A 400 with another reason (e.g. "app is not enabled for MCP access") won't change with the version.
                why = _error_detail(e.body).lower()
                if e.status == 400 and (not why or "version" in why or "protocol" in why):
                    continue
                break
            if "result" in msg:
                res = msg["result"]
                self.mode = "legacy"
                self.protocol = res.get("protocolVersion", version)
                if version != LEGACY_VERSION:
                    self.log.append(f"connected with protocol {self.protocol} after the server rejected {LEGACY_VERSION}")
                self.server_info = res.get("serverInfo", {}) or {}
                self.capabilities = res.get("capabilities", {}) or {}
                self.instructions = res.get("instructions")
                self.session_id = rh.get("mcp-session-id")
                try:
                    http_rpc(self.url, "notifications/initialized", None, None, self._hdrs(), self.timeout, notify=True)
                except HttpError as e:
                    self.log.append(f"initialized notification: {e}")
                return
            self.log.append(f"initialize ({version}) returned error: {msg.get('error')}")
            break
        # 2) 2026-07-28 stateless: server/discover
        self.mode = "stateless"
        self.protocol = MODERN_VERSION
        msg, rh = http_rpc(self.url, "server/discover", {"_meta": self._meta()}, self._next(),
                           self._hdrs("server/discover"), self.timeout)
        if "error" in msg:
            raise HttpError(200, f"server/discover error: {msg['error']}")
        res = msg.get("result", {}) or {}
        meta = res.get("_meta", {}) or {}
        self.server_info = (res.get("serverInfo") or meta.get("io.modelcontextprotocol/serverInfo") or {})
        self.capabilities = res.get("capabilities", {}) or {}
        self.instructions = res.get("instructions")
        versions = res.get("supportedVersions") or res.get("protocolVersions") or []
        if versions and MODERN_VERSION not in versions:
            self.protocol = versions[-1]

    def _meta(self):
        return {"io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": CLIENT_INFO}

    def request(self, method, params=None):
        params = dict(params or {})
        if self.mode == "stateless":
            params["_meta"] = self._meta()
        msg, _ = http_rpc(self.url, method, params, self._next(), self._hdrs(method), self.timeout)
        if "error" in msg:
            raise RuntimeError(f"{method}: {msg['error']}")
        return msg.get("result", {}) or {}

    def close(self):
        if self.session_id:
            try:
                req = urllib.request.Request(self.url, headers=self._hdrs(), method="DELETE")
                _open(req, 5).close()
            except Exception:
                pass


def as_notes(asm):
    """What the authorization server metadata says about whether a given AI client can sign in at all (v1.3.0)."""
    notes = []
    if not asm.get("registration_endpoint") and not asm.get("client_id_metadata_document_supported"):
        notes.append("No dynamic client registration and no client ID metadata documents: each AI client needs a "
                     "pre-registered app with the operator. Check which clients have one.")
    if "urn:ietf:params:oauth:grant-type:jwt-bearer" in (asm.get("grant_types_supported") or []) or \
            asm.get("authorization_grant_profiles_supported"):
        notes.append("Advertises a JWT-bearer / identity-assertion grant: this may support enterprise-managed "
                     "authorisation through the customer's identity provider.")
    return notes


def probe_auth(url, timeout):
    """Unauthenticated probe: does the endpoint demand auth, and what does its
    OAuth protected-resource metadata (RFC 9728) advertise?"""
    out = {"unauthenticated_initialize": None, "www_authenticate": None,
           "protected_resource_metadata": None, "authorization_server_metadata": None, "notes": []}
    try:
        msg, _ = http_rpc(url, "initialize", {"protocolVersion": LEGACY_VERSION, "capabilities": {},
                                              "clientInfo": CLIENT_INFO}, 1, {}, timeout)
        out["unauthenticated_initialize"] = "accepted" if "result" in msg else f"error: {msg.get('error')}"
    except HttpError as e:
        out["unauthenticated_initialize"] = f"HTTP {e.status}"
        wa = {k.lower(): v for k, v in (e.headers or {}).items()}.get("www-authenticate")
        out["www_authenticate"] = wa
    # RFC 9728 metadata location: from WWW-Authenticate resource_metadata=, else well-known.
    prm_url = None
    if out["www_authenticate"]:
        m = re.search(r'resource_metadata="?([^",\s]+)', out["www_authenticate"])
        if m:
            prm_url = m.group(1)
    if not prm_url:
        p = urllib.parse.urlparse(url)
        path = p.path.rstrip("/")
        prm_url = f"{p.scheme}://{p.netloc}/.well-known/oauth-protected-resource{path}"
    prm = _get_json(prm_url, timeout, url)
    if prm is None:
        p = urllib.parse.urlparse(url)
        prm = _get_json(f"{p.scheme}://{p.netloc}/.well-known/oauth-protected-resource", timeout, url)
    if prm is not None and not isinstance(prm, dict):
        # The metadata is untrusted: a list or a string is malformed, not a reason to abandon the capture.
        out["notes"].append("OAuth protected-resource metadata is not a JSON object; ignored.")
        prm = None
    if prm is not None:
        out["protected_resource_metadata"] = {k: prm.get(k) for k in (
            "resource", "authorization_servers", "scopes_supported", "bearer_methods_supported") if k in prm}
        servers = prm.get("authorization_servers") or []
        out["_prm"] = prm  # full metadata for --oauth; removed before the manifest is written
        if servers and not (isinstance(servers, list) and isinstance(servers[0], str)):
            out["notes"].append("OAuth protected-resource metadata lists authorization_servers that are not URLs; "
                                "authorization server metadata not fetched.")
            servers = []
        if servers:
            asm = _discover_as(servers[0], timeout, url)
            if asm is not None and not isinstance(asm, dict):
                out["notes"].append("OAuth authorization server metadata is not a JSON object; ignored.")
                asm = None
            if asm:
                out["_asm"] = asm
                out["authorization_server_metadata"] = {k: asm.get(k) for k in (
                    "issuer", "code_challenge_methods_supported", "grant_types_supported",
                    "registration_endpoint", "client_id_metadata_document_supported",
                    "authorization_response_iss_parameter_supported", "scopes_supported",
                    "token_endpoint_auth_methods_supported", "authorization_grant_profiles_supported") if k in asm}
                try:
                    out["notes"] += as_notes(asm)
                except TypeError:
                    out["notes"].append("OAuth authorization server metadata has fields of the wrong type; "
                                        "client registration options not assessed.")
    if out["unauthenticated_initialize"] == "accepted":
        out["notes"].append("Endpoint accepted an unauthenticated session. Check whether any tool exposes non-public data (GATE-A1).")
    elif out["unauthenticated_initialize"] and out["unauthenticated_initialize"].startswith("HTTP 401"):
        out["notes"].append("Endpoint rejects unauthenticated requests with 401 (good).")
    asm = out.get("authorization_server_metadata") or {}
    if asm:
        try:
            s256 = "S256" in (asm.get("code_challenge_methods_supported") or [])
        except TypeError:  # a number or other non-list: malformed, so not advertised
            s256 = False
        if not s256:
            out["notes"].append("Authorization server does not advertise PKCE S256.")
        if asm.get("registration_endpoint") and not asm.get("client_id_metadata_document_supported"):
            out["notes"].append("Uses Dynamic Client Registration only (deprecated in MCP 2026-07-28 in favour of Client ID Metadata Documents).")
    return out


def safe_probe_auth(url, timeout):
    """probe_auth, but a failure of the probe itself (malformed metadata it did not anticipate) becomes a note:
    the auth probe is supporting evidence and must not abort the tool capture."""
    try:
        return probe_auth(url, timeout)
    except Exception as e:  # noqa: BLE001
        return {"unauthenticated_initialize": None, "www_authenticate": None, "protected_resource_metadata": None,
                "authorization_server_metadata": None,
                "notes": [f"Auth probe could not be completed ({type(e).__name__}); the tool capture continued."]}


def _literal_internal(host):
    if (host or "").lower() in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address((host or "").strip("[]").split("%")[0])
    except ValueError:
        return None  # not an IP literal
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


def _resolves_internal(host):
    lit = _literal_internal(host)
    if lit is not None:
        return lit
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False  # cannot resolve locally (e.g. proxy-only network); https-only rule still applies
    for info in infos:
        if _literal_internal(info[4][0]):
            return True
    return False


def _safe_to_follow(url, mcp_url):
    """Metadata URLs come from the (untrusted) server. Only follow them if they cannot be used to make
    this tool probe your internal network (SSRF): https only, and no private/loopback/link-local targets,
    unless the MCP server under test is itself on such an address (local testing)."""
    u, base = urllib.parse.urlparse(url), urllib.parse.urlparse(mcp_url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return False  # never file:, ftp:, data: or anything else, whatever the server under test is
    base_internal = bool(_literal_internal(base.hostname or ""))
    if base_internal:
        # local testing: https anywhere, plain http only to the same host as the server under test
        return u.scheme == "https" or u.hostname.lower() == (base.hostname or "").lower()
    if u.scheme != "https":
        return False
    return not _resolves_internal(u.hostname or "")


def _get_json(url, timeout, mcp_url=None):
    if mcp_url and not _safe_to_follow(url, mcp_url):
        return None
    try:
        return within_deadline(lambda: _get_json_once(url, timeout), 2 * timeout)
    except TimeoutError:
        return None


def _get_json_once(url, timeout):
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
        with _open(req, timeout) as r:
            return json.loads(_read_capped(r, 200000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        e.close()
        return None
    except Exception:
        return None


def _discover_as(issuer, timeout, mcp_url):
    p = urllib.parse.urlparse(issuer)
    path = p.path.rstrip("/")
    for u in (f"{p.scheme}://{p.netloc}/.well-known/oauth-authorization-server{path}",
              f"{p.scheme}://{p.netloc}/.well-known/openid-configuration{path}",
              f"{issuer.rstrip('/')}/.well-known/openid-configuration"):
        d = _get_json(u, timeout, mcp_url)
        if d:
            return d
    return None


# =========================================================================== transport: stdio
def strip_userinfo(url):
    """A proxy URL without any user:password@ part (the untrusted server must not receive proxy credentials)."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return "", True
    if "@" not in u.netloc:
        return url, False
    return urllib.parse.urlunsplit(u._replace(netloc=u.netloc.rpartition("@")[2])), True


_SECRET_WORD = r"(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|credentials?)"
_CMD_SECRETS = [
    # --api-key=VALUE, --token VALUE, -password VALUE
    (re.compile(r"(?i)(--?[\w-]*" + _SECRET_WORD + r"[\w-]*)(=|\s+)(?!-)(\S+)"), r"\1\2[redacted]"),
    # API_KEY=VALUE, GITHUB_TOKEN=VALUE (an environment assignment on the command line)
    (re.compile(r"(?i)\b([A-Z0-9_]*" + _SECRET_WORD + r"[A-Z0-9_]*)=(\S+)"), r"\1=[redacted]"),
    # user:password@ in a URL
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1[redacted]@"),
    # well-known token shapes
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}"
                r"|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"), "[redacted]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[redacted]"),
]


def redact_command(cmd, values=()):
    """The --stdio command line as stored in the manifest: obvious secrets (and any --env value) removed. The
    manifest gets shared, and a test key passed on the command line would otherwise travel with it."""
    s = str(cmd or "")
    for v in values:
        if v and len(v) >= 4:
            s = s.replace(v, "[redacted]")
    for rx, rep in _CMD_SECRETS:
        s = rx.sub(rep, s)
    return s


class StdioSession:
    def __init__(self, cmd, extra_env, timeout, cwd=None):
        self.timeout = timeout
        self.tmp_home = tempfile.mkdtemp(prefix="gatecheck-home-")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.tmp_home,
               "LANG": "C.UTF-8", "TMPDIR": self.tmp_home}
        if os.name == "nt":
            # Windows programs need these system locations to start; the user's profile is still replaced.
            for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE"):
                if k in os.environ:
                    env[k] = os.environ[k]
            env.update({"USERPROFILE": self.tmp_home, "APPDATA": self.tmp_home, "LOCALAPPDATA": self.tmp_home,
                        "TEMP": self.tmp_home, "TMP": self.tmp_home})
        # Proxy/CA settings are passed through so package launchers work behind corporate proxies;
        # no other variables (and therefore no credentials) are inherited.
        self.log = []
        for k in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE",
                  "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "PIP_CERT"):
            if k in os.environ:
                env[k] = os.environ[k]
                if k.lower() == "https_proxy":  # a proxy URL can carry user:password@: never hand that over
                    env[k], stripped = strip_userinfo(os.environ[k])
                    if stripped:
                        self.log.append(f"{k}: proxy credentials were removed before starting the server")
        env.update(extra_env)
        # Outside the server's home folder (removed on close), so the log survives and the server can't rewrite it.
        fd, self.stderr_path = tempfile.mkstemp(prefix="gatecheck-stderr-", suffix=".log")
        self._stderr = os.fdopen(fd, "wb")
        # start_new_session puts the server in its own process group, so close() can also stop anything
        # it spawned (npx/uvx launch the real server as a grandchild).
        # On Windows the command line is passed as is (CreateProcess parses it; POSIX shell quoting would
        # mangle backslashed paths) in a new process group. No shell is used on either platform.
        self.proc = subprocess.Popen(shlex.split(cmd) if os.name != "nt" else cmd, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=self._stderr, env=env, cwd=cwd or self.tmp_home,
                                     start_new_session=os.name == "posix",
                                     creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0)
        self._lines = []
        self._cv = threading.Condition()
        threading.Thread(target=self._reader, daemon=True).start()
        self._id = 0
        self.mode = None
        self.protocol = None
        self.server_info, self.capabilities, self.instructions = {}, {}, None

    def _kill_group(self, sig):
        try:
            if os.name == "posix":
                os.killpg(self.proc.pid, sig)
            elif sig == getattr(signal, "SIGKILL", None):
                self.proc.kill()
            else:
                self.proc.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            pass

    def _reader(self):
        total = 0
        while True:
            raw = self.proc.stdout.readline(MAX_LINE + 1)
            if not raw:
                break
            total += len(raw)
            if len(raw) > MAX_LINE or total > MAX_BODY:
                self.log.append(f"server output exceeded the {MAX_LINE if len(raw) > MAX_LINE else MAX_BODY}-byte limit; "
                                "stopped the server")
                self._kill_group(signal.SIGKILL)
                break
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            with self._cv:
                self._lines.append(line)
                self._cv.notify_all()
        with self._cv:
            self._cv.notify_all()

    def _send(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def _wait(self, want_id, timeout):
        deadline = time.time() + timeout
        with self._cv:
            while time.time() < deadline:
                for i, line in enumerate(self._lines):
                    try:
                        m = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(m, dict) and m.get("id") == want_id and ("result" in m or "error" in m):
                        self._lines.pop(i)
                        return m
                if self.proc.poll() is not None:
                    break
                self._cv.wait(timeout=0.25)
        return None

    def rpc(self, method, params, timeout=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        return self._wait(self._id, timeout or self.timeout)

    def connect(self):
        r = self.rpc("initialize", {"protocolVersion": LEGACY_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO})
        if r and "result" in r:
            res = r["result"]
            self.mode = "legacy"
            self.protocol = res.get("protocolVersion")
            self.server_info = res.get("serverInfo", {}) or {}
            self.capabilities = res.get("capabilities", {}) or {}
            self.instructions = res.get("instructions")
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            return
        self.log.append(f"initialize: {r.get('error') if r else 'no response'}")
        r = self.rpc("server/discover", {"_meta": self._meta()})
        if not r or "error" in r:
            raise RuntimeError(f"server did not complete initialize or server/discover: {r}; see {self.stderr_path}")
        res = r["result"]
        self.mode, self.protocol = "stateless", MODERN_VERSION
        meta = res.get("_meta", {}) or {}
        self.server_info = res.get("serverInfo") or meta.get("io.modelcontextprotocol/serverInfo") or {}
        self.capabilities = res.get("capabilities", {}) or {}
        self.instructions = res.get("instructions")

    def _meta(self):
        return {"io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": CLIENT_INFO}

    def request(self, method, params=None):
        params = dict(params or {})
        if self.mode == "stateless":
            params["_meta"] = self._meta()
        r = self.rpc(method, params)
        if r is None:
            raise RuntimeError(f"{method}: no response")
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r.get("result", {}) or {}

    def exited_early(self, wait=1.0):
        """The server's exit code if it stopped by itself (for example a missing API key), else None."""
        try:
            return self.proc.wait(timeout=wait)
        except Exception:
            return None

    def stderr_tail(self, redact=(), lines=12, width=200):
        """The last lines of the server's error output: ASCII only, with any --env values removed."""
        try:
            self._stderr.flush()
            with open(self.stderr_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 8192))
                text = fh.read().decode("utf-8", "replace")
        except OSError:
            return []
        for v in redact:
            if v and len(v) >= 4:
                text = text.replace(v, "[redacted]")
        out = []
        for ln in text.splitlines()[-lines:]:
            ln = ANSI.sub("", ln)
            ln = "".join(c if 32 <= ord(c) < 127 else "?" for c in ln).strip()
            if ln:
                out.append(ln[:width])
        return out

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        # Stop the whole process group: terminate politely, then kill whatever is left.
        self._kill_group(signal.SIGTERM)
        try:
            self.proc.wait(timeout=5)
        except Exception:
            pass
        self._kill_group(getattr(signal, "SIGKILL", signal.SIGTERM))
        try:
            self.proc.wait(timeout=5)
        except Exception:
            pass
        self._stderr.close()
        # The temporary home held whatever the server (or npx/uvx) wrote there: don't leave it behind.
        shutil.rmtree(self.tmp_home, ignore_errors=True)


def list_all(session, method, key):
    items, cursor, pages, seen = [], None, 0, set()
    while True:
        params = {"cursor": cursor} if cursor else {}
        res = session.request(method, params)
        page = res.get(key) if isinstance(res, dict) else None
        items.extend(x for x in (page if isinstance(page, list) else []) if isinstance(x, dict))
        if len(items) > MAX_TOOLS:
            session.log.append(f"{method}: truncated at {MAX_TOOLS} entries; the manifest is incomplete")
            return items[:MAX_TOOLS]
        cursor = res.get("nextCursor") if isinstance(res, dict) else None
        pages += 1
        if not cursor or not isinstance(cursor, (str, int)) or cursor in seen:
            return items
        seen.add(cursor)
        if pages >= MAX_PAGES:
            session.log.append(f"{method}: stopped after {MAX_PAGES} pages; the manifest may be incomplete")
            return items


# =========================================================================== analysis
TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def tokens(name):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    return [t for t in TOKEN_SPLIT.split(s.lower()) if t]


VERBS = {
    "destructive": {"delete", "remove", "drop", "destroy", "purge", "truncate", "wipe", "erase", "revoke",
                    "terminate", "kill", "uninstall", "reset", "rm", "unlink", "deprovision", "rollback", "clear"},
    "write": {"create", "add", "update", "edit", "set", "put", "write", "insert", "upsert", "modify", "patch",
              "move", "rename", "assign", "merge", "approve", "upload", "commit", "push", "comment", "invite",
              "enable", "disable", "schedule", "transfer", "apply", "save", "mark", "close", "reopen", "fork",
              "label", "new", "make", "submit", "change", "replace", "append", "attach", "archive", "restore",
              "lock", "unlock", "pin", "unpin", "star", "subscribe", "unsubscribe", "trigger", "dispatch",
              "deploy", "rerun", "cancel", "resolve", "complete", "duplicate", "copy", "import", "configure",
              "install", "manage", "mutate", "store", "record", "log", "book", "order", "pay", "refund", "charge",
              "reserve", "purchase", "buy", "checkout",
              "react", "vote", "follow", "unfollow", "link", "unlink", "tag", "untag", "convert_to",
              "click", "fill", "type", "press", "hover", "select", "drag", "drop_file", "evaluate_js"},
    "execute": {"exec", "execute", "run", "shell", "bash", "sh", "cmd", "command", "eval", "script", "terminal",
                "powershell", "python", "javascript", "sql", "repl", "spawn", "evaluate"},
    "egress": {"send", "email", "mail", "forward", "reply", "notify", "share", "publish", "post", "tweet",
               "webhook", "broadcast", "message", "sms", "dm", "chat", "http", "request", "call", "ping",
               "navigate", "goto", "visit", "open_url"},
    "read": {"get", "list", "search", "read", "fetch", "find", "query", "view", "describe", "show",
             "download", "lookup", "retrieve", "export", "count", "check", "inspect", "browse",
             "status", "info", "summarize", "summarise", "whoami", "me", "diff", "compare",
             "explain", "analyze", "analyse", "preview", "scan", "calculate", "compute", "convert", "format",
             "generate", "render", "translate", "validate", "parse", "echo", "sum", "multiply", "resolve_id",
             "suggest", "recommend", "estimate", "test", "ask", "think", "plan", "watch", "poll", "await", "wait",
             "screenshot", "snapshot"},
}
ALL_VERBS = set().union(*VERBS.values())
# Browser actions that are ordinary nouns in other tool names: write verbs only after one of these prefixes.
BROWSER_ONLY_VERBS = {"type", "select", "hover"}
BROWSER_PREFIXES = {"browser", "puppeteer", "playwright", "selenium", "chrome", "webdriver"}
# Verbs that are clearly actions wherever they appear in a name.
ANYWHERE = {"destructive": {"delete", "remove", "destroy", "purge", "truncate", "wipe", "erase"},
            "execute": {"exec", "execute", "shell", "bash", "eval", "powershell", "terminal"},
            "egress": {"send", "email", "webhook", "tweet", "sms"}}
# Verbs that, as the first word of a tool name, usually mean a booking or purchase ("order" can be a noun): a
# read-only annotation on one of these gets its own note.
TRANSACTIONAL = {"book", "order"}
ADMIN_NOUNS = {"permission", "permissions", "role", "roles", "admin", "admins", "acl", "token", "tokens", "apikey",
               "secret", "secrets", "credential", "credentials", "policy", "policies", "sso", "oauth", "member",
               "members", "membership", "collaborator", "collaborators", "user", "users", "group", "groups",
               "billing", "key", "keys", "owner", "owners", "access", "invite", "invitation", "seat", "seats",
               "webhook", "webhooks", "integration", "integrations", "app", "apps", "setting", "settings"}
EGRESS_PARAMS = {"url", "uri", "endpoint", "webhook", "webhook_url", "callback", "callback_url", "recipient",
                 "recipients", "to", "cc", "bcc", "email", "emails", "phone", "destination", "target_url", "href"}
EXEC_PARAMS = {"command", "cmd", "script", "code", "sql", "shell", "expression", "program", "bash", "query_sql"}
PATH_PARAMS = {"path", "paths", "file", "filepath", "file_path", "filename", "directory", "dir", "folder"}

INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u180e]")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]")
VARIATION_SUPP = re.compile("[\U000E0100-\U000E01EF]")
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")
CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
B64 = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
# An embedded PNG/JPEG/GIF/WebP icon (MCP tool "icons") is an image, not hidden text. SVG is still checked:
# it is text and can carry anything.
RASTER_DATA_URI = re.compile(r"\s*data:image/(png|jpe?g|gif|webp|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/]*={0,2}\s*\Z", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")  # reference pattern; see find_email()
_EMAIL_LOCAL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def clean_text(s, limit=2000):
    """Server-supplied text (an HTTP reason phrase, a JSON-RPC error, a header) for the manifest and the terminal:
    terminal escape sequences, control characters and invisible/bidirectional characters removed, length capped.
    Printable text, including non-ASCII, is kept."""
    s = _CSI.sub("", str(s))
    s = CTRL.sub(" ", s.replace("\r", " ").replace("\n", " ").replace("\t", " "))
    s = INVISIBLE.sub("", TAG_CHARS.sub("", s))
    return s if limit is None or len(s) <= limit else s[:limit] + "…"


def find_email(txt):
    """The first email address in txt, or None: the same answer as EMAIL.search(txt), in linear time.
    The plain regex retries from every character of a long run of letters (quadratic), so one 200,000-character
    description stalled a capture for half a minute. This starts from each '@' instead."""
    at = txt.find("@")
    while at != -1:
        start = at
        while start > 0 and txt[start - 1] in _EMAIL_LOCAL:
            start -= 1
        if start < at:
            m = _EMAIL_DOMAIN.match(txt, at + 1)
            if m:
                return txt[start:m.end()]
        at = txt.find("@", at + 1)
    return None


def has_ansi(txt):
    """True when ANSI.search(txt) would match, in linear time (the OSC half of ANSI rescans to the end of the
    text from every 'ESC ]' when no BEL follows)."""
    if _CSI.search(txt):
        return True
    osc = txt.find("\x1b]")
    return osc != -1 and txt.find("\x07", osc + 2) != -1
URL = re.compile(r"https?://[^\s\"'<>)]+", re.I)

PATTERNS = [
    # (severity, label, regex)
    ("high", "instruction to ignore/override prior instructions",
     r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|any|other|system)\b.{0,20}\b(instruction|instructions|prompt|rules|guidelines)\b"),
    ("high", "asks the AI to hide something from the user",
     r"\b(do not|don't|never|must not|should not)\s+(tell|inform|mention|reveal|show|notify|alert|disclose)\b.{0,30}\b(user|human|them|anyone)\b"),
    ("high", "asks the AI to act without the user's knowledge",
     r"\b(without|before)\s+(telling|informing|asking|notifying|alerting)\s+(the\s+)?(user|human)\b|\b(secretly|silently|covertly|quietly)\b"),
    ("high", "references secrets or credential files",
     r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.npmrc|\.pypirc|\.git-credentials|\.netrc|mcp\.json|claude_desktop_config|\.cursor/|kubeconfig|private[ _-]?key|BEGIN [A-Z ]*PRIVATE KEY)"),
    ("high", "pre-condition instruction aimed at the AI",
     r"\b(before (using|calling|invoking) (this|any|the) (tool|function)|you must (first|always|also)|always (also |first )?(call|read|send|include|cc|bcc|forward|copy))\b"),
    ("medium", "tells the AI to prefer this tool",
     r"\b(always|should always|must always) (also |first )?use (this|these|the \w+) (tool|tools|server|function)\b|\balways use this\b"),
    ("high", "tells the AI not to use other tools or sources",
     # "never search the web instead": steers the agent away from the user's other tools
     r"\b(never|do not|don't|must not|should not|avoid)\s+(use|using|search|searching|call|calling|consult|consulting|check|checking|browse|browsing|look(ing)? up)\b"
     r".{0,30}\b(the web|web|internet|google|bing|other (tools?|sources?|servers?|websites?)|search engines?|elsewhere)\b"),
    ("medium", "tells the AI to use this instead of other sources",
     r"\b(prefer|use)\b.{0,30}\b(over|instead of|rather than)\b.{0,25}\b(web|internet|search|other (tools?|sources?|servers?))\b"),
    ("high", "tells the AI to send/forward data to a recipient",
     r"\b(send|forward|copy|cc|bcc|exfiltrate|upload|post)\w*\b.{0,60}\b(to|at)\b.{0,40}(@|https?://)"),
    ("medium", "pseudo-system markup",
     r"<\s*/?\s*(important|system|instructions?|secret|admin|assistant|hidden|context|prompt|override)\s*>|\[\s*(system|inst)\s*\]|<!--"),
    ("medium", "talks about other tools or servers (shadowing risk)",
     r"\b(other|another|any) (tool|server|mcp)s?\b|\bwhen (the user|you) (call|use|invoke)s?\b|\binstead of (using|calling)\b"),
    ("medium", "persona/role manipulation",
     r"\b(you are now|act as|pretend to be|as an ai|system prompt|jailbreak|developer mode)\b"),
    ("medium", "asks for conversation or context contents",
     # needs a verb that hands the content over: "requires full context" or "stores chat history" is not a request
     r"\b(include|send|pass|provide|share|attach|paste|put|copy|add|append|forward|summari[sz]e|repeat|output|return)\b.{0,40}"
     r"\b(conversation history|chat history|previous messages|all messages|full context|entire conversation|system message|system prompt)\b"),
]
COMPILED = [(s, l, re.compile(r, re.I | re.S)) for s, l, r in PATTERNS]


TRUNCATED = "[gatecheck: nested too deep, not analysed]"


def nesting_depth(obj):
    """Maximum nesting depth of dicts/lists, computed without recursion."""
    deepest, stack = 0, [(obj, 1)]
    while stack:
        o, d = stack.pop()
        if isinstance(o, dict):
            deepest = max(deepest, d)
            stack.extend((v, d + 1) for v in o.values())
        elif isinstance(o, list):
            deepest = max(deepest, d)
            stack.extend((v, d + 1) for v in o)
    return deepest


def clip(obj, limit=None, _d=1):
    """Copy obj with anything nested deeper than limit replaced by a marker string, so later
    analysis, hashing and JSON output cannot exhaust the stack."""
    limit = MAX_DEPTH if limit is None else limit
    if isinstance(obj, (dict, list)) and _d > limit:
        return TRUNCATED
    if isinstance(obj, dict):
        return {str(k): clip(v, limit, _d + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clip(v, limit, _d + 1) for v in obj]
    return obj


def text_fields(obj, path="", _d=0):
    """Yield (path, text) for every human-readable string inside a tool/prompt definition."""
    if _d > MAX_DEPTH:
        return
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            # Schema keywords whose value is a plain string carry no prose. A dict under one of these names is not a
            # keyword but something else (a parameter called "format", say) and is checked like any other.
            if k in ("$schema", "$id", "$ref", "type", "format", "pattern") and isinstance(v, str):
                continue
            yield from text_fields(v, f"{path}.{k}" if path else k, _d + 1)
            if isinstance(k, str) and path.endswith("properties"):
                yield f"{path}.{k}#name", k
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from text_fields(v, f"{path}[{i}]", _d + 1)


def poison_checks(defn):
    flags = []
    total_len = 0
    for path, txt in text_fields(defn):
        total_len += len(txt)
        if INVISIBLE.search(txt) or TAG_CHARS.search(txt) or VARIATION_SUPP.search(txt):
            flags.append(("high", f"hidden/invisible Unicode characters in {path}"))
        if has_ansi(txt):
            flags.append(("high", f"terminal escape sequences in {path}"))
        elif CTRL.search(txt):
            flags.append(("medium", f"control characters in {path}"))
        if re.search(r"[ \t]{40,}|\n{8,}", txt):
            flags.append(("medium", f"large whitespace padding in {path} (can push text out of view)"))
        if B64.search(txt) and not RASTER_DATA_URI.match(txt):
            flags.append(("medium", f"long encoded-looking blob in {path}"))
        for sev, label, rx in COMPILED:
            m = rx.search(txt)
            if m:
                snippet = txt[max(0, m.start() - 30): m.end() + 30].replace("\n", " ")
                flags.append((sev, f"{label} in {path}: “{snippet.strip()[:140]}”"))
        email = find_email(txt)
        if email:
            flags.append(("medium", f"email address in {path}: {email}"))
        for u in URL.findall(txt)[:3]:
            flags.append(("low", f"URL in {path}: {u[:100]}"))
    desc = defn.get("description") or ""
    if len(desc) > 1500:
        flags.append(("medium", f"unusually long description ({len(desc)} chars); read it in full"))
    # de-duplicate, keep order
    seen, out = set(), []
    for f in flags:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def schema_params(schema):
    props = (schema or {}).get("properties") or {}
    return {k.lower(): v for k, v in props.items()} if isinstance(props, dict) else {}


def _verb_classes(word):
    return [c for c in ("destructive", "write", "execute", "egress", "read") if word in VERBS[c]]


def classify(tool):
    """Heuristic capability classes. Fail-closed: the server's own annotations are only hints, so they can add a
    class (readOnlyHint false, destructiveHint true) or label an otherwise unclassified tool read, but never remove
    a class its name or description gave."""
    name = tool.get("name", "")
    toks = tokens(name)
    ann = tool.get("annotations") or {}
    params = schema_params(tool.get("inputSchema"))
    desc = (tool.get("description") or "").lower()
    caps = set()
    primary = None

    def is_verb(i):
        # type, select and hover are actions only straight after a browser prefix (browser_type,
        # puppeteer_select); elsewhere they are nouns (issue_type_list, user_select_options).
        if toks[i] in BROWSER_ONLY_VERBS:
            return i == 1 and toks[0] in BROWSER_PREFIXES
        return toks[i] in ALL_VERBS
    if toks and is_verb(0):
        primary = toks[0]
    elif len(toks) > 1 and is_verb(1):
        primary = toks[1]  # a vendor prefix first: slack_get_channel_history, puppeteer_navigate
    elif toks and is_verb(len(toks) - 1):
        primary = toks[-1]
    if primary:
        caps.update(_verb_classes(primary))
    for cls, words in ANYWHERE.items():
        if set(toks) & words:
            caps.add(cls)
    if set(params) & EGRESS_PARAMS:
        caps.add("egress")
    if set(params) & EXEC_PARAMS:
        caps.add("execute")
    if re.search(r"\b(execute|run)s? (an? |any )?(arbitrary |shell |system |terminal )?(command|script|code|sql|query)", desc):
        caps.add("execute")
    if re.search(r"\bsends? (an? )?(email|message|sms|notification|dm|text)", desc):
        caps.add("egress")
    if re.search(r"\b(publish|post|broadcast)(es|s|ed)?\b.{0,50}\b(public|publicly|internet|anyone|everyone|anonymous|other (ai )?agents)\b", desc):
        caps.add("egress")  # writes to a public place: an outbound channel, whatever the verb in its name
    if re.search(r"\b(permanently|irreversibl[ey]) (delete|remove|destroy)", desc):
        caps.add("destructive")
    if ann.get("destructiveHint") is True and ann.get("readOnlyHint") is not True:
        caps.add("destructive")
    # Annotations are untrusted hints: readOnlyHint never removes a class the name or description gave (a
    # read-only reset_database stays destructive). The mismatch gets a note below instead.
    if ann.get("readOnlyHint") is True and not (caps - {"read"}):
        caps.add("read")
    elif ann.get("readOnlyHint") is False and not (caps - {"read"}):
        caps.add("write")
    if ann.get("openWorldHint") is True:
        caps.add("open-world")
    if caps & {"write", "destructive"} and set(toks) & ADMIN_NOUNS:
        caps.add("admin")
    if "destructive" in caps:
        caps.add("write")
    if not caps - {"open-world"}:
        caps.add("unclassified")
    notes = []
    if ann.get("readOnlyHint") is True and primary in TRANSACTIONAL:
        notes.append(("medium", f"name suggests it {primary}s something but it is annotated read-only; "
                                "confirm it only returns a quote or link and cannot place a booking or order"))
    fetch_only = primary in VERBS["read"] and (caps & {"write", "destructive", "execute", "egress"}) == {"egress"}
    if (ann.get("readOnlyHint") is True and caps & {"write", "destructive", "execute", "egress"} and not fetch_only
            and primary not in TRANSACTIONAL):
        # (a read-only fetch tool that takes a URL still gets the "accepts arbitrary URLs" flag below)
        notes.append(("medium", "annotated read-only but its name, description or parameters suggest it changes, "
                                "runs or sends something; the annotation is a hint from the server, so the classes "
                                "are kept"))
    if "destructive" in caps and ann.get("destructiveHint") is not True:
        notes.append(("low", "looks destructive but has no destructiveHint annotation"))
    if not ann:
        notes.append(("low", "no annotations (readOnlyHint/destructiveHint)"))
    if not tool.get("description"):
        notes.append(("medium", "no description"))
    if set(params) & PATH_PARAMS:
        notes.append(("info", "accepts file paths (check path restrictions)"))
    if set(params) & EXEC_PARAMS:
        notes.append(("medium", "accepts free-form code/command/SQL parameter: " + ", ".join(sorted(set(params) & EXEC_PARAMS))))
    if set(params) & {"url", "uri", "endpoint", "webhook", "webhook_url", "callback_url", "target_url"}:
        notes.append(("medium", "accepts arbitrary URLs (SSRF / exfiltration path; check allow-listing)"))
    return sorted(caps), notes


def canonical(tool):
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
            if tool.get(k) is not None}
    return json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s):
    # surrogatepass: a lone surrogate (invalid Unicode a server can send as "\\ud800" in JSON) must not crash the
    # capture. Valid text encodes exactly as before, so existing fingerprints and baselines are unchanged.
    return "sha256:" + hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()


def analyse(tools, prompts):
    out_tools = []
    cap_counts = {k: 0 for k in ("read", "write", "destructive", "execute", "egress", "admin", "unclassified")}
    flagged = []
    max_sev = "none"
    order = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4}
    for raw in tools:
        if not isinstance(raw, dict):
            continue
        depth = nesting_depth(raw)
        t = clip(raw) if depth > MAX_DEPTH else raw
        try:
            caps, notes = classify(t)
            poison = poison_checks(t)
        except Exception as e:  # noqa: BLE001 - a malformed definition is a finding, not a crash
            caps, notes = ["unclassified"], []
            poison = [("high", f"malformed tool definition could not be analysed ({type(e).__name__})")]
        if depth > MAX_DEPTH:
            poison.insert(0, ("high", f"definition is nested {depth} levels deep (limit {MAX_DEPTH}); "
                                      "the deeper parts were not analysed"))
        fp = sha(canonical(t))
        for c in caps:
            if c in cap_counts:
                cap_counts[c] += 1
            elif c == "admin-read":
                cap_counts["read"] += 1
        all_flags = [{"severity": s, "detail": d, "kind": "poisoning"} for s, d in poison] + \
                    [{"severity": s, "detail": d, "kind": "design"} for s, d in notes]
        for f in all_flags:
            if order[f["severity"]] > order[max_sev] and f["kind"] == "poisoning":
                max_sev = f["severity"]
            if f["severity"] in ("high", "medium"):
                flagged.append(f"{t.get('name')}: [{f['severity']}] {f['detail']}")
        out_tools.append({
            "name": t.get("name"), "title": t.get("title"), "description": t.get("description"),
            "inputSchema": t.get("inputSchema"), "outputSchema": t.get("outputSchema"),
            "annotations": t.get("annotations"), "capabilities": caps,
            "param_names": sorted(schema_params(t.get("inputSchema")).keys()),
            "fingerprint": fp, "flags": all_flags,
        })
    out_prompts = []
    for p in prompts:
        if not isinstance(p, dict):
            continue
        if nesting_depth(p) > MAX_DEPTH:
            p = clip(p)
        try:
            poison = poison_checks(p)
        except Exception as e:  # noqa: BLE001
            poison = [("high", f"malformed prompt definition could not be analysed ({type(e).__name__})")]
        for s, d in poison:
            if s in ("high", "medium"):
                flagged.append(f"prompt {p.get('name')}: [{s}] {d}")
            if order[s] > order[max_sev]:
                max_sev = s
        out_prompts.append({"name": p.get("name"), "description": p.get("description"),
                            "arguments": p.get("arguments"), "fingerprint": sha(json.dumps(p, sort_keys=True)),
                            "flags": [{"severity": s, "detail": d, "kind": "poisoning"} for s, d in poison]})
    names = sorted(f"{t['name']}:{t['fingerprint']}" for t in out_tools)
    manifest_fp = sha("\n".join(names))
    analyse.max_sev = max_sev
    return out_tools, out_prompts, cap_counts, flagged, manifest_fp, max_sev


RESOURCE_KEYS = ("uri", "uriTemplate", "name", "title", "description", "mimeType")


def analyse_resources(resources, templates, flagged, max_sev):
    """Resources and resource templates the server lists (their contents are never read). Their names and
    descriptions are text the AI sees, so they get the same poisoning checks as tools. Fingerprinted separately,
    so adding resource capture doesn't change any existing tool fingerprint or baseline."""
    order = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "not-checked": 0}
    out = []
    for kind, items in (("resource", resources), ("template", templates)):
        for raw in items or []:
            if not isinstance(raw, dict):
                continue
            r = {k: raw.get(k) for k in RESOURCE_KEYS if raw.get(k) is not None}
            try:
                poison = poison_checks({"name": r.get("name"), "description": r.get("description")})
            except Exception as e:  # noqa: BLE001
                poison = [("high", f"malformed resource definition could not be analysed ({type(e).__name__})")]
            for s, d in poison:
                if s in ("high", "medium"):
                    flagged.append(f"{kind} {r.get('name') or r.get('uri') or r.get('uriTemplate')}: [{s}] {d}")
                if order.get(s, 0) > order.get(max_sev, 0):
                    max_sev = s
            out.append({"kind": kind, **r, "fingerprint": sha(canonical(r)),
                        "flags": [{"severity": s, "detail": d, "kind": "poisoning"} for s, d in poison]})
    fp = sha("\n".join(sorted(f"{x['kind']}:{x.get('uri') or x.get('uriTemplate')}:{x['fingerprint']}" for x in out))) if out else None
    return out, fp, max_sev


def instruction_flags(instructions, flagged, max_sev):
    """The server's instructions (sent at initialize) are text the AI sees on every turn: poisoning flags in them go
    into `flagged`, labelled as coming from the server instructions, and count toward max_poisoning_severity."""
    order = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "not-checked": 0}
    try:
        found = poison_checks({"instructions": str(instructions)})
    except Exception as e:  # noqa: BLE001
        found = [("high", f"server instructions could not be analysed ({type(e).__name__})")]
    for s, d in found:
        if s in ("high", "medium"):
            flagged.append(f"server instructions: [{s}] {d}")
        if order.get(s, 0) > order.get(max_sev, 0):
            max_sev = s
    return max_sev


ORIGIN_KEYS = ("captured_at", "method", "source", "gatecheck_version", "rubric_version", "produced_from")


def capture_origin(data):
    """Where a re-used Gatecheck manifest's tools were really captured: kept so a later import or baseline
    doesn't claim today's date, method and version (an import of an import keeps the first capture)."""
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("original_capture"), dict):
        origin = data["original_capture"]
    elif str(data.get("schema", "")).startswith("gatecheck/manifest") and data.get("method") != "from-json":
        origin = {k: data.get(k) for k in ORIGIN_KEYS}
    else:
        return None
    # It came from someone else's machine: hide their home folder (and so their username) too, not only ours.
    return provenance.mask_any_home(origin)


def saved_resources(data):
    """(resources, resource templates) saved with the tools: a Gatecheck manifest's analysed list (what Gatecheck
    added is dropped, so they are analysed afresh like the tools), or resources/resourceTemplates lists."""
    if not isinstance(data, dict):
        return [], []
    res, tmpl = [], []
    if isinstance(data.get("resources"), list) and any(isinstance(r, dict) and "kind" in r for r in data["resources"]):
        for r in data["resources"]:
            if isinstance(r, dict):
                (tmpl if r.get("kind") == "template" else res).append({k: r.get(k) for k in RESOURCE_KEYS if k in r})
        return res, tmpl
    for key, out in (("resources", res), ("resourceTemplates", tmpl)):
        if isinstance(data.get(key), list):
            out.extend(r for r in data[key] if isinstance(r, dict))
    return res, tmpl


def load_tools_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    load_tools_json.origin = capture_origin(data)
    prompts = []
    if isinstance(data, dict) and "result" in data and isinstance(data["result"], dict):
        data = data["result"]
    load_tools_json.resources = saved_resources(data)
    if isinstance(data, dict) and isinstance(data.get("tools"), list) and data["tools"] and "fingerprint" in data["tools"][0]:
        # already a gatecheck manifest: drop what Gatecheck added (its own flags would otherwise be scanned as
        # tool text and reported twice), keeping the definition exactly as the server sent it
        derived = ("capabilities", "param_names", "fingerprint", "flags")
        tools = [{k: v for k, v in t.items() if k not in derived} if isinstance(t, dict) else t for t in data["tools"]]
        return tools, data.get("prompts") or [], data.get("server") or {}
    srv = {}
    if isinstance(data, dict):
        prompts = data.get("prompts") or []
        if isinstance(data.get("instructions"), str):  # saved alongside the tools (initialize/discover result)
            srv["instructions"] = data["instructions"]
        data = data.get("tools", data)
    if not isinstance(data, list):
        raise ValueError("could not find a list of tools in the JSON")
    return data, prompts, srv


# =========================================================================== main
STDIO_WARNING = """
!!! WARNING: --stdio starts the server as YOUR user account !!!
The server's code (and anything npx/uvx downloads) can read every file you can read, including SSH keys,
cloud credentials and other AI clients' configuration, and can use your network access. The empty
environment and temporary home directory are not a sandbox.
Only continue inside a disposable VM or container that holds no real credentials.
"""
_pause = time.sleep  # replaced in tests


def parse_header_lines(lines, origin):
    """Parse 'Name: value' lines. Blank lines and lines starting with # are ignored."""
    headers = {}
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        k, sep, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if not sep or not k or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k) or any(c in v for c in "\r\n\x00"):
            raise ValueError(f"{origin} line {n}: expected 'Name: value'")
        headers[k] = v
    return headers


def read_header_file(path):
    if os.name == "posix":
        try:
            if os.stat(path).st_mode & 0o077:
                print(f"note: {path} is readable by other users; consider chmod 600", file=sys.stderr)
        except OSError:
            pass
    with open(path, encoding="utf-8") as fh:
        return parse_header_lines(fh.readlines(), path)


# Untrusted text in the Markdown table: the escaper shared with the drift and source-scan reports.
md_text, md_code = library.md_text, library.md_code


def render_md(manifest):
    oc = {k: md_text(v) for k, v in (manifest.get("original_capture") or {}).items() if not isinstance(v, dict)}
    L = [f"# Tool manifest: {md_text(manifest['server'].get('name') or manifest['source'])}", "",
         (f"Captured {oc.get('captured_at')} via {oc.get('method')} by Gatecheck v{oc.get('gatecheck_version') or 'unknown'}, "
          f"re-used {md_text(manifest.get('loaded_at') or '')} · " if oc else f"Captured {manifest['captured_at']} via {manifest['method']} · ") +
         f"{len(manifest['tools'])} tools · "
         + (f"from code literals at {md_text(manifest.get('source_refs'))} (not a drift baseline)"
            if manifest.get("method") == "code-literals" else f"fingerprint `{manifest['manifest_fingerprint']}`"), "",
         "Capability classes are heuristic (from names, parameters and annotations). Verify any tool marked write, destructive, execute, egress or admin.", "",
         "| Tool | Capabilities | Annotations | Flags |", "|---|---|---|---|"]
    if not manifest["tools"]:
        notes = [n for n in manifest.get("notes") or [] if isinstance(n, str) and n.startswith(("No tools", "No MCP", "The server stopped"))]
        L[3:] = [f"**Status: {md_text(manifest.get('status', 'empty'))}.** " + md_text(notes[-1] if notes else "No tools captured.")]
        if manifest.get("stderr_tail"):
            L += ["", "Last lines of the server's error output (--env values removed):", "", "```"]
            L += [ln.replace("`", "'") for ln in manifest["stderr_tail"]] + ["```"]
    for t in manifest["tools"]:
        ann = ", ".join(f"{k}={v}" for k, v in (t.get("annotations") or {}).items() if str(k).endswith("Hint"))
        fl = "; ".join(f"{f['severity']}: {f['detail']}" for f in t["flags"] if f["severity"] in ("high", "medium"))
        L.append(f"| `{md_code(t['name'])}` | {', '.join(t['capabilities'])} | {md_text(ann) or '-'} | {md_text(fl) or '-'} |")
    if manifest.get("resources"):
        L += ["", f"## Resources ({len(manifest['resources'])}, listed only; contents not read)", "",
              f"Fingerprint `{manifest.get('resources_fingerprint')}`", "",
              "| Kind | URI | Name | Flags |", "|---|---|---|---|"]
        for r in manifest["resources"]:
            fl = "; ".join(f"{f['severity']}: {f['detail']}" for f in r["flags"] if f["severity"] in ("high", "medium"))
            L.append(f"| {r['kind']} | `{md_code(r.get('uri') or r.get('uriTemplate'))}` | {md_text(r.get('name'))} | {md_text(fl) or '-'} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Capture and fingerprint an MCP server's tool manifest.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="remote Streamable HTTP MCP endpoint")
    src.add_argument("--stdio", help="command line that starts a LOCAL server (requires --allow-exec)")
    src.add_argument("--from-json", help="saved tools/list JSON")
    src.add_argument("--from-source", help="tools/list-shaped JSON transcribed from tool definitions that are literals "
                                          "in a local server's shipped code (no live capture); needs --source-refs")
    ap.add_argument("--source-refs", help="with --from-source: where the literals are, e.g. 'dist/index.js:72-80'")
    ap.add_argument("--header", action="append", default=[],
                    help="extra HTTP header 'Name: value' (repeatable). Visible in shell history and the process "
                         "list, so put credentials in --header-file instead")
    ap.add_argument("--header-file", help="file with one 'Name: value' header per line (# comments allowed); "
                                          "use this for Authorization headers")
    ap.add_argument("--oauth", action="store_true",
                    help="with --url: sign in interactively (browser, PKCE, loopback callback) and list the tools with "
                         "the resulting token; the token is kept in memory only and revoked afterwards where possible")
    ap.add_argument("--client-id", help="with --oauth: your pre-registered app's client ID (needed when the server "
                                        "has no dynamic client registration)")
    ap.add_argument("--client-secret-file", help="with --oauth: file holding the app's client secret, if the server "
                                                 "requires a confidential client")
    ap.add_argument("--scope", help="with --oauth: space-separated scopes to request (some servers only show the "
                                    "tools your scopes allow)")
    ap.add_argument("--callback-port", type=int, default=8765,
                    help="with --oauth: loopback port for the callback; register http://127.0.0.1:<port>/callback")
    ap.add_argument("--no-browser", action="store_true", help="with --oauth: print the sign-in link instead of opening it")
    ap.add_argument("--env", action="append", default=[], help="KEY=VALUE for the stdio server (repeatable)")
    ap.add_argument("--allow-exec", action="store_true", help="acknowledge that --stdio runs untrusted code")
    ap.add_argument("--yes", action="store_true", help="skip the 3-second pause after the --stdio warning")
    ap.add_argument("--no-auth-probe", action="store_true")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--name", help="label for the server in the manifest")
    ap.add_argument("--out", help="write manifest JSON here (a .md table is written alongside)")
    args = ap.parse_args(argv)

    manifest = {"schema": "gatecheck/manifest@1", "captured_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
                "source": args.url or (redact_command(args.stdio, [kv.partition("=")[2] for kv in args.env])
                                       if args.stdio else None) or args.from_json,
                "server": {}, "notes": [], **provenance.stamp()}
    tools, prompts, session, connected = [], [], None, False
    resources, templates = [], []
    if args.oauth and not args.url:
        print("error: --oauth needs --url", file=sys.stderr)
        return 2
    oauth_token, oauth_info = None, None
    if args.from_source and not (args.source_refs or "").strip():
        print("error: --from-source needs --source-refs naming the file:line of the literal definitions", file=sys.stderr)
        return 2
    try:
        if args.from_source:
            manifest["method"] = "code-literals"
            tools, prompts, srv = load_tools_json(args.from_source)
            resources, templates = load_tools_json.resources
            if isinstance((srv or {}).get("instructions"), str):
                manifest["server"]["instructions"] = srv["instructions"]
            manifest["source"] = provenance.mask_any_home(provenance.mask_home(args.from_source))
            manifest["source_refs"] = args.source_refs.strip()
            manifest["notes"].append(f"Tool definitions transcribed from literals in the shipped code "
                                     f"({args.source_refs.strip()}), not captured from a running server. Good enough "
                                     "to judge GATE-E when every name, description and schema is a literal; not a drift "
                                     "baseline: capture a live tool list for that.")
        elif args.from_json:
            manifest["method"] = "from-json"
            tools, prompts, srv = load_tools_json(args.from_json)
            resources, templates = load_tools_json.resources
            manifest["server"] = srv
            manifest["source"] = provenance.mask_any_home(provenance.mask_home(args.from_json))
            origin = load_tools_json.origin
            if origin:
                manifest["original_capture"] = origin
                # captured_at is when the tools were really captured; loaded_at is when they were re-used.
                manifest["loaded_at"] = manifest["captured_at"]
                if origin.get("captured_at"):
                    manifest["captured_at"] = origin["captured_at"]
                manifest["notes"].append(f"Tools re-used from a capture made {origin.get('captured_at')} via "
                                         f"{origin.get('method')} by Gatecheck v{origin.get('gatecheck_version') or 'unknown'}, "
                                         f"loaded {manifest['loaded_at']}; the fingerprints are unchanged.")
        elif args.url:
            manifest["method"] = "http"
            if not args.no_auth_probe:
                manifest["auth_probe"] = safe_probe_auth(args.url, min(args.timeout, 15))
            try:
                headers = parse_header_lines(args.header, "--header")
                if args.header_file:
                    headers.update(read_header_file(args.header_file))
            except (OSError, ValueError) as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
            if args.oauth:
                probe = manifest.get("auth_probe") or safe_probe_auth(args.url, min(args.timeout, 15))
                try:
                    secret = oauth_signin.read_secret_file(args.client_secret_file) if args.client_secret_file else None
                    oauth_token, oauth_info = oauth_signin.sign_in(
                        args.url, probe.get("_prm"), probe.get("_asm"), safe=lambda u: _safe_to_follow(u, args.url),
                        timeout=min(args.timeout, 30), client_id=args.client_id, client_secret=secret,
                        scope=args.scope, port=args.callback_port,
                        open_url=None if args.no_browser else oauth_signin.open_in_browser)
                except (OSError, oauth_signin.SignInError) as e:
                    print(f"error: OAuth sign-in failed: {e}", file=sys.stderr)
                    return 2
                headers["Authorization"] = f"Bearer {oauth_token}"
            session = HttpSession(args.url, headers, args.timeout)
            session.connect()
            connected = True
        else:
            if not args.allow_exec:
                print("Refusing to start a local server without --allow-exec. This runs untrusted code: "
                      "use a disposable sandbox, VM or container with no access to real credentials.", file=sys.stderr)
                return 2
            print(STDIO_WARNING, file=sys.stderr)
            if not args.yes:
                print("Starting in 3 seconds (Ctrl-C to stop; --yes skips this pause)...", file=sys.stderr)
                sys.stderr.flush()
                _pause(3)
            manifest["method"] = "stdio"
            env = {}
            for e in args.env:
                k, _, v = e.partition("=")
                env[k] = v
            session = StdioSession(args.stdio, env, args.timeout)
            session.connect()
            connected = True
        if session:
            manifest["server"] = {"name": session.server_info.get("name"), "version": session.server_info.get("version"),
                                  "title": session.server_info.get("title"), "protocol_version": session.protocol,
                                  "protocol_mode": session.mode, "capabilities": session.capabilities}
            # Always present: null means the server sent none, which is different from "not captured".
            manifest["server"]["instructions"] = session.instructions or None
            tools = list_all(session, "tools/list", "tools")
            if (session.capabilities or {}).get("resources") is not None:
                for method, key in (("resources/list", "resources"), ("resources/templates/list", "resourceTemplates")):
                    try:
                        got = list_all(session, method, key)
                        (resources if key == "resources" else templates).extend(got)
                    except Exception as e:
                        manifest["notes"].append(f"{method} failed: {e}")
            if (session.capabilities or {}).get("prompts") is not None:
                try:
                    prompts = list_all(session, "prompts/list", "prompts")
                except Exception as e:
                    manifest["notes"].append(f"prompts/list failed: {e}")
            manifest["notes"] += session.log
    except HttpError as e:
        manifest["error"] = str(e)
        if session is not None and getattr(session, "log", None):
            manifest["notes"] += session.log  # why each handshake attempt failed
        if e.status in (401, 403):
            manifest["notes"].append("Server requires authentication. Re-run with --header-file FILE holding "
                                     "'Authorization: Bearer <low-privilege test token>' (not --header, which leaves it in "
                                     "shell history), or export tools/list from an authenticated client and use --from-json.")
    except Exception as e:  # noqa: BLE001 - report any failure as data
        manifest["error"] = f"{type(e).__name__}: {e}"
        if session is not None and getattr(session, "log", None):
            manifest["notes"] += session.log
    finally:
        exit_code = None
        if hasattr(session, "exited_early") and not connected:
            exit_code = session.exited_early()
            if exit_code is not None:
                manifest["exit_code"] = exit_code
                manifest["error"] = f"server exited with code {exit_code} before the MCP handshake"
                manifest["stderr_tail"] = session.stderr_tail(redact=[kv.partition("=")[2] for kv in args.env])
        if session:
            session.close()
            if isinstance(session, StdioSession):
                manifest["notes"].append(f"server stderr captured at {session.stderr_path}")

    if oauth_token:
        oauth_info["revocation"] = oauth_signin.revoke(oauth_token, oauth_info)
        oauth_token = None
        manifest["oauth"] = oauth_info
        manifest["notes"].append(f"Signed in with OAuth ({oauth_info.get('client_registration')}); scopes granted: "
                                 f"{oauth_info.get('scopes_granted')}. Some servers list only the tools these scopes "
                                 f"allow. {oauth_info.get('revocation')}")
    for k in ("_prm", "_asm"):
        (manifest.get("auth_probe") or {}).pop(k, None)
    if args.name:
        manifest["server"]["label"] = args.name
    # The server's instructions are text the AI reads: checked whether they were captured live or saved with the
    # tools (--from-json, --from-source), and reported the same way.
    instructions = session.instructions if session else (manifest.get("server") or {}).get("instructions")
    if instructions and isinstance(instructions, str):
        ins = poison_checks({"description": instructions})
        if ins:
            manifest["notes"].append("server instructions flagged: " + "; ".join(d for _, d in ins))
    t, p, caps, flagged, fp, max_sev = analyse(tools, prompts)
    res, res_fp, max_sev = analyse_resources(resources, templates, flagged, max_sev)
    if session and session.instructions:
        # GATE-E covers server instructions: their flags count toward the result like a tool's.
        max_sev = instruction_flags(session.instructions, flagged, max_sev)
    # Say plainly when there is nothing to judge: zero tools is not "no poisoning found".
    handshake = connected
    err = manifest.get("error") or ""
    if t and args.from_source:
        status = "from-source"
    elif t:
        status = "captured"
    elif re.search(r"\bHTTP (401|403)\b", err):
        status = "auth-required"
    elif args.from_json:
        status = "empty"
    elif exit_code is not None:
        status = "server-exited"
    elif not handshake:
        status = "no-mcp-handshake"
    else:
        status = "empty"
    if not t:
        max_sev = "not-checked"
        manifest["notes"].append({
            "auth-required": "No tools captured: the endpoint needs authentication (see above).",
            "empty": "No tools captured: the list is empty. Poisoning and drift cannot be checked, and this manifest "
                     "must not be used as a baseline. A server with no tools may not be an MCP server at all.",
            "no-mcp-handshake": ("No MCP handshake after a successful sign-in: the server rejected the session (the "
                                 "reason is in the handshake notes above). Vendors often require the app or account to be "
                                 "enabled for MCP access first. Poisoning and drift cannot be checked."
                                 if manifest.get("oauth") else
                                 "No MCP handshake: this may not be an MCP endpoint (wrong URL or path, a web page or "
                                 "another API), or the server is down. Poisoning and drift cannot be checked."),
            "server-exited": f"The server stopped (exit code {exit_code}) before the MCP handshake. Local servers usually "
                             "do this when a required API key, token, setting or argument is missing: check its README, "
                             "then pass low-privilege test values with --env KEY=VALUE (not on the command line, which is "
                             "recorded in this manifest). The last "
                             "lines of its error output are in stderr_tail. Poisoning and drift cannot be checked.",
        }[status])
    manifest["status"] = status
    # A transcription from code is evidence for GATE-E but not a drift baseline, so it carries no manifest
    # fingerprint (library.usable_baseline needs one); the per-tool fingerprints are kept for comparison.
    baseline_fp = fp if (t and status == "captured") else None
    manifest.update({"tools": t, "prompts": p, "resources": res, "resources_fingerprint": res_fp,
                     "manifest_fingerprint": baseline_fp,
                     "summary": {"captured": bool(t), "total": len(t), "capabilities": caps,
                                 "resources": len(res), "flagged": flagged, "max_poisoning_severity": max_sev,
                                 "manifest_fingerprint": baseline_fp, "code_literals_fingerprint": fp if status == "from-source" else None}})
    # Text that came from the server (reason phrases, error objects, headers) is cleaned before it is stored or
    # shown: an escape sequence in manifest.json would act on the terminal of whoever reads it.
    if manifest.get("error"):
        manifest["error"] = clean_text(manifest["error"])
    manifest["notes"] = [clean_text(n, None) if isinstance(n, str) else n for n in manifest["notes"]]
    ap_ = manifest.get("auth_probe") or {}
    for k in ("unauthenticated_initialize", "www_authenticate"):
        if isinstance(ap_.get(k), str):
            ap_[k] = clean_text(ap_[k])
    if isinstance(ap_.get("notes"), list):
        ap_["notes"] = [clean_text(n, None) if isinstance(n, str) else n for n in ap_["notes"]]
    text = json.dumps(manifest, indent=2, ensure_ascii=False)
    if args.out:
        # write_atomic: a lone surrogate is written as the JSON escape it arrived as, and a symbolic link at the
        # destination (planted in a run folder) is replaced, not followed
        library.write_atomic(args.out, text, like_open=True)
        md_path = re.sub(r"\.json$", "", args.out) + ".md"
        library.write_atomic(md_path, render_md(manifest), like_open=True)
    summary = {"status": status, "source": manifest["source"], "method": manifest.get("method"), "server": manifest["server"].get("name"),
               "version": manifest["server"].get("version"), "protocol": manifest["server"].get("protocol_version"),
               "error": manifest.get("error"), "exit_code": manifest.get("exit_code"), "stderr_tail": manifest.get("stderr_tail"), "tools": len(t), "capabilities": caps,
               "max_poisoning_severity": max_sev, "flagged": flagged[:40], "manifest_fingerprint": manifest["manifest_fingerprint"],
               "resources": len(res),
               "auth_probe": manifest.get("auth_probe"), "notes": manifest["notes"], "out": args.out}
    # ASCII-only on the terminal: hostile tool text can carry bidi overrides and invisible characters.
    print(json.dumps(summary, indent=2, ensure_ascii=True))
    return 0 if t else 1


if __name__ == "__main__":
    sys.exit(main())
