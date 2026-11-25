"""Shared helpers for the Gatecheck script tests (standard library only)."""
from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import os
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "scripts")
EVALS = os.path.join(ROOT, "evals", "mcp-gatecheck")


def load_script(name):
    """Import plugin/skills/mcp-gatecheck/scripts/<name>.py as a fresh module."""
    path = os.path.join(SCRIPTS, f"{name}.py")
    spec = importlib.util.spec_from_file_location(f"gatecheck_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_main(mod, argv):
    """Run mod.main(argv) and return (exit_code, stdout_text)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = mod.main(argv)
    return code, buf.getvalue()


class _Handler(http.server.BaseHTTPRequestHandler):
    routes = {}   # path -> callable(handler) set per server
    seen = None   # list of (method, path, headers)

    def log_message(self, *a):  # keep test output quiet
        pass

    def _dispatch(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(length) if length else b""
        self.seen.append((self.command, self.path, dict(self.headers)))
        fn = self.routes.get(self.path) or self.routes.get("*")
        if fn is None:
            self.send_response(404)
            self.end_headers()
            return
        fn(self)

    do_GET = do_POST = do_DELETE = _dispatch


@contextlib.contextmanager
def http_server(routes):
    """Start a throwaway HTTP server on 127.0.0.1. Yields (base_url, seen_requests)."""
    seen = []
    handler = type("H", (_Handler,), {"routes": routes, "seen": seen})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", seen
    finally:
        srv.shutdown()
        srv.server_close()


def reply(status=200, body=b"", headers=None, ctype="application/json"):
    def fn(h):
        h.send_response(status)
        if ctype:
            h.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        data = body if isinstance(body, bytes) else body.encode()
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)
    return fn


def redirect_to(url, status=302):
    return reply(status, b"", {"Location": url}, ctype=None)


def non_ascii(text):
    return sorted({c for c in text if ord(c) > 127})

