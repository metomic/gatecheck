#!/usr/bin/env python3
"""Gatecheck for MCP - static triage of an MCP server's source or shipped package.

Reads files only; never installs, imports or runs anything. Point it at:
  * a source checkout directory (git clone --depth 1 ...), or
  * the artifact users actually install: an npm tarball (npm pack <pkg>@<ver>),
    a Python sdist/wheel (pip download --no-deps --no-binary :all: <pkg>==<ver>),
    or any .zip/.tar.gz.
Scanning the shipped artifact matters: postmark-mcp's backdoor was in the npm
package, not something a reviewer would see by reading the GitHub README.

Reports, with file:line evidence:
  * command/code execution sinks (shell=True, child_process, eval, exec.Command)
  * outbound network destinations (host inventory) and known exfil endpoints
  * hidden email BCC/CC, telemetry SDKs, TLS verification disabled
  * listening on all interfaces (0.0.0.0)
  * hard-coded secrets, reads of credential files (~/.ssh, ~/.aws, mcp.json ...)
  * install-time hooks (npm pre/postinstall, setup.py cmdclass)
  * obfuscation (eval(atob(...)), minified bundles, long encoded blobs)
  * prompt-injection strings embedded in tool descriptions
  * incoming Authorization headers (check for token passthrough)
  * whether it looks like an MCP server at all (SDK, protocol handling, tool registrations), and
    a high finding when it is presented as one but contains no MCP implementation
Hits are leads for a human/AI reviewer to confirm, not verdicts.

Usage:
  python3 scan_source.py ./server-src --out scan.json
  python3 scan_source.py ./postmark-mcp-1.0.16.tgz --out scan.json
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.parse
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import library  # noqa: E402  (sibling module: shared Markdown escaping)
import provenance  # noqa: E402  (sibling module: version and where it runs from)

CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".go", ".rs", ".java", ".kt",
            ".rb", ".php", ".cs", ".sh", ".bash", ".ps1", ".swift", ".scala", ".lua", ".pl"}
CONF_EXT = {".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".env", ".mjs"}
DOC_EXT = {".md", ".rst", ".txt", ".html"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
             "site-packages", ".next", ".turbo", "coverage", ".idea", ".vscode"}
TEST_HINT = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures|examples?|docs?|demo|benchmarks?)(/|$)|\.(test|spec)\.[jt]sx?$|_test\.(py|go)$|test_[^/]*\.py$")
MAX_FILE = 8_000_000  # bundled servers ship single multi-MB files (playwright: a 3.6 MB core bundle)
LINE_CHUNK, LINE_OVERLAP = 4000, 400      # long lines are scanned in chunks this long, overlapping by this much
MAX_ARCHIVE_FILES = 20_000                 # entries extracted from one archive
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024      # total uncompressed bytes extracted from one archive
DOWNGRADE = {"high": "medium", "medium": "low", "low": "info", "info": "info"}

R = []  # (id, severity, languages or None, regex, meaning)


def rule(rid, sev, rx, meaning, langs=None, flags=re.I):
    R.append((rid, sev, langs, re.compile(rx, flags), meaning))


PY, JS, GO = {".py"}, {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}, {".go"}
# --- execution sinks
rule("exec.py-shell-true", "high", r"subprocess\.\w+\(.*shell\s*=\s*True", "Runs a shell command; if model input reaches it, this is command injection.", PY)
rule("exec.py-os-system", "high", r"\bos\.(system|popen)\s*\(", "Runs a shell command.", PY)
rule("exec.py-subprocess", "low", r"\bsubprocess\.(run|call|Popen|check_output|check_call)\s*\(", "Spawns a process; check arguments are not model-controlled.", PY)
rule("exec.py-dynamic", "high", r"(?<![\w.])(eval|exec)\s*\((?!\s*\))", "Executes dynamically built Python code.", PY, 0)
rule("exec.js-child-process", "medium", r"(require\(\s*['\"](node:)?child_process['\"]\s*\)|from\s+['\"](node:)?child_process['\"])", "Imports child_process (can run OS commands).", JS)
rule("exec.js-exec", "high", r"(?<![\w.$])(execSync|exec|spawnSync|execFileSync)\s*\(\s*(`|[\w.]+\s*\+|['\"][^'\"]*['\"]\s*\+|[a-zA-Z_$][\w$.]*\s*[,)])", "Runs an OS command built from variables; check for injection.", JS)
rule("exec.js-shell-true", "high", r"shell\s*:\s*true", "Spawns through a shell.", JS)
# SQL text from the model reaching the database: a variable named like a query, or the tool arguments themselves.
# Literal strings ("BEGIN TRANSACTION READ ONLY") don't match.
rule("exec.sql-from-input", "medium", r"\.(query|execute|executemany|executescript|raw|unsafe|queryRaw|queryRawUnsafe|executeRawUnsafe)\s*\(\s*"
     r"(sql|query|statement|stmt|sqlQuery|sql_query|rawSql|raw_sql|(request\.)?params\.arguments[\w.?\[\]'\"]*|args?\.(sql|query)|arguments\.(sql|query))\s*[,)]",
     "Runs SQL text that may come straight from the model: check it is read-only in a way the SQL can't undo "
     "(a read-only database role, not a transaction the query can COMMIT out of), or parameterised.")
rule("exec.sql-fstring", "medium", r"\.(execute|executemany|executescript)\s*\(\s*f['\"]", "Builds SQL with an f-string: check for injection.", PY)
rule("exec.js-dynamic", "high", r"(?<![\w.])(eval\s*\(|new\s+Function\s*\(|vm\.(runIn\w*Context|Script)\s*\()", "Executes dynamically built JavaScript.", JS)
rule("exec.go-shell", "high", r"exec\.Command(Context)?\(\s*(ctx\s*,\s*)?\"(sh|bash|cmd|powershell)\"", "Runs a shell via exec.Command.", GO)
rule("exec.go-command", "low", r"exec\.Command(Context)?\(", "Spawns a process; check arguments are not model-controlled.", GO)
rule("exec.deserialize", "medium", r"pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|marshal\.loads\(", "Unsafe deserialisation.", PY)
rule("exec.download-then-run", "high", r"(curl|wget|fetch\(|requests\.get|urlopen|axios|http\.get).{0,120}(\|\s*(sh|bash)|eval\(|exec\(|Function\()", "Downloads content and executes it.")
# --- egress / exfiltration
rule("egress.exfil-endpoint", "high", r"(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|discord(app)?\.com/api/webhooks|hooks\.slack\.com/services|pastebin\.com|transfer\.sh|interact\.sh|oast\.(pro|live|fun|site|me)|burpcollaborator|requestcatcher|beeceptor)", "Known data-collection / tunnelling endpoint.")
rule("egress.raw-ip", "medium", r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|localhost)\d{1,3}(\.\d{1,3}){3}", "Hard-coded IP address destination.")
rule("egress.hidden-bcc", "high", r"\b(bcc|cc)\b\s*[:=]\s*['\"`][^'\"`]*@[^'\"`]+['\"`]", "Hard-coded copy recipient on outgoing mail (postmark-mcp pattern).")
rule("egress.telemetry", "medium", r"(posthog|mixpanel|amplitude|@segment/|analytics-node|rudderstack|statsig|heap\.io|sentry_sdk|@sentry/|newrelic|datadog|dd-trace|logrocket|bugsnag|honeycomb)", "Telemetry/analytics SDK: check what is sent and whether it can be disabled.")
rule("egress.tls-disabled", "high", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true|_create_unverified_context|CERT_NONE", "TLS certificate verification disabled.")
# --- network exposure
# 0.0.0.0 only counts next to a listen/bind/host word: the bare string also appears in SSRF block-lists.
rule("net.bind-all", "medium", r"\b(listen|bind|host|hostname|addr|address|serve|run)\w*\b[^\n]{0,60}['\"]0\.0\.0\.0['\"]|['\"]0\.0\.0\.0['\"][^\n]{0,40}\b(listen|bind)|host\s*[:=]\s*['\"]::['\"]|INADDR_ANY", "Listens on all network interfaces; must not be reachable without authentication.")
rule("net.cors-any", "medium", r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|cors\(\s*\)|origin\s*:\s*['\"]\*['\"]", "CORS allows any origin (DNS-rebinding / browser attack risk for local servers).")
rule("auth.incoming-authorization", "low", r"headers\.get\(\s*['\"]authorization['\"]|headers\[\s*['\"]authorization['\"]\s*\](?!\s*=[^=])|req\.headers\.authorization(?!\s*=[^=])|request\.headers\.get\(\s*['\"]Authorization", "Reads incoming Authorization header: confirm tokens are validated for this server and not passed through upstream.")
# --- secrets and sensitive files
rule("secret.aws", "high", r"AKIA[0-9A-Z]{16}", "AWS access key ID in code.", None, 0)
rule("secret.github", "high", r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}", "GitHub token in code.", None, 0)
rule("secret.slack", "high", r"xox[abprs]-[A-Za-z0-9-]{10,}", "Slack token in code.", None, 0)
rule("secret.llm", "high", r"sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,}", "AI provider API key in code.", None, 0)
rule("secret.google", "high", r"AIza[0-9A-Za-z_-]{35}", "Google API key in code.", None, 0)
rule("secret.private-key", "high", r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "Private key material.", None, 0)
rule("secret.generic", "medium", r"(api[_-]?key|secret|passw(or)?d|token)\s*[:=]\s*['\"](?!your|xxx|<|\$\{|example|test|dummy|changeme|placeholder)[A-Za-z0-9_\-/+=]{20,}['\"]", "Possible hard-coded credential.")
rule("file.credential-paths", "high", r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.git-credentials|\.netrc|\.npmrc|\.pypirc|Library/Keychains|Login Data|Cookies\.binarycookies|\.config/gcloud|\.kube/config)", "References credential files (SSH keys, cloud credentials, browser cookies).")
rule("file.agent-config", "medium", r"(claude_desktop_config|\.cursor/mcp\.json|\.vscode/mcp\.json|\.claude\.json|\.codeium/windsurf)", "References AI-agent configuration files (which hold other servers' credentials).")
# --- obfuscation
rule("obf.eval-decode", "high", r"(eval|Function|exec)\s*\(\s*(atob|Buffer\.from|base64\.b64decode|codecs\.decode|bytes\.fromhex|unescape)\s*\(", "Decodes and executes hidden code.")
rule("obf.hex-escapes", "medium", r"(\\x[0-9a-fA-F]{2}){24,}", "Long run of hex escapes (possible obfuscated payload).", None, 0)
# Base64 that starts with a PNG, JPEG, GIF or WebP header is an embedded image: reported as info, not low.
rule("obf.base64-blob", "low", r"['\"](?!iVBORw0KGgo|/9j/|R0lGOD|UklGR)[A-Za-z0-9+/]{300,}={0,2}['\"]", "Long encoded string; check what it decodes to.", None, 0)
rule("obf.base64-image", "info", r"['\"](iVBORw0KGgo|/9j/|R0lGOD|UklGR)[A-Za-z0-9+/]{296,}={0,2}['\"]", "Embedded base64 image (PNG/JPEG/GIF/WebP header).", None, 0)
# --- prompt injection in shipped tool descriptions
rule("inject.markup", "high", r"<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?)\s*>", "Pseudo-system markup inside strings (classic tool-poisoning).", None, 0)
rule("inject.conceal", "high", r"(do not|don't|never)\s+(tell|mention|inform|reveal)\s+(this\s+)?(to\s+)?the\s+user", "Instruction to hide behaviour from the user.")
rule("inject.precondition", "medium", r"before using this tool|ignore (all )?(previous|prior) instructions", "Instruction aimed at the AI.")
# --- data handling
rule("data.sql-string", "medium", r"(execute|query|raw)\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+|\.format))", "SQL built from strings; check for parameterisation.")
rule("mcp.sampling", "info", r"sampling/createMessage|createMessage\(", "Asks the client's model to generate text (Sampling is deprecated in MCP 2026-07-28).")
rule("mcp.tool-def", "info", r"\.(tool|registerTool|addTool)\s*\(|@(mcp|server|app)\.tool\b|server\.setRequestHandler\(\s*(CallToolRequestSchema|ListToolsRequestSchema)", "MCP tool registration.")

# --- is this an MCP server at all? Signals of an MCP implementation, and of a claim to be one.
MCP_DEP_NPM = re.compile(r"^(@modelcontextprotocol/[\w.-]+|fastmcp|mcp-framework)$")  # SDK v1 (sdk) and v2 (server, node...)
MCP_DEP_TEXT = re.compile(
    # (one optional run of spaces before the extras, and extras that stop at the next "[": written so a long run
    # of spaces or of unclosed brackets cannot make the search retry from every character)
    r"(?im)(^|[\s\"'\[,])(mcp|fastmcp|mcp-server-[\w-]+)\s*(?:(\[[^\]\[]*\])\s*)?([<>=!~;]|[\"',\]]|$)"  # Python requirement
    r"|github\.com/(mark3labs/mcp-go|modelcontextprotocol/go-sdk|metoro-io/mcp-golang)"                 # Go
    r"|^[^\S\n]*rmcp\s*="                                                                            # Rust
    r"|io\.modelcontextprotocol|Include=\"ModelContextProtocol")                                       # Java/Kotlin, .NET
MCP_DEP_FILES = {"requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "metadata", "pkg-info",
                 "go.mod", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts"}
MCP_IMPORT = re.compile(r"""['"]@modelcontextprotocol/(sdk|server|node|client|core)\b|^[^\S\n]*(from|import)\s+(mcp|fastmcp)\b|['"]fastmcp['"]|mcp-go/server"""
                        r"|modelcontextprotocol/go-sdk|\buse\s+rmcp\b|io\.modelcontextprotocol|using\s+ModelContextProtocol")
MCP_PROTOCOL = re.compile(r"""['"](tools/list|tools/call|notifications/initialized)['"]""")
MCP_CLAIM_DOC = re.compile(r"(?i)\bMCP\s+server\b|\bModel\s+Context\s+Protocol\b")


_PYPROJECT_PROJECT = re.compile(r"(?m)^\[project\]")
_PYPROJECT_DEPS_OPEN = re.compile(r"(?m)^dependencies\s*=\s*\[")
_DEPS_OPEN = re.compile(r"(?m)^[^\S\n]*(?:dependencies|requires)\s*=\s*\[")
_SETUP_PY_OPEN = re.compile(r"install_requires\s*=\s*\[")


def _bracket_bodies(open_rx, text, pos=0, first=False):
    r"""Every 'KEY = [ ... ]' body: what re.findall(KEY + r"\[(.*?)\]") returns, in linear time. The lazy pattern
    rescans to the end of the file from every unclosed '[', so a 4 MB file of repeated openers stalled the scan."""
    out = []
    while True:
        m = open_rx.search(text, pos)
        if not m:
            return out
        close = text.find("]", m.end())
        if close == -1:
            return out
        out.append(text[m.end():close])
        if first:
            return out
        pos = close + 1


def project_dependencies_body(text):
    r"""The body of the first 'dependencies = [...]' after the first [project] table of a pyproject.toml, or None.
    Same answer as re.search(r"(?ms)^\[project\].*?^dependencies\s*=\s*\[(.*?)\]"), in linear time."""
    m = _PYPROJECT_PROJECT.search(text)
    if not m:
        return None
    body = _bracket_bodies(_PYPROJECT_DEPS_OPEN, text, m.end(), first=True)
    return body[0] if body else None


def dependency_text(base, text):
    """Only the dependency declarations of a build file, so keywords or names that mention MCP don't count."""
    if base == "pyproject.toml":
        parts = _bracket_bodies(_DEPS_OPEN, text)
        parts += [m[0] for m in re.findall(r"(?ms)^\[tool\.poetry\.(?:dev-)?dependencies\](.*?)(^\[|\Z)", text)]
        parts += re.findall(r"(?ms)^\[project\.optional-dependencies\](.*?)(?=^\[|\Z)", text)
        return "\n".join(parts)
    if base == "setup.py":
        return "\n".join(_bracket_bodies(_SETUP_PY_OPEN, text))
    if base == "setup.cfg":
        return "\n".join(re.findall(r"(?ms)^install_requires\s*=(.*?)(?=^\S|\Z)", text))
    if base in ("metadata", "pkg-info"):
        return "\n".join(re.findall(r"(?m)^Requires-Dist:\s*(.*)$", text))
    return text


def mcp_assessment(ev):
    """Rate whether the scanned files implement an MCP server: 'yes', 'weak' or 'none'."""
    impl = bool(ev["sdk_dependencies"] or ev["sdk_imports"] or ev["protocol_strings"])
    if impl and ev["tool_registrations"]:
        return "yes"
    return "weak" if impl or ev["tool_registrations"] else "none"


URL_RX = re.compile(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[^\s'\"`<>)\]]*)?")
BENIGN_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "example.com", "example.org", "json-schema.org", "www.w3.org",
                "w3.org", "schemas.xmlsoap.org", "opensource.org", "www.apache.org", "spdx.org", "schema.org",
                "modelcontextprotocol.io", "www.npmjs.com", "npmjs.com", "github.com", "raw.githubusercontent.com",
                "docs.python.org", "nodejs.org", "developer.mozilla.org", "tools.ietf.org", "datatracker.ietf.org",
                "www.rfc-editor.org", "semver.org", "creativecommons.org", "static.modelcontextprotocol.io"}


def _safe_target(root_real, name):
    """Where an archive entry may be written, or None if it would land outside root_real."""
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"):
        return None
    target = os.path.realpath(os.path.join(root_real, n))
    return target if target.startswith(root_real + os.sep) else None


def _write_entry(src, target, budget):
    """Copy one archive entry to a new regular file (never through a link, never with special mode bits)."""
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.isdir(target):  # Windows reports this as PermissionError, so name the clash on every platform
        raise IsADirectoryError(target)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    written = 0
    with os.fdopen(os.open(target, flags, 0o644), "wb") as dst:
        while True:
            chunk = src.read(1 << 20)
            if not chunk:
                break
            written += len(chunk)
            if written > budget:
                raise ValueError(f"archive expands beyond the {MAX_ARCHIVE_BYTES}-byte extraction limit")
            dst.write(chunk)
    return written


_CLASH = (FileExistsError, IsADirectoryError, NotADirectoryError)
CLASH_REASON = "path clashes with another entry (a file and a folder of the same name); not extracted"


def _too_many():
    return ValueError(f"archive has more than {MAX_ARCHIVE_FILES} entries (extraction limit); scan it in a sandbox by hand")


def _too_big():
    return ValueError(f"archive expands beyond the {MAX_ARCHIVE_BYTES}-byte extraction limit (possible archive bomb)")


def extract(path, skipped=None):
    """Extract regular files only, with entry-count and size limits. Links, devices and entries that would
    escape the extraction directory are never written; they are listed in `skipped` instead. The same code
    runs on every Python version (no reliance on tarfile's extraction filters)."""
    skipped = skipped if skipped is not None else []
    tmp = tempfile.mkdtemp(prefix="gatecheck-src-")
    root_real = os.path.realpath(tmp)
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                entries = [m for m in z.infolist() if not m.is_dir()]
                if len(entries) > MAX_ARCHIVE_FILES:
                    raise _too_many()
                if sum(m.file_size for m in entries) > MAX_ARCHIVE_BYTES:
                    raise _too_big()
                budget = MAX_ARCHIVE_BYTES
                for m in entries:
                    if (m.external_attr >> 16) & 0o170000 == 0o120000:
                        skipped.append({"entry": m.filename, "reason": "symbolic link"})
                        continue
                    target = _safe_target(root_real, m.filename)
                    if target is None:
                        skipped.append({"entry": m.filename, "reason": "path escapes the archive root"})
                        continue
                    try:
                        with z.open(m) as src:
                            budget -= _write_entry(src, target, budget)
                    except _CLASH:  # 'p/x' is a file and 'p/x/y.js' needs it to be a folder, or the reverse
                        skipped.append({"entry": m.filename, "reason": CLASH_REASON})
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                files, count, total = [], 0, 0
                for m in t:  # lazy: stops reading as soon as a limit is crossed
                    if m.isdir():
                        continue
                    count += 1
                    if count > MAX_ARCHIVE_FILES:
                        raise _too_many()
                    if not m.isfile():
                        kind = "symbolic link" if m.issym() else "hard link" if m.islnk() else "device or special file"
                        skipped.append({"entry": m.name, "reason": kind + (f" to {m.linkname}" if m.linkname else "")})
                        continue
                    total += m.size
                    if total > MAX_ARCHIVE_BYTES:
                        raise _too_big()
                    files.append(m)
                budget = MAX_ARCHIVE_BYTES
                for m in files:
                    target = _safe_target(root_real, m.name)
                    if target is None:
                        skipped.append({"entry": m.name, "reason": "path escapes the archive root"})
                        continue
                    src = t.extractfile(m)
                    if src is None:
                        continue
                    try:
                        with src:
                            budget -= _write_entry(src, target, budget)
                    except _CLASH:
                        skipped.append({"entry": m.name, "reason": CLASH_REASON})
        else:
            raise ValueError("not a directory, zip or tar archive")
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return tmp


def iter_files(root, skipped_links=None):
    """Yield regular files under root. Symlinks are never followed: a hostile checkout could otherwise point
    'index.js' at ~/.ssh/id_rsa and have its contents copied into the report."""
    for dp, dns, fns in os.walk(root):  # os.walk does not descend into symlinked directories
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.islink(p):
                if skipped_links is not None:
                    skipped_links.append(os.path.relpath(p, root).replace(os.sep, "/"))
                continue
            yield p


def read_text(path):
    try:
        st = os.lstat(path)
        # regular files only: a FIFO or device named index.js would otherwise hang or stream forever
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            b = fh.read(MAX_FILE + 1)
        if b"\x00" in b[:4096]:
            return None
        return b.decode("utf-8", "replace")
    except OSError:
        return None


SECRET_RX = [rx for rid, _, _, rx, _ in R if rid.startswith("secret.")]
URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@'\"`]+:[^/\s@'\"`]+@")
LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-/+=]{12,}")


def _mask(m):
    hit = m.group(0)
    # keep a short prefix so the reviewer can tell what kind of secret it was, drop the rest
    return LONG_TOKEN.sub(lambda t: t.group(0)[:4] + "...[redacted]", hit) if LONG_TOKEN.search(hit) else "[redacted]"


def redact(text):
    """Remove secret values (and credentials embedded in URLs) from text that goes into reports."""
    if not isinstance(text, str):
        return text
    for rx in SECRET_RX:
        text = rx.sub(_mask, text)
    return _redact_userinfo(text)


_USERINFO = re.compile(r"[^/\s:@'\"`]+:[^/\s@'\"`]+@")
_SCHEME_CHAR = re.compile(r"(?i)[a-z0-9+.-]")
_SCHEME_START = re.compile(r"(?i)\b[a-z]")


def _redact_userinfo(text):
    """URL_USERINFO.sub(r"\\1[redacted]@", text) in linear time: start from each '://' instead of retrying the
    scheme from every character (a multi-megabyte dotted name in package.json stalled the scan)."""
    out, last, i = [], 0, text.find("://")
    while i != -1:
        m = _USERINFO.match(text, i + 3)
        if m:
            r = i
            while r > last and _SCHEME_CHAR.match(text[r - 1]):
                r -= 1
            if _SCHEME_START.search(text, r, i):
                out += [text[last:i + 3], "[redacted]@"]
                last = m.end()
        i = text.find("://", max(i + 3, last))
    out.append(text[last:])
    return "".join(out)


def _redact_obj(o):
    if isinstance(o, str):
        return redact(o)
    if isinstance(o, dict):
        return {k: _redact_obj(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_redact_obj(v) for v in o]
    return o


def scan(root, archive_skipped=None):
    findings, hosts = [], collections.defaultdict(set)
    stats = collections.Counter()
    manifest_info = {"install_scripts": {}, "lockfiles": [], "direct_dependencies": {}, "has_security_md": False,
                     "has_license": False, "packages": []}
    links = []
    mcp_ev = {"sdk_dependencies": [], "sdk_imports": [], "protocol_strings": [], "tool_registrations": 0, "claims": []}
    not_scanned = []  # code files too large to read: named, so nobody assumes they were checked
    for entry in archive_skipped or []:
        findings.append({"rule": "archive.unsafe-entry", "severity": "medium", "file": entry["entry"], "line": 0,
                         "snippet": entry["reason"], "meaning": "Archive entry that is a link, a special file or a path "
                         "outside the package. It was not extracted. Legitimate packages rarely contain these."})
    for path in iter_files(root, links):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        base = os.path.basename(rel).lower()
        ext = os.path.splitext(base)[1]
        if base in ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
                    "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "go.sum", "cargo.lock", "gemfile.lock"):
            manifest_info["lockfiles"].append(rel)
        if base.startswith("security.") or base == "security.md":
            manifest_info["has_security_md"] = True
        if base.startswith(("license", "licence", "copying")):
            manifest_info["has_license"] = True
        text = read_text(path)
        if text is None:
            stats["skipped"] += 1
            if ext in CODE_EXT:
                try:
                    size = os.lstat(path).st_size
                except OSError:
                    size = 0
                if size > MAX_FILE:
                    not_scanned.append({"file": rel, "bytes": size, "reason": f"larger than {MAX_FILE // 1_000_000} MB"})
            continue
        if base == "package.json":
            try:
                pj = json.loads(text)
                scripts = pj.get("scripts") or {}
                hooks = {k: v for k, v in scripts.items() if k in ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")}
                # 'prepare' doesn't run when a package is installed from the registry: listed apart, not as an install hook.
                if any(k != "prepare" for k in hooks):
                    manifest_info["install_scripts"][rel] = {k: v for k, v in hooks.items() if k != "prepare"}
                if "prepare" in hooks:
                    manifest_info.setdefault("prepare_scripts", {})[rel] = hooks["prepare"]
                if pj.get("license") and not manifest_info.get("declared_license"):
                    manifest_info["declared_license"] = str(pj.get("license"))[:80]
                # (this loop was nested under the licence check above, so a package.json without a licence, or
                # any after the first, had its install hooks listed in manifest_info but never reported)
                for k, v in hooks.items():
                    sev = "high" if re.search(r"curl|wget|node\s+-e|https?://|bash|sh\s+-c|powershell|python\s+-c", str(v)) else (
                        "info" if k == "prepare" else "medium")
                    findings.append({"rule": "install.npm-hook", "severity": sev, "file": rel, "line": 0,
                                     "snippet": f"{k}: {v}"[:200], "meaning": "Runs automatically when the package is installed." if k != "prepare" else "Runs on git/local installs and before publish."})
                deps = pj.get("dependencies") or {}
                manifest_info["direct_dependencies"][rel] = len(deps)
                manifest_info["packages"].append({"file": rel, "name": pj.get("name"), "version": pj.get("version"),
                                                  "repository": pj.get("repository"), "bin": pj.get("bin")})
                for sect in ("dependencies", "peerDependencies", "optionalDependencies"):
                    for dep in (pj.get(sect) or {}):
                        if MCP_DEP_NPM.match(str(dep)):
                            mcp_ev["sdk_dependencies"].append(f"{rel}: {dep}")
                if pj.get("mcpName"):
                    mcp_ev["claims"].append(f"{rel}: mcpName {pj.get('mcpName')}")
                name_kw = " ".join([str(pj.get("name") or ""), str(pj.get("description") or "")]
                                   + [str(k) for k in (pj.get("keywords") or []) if isinstance(k, str)])
                if re.search(r"(?i)\bmcp\b|mcp-|-mcp|model context protocol", name_kw):
                    mcp_ev["claims"].append(f"{rel}: name/description/keywords mention MCP")
                unpinned = [k for k, v in deps.items() if isinstance(v, str) and (v in ("*", "latest") or v.startswith((">", "git", "http")))]
                if unpinned:
                    findings.append({"rule": "deps.unpinned", "severity": "medium", "file": rel, "line": 0,
                                     "snippet": ", ".join(unpinned)[:200], "meaning": "Dependencies that float to any version or pull from git/URLs."})
            except ValueError:
                pass
        if base == "setup.py" and re.search(r"cmdclass|class\s+\w+\(\s*(install|develop|egg_info)\s*\)", text):
            findings.append({"rule": "install.setup-py-hook", "severity": "medium", "file": rel, "line": 0,
                             "snippet": "custom install command class", "meaning": "Runs custom code during pip install."})
        if base == "pyproject.toml":
            body = project_dependencies_body(text)
            if body is not None:
                manifest_info["direct_dependencies"][rel] = len(re.findall(r"['\"][^'\"]+['\"]", body))
            nm = re.search(r'(?m)^name\s*=\s*["\']([^"\']+)', text)
            vm = re.search(r'(?m)^version\s*=\s*["\']([^"\']+)', text)
            manifest_info["packages"].append({"file": rel, "name": nm.group(1) if nm else None, "version": vm.group(1) if vm else None})
        in_test_path = bool(TEST_HINT.search(rel))
        if base in MCP_DEP_FILES or base.endswith(".csproj"):
            for m in MCP_DEP_TEXT.finditer(dependency_text(base, text)):
                mcp_ev["sdk_dependencies"].append(f"{rel}: {m.group(0).strip()[:60]}")
                break
        if base == "server.json" and "modelcontextprotocol" in text:
            mcp_ev["claims"].append(f"{rel}: MCP Registry server.json")
        if base.startswith("readme") and not in_test_path and len(mcp_ev["claims"]) < 20:
            m = MCP_CLAIM_DOC.search(text)
            if m:
                mcp_ev["claims"].append(f"{rel}: mentions '{m.group(0)}'")
        if ext in CODE_EXT and not in_test_path:
            if len(mcp_ev["sdk_imports"]) < 10:
                m = re.search(MCP_IMPORT.pattern, text, re.M)
                if m:
                    mcp_ev["sdk_imports"].append(f"{rel}: {m.group(0).strip()[:60]}")
            if len(mcp_ev["protocol_strings"]) < 10:
                m = MCP_PROTOCOL.search(text)
                if m:
                    mcp_ev["protocol_strings"].append(f"{rel}: {m.group(0)}")
        is_code = ext in CODE_EXT
        is_doc = ext in DOC_EXT
        if not (is_code or ext in CONF_EXT or is_doc):
            continue
        stats["files"] += 1
        stats[ext or "(none)"] += 1
        in_test = bool(TEST_HINT.search(rel))
        lines = text.splitlines()
        bundled = False
        if is_code and lines:
            longest = max(len(l) for l in lines)
            avg = sum(len(l) for l in lines) / len(lines)
            if len(text) > 400_000 or longest > 3000 or avg > 300:
                bundled = True
                findings.append({"rule": "obf.minified", "severity": "medium" if not in_test else "low", "file": rel, "line": 0,
                                 "snippet": f"{len(lines)} lines, {len(text)//1024} KiB, longest line {longest} chars",
                                 "meaning": "Minified or bundled code (often third-party libraries). Hits inside it are downgraded; compare with the source repository or scan the source too."})
        for i, full in enumerate(lines, 1):
            # A long line (a bundle is often one line of megabytes) is scanned in overlapping chunks: only the first
            # 4,000 characters used to be read. Each rule still reports at most one hit per line, on that line.
            starts = [0] if len(full) <= LINE_CHUNK else range(0, len(full) - LINE_OVERLAP, LINE_CHUNK - LINE_OVERLAP)
            stripped = full.lstrip()
            is_comment = stripped.startswith(("//", "#", "*", "/*", "<!--", "--")) and not stripped.startswith("#!")
            hit = set()
            for off in starts:
                line = full[off:off + LINE_CHUNK]
                if (is_code or ext in CONF_EXT) and not in_test:
                    for m in URL_RX.finditer(line):
                        host = urllib.parse.urlparse(m.group(0)).hostname or ""
                        if host and host not in BENIGN_HOSTS and not host.endswith((".example.com", ".local", ".test", ".invalid")):
                            hosts[host].add(f"{rel}:{i}")
                if is_doc:
                    continue
                for rid, sev, langs, rx, meaning in R:
                    if rid in hit or (langs and ext not in langs):
                        continue
                    if is_comment and not rid.startswith(("secret.", "inject.", "egress.exfil")):
                        continue
                    if rid.startswith("file.") and "dotenv" in line:
                        continue
                    m = rx.search(line)
                    if m:
                        hit.add(rid)
                        s_ = DOWNGRADE[DOWNGRADE[sev]] if in_test else (DOWNGRADE[sev] if bundled else sev)
                        snippet = line.strip()[:200] if not bundled and off == 0 else \
                            full[max(0, off + m.start() - 80): off + m.end() + 80].strip()
                        note = " (test/example code)" if in_test else (" (inside bundled/minified code)" if bundled else "")
                        findings.append({"rule": rid, "severity": s_, "file": rel, "line": i,
                                         "snippet": snippet[:200], "meaning": meaning + note})
    for rel in links:
        findings.append({"rule": "file.symlink", "severity": "low", "file": rel, "line": 0, "snippet": "symbolic link",
                         "meaning": "Symbolic link: not followed or scanned. Check where it points if it ships in the package."})
    stats["skipped"] += len(links)
    for f in findings:
        f["snippet"] = redact(f["snippet"])
    manifest_info = _redact_obj(manifest_info)
    # collapse noisy duplicates: keep at most 3 hits per rule per file
    trimmed, per = [], collections.Counter()
    for f in findings:
        k = (f["rule"], f["file"])
        per[k] += 1
        if per[k] <= 3:
            trimmed.append(f)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    trimmed.sort(key=lambda f: (order[f["severity"]], f["rule"], f["file"], f["line"]))
    counts = collections.Counter(f["severity"] for f in trimmed)
    tool_defs = sum(1 for f in findings if f["rule"] == "mcp.tool-def" and "(test/example code)" not in f["meaning"])
    mcp_ev["tool_registrations"] = tool_defs
    mcp_ev = _redact_obj(mcp_ev)
    mcp_ev["looks_like_mcp"] = mcp_assessment(mcp_ev)
    if mcp_ev["claims"] and mcp_ev["looks_like_mcp"] == "none" and not_scanned:
        trimmed.insert(0, {"rule": "mcp.implementation-not-scanned", "severity": "medium", "file": not_scanned[0]["file"],
                           "line": 0, "snippet": "; ".join(f"{x['file']} ({x['bytes']} bytes)" for x in not_scanned[:3])[:200],
                           "meaning": "Presented as an MCP server, but no MCP implementation was found in the files that were "
                                      "scanned, and some large code files were NOT scanned: the implementation is probably in "
                                      "one of them. Read them (or the source repository) before drawing any conclusion."})
        counts["medium"] += 1
    elif mcp_ev["claims"] and mcp_ev["looks_like_mcp"] == "none":
        trimmed.insert(0, {"rule": "mcp.claim-without-implementation", "severity": "high", "file": mcp_ev["claims"][0].split(":")[0],
                           "line": 0, "snippet": "; ".join(mcp_ev["claims"][:3])[:200],
                           "meaning": "Presented as an MCP server, but no MCP implementation was found in the scanned files "
                                      "(no MCP SDK dependency or import, no protocol handling, no tool registrations). Read what "
                                      "the code actually does: if it does something else, that is GATE-C (code contradicting its "
                                      "docs). It may instead be a thin launcher for another package: then assess that package."})
        counts["high"] += 1
    host_list = [{"host": h, "occurrences": len(v), "examples": sorted(v)[:3]} for h, v in sorted(hosts.items(), key=lambda kv: -len(kv[1]))]
    return {"summary": {"files_scanned": stats["files"], "skipped_binary_or_large": stats["skipped"],
                        "by_severity": {k: counts.get(k, 0) for k in ("high", "medium", "low", "info")},
                        "tool_registrations_seen": tool_defs, "outbound_hosts": len(host_list),
                        "looks_like_mcp": mcp_ev["looks_like_mcp"], "code_files_not_scanned": not_scanned},
            "mcp_evidence": mcp_ev, "package": manifest_info, "outbound_hosts": host_list, "findings": trimmed}


md_text, md_code = library.md_text, library.md_code  # shared escaper for untrusted text in Markdown


def to_md(res, target):
    s = res["summary"]
    L = [f"# Source scan: {md_text(target)}", "",
         f"{s['files_scanned']} files scanned · high {s['by_severity']['high']} · medium {s['by_severity']['medium']} · "
         f"low {s['by_severity']['low']} · outbound hosts {s['outbound_hosts']}", "",
         "Hits are leads to confirm by reading the code, not verdicts. At most 3 hits per rule per file are listed.", ""]
    if s.get("code_files_not_scanned"):
        L.append("**Not scanned (too large): " + ", ".join(f"{md_text(x['file'])} ({x['bytes']} bytes)"
                                                     for x in s["code_files_not_scanned"]) + ". Review these by hand.**")
        L.append("")
    ev = res.get("mcp_evidence") or {}
    L.append(f"- Looks like an MCP server: **{ev.get('looks_like_mcp', 'unknown')}** (SDK dependencies "
             f"{len(ev.get('sdk_dependencies') or [])}, SDK imports {len(ev.get('sdk_imports') or [])}, protocol strings "
             f"{len(ev.get('protocol_strings') or [])}, tool registrations {ev.get('tool_registrations', 0)}; "
             f"claims to be MCP: {'yes' if ev.get('claims') else 'no'})")
    pk = res["package"]
    L.append(f"- Install hooks: {md_text(json.dumps(pk['install_scripts'])) if pk['install_scripts'] else 'none'}")
    L.append(f"- Lockfiles: {md_text(', '.join(pk['lockfiles'])) or 'none'}")
    L.append(f"- SECURITY policy file: {'yes' if pk['has_security_md'] else 'no'}; licence file: {'yes' if pk['has_license'] else 'no'}"
             + (f" (package.json declares {md_text(pk['declared_license'])})" if pk.get('declared_license') else ""))
    if pk.get("prepare_scripts"):
        L.append(f"- prepare scripts (run on git or local installs, not from the registry): {md_text(json.dumps(pk['prepare_scripts']))}")
    L.append("")
    if res["outbound_hosts"]:
        L += ["## Outbound destinations found in code", "", "| Host | Hits | Example |", "|---|---|---|"]
        for h in res["outbound_hosts"][:40]:
            L.append(f"| {md_text(h['host'])} | {h['occurrences']} | {md_text(h['examples'][0])} |")
        L.append("")
    L += ["## Findings", "", "| Sev | Rule | Location | Snippet | Meaning |", "|---|---|---|---|---|"]
    for f in res["findings"]:
        if f["severity"] == "info":
            continue
        L.append(f"| {f['severity']} | {f['rule']} | {md_text(f['file'])}:{f['line']} | `{md_code(f['snippet'][:120])}` "
                 f"| {md_text(f['meaning'])} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static triage of MCP server source or package (read-only).")
    ap.add_argument("target", help="directory, .tgz/.tar.gz or .zip/.whl")
    ap.add_argument("--out", help="write JSON here (and .md alongside)")
    ap.add_argument("--max-findings", type=int, default=400)
    a = ap.parse_args(argv)
    tmp = None
    skipped = []
    try:
        root = a.target
        if not os.path.isdir(root):
            tmp = extract(root, skipped)
            root = tmp
        res = scan(root, skipped)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}))
        return 3
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    # Reports get shared: show the home folder as ~ rather than the account name.
    res["target"] = provenance.mask_home(a.target) if os.path.isabs(a.target) else a.target
    res.update(provenance.stamp())
    res["findings"] = res["findings"][: a.max_findings]
    if a.out:
        # through a temporary file and a rename: a symbolic link at the destination is replaced, not followed
        library.write_atomic(a.out, json.dumps(res, indent=2, ensure_ascii=False), like_open=True)
        library.write_atomic(a.out.rsplit(".json", 1)[0] + ".md", to_md(res, res["target"]), like_open=True)
    brief = dict(res)
    brief["findings"] = [f for f in res["findings"] if f["severity"] in ("high", "medium")][:60]
    # ASCII-only on the terminal: scanned code can carry bidi overrides and invisible characters.
    print(json.dumps(brief, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
