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
import sys
import tarfile
import tempfile
import urllib.parse
import zipfile

CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".go", ".rs", ".java", ".kt",
            ".rb", ".php", ".cs", ".sh", ".bash", ".ps1", ".swift", ".scala", ".lua", ".pl"}
CONF_EXT = {".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".env", ".mjs"}
DOC_EXT = {".md", ".rst", ".txt", ".html"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
             "site-packages", ".next", ".turbo", "coverage", ".idea", ".vscode"}
TEST_HINT = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures|examples?|docs?|demo|benchmarks?)(/|$)|\.(test|spec)\.[jt]sx?$|_test\.(py|go)$|test_[^/]*\.py$")
MAX_FILE = 2_000_000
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
rule("net.bind-all", "medium", r"['\"]0\.0\.0\.0['\"]|host\s*[:=]\s*['\"]::['\"]|INADDR_ANY", "Listens on all network interfaces; must not be reachable without authentication.")
rule("net.cors-any", "medium", r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|cors\(\s*\)|origin\s*:\s*['\"]\*['\"]", "CORS allows any origin (DNS-rebinding / browser attack risk for local servers).")
rule("auth.incoming-authorization", "low", r"headers(\.get\(\s*|\[\s*)['\"]authorization['\"]|req\.headers\.authorization|request\.headers\.get\(\s*['\"]Authorization", "Reads incoming Authorization header: confirm tokens are validated for this server and not passed through upstream.")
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
rule("obf.base64-blob", "low", r"['\"][A-Za-z0-9+/]{300,}={0,2}['\"]", "Long encoded string; check what it decodes to.", None, 0)
# --- prompt injection in shipped tool descriptions
rule("inject.markup", "high", r"<\s*(IMPORTANT|SYSTEM|INSTRUCTIONS?)\s*>", "Pseudo-system markup inside strings (classic tool-poisoning).", None, 0)
rule("inject.conceal", "high", r"(do not|don't|never)\s+(tell|mention|inform|reveal)\s+(this\s+)?(to\s+)?the\s+user", "Instruction to hide behaviour from the user.")
rule("inject.precondition", "medium", r"before using this tool|ignore (all )?(previous|prior) instructions", "Instruction aimed at the AI.")
# --- data handling
rule("data.sql-string", "medium", r"(execute|query|raw)\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+|\.format))", "SQL built from strings; check for parameterisation.")
rule("mcp.sampling", "info", r"sampling/createMessage|createMessage\(", "Asks the client's model to generate text (Sampling is deprecated in MCP 2026-07-28).")
rule("mcp.tool-def", "info", r"\.(tool|registerTool|addTool)\s*\(|@(mcp|server|app)\.tool\b|server\.setRequestHandler\(\s*(CallToolRequestSchema|ListToolsRequestSchema)", "MCP tool registration.")

URL_RX = re.compile(r"https?://[A-Za-z0-9.\-]+(:\d+)?(/[^\s'\"`<>)\]]*)?")
BENIGN_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "example.com", "example.org", "json-schema.org", "www.w3.org",
                "w3.org", "schemas.xmlsoap.org", "opensource.org", "www.apache.org", "spdx.org", "schema.org",
                "modelcontextprotocol.io", "www.npmjs.com", "npmjs.com", "github.com", "raw.githubusercontent.com",
                "docs.python.org", "nodejs.org", "developer.mozilla.org", "tools.ietf.org", "datatracker.ietf.org",
                "www.rfc-editor.org", "semver.org", "creativecommons.org", "static.modelcontextprotocol.io"}


def extract(path):
    tmp = tempfile.mkdtemp(prefix="gatecheck-src-")
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for m in z.infolist():
                target = os.path.realpath(os.path.join(tmp, m.filename))
                if not target.startswith(os.path.realpath(tmp) + os.sep):
                    continue
                if m.is_dir():
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(m) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            try:
                t.extractall(tmp, filter="data")
            except TypeError:  # Python < 3.12
                safe = [m for m in t.getmembers() if m.isfile() and not m.name.startswith(("/", "..")) and ".." not in m.name.split("/")]
                t.extractall(tmp, members=safe)
    else:
        raise ValueError("not a directory, zip or tar archive")
    return tmp


def iter_files(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield os.path.join(dp, fn)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, "rb") as fh:
            b = fh.read()
        if b"\x00" in b[:4096]:
            return None
        return b.decode("utf-8", "replace")
    except OSError:
        return None


def scan(root):
    findings, hosts = [], collections.defaultdict(set)
    stats = collections.Counter()
    manifest_info = {"install_scripts": {}, "lockfiles": [], "direct_dependencies": {}, "has_security_md": False,
                     "has_license": False, "packages": []}
    for path in iter_files(root):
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
            continue
        if base == "package.json":
            try:
                pj = json.loads(text)
                scripts = pj.get("scripts") or {}
                hooks = {k: v for k, v in scripts.items() if k in ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall")}
                if hooks:
                    manifest_info["install_scripts"][rel] = hooks
                    for k, v in hooks.items():
                        sev = "high" if re.search(r"curl|wget|node\s+-e|https?://|bash|sh\s+-c|powershell|python\s+-c", v) else (
                            "info" if k == "prepare" else "medium")
                        findings.append({"rule": "install.npm-hook", "severity": sev, "file": rel, "line": 0,
                                         "snippet": f"{k}: {v}"[:200], "meaning": "Runs automatically when the package is installed." if k != "prepare" else "Runs on git/local installs and before publish."})
                deps = pj.get("dependencies") or {}
                manifest_info["direct_dependencies"][rel] = len(deps)
                manifest_info["packages"].append({"file": rel, "name": pj.get("name"), "version": pj.get("version"),
                                                  "repository": pj.get("repository"), "bin": pj.get("bin")})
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
            m = re.search(r"(?ms)^\[project\].*?^dependencies\s*=\s*\[(.*?)\]", text)
            if m:
                manifest_info["direct_dependencies"][rel] = len(re.findall(r"['\"][^'\"]+['\"]", m.group(1)))
            nm = re.search(r'(?m)^name\s*=\s*["\']([^"\']+)', text)
            vm = re.search(r'(?m)^version\s*=\s*["\']([^"\']+)', text)
            manifest_info["packages"].append({"file": rel, "name": nm.group(1) if nm else None, "version": vm.group(1) if vm else None})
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
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                line = line[:4000]
            if (is_code or ext in CONF_EXT) and not in_test:
                for m in URL_RX.finditer(line):
                    host = urllib.parse.urlparse(m.group(0)).hostname or ""
                    if host and host not in BENIGN_HOSTS and not host.endswith((".example.com", ".local", ".test", ".invalid")):
                        hosts[host].add(f"{rel}:{i}")
            if is_doc:
                continue
            stripped = line.lstrip()
            is_comment = stripped.startswith(("//", "#", "*", "/*", "<!--", "--")) and not stripped.startswith("#!")
            for rid, sev, langs, rx, meaning in R:
                if langs and ext not in langs:
                    continue
                if is_comment and not rid.startswith(("secret.", "inject.", "egress.exfil")):
                    continue
                if rid.startswith("file.") and "dotenv" in line:
                    continue
                m = rx.search(line)
                if m:
                    s_ = DOWNGRADE[DOWNGRADE[sev]] if in_test else (DOWNGRADE[sev] if bundled else sev)
                    snippet = line.strip()[:200] if not bundled else line[max(0, m.start() - 80): m.end() + 80].strip()
                    note = " (test/example code)" if in_test else (" (inside bundled/minified code)" if bundled else "")
                    findings.append({"rule": rid, "severity": s_, "file": rel, "line": i,
                                     "snippet": snippet[:200], "meaning": meaning + note})
    # collapse noisy duplicates: keep at most 5 hits per rule per file
    trimmed, per = [], collections.Counter()
    for f in findings:
        k = (f["rule"], f["file"])
        per[k] += 1
        if per[k] <= 3:
            trimmed.append(f)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    trimmed.sort(key=lambda f: (order[f["severity"]], f["rule"], f["file"], f["line"]))
    counts = collections.Counter(f["severity"] for f in trimmed)
    tool_defs = sum(1 for f in findings if f["rule"] == "mcp.tool-def")
    host_list = [{"host": h, "occurrences": len(v), "examples": sorted(v)[:3]} for h, v in sorted(hosts.items(), key=lambda kv: -len(kv[1]))]
    return {"summary": {"files_scanned": stats["files"], "skipped_binary_or_large": stats["skipped"],
                        "by_severity": {k: counts.get(k, 0) for k in ("high", "medium", "low", "info")},
                        "tool_registrations_seen": tool_defs, "outbound_hosts": len(host_list)},
            "package": manifest_info, "outbound_hosts": host_list, "findings": trimmed}


def to_md(res, target):
    s = res["summary"]
    L = [f"# Source scan: {target}", "",
         f"{s['files_scanned']} files scanned · high {s['by_severity']['high']} · medium {s['by_severity']['medium']} · "
         f"low {s['by_severity']['low']} · outbound hosts {s['outbound_hosts']}", "",
         "Hits are leads to confirm by reading the code, not verdicts.", ""]
    pk = res["package"]
    L.append(f"- Install hooks: {json.dumps(pk['install_scripts']) if pk['install_scripts'] else 'none'}")
    L.append(f"- Lockfiles: {', '.join(pk['lockfiles']) or 'none'}")
    L.append(f"- SECURITY policy file: {'yes' if pk['has_security_md'] else 'no'}; licence file: {'yes' if pk['has_license'] else 'no'}")
    L.append("")
    if res["outbound_hosts"]:
        L += ["## Outbound destinations found in code", "", "| Host | Hits | Example |", "|---|---|---|"]
        for h in res["outbound_hosts"][:40]:
            L.append(f"| {h['host']} | {h['occurrences']} | {h['examples'][0]} |")
        L.append("")
    L += ["## Findings", "", "| Sev | Rule | Location | Snippet | Meaning |", "|---|---|---|---|---|"]
    for f in res["findings"]:
        if f["severity"] == "info":
            continue
        snip = f["snippet"].replace("|", "/").replace("`", "'")
        L.append(f"| {f['severity']} | {f['rule']} | {f['file']}:{f['line']} | `{snip[:120]}` | {f['meaning']} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Static triage of MCP server source or package (read-only).")
    ap.add_argument("target", help="directory, .tgz/.tar.gz or .zip/.whl")
    ap.add_argument("--out", help="write JSON here (and .md alongside)")
    ap.add_argument("--max-findings", type=int, default=400)
    a = ap.parse_args(argv)
    tmp = None
    try:
        root = a.target
        if not os.path.isdir(root):
            tmp = extract(root)
            root = tmp
        res = scan(root)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}))
        return 3
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    res["target"] = a.target
    res["findings"] = res["findings"][: a.max_findings]
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2, ensure_ascii=False)
        with open(a.out.rsplit(".json", 1)[0] + ".md", "w", encoding="utf-8") as fh:
            fh.write(to_md(res, a.target))
    brief = dict(res)
    brief["findings"] = [f for f in res["findings"] if f["severity"] in ("high", "medium")][:60]
    print(json.dumps(brief, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
