#!/usr/bin/env python3
"""Gatecheck for MCP - the report library: one folder per MCP server, one dated folder per run.

    <library>/
      register.csv                 one row per server, latest decision (followup.py)
      runs.jsonl                   one line per run (date, server, version, verdict, next review, paths)
      index.md                     human-readable list of servers and their latest decision
      index.html                   the same list as a page to open in a browser, with a link to each report
      servers/<server-id>/
        server.json                identity, latest decision, approved baseline
        baseline.json              the approved tool manifest (drift checks compare against this)
        <date>_<version>_<mode>/   one run: findings, evidence, reports, reminders

The server id comes from where the server is published, not its display name, so every run of the
same server lands in the same folder: npm-<package>, pypi-<package>, github-<owner>-<repo>,
remote-<host>. Runs are never overwritten: a second run on the same day gets a -2 suffix.

Everything that becomes a path (server id, version, mode) is reduced to [a-z0-9.-] and checked to
stay inside the library, because findings and package metadata are untrusted.

Usage (start a run before collecting evidence, so everything lands in one folder):
  python3 library.py start --library gatecheck-reports --npm mcp-remote@0.1.15
  python3 library.py start --library gatecheck-reports --github github/github-mcp-server --version 0.24.0
  python3 library.py start --library gatecheck-reports --url https://mcp.example.com/mcp --mode reinspection
  python3 library.py list  --library gatecheck-reports            # servers, latest verdict, next review (JSON)
  python3 library.py list  --library gatecheck-reports --table    # the same as one Markdown table, overdue first
  python3 library.py index --library gatecheck-reports            # rebuild index.md and index.html from server.json files
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import urllib.parse

SERVERS = "servers"
RUNS = "runs.jsonl"
INDEX = "index.md"
INDEX_HTML = "index.html"
MODES = ("new", "reinspection", "update")


# --------------------------------------------------------------------------- naming
def _slug(text, keep_dots=False, limit=80):
    s = str(text or "").strip().lower()
    s = re.sub(r"[^a-z0-9.]+" if keep_dots else r"[^a-z0-9]+", "-", s)
    s = re.sub(r"\.{2,}", ".", s)          # never ".." (path traversal)
    s = re.sub(r"-{2,}", "-", s).strip("-.")
    return s[:limit].strip("-.")


def server_id(source_type=None, package=None, repo=None, url=None, name=None, explicit=None):
    """Stable folder name for a server, from where it is published. Never empty, never a path."""
    if explicit:
        sid = _slug(explicit)
        if sid:
            return sid
    st = _slug(source_type)
    if package and st in ("npm", "pypi"):
        return f"{st}-{_slug(package)}"
    if repo:
        return f"github-{_slug(repo)}"
    if url:
        host = urllib.parse.urlsplit(str(url)).hostname or ""
        path = urllib.parse.urlsplit(str(url)).path.strip("/")
        return f"remote-{_slug(host)}" + (f"-{_slug(path)}" if path and path not in ("mcp", "sse") else "")
    return f"server-{_slug(name) or 'unnamed'}"


_NPM = re.compile(r"(?:npmjs\.com/package/|npm:\s*)(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)", re.I)
_PYPI = re.compile(r"pypi\.org/project/([A-Za-z0-9][\w.-]*)", re.I)
_GH = re.compile(r"github\.com[/:]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:[/#\s)]|$)", re.I)
_URL = re.compile(r"https?://[^\s)]+", re.I)
_URL_TRAIL = ".,;:!?'\"<>[]{}"


def _url_in(src):
    """The first http(s) URL in free text, without punctuation that follows it in prose ("…/sse, official",
    "<…/sse>", "…/sse."), so the same server written two ways keeps one id and one identity."""
    m = _URL.search(src)
    return (m.group(0).rstrip(_URL_TRAIL) or None) if m else None


def _source_parts(f):
    """(source_type, package, repo, url) named by a findings document, as server_id_from_findings reads them."""
    s = f.get("server") or {}
    st, src = str(s.get("source_type") or "").lower(), str(s.get("source") or "")
    pkg = s.get("package")
    if not pkg and st in ("npm", "pypi"):
        m = (_NPM if st == "npm" else _PYPI).search(src)
        pkg = m.group(1) if m else None
    repo = s.get("repo")
    if not repo and not pkg:
        m = _GH.search(src)
        repo = m.group(1) if m else None
    url = s.get("url")
    if not (pkg or repo or url) and st in ("remote", "http", "url", ""):
        url = _url_in(src)
    return st, pkg, repo, url


def server_id_from_findings(f):
    """Derive the server id from a findings document (server.id wins if the assessor set one)."""
    s = f.get("server") or {}
    st, src = str(s.get("source_type") or "").lower(), str(s.get("source") or "")
    pkg = s.get("package")
    if not pkg and st in ("npm", "pypi"):
        m = (_NPM if st == "npm" else _PYPI).search(src)  # the pattern stops before any @version
        pkg = m.group(1) if m else None
    repo = s.get("repo")
    if not repo and not pkg:
        m = _GH.search(src)
        repo = m.group(1) if m else None
    url = s.get("url")
    if not (pkg or repo or url) and st in ("remote", "http", "url", ""):
        url = _url_in(src)
    return server_id(st, pkg, repo, url, s.get("name"), s.get("id"))


# --------------------------------------------------------------------------- exact identity (look-alikes)
# The server id is a slug, so different servers can share one: @acme/mcp, acme-mcp and acme.mcp are all
# npm-acme-mcp, and mcp.acme.com/a/b, mcp.acme.com/a-b and mcp-acme.com/a/b are all remote-mcp-acme-com-a-b.
# server.json records the exact identity of the server that owns the id; a different server that maps to the same
# id is filed under the id plus a short hash of its own identity, so it can never replace the other's baseline.
def identity(source_type=None, package=None, repo=None, url=None):
    """The exact identity of a server: {"ecosystem": "npm"|"pypi"|"github", "name": ...} or {"url": ...}; None
    when it cannot be told (an explicit id, or only a display name)."""
    st = _slug(source_type)
    if package and st in ("npm", "pypi"):
        return {"ecosystem": st, "name": str(package).strip()}
    if repo:
        return {"ecosystem": "github", "name": str(repo).strip().strip("/")}
    if url:
        u = urllib.parse.urlsplit(str(url).strip())
        host = (u.hostname or "").lower()
        if not host:
            return None
        port = f":{u.port}" if u.port and u.port not in (80, 443) else ""
        # scheme, host, port and path only: never userinfo or a query string, which can carry credentials
        return {"url": f"{u.scheme.lower()}://{host}{port}{u.path}"}
    return None


def identity_from_findings(f):
    s = f.get("server") or {}
    if s.get("id") and _slug(s.get("id")):
        return None  # the assessor chose the id
    return identity(*_source_parts(f))


def identity_key(ident):
    """What makes two identities the same server: PyPI names compare as PyPI does (case, '-', '_' and '.' are
    equivalent), npm and GitHub names without regard to case, URLs by host, port and path (the scheme and a bare
    /mcp or /sse path are ignored, as they are in the id)."""
    if not isinstance(ident, dict):
        return None
    if ident.get("url"):
        u = urllib.parse.urlsplit(str(ident["url"]))
        path = u.path.rstrip(_URL_TRAIL).strip("/").lower()
        path = "" if path in ("mcp", "sse") else path
        return "url:" + (u.hostname or "").lower() + (f":{u.port}" if u.port and u.port not in (80, 443) else "") + "/" + path
    eco, name = str(ident.get("ecosystem") or ""), str(ident.get("name") or "")
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return f"{eco}:{name.lower()}" if eco and name else None


_ID_KIND = {"npm": "npm", "pypi": "pypi", "github": "github", "remote": "url"}


def identity_for(sid, ident):
    """ident if it is the kind of identity this id was made from (npm-... from an npm name, remote-... from a URL),
    else None. A findings file can name the repository of an npm package: that is not a look-alike."""
    kind = "url" if isinstance(ident, dict) and ident.get("url") else (ident or {}).get("ecosystem")
    return ident if kind and _ID_KIND.get(str(sid).split("-", 1)[0]) == kind else None


def describe_identity(ident):
    if not isinstance(ident, dict):
        return "an unknown server"
    if ident.get("url"):
        return ident["url"]
    return f"{ident.get('ecosystem')} package {ident.get('name')}" if ident.get("ecosystem") != "github" \
        else f"GitHub repository {ident.get('name')}"


def resolve_server_id(library, sid, ident):
    """(server id to use, warning or None). The id is kept unless server.json already records a different exact
    identity for it; then the newcomer gets sid-<hash of its own identity>, the same every time."""
    key = identity_key(identity_for(sid, ident))
    if not key:
        return sid, None
    recorded = read_server_info(os.path.join(library, SERVERS, sid, "server.json")).get("identity") \
        if os.path.isdir(os.path.join(library, SERVERS, sid)) else None
    if not identity_key(recorded) or identity_key(recorded) == key:
        return sid, None
    alt = f"{sid}-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}"
    other = read_server_info(os.path.join(library, SERVERS, alt, "server.json")).get("identity") \
        if os.path.isdir(os.path.join(library, SERVERS, alt)) else None
    if identity_key(other) and identity_key(other) != key:
        raise LibraryError(f"server ids {sid} and {alt} both belong to other servers; give this one an explicit id")
    return alt, (f"Look-alike server: the id '{sid}' in this library already belongs to "
                 f"{describe_identity(recorded)}, not {describe_identity(ident)}. This run was filed under '{alt}' so "
                 "their records and baselines stay apart. Check that this is the server you meant to assess.")


def move_run(library, run_dir, sid):
    """Move a run folder (started under a look-alike's id) to servers/<sid>/; returns the new path."""
    base = server_dir(library, sid)
    name = os.path.basename(run_dir.rstrip(os.sep))
    for n in range(1, 1000):
        cand = os.path.join(base, name if n == 1 else f"{name}-{n}")
        if not os.path.exists(cand):
            os.rename(run_dir, cand)
            return cand
    raise RuntimeError("too many runs with the same date and version")


def run_name(date, version, mode):
    v = _slug(version, keep_dots=True) or "unversioned"
    m = mode if mode in MODES else "new"
    d = str(date or dt.date.today().isoformat())[:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
        d = dt.date.today().isoformat()
    return f"{d}_{v}_{m}"


# --------------------------------------------------------------------------- safe paths
def _inside(root, path):
    root_real = os.path.realpath(root)
    p = os.path.realpath(path)
    return p == root_real or p.startswith(root_real + os.sep)


def _safe_dir(library, *parts):
    """Create library/parts... and refuse anything that resolves outside the library (e.g. a symlink)."""
    path = os.path.join(library, *parts)
    os.makedirs(path, exist_ok=True)
    if not _inside(library, path):
        raise ValueError(f"refusing to write outside the library: {path}")
    return path


def server_dir(library, sid):
    return _safe_dir(library, SERVERS, sid)


def new_run_dir(library, sid, date, version, mode):
    """Allocate a fresh run folder; never reuses an existing one (a same-day re-run gets -2, -3, ...)."""
    base = server_dir(library, sid)
    name = run_name(date, version, mode)
    for n in range(1, 1000):
        cand = os.path.join(base, name if n == 1 else f"{name}-{n}")
        try:
            os.mkdir(cand)
        except FileExistsError:
            continue
        if not _inside(library, cand):
            raise ValueError(f"refusing to write outside the library: {cand}")
        return cand
    raise RuntimeError("too many runs with the same date and version")


def run_location(library, path):
    """If path is inside <library>/servers/<id>/<run>/, return (server_id, run_dir); else None."""
    lib = os.path.realpath(library)
    p = os.path.realpath(path)
    try:
        rel = os.path.relpath(p, os.path.join(lib, SERVERS))
    except ValueError:  # Windows: a different drive is never inside the library
        return None
    parts = rel.split(os.sep)
    if rel.startswith("..") or len(parts) < 2:
        return None
    return parts[0], os.path.join(lib, SERVERS, parts[0], parts[1])


def rel(library, path):
    try:
        return os.path.relpath(os.path.realpath(path), os.path.realpath(library)).replace(os.sep, "/")
    except ValueError:  # Windows: different drives
        return os.path.realpath(path).replace(os.sep, "/")


# --------------------------------------------------------------------------- atomic writes
def write_atomic(path, text, newline=None, like_open=False):
    """Write text to path through a temporary file and os.replace. os.replace swaps the directory entry, so a
    symbolic link planted at path (in a run folder, say) is replaced, never followed to a file outside the library.
    like_open: give the file the permissions open() would (umask), for files that used to be written with open().
    newline: as for open() ("" writes line endings exactly as given, for CSV and calendar files)."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".gc")
    try:
        if like_open and hasattr(os, "fchmod"):
            um = os.umask(0)
            os.umask(um)
            os.fchmod(fd, 0o666 & ~um)
        # backslashreplace: a lone surrogate from untrusted input (JSON "\\ud800") is written as that escape, which
        # JSON reads back as the same character, instead of aborting the write
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace", newline=newline) as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def copy_atomic(src, dst):
    """Copy a file's bytes to dst the way write_atomic writes (a link planted at dst is replaced, not followed)."""
    d = os.path.dirname(dst) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".gc")
    try:
        if hasattr(os, "fchmod"):
            um = os.umask(0)
            os.umask(um)
            os.fchmod(fd, 0o666 & ~um)
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out)
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_json(path, obj):
    write_atomic(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


class LibraryError(Exception):
    """The library holds a file Gatecheck must not overwrite (it exists but cannot be read)."""


def read_server_info(path):
    """A server's server.json, or {} when there is none yet. One that exists but cannot be read is an error, not
    an empty record: rewriting it would silently drop the server's approved baseline and history."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            info = json.load(fh)
    except (OSError, ValueError) as e:
        raise LibraryError(f"{path} exists but cannot be read ({type(e).__name__}); it was not changed. Restore it "
                           "from a backup or version control (or move it aside) and run this again.") from e
    if not isinstance(info, dict):
        raise LibraryError(f"{path} is not a JSON object; it was not changed. Restore it from a backup or version "
                           "control (or move it aside) and run this again.")
    return info


# --------------------------------------------------------------------------- catalogue
def record_run(library, sid, run_dir, findings, result):
    """Add or update this run's line in runs.jsonl and the server's server.json; rebuild index.md and index.html."""
    s, a = findings.get("server") or {}, findings.get("assessment") or {}
    entry = {
        "date": str(a.get("date") or "")[:10], "server_id": sid, "name": s.get("name"), "version": s.get("version"),
        "mode": a.get("mode") if a.get("mode") in MODES else "new", "verdict": result["verdict"],
        "score": result["score"], "data_tier": result["tier"]["key"], "next_review": result["review"].get("next_review"),
        "run": rel(library, run_dir), "report": rel(library, os.path.join(run_dir, "report.html")),
        # which release produced the record (older results only carry "tool": "gatecheck/<version>")
        "gatecheck_version": result.get("gatecheck_version") or str(result.get("tool") or "").partition("/")[2] or None,
        "rubric_version": result.get("rubric_version"),
        "produced_from": result.get("produced_from"),
    }
    sp = os.path.join(server_dir(library, sid), "server.json")
    info = read_server_info(sp)  # first, so an unreadable server.json stops the run before anything is written
    ident = identity_for(sid, identity_from_findings(findings))
    if identity_key(ident) and identity_key(info.get("identity")) and identity_key(ident) != identity_key(info["identity"]):
        raise LibraryError(f"{sp} belongs to {describe_identity(info['identity'])}, not {describe_identity(ident)}; "
                           "it was not changed (see resolve_server_id)")
    runs_path = os.path.join(library, RUNS)
    lines = []
    if os.path.exists(runs_path):
        with open(runs_path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    old = json.loads(line)
                except ValueError:
                    continue
                if isinstance(old, dict) and old.get("run") != entry["run"]:  # re-scoring a run replaces its line
                    lines.append(old)
    lines.append(entry)
    lines.sort(key=lambda e: (str(e.get("date")), str(e.get("run"))))
    write_atomic(runs_path, "".join(json.dumps(e, ensure_ascii=True, sort_keys=True) + "\n" for e in lines))

    info.update({"server_id": sid, "name": s.get("name"), "source": s.get("source"),
                 "source_type": s.get("source_type"), "publisher": s.get("publisher")})
    info.setdefault("first_assessed", entry["date"])
    if identity_key(ident) and not identity_key(info.get("identity")):
        info["identity"] = ident  # a library written before identities were recorded adopts the first one it sees
    latest = info.get("latest") or {}
    if (entry["date"], entry["run"]) >= (str(latest.get("date") or ""), str(latest.get("run") or "")):
        info["latest"] = {k: entry[k] for k in ("date", "version", "mode", "verdict", "score", "data_tier",
                                                "next_review", "run", "report", "gatecheck_version", "rubric_version",
                                                "produced_from")}
    write_json(sp, info)
    write_index(library)
    return entry


def usable_baseline(manifest):
    """A baseline needs captured tools and a fingerprint; an empty list would make every later tool look new."""
    return isinstance(manifest, dict) and bool(manifest.get("tools")) and bool(manifest.get("manifest_fingerprint"))


def set_baseline(library, sid, run_dir, manifest_path):
    """Make this run's tool manifest the server's approved baseline (call only for approved runs)."""
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    if not usable_baseline(manifest):
        raise ValueError("refusing to set a baseline from a manifest with no captured tools")
    sdir = server_dir(library, sid)
    sp = os.path.join(sdir, "server.json")
    info = read_server_info(sp)
    bp = os.path.join(sdir, "baseline.json")
    previous = None
    old = read_json(bp) if os.path.exists(bp) and not os.path.islink(bp) else None
    if isinstance(old, dict) and old.get("manifest_fingerprint") != manifest.get("manifest_fingerprint"):
        # keep the baseline being replaced: it is the record of what was approved before
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        previous = os.path.join(sdir, f"baseline-replaced-{stamp}.json")
        n = 2
        while os.path.exists(previous):
            previous = os.path.join(sdir, f"baseline-replaced-{stamp}-{n}.json")
            n += 1
        os.replace(bp, previous)
    write_json(bp, manifest)
    info["baseline"] = {"run": rel(library, run_dir), "manifest_fingerprint": manifest.get("manifest_fingerprint"),
                        "captured_at": (manifest.get("original_capture") or manifest).get("captured_at"),
                        "original_capture": manifest.get("original_capture"), "path": rel(library, os.path.join(sdir, "baseline.json")),
                        # which Gatecheck captured it (null for manifests from before 1.0.9)
                        "gatecheck_version": manifest.get("gatecheck_version"),
                        "rubric_version": manifest.get("rubric_version"),
                        "produced_from": manifest.get("produced_from")}
    if previous:
        info["baseline"]["previous_baseline"] = rel(library, previous)
    write_json(sp, info)
    write_index(library)
    return os.path.join(sdir, "baseline.json")


def baseline_path(library, sid):
    p = os.path.join(library, SERVERS, _slug(sid), "baseline.json")
    if not _inside(library, p) or not os.path.exists(p):
        raise FileNotFoundError(f"no approved baseline for server '{sid}' in {library}")
    return p


def unscored_runs(library):
    """{server_id: [run folder, ...]} for run folders that have no scored result yet."""
    root, out = os.path.join(library, SERVERS), {}
    if not os.path.isdir(root):
        return out
    for sid in sorted(os.listdir(root)):
        sdir = os.path.join(root, sid)
        if not os.path.isdir(sdir):
            continue
        runs = [rel(library, os.path.join(sdir, d)) for d in sorted(os.listdir(sdir))
                if os.path.isdir(os.path.join(sdir, d)) and re.match(r"\d{4}-\d{2}-\d{2}_", d)
                and not any(f.endswith("scored.json") for f in os.listdir(os.path.join(sdir, d)))]
        if runs:
            out[sid] = runs
    return out


# --------------------------------------------------------------------------- Markdown for untrusted text
_MD_PUNCT = re.compile(r"([\\\[\]()!*_])")


def md_code(x):
    """Untrusted text for inside a `code span` in a table: a code span shows backslashes and brackets literally,
    so only what could end the span, the cell or the line is changed."""
    s = str(x if x is not None else "")
    s = s.replace("<", "&lt;")
    return s.replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def md_text(x):
    """Untrusted text for plain Markdown (a table cell or a line): inert. No raw HTML ("<"), no table breaks,
    no code spans, no new lines, and no link, image or emphasis syntax (backslash-escaped, so it still reads the
    same when rendered). Shared by the manifest, drift and source-scan reports."""
    return md_code(_MD_PUNCT.sub(r"\\\1", str(x if x is not None else "")))


def _md(x):
    s = str(x if x is not None else "")
    return s.replace("<", "&lt;").replace("|", "\\|").replace("`", "'").replace("[", "\\[").replace("]", "\\]") \
            .replace("\r", " ").replace("\n", " ")


def servers(library):
    root = os.path.join(library, SERVERS)
    out = []
    if os.path.isdir(root):
        for sid in sorted(os.listdir(root)):
            info = read_json(os.path.join(root, sid, "server.json"))
            if isinstance(info, dict):
                out.append(info)
    return out


def _produced_short(latest):
    """'v1.0.9 marketplace' / 'v1.0.9 local, modified' for the index."""
    v = latest.get("gatecheck_version")
    if not v:
        return "unknown"
    pf = latest.get("produced_from") or {}
    kind = {"marketplace": "marketplace", "marketplace-clone": "marketplace clone", "local-folder": "local",
            "skill-folder": "skill folder"}.get(pf.get("install"), "")
    return " ".join(x for x in (f"v{v}", kind) if x) + (", modified" if pf.get("modified") else "")


def review_status(latest, today=None):
    """'overdue by 12 days', 'due in 9 days' (30 days or less), or '' for a review further away or none."""
    nr = latest.get("next_review")
    if not nr:
        return ""
    try:
        days = (dt.date.fromisoformat(str(nr)[:10]) - (today or dt.date.today())).days
    except ValueError:
        return ""
    if days < 0:
        return f"overdue by {-days} day{'s' if days != -1 else ''}"
    if days <= 30:
        return "due today" if days == 0 else f"due in {days} day{'s' if days != 1 else ''}"
    return ""


def _next_review_text(lt):
    return lt.get("next_review") or ("n/a" if lt.get("verdict") == "NOT_ASSESSED" else "on resubmission")


def _review_order(i):
    """Overdue first, then the soonest review, then servers with no review date (FAIL, not assessed)."""
    return str((i.get("latest") or {}).get("next_review") or "9999")


def _short(text, limit=24):
    """Long free-text versions in older records ('unversioned (serverInfo reports 1.0.0; ...)') stretch the table."""
    text = " ".join(str(text if text is not None else "").split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def summary_table(library, today=None):
    """One Markdown table of every server scanned into this library: its latest verdict, the version and date
    scanned, and when it is next due. Read-only. Used by `library.py list --table` and the skill's Summary mode."""
    today = today or dt.date.today()
    rows = sorted(servers(library), key=_review_order)
    L = ["| Server | Latest verdict | Score | Version scanned | Last scanned | Gatecheck | Next review | Review status |",
         "|---|---|---|---|---|---|---|---|"]
    counts = {}
    for i in rows:
        lt = i.get("latest") or {}
        counts[lt.get("verdict") or "unknown"] = counts.get(lt.get("verdict") or "unknown", 0) + 1
        st = review_status(lt, today)
        L.append(f"| {_md(i.get('name') or i.get('server_id'))} | {_md(lt.get('verdict'))} | "
                 f"{_md('' if lt.get('score') is None else lt.get('score'))} | {_md(_short(lt.get('version')))} | "
                 f"{_md(lt.get('date'))} | {_md('v' + lt['gatecheck_version'] if lt.get('gatecheck_version') else 'unknown')} | "
                 f"{_md(_next_review_text(lt))} | {('**' + st + '**') if st.startswith('overdue') else st} |")
    if not rows:
        return "No MCP servers have been scanned into this library yet.\n"
    order = ("PASS", "CONDITIONAL", "FAIL", "NOT_ASSESSED")
    total = ", ".join(f"{counts[k]} {k}" for k in sorted(counts, key=lambda k: order.index(k) if k in order else 9))
    overdue = sum(1 for i in rows if review_status(i.get("latest") or {}, today).startswith("overdue"))
    L += ["", f"{len(rows)} server{'s' if len(rows) != 1 else ''}: {total}."
          + (f" {overdue} review{'s are' if overdue != 1 else ' is'} overdue." if overdue else "")]
    pending = unscored_runs(library)
    if pending:
        n = sum(len(v) for v in pending.values())
        L.append(f"{n} run{'s were' if n != 1 else ' was'} started but never scored: run `library.py list` for details.")
    return "\n".join(L) + "\n"


def write_index(library, today=None):
    """Rebuild index.md and index.html from the server.json files."""
    rows = servers(library)
    L = ["# Gatecheck report library", "",
         "One folder per MCP server under `servers/`, one dated folder per run. `runs.jsonl` lists every run; "
         "`register.csv` has one row per server. This index is rebuilt automatically.", "",
         "| Server | Latest verdict | Score | Version | Assessed | Next review | Review status | Baseline | Gatecheck | Report |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for i in sorted(rows, key=_review_order):
        lt = i.get("latest") or {}
        report = lt.get("report")
        L.append(f"| {_md(i.get('name') or i.get('server_id'))} (`{_md(i.get('server_id'))}`) | {_md(lt.get('verdict'))} | "
                 f"{_md(lt.get('score'))} | {_md(lt.get('version'))} | {_md(lt.get('date'))} | "
                 f"{_md(_next_review_text(lt))} | {review_status(lt) or '-'} | {'yes' if i.get('baseline') else 'no'} | "
                 f"{_md(_produced_short(lt))} | "
                 + (f"[report]({urllib.parse.quote(report)})" if report else "-") + " |")
    if not rows:
        L.append("| (none yet) | | | | | | | | | |")
    else:
        L += ["", "The review status is as of the last time this index was rebuilt. For an up-to-date summary, run "
              "`library.py list --table`."]
    write_atomic(os.path.join(library, INDEX), "\n".join(L) + "\n")
    write_atomic(os.path.join(library, INDEX_HTML), render_index_html(library, today))


# --------------------------------------------------------------------------- links and the library page
def file_url(path):
    """file:// URL of a local path, for a link the user can click to open it in a browser.
    pathlib does the percent-encoding (spaces, non-ASCII) and the Windows drive-letter form."""
    return pathlib.Path(os.path.abspath(path)).resolve().as_uri()


def report_links(report_html, library=None):
    """Where the finished report is, for the scripts' printed output: its absolute path and file:// URL, and the
    same for the library page when the run is in a library. Printed only; never stored in scored.json."""
    out = {"html_path": str(pathlib.Path(os.path.abspath(report_html)).resolve()), "html_url": file_url(report_html)}
    if library:
        page = os.path.join(library, INDEX_HTML)
        out.update({"index_html_path": str(pathlib.Path(os.path.abspath(page)).resolve()), "index_html_url": file_url(page)})
    return out


# A report link on the library page is only ever servers/<server-id>/<run>/report.html, as record_run() writes it.
# Anything else in a server.json (a URL scheme, an absolute path, "..") is shown without a link.
_REPORT_REL = re.compile(r"servers/[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9._-]*/report\.html")
_VERDICT_CLASSES = ("PASS", "CONDITIONAL", "FAIL", "NOT_ASSESSED")
_INDEX_CSS = ("table.lib td:first-child{white-space:normal}"
              ".pill{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:700;font-size:11.5px;white-space:nowrap}"
              "td.overdue{color:var(--fail);font-weight:700}")


def _report_html():
    """score.py holds the HTML helpers the decision record uses (escaping, the Content-Security-Policy, the styles).
    Imported here, not at the top, because score.py imports this module."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import score
    return score


def render_index_html(library, today=None):
    """The library as one static page: every server, its latest decision and a relative link to its report.html.
    No scripts and nothing loaded from outside, with the same Content-Security-Policy as the decision record.
    Names, versions and dates come from server.json files, which may quote untrusted package text: every value
    is escaped, and the only link is a report path that matches the library's own layout."""
    sc = _report_html()
    esc = sc.esc
    today = today or dt.date.today()
    rows = sorted(servers(library), key=_review_order)
    H = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>" + sc.HEAD_META +
         f"<title>Gatecheck report library</title><style>{sc.CSS}{_INDEX_CSS}</style></head><body><main>"
         f"<header class='brand'>{sc.WORDMARK}<span class='product'>Gatecheck for MCP</span></header>"
         "<h1>Gatecheck report library</h1>"
         "<div class='meta'>Every MCP server assessed into this folder, with its latest decision. "
         "Soonest review first.</div>"]
    if not rows:
        H.append("<p>No MCP servers have been scanned into this library yet.</p>")
    else:
        H.append("<table class='lib'><tr><th>Server</th><th>Latest verdict</th><th>Score</th><th>Version</th>"
                 "<th>Assessed</th><th>Next review</th><th>Review status</th><th>Report</th></tr>")
        for i in rows:
            lt = i.get("latest") or {}
            verdict = str(lt.get("verdict") or "")
            cls = f" {verdict}" if verdict in _VERDICT_CLASSES else ""
            status = review_status(lt, today)
            report = str(lt.get("report") or "")
            link = (f"<a href='{esc(urllib.parse.quote(report))}'>Open report</a>"
                    if _REPORT_REL.fullmatch(report) else "-")
            H.append(f"<tr><td><b>{esc(i.get('name') or i.get('server_id'))}</b><br><code>{esc(i.get('server_id'))}</code></td>"
                     f"<td><span class='pill{cls}'>{esc(verdict.replace('_', ' '))}</span></td>"
                     f"<td>{esc(lt.get('score'))}</td><td>{esc(lt.get('version'))}</td><td>{esc(lt.get('date'))}</td>"
                     f"<td>{esc(_next_review_text(lt))}</td>"
                     f"<td{' class=' + chr(39) + 'overdue' + chr(39) if status.startswith('overdue') else ''}>{esc(status or '-')}</td>"
                     f"<td>{link}</td></tr>")
        H.append("</table>")
    H.append(f"<div class='foot'>Review status as of {esc(today.isoformat())}, when this page was last rebuilt. It is rebuilt "
             "each time a server is scored. For an up-to-date summary, ask Gatecheck &quot;what have I scanned?&quot; or run "
             f"<code>library.py list --table</code>.<br>{esc(sc.ATTRIBUTION)}</div></main></body></html>")
    return "".join(H)


# --------------------------------------------------------------------------- CLI
def split_npm_spec(spec):
    """'pkg@1.2' -> ('pkg', '1.2'); '@scope/pkg@1.2' -> ('@scope/pkg', '1.2'); no version -> (spec, '')."""
    head, at, ver = spec.rpartition("@")
    if not at or not head:  # no '@', or only the scope's leading '@'
        return spec, ""
    return head, ver


def _target_from_args(a):
    """(server id, version, exact identity) for library.py start."""
    if a.npm:
        name, ver = split_npm_spec(a.npm)
        return server_id("npm", name), a.version or ver, identity("npm", name)
    if a.pypi:
        name, _, ver = a.pypi.partition("==")
        return server_id("pypi", name), a.version or ver, identity("pypi", name)
    if a.github:
        m = _GH.search(a.github) if "github.com" in a.github else None
        repo = m.group(1) if m else a.github.strip("/")
        return server_id(repo=repo), a.version, identity(repo=repo)
    if a.url:
        return server_id(url=a.url), a.version, identity(url=a.url)
    return server_id(explicit=a.id), a.version, None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Manage the Gatecheck report library (one folder per server).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("start", help="create a new run folder and print its path")
    st.add_argument("--library", default="gatecheck-reports")
    g = st.add_mutually_exclusive_group(required=True)
    g.add_argument("--npm", help="package[@version]")
    g.add_argument("--pypi", help="package[==version]")
    g.add_argument("--github", help="owner/repo or GitHub URL")
    g.add_argument("--url", help="remote MCP endpoint")
    g.add_argument("--id", help="explicit server id")
    st.add_argument("--version", help="version being assessed")
    st.add_argument("--mode", choices=MODES, default="new")
    st.add_argument("--date", help="YYYY-MM-DD (default: today)")
    for name in ("list", "index"):
        p = sub.add_parser(name)
        p.add_argument("--library", default="gatecheck-reports")
        if name == "list":
            p.add_argument("--table", action="store_true",
                           help="print one Markdown table of every server: latest verdict, version, date, next review")
            p.add_argument("--today", help=argparse.SUPPRESS)  # YYYY-MM-DD, for tests
    a = ap.parse_args(argv)

    if a.cmd == "start":
        sid, version, ident = _target_from_args(a)
        try:
            sid, warning = resolve_server_id(a.library, sid, ident)
        except LibraryError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if warning:
            print(f"warning: {warning}", file=sys.stderr)
        run_dir = new_run_dir(a.library, sid, a.date or dt.date.today().isoformat(), version, a.mode)
        base = os.path.join(a.library, SERVERS, sid, "baseline.json")
        out = {"server_id": sid, "run_dir": run_dir, "baseline": base if os.path.exists(base) else None}
        if warning:
            out["warning"] = warning
        print(json.dumps(out, indent=2, ensure_ascii=True))
        return 0
    if a.cmd == "index":
        write_index(a.library)
        print(os.path.join(a.library, INDEX))  # index.html is rebuilt next to it
        return 0
    if getattr(a, "table", False):
        today = dt.date.fromisoformat(a.today) if a.today else None
        sys.stdout.write(summary_table(a.library, today))
        page = os.path.join(a.library, INDEX_HTML)
        if os.path.isfile(page):  # read-only: an older library gets the page the next time it is scored or indexed
            sys.stdout.write(f"\nLibrary page (open or bookmark): {file_url(page)}\n")
        return 0
    rows = [{"server_id": i.get("server_id"), "name": i.get("name"), **{k: (i.get("latest") or {}).get(k) for k in
             ("verdict", "score", "version", "date", "next_review", "report", "gatecheck_version")}, "baseline": bool(i.get("baseline"))}
            for i in servers(a.library)]
    pending = unscored_runs(a.library)
    if pending:
        # Started but never scored (still in progress, run in parallel, or abandoned): otherwise invisible.
        known = {r["server_id"]: r for r in rows}
        for sid, runs in pending.items():
            if sid not in known:
                known[sid] = {"server_id": sid, "name": None}
                rows.append(known[sid])
            known[sid]["unscored_runs"] = runs
    print(json.dumps(rows, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
