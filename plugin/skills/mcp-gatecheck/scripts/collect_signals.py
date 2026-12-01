#!/usr/bin/env python3
"""Gatecheck for MCP - collect provenance, maintenance and vulnerability evidence.

Queries public, read-only APIs (no credentials are read from your environment):
  * npm registry / PyPI JSON API   publisher, versions, publish dates, install hooks,
                                   provenance/attestations, deprecation, downloads
  * OSV.dev                        advisories for the exact version, all historical
                                   advisories, malware (MAL-) entries, and advisories in
                                   the resolved dependency tree (via deps.dev)
  * GitHub REST API                stars, activity, archived, licence, contributors,
                                   releases, SECURITY.md, published advisories,
                                   verified organisation
  * OpenSSF Scorecard              supply-chain security checks for the repository
  * Official MCP Registry          listing, namespace (publisher verification), status

Every source is optional and failures are recorded rather than fatal, so the
assessor can fall back to web search/fetch where a network blocks an API.
"hints" suggest ratings for some criteria; the assessor makes the call.

Usage:
  python3 collect_signals.py --npm @modelcontextprotocol/server-filesystem --version 1.0.0 --out signals.json
  python3 collect_signals.py --pypi mcp-server-fetch --github modelcontextprotocol/servers --out signals.json
  python3 collect_signals.py --github github/github-mcp-server --registry-search github-mcp-server
Optional: a GitHub token avoids the 60 requests/hour anonymous limit. Pass it with
--github-token-file FILE or --github-token - (prompts without echo). Credentials are never read
from environment variables; --github-token TOKEN works but leaves it in shell history and the process list.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import os
import io
import json
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import library  # noqa: E402  (sibling module: safe file writes)
import provenance  # noqa: E402  (sibling module: version and where it runs from)

UA = f"gatecheck-signals/{provenance.VERSION} (+https://metomic.io/gatecheck)"
NOW = dt.datetime.now(dt.timezone.utc)


def _origin(url):
    u = urllib.parse.urlsplit(url)
    return (u.scheme.lower(), (u.hostname or "").lower(), u.port or {"http": 80, "https": 443}.get(u.scheme.lower()))


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to the same scheme, host and port (GitHub uses these for renamed repositories).
    urllib's default handler follows any redirect and re-sends every header, including --github-token's
    Authorization header, to whatever host the redirect names."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(newurl) != _origin(req.full_url):
            n = urllib.parse.urlsplit(newurl)
            fp.close()
            raise urllib.error.HTTPError(req.full_url, code, f"refused cross-origin redirect to {n.scheme}://{n.netloc}",
                                         headers, io.BytesIO(b""))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SameOriginRedirect)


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


def http_json(url, method="GET", body=None, headers=None, timeout=20, limit=30_000_000):
    """(status, parsed JSON); (0, {"_error": ...}) when unreachable. Abandoned after twice the timeout overall."""
    try:
        return within_deadline(lambda: _http_json(url, method, body, headers, timeout, limit), 2 * timeout)
    except TimeoutError as e:
        return 0, {"_error": f"TimeoutError: {e}"}


def _http_json(url, method="GET", body=None, headers=None, timeout=20, limit=30_000_000):
    h = {"Accept": "application/json", "User-Agent": UA}
    h.update(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read(limit).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, None
    except Exception as e:  # noqa: BLE001
        return 0, {"_error": f"{type(e).__name__}: {e}"}


def http_text(url, timeout=20, limit=2_000_000):
    """GET a small text file (a go.mod, say). Returns (status, text or None)."""
    try:
        return within_deadline(lambda: _http_text(url, timeout, limit), 2 * timeout)
    except TimeoutError:
        return 0, None


def _http_text(url, timeout=20, limit=2_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(limit).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, None
    except Exception:  # noqa: BLE001
        return 0, None


def age_days(iso):
    if not iso:
        return None
    try:
        t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
        return (NOW - t).days
    except ValueError:
        return None


def parse_repo(url):
    if not url:
        return None
    if isinstance(url, dict):
        url = url.get("url") or ""
    if not isinstance(url, str):  # registry metadata is untrusted: a list or a number is not a URL
        return None
    # github.com itself (or www.github.com), not a host that merely ends in it, such as evilgithub.com
    m = re.search(r"(?<![A-Za-z0-9.-])(?:www\.)?github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(\.git)?(/|#|$)", url)
    if not m or m.group(1).strip(".") == "" or m.group(2).strip(".") == "":
        return None  # "." / ".." segments would walk to other GitHub API paths
    return f"{m.group(1)}/{m.group(2)}"


def _obj(v):
    """v if it is a JSON object, else {}: a registry field of the wrong shape counts as missing."""
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def guarded(source, fn, *args, **kw):
    """Run one source's collector. A response shape it did not anticipate becomes that source's error (listed in
    unavailable_sources, so nothing is assumed from it) instead of a traceback that loses every other source."""
    try:
        return fn(*args, **kw)
    except Exception as e:  # noqa: BLE001
        return {"error": f"{source}: unexpected response ({type(e).__name__}); not checked"}


# ----------------------------------------------------------------------------- npm
def npm_signals(name, version=None):
    out = {"package": name}
    st, doc = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}")
    if st != 200 or not isinstance(doc, dict) or "_error" in (doc or {}):
        out["error"] = f"npm registry: HTTP {st} {(doc or {}).get('_error', '') if isinstance(doc, dict) else ''}".strip()
        return out
    # The package document is untrusted: any field can have the wrong shape. Wrong shapes count as missing.
    tags = _obj(doc.get("dist-tags"))
    latest = tags.get("latest")
    v = version or latest
    versions = _obj(doc.get("versions"))
    vdoc = versions.get(v) if isinstance(versions.get(v), dict) else None
    times = {k: t for k, t in _obj(doc.get("time")).items() if isinstance(t, str)}
    out.update({
        "latest": latest, "version_assessed": v, "version_exists": vdoc is not None,
        "created": times.get("created"), "modified": times.get("modified"),
        "version_published": times.get(v), "latest_published": times.get(latest),
        "days_since_latest_publish": age_days(times.get(latest)),
        "versions_count": len(versions),
        "maintainers": [m.get("name") for m in _list(doc.get("maintainers")) if isinstance(m, dict)],
        "repository": (doc.get("repository") or {}).get("url") if isinstance(doc.get("repository"), dict) else doc.get("repository"),
        "homepage": doc.get("homepage"), "license": doc.get("license"),
        "bugs": (doc.get("bugs") or {}).get("url") if isinstance(doc.get("bugs"), dict) else doc.get("bugs"),
    })
    recent = sorted(((t, k) for k, t in times.items() if k not in ("created", "modified")), reverse=True)[:5]
    out["recent_versions"] = [{"version": k, "published": t} for t, k in recent]
    if vdoc:
        scripts = _obj(vdoc.get("scripts"))
        dist = _obj(vdoc.get("dist"))
        deps = _obj(vdoc.get("dependencies"))
        out.update({
            "install_scripts": {k: s for k, s in scripts.items() if k in ("preinstall", "install", "postinstall")},
            "deprecated": vdoc.get("deprecated"),
            "published_by": _obj(vdoc.get("_npmUser")).get("name"),
            "provenance": bool(_obj(dist.get("attestations")).get("provenance")),
            "attestations_url": _obj(dist.get("attestations")).get("url"),
            "unpacked_size": dist.get("unpackedSize"), "file_count": dist.get("fileCount"),
            "direct_dependencies": len(deps),
            "dependency_ranges": {str(k): str(v) for k, v in deps.items()},
            "mcp_name": vdoc.get("mcpName"),
            "bin": vdoc.get("bin"),
            "version_repository": (vdoc.get("repository") or {}).get("url") if isinstance(vdoc.get("repository"), dict) else vdoc.get("repository"),
        })
    st, dl = http_json(f"https://api.npmjs.org/downloads/point/last-week/{urllib.parse.quote(name, safe='@')}")
    out["weekly_downloads"] = dl.get("downloads") if st == 200 and isinstance(dl, dict) else None
    return out


# ----------------------------------------------------------------------------- PyPI
def pypi_signals(name, version=None):
    out = {"package": name}
    st, doc = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    if st != 200 or not isinstance(doc, dict) or "_error" in doc:
        out["error"] = f"PyPI: HTTP {st}"
        return out
    info = doc.get("info") or {}
    latest = info.get("version")
    v = version or latest
    releases = doc.get("releases") or {}
    files = releases.get(v) or []
    first_upload = {k: min((f.get("upload_time_iso_8601") for f in fs), default=None) for k, fs in releases.items() if fs}
    latest_up = first_upload.get(latest)
    out.update({
        "latest": latest, "version_assessed": v, "version_exists": v in releases,
        "version_published": first_upload.get(v), "latest_published": latest_up,
        "days_since_latest_publish": age_days(latest_up), "versions_count": len(releases),
        "author": info.get("author") or info.get("author_email"), "maintainer": info.get("maintainer") or info.get("maintainer_email"),
        "project_urls": info.get("project_urls"), "home_page": info.get("home_page"),
        "license": info.get("license_expression") or info.get("license"),
        "requires_dist_count": len(info.get("requires_dist") or []),
        "yanked": any(f.get("yanked") for f in files),
        "pypi_vulnerabilities": [{"id": x.get("id"), "aliases": x.get("aliases"), "fixed_in": x.get("fixed_in")}
                                 for x in (doc.get("vulnerabilities") or [])],
    })
    repo = None
    for u in (info.get("project_urls") or {}).values():
        repo = repo or parse_repo(u)
    out["repository"] = f"https://github.com/{repo}" if repo else info.get("home_page")
    if files:
        fn = files[0].get("filename")
        st, prov = http_json(f"https://pypi.org/integrity/{urllib.parse.quote(name)}/{v}/{fn}/provenance",
                             headers={"Accept": "application/vnd.pypi.integrity.v1+json"})
        out["provenance"] = st == 200
        if st == 200 and isinstance(prov, dict):
            pubs = []
            for b in prov.get("attestation_bundles") or []:
                pubs.append(b.get("publisher"))
            out["provenance_publishers"] = pubs
    return out


# ----------------------------------------------------------------------------- OSV
def osv_severity(v):
    ds = v.get("database_specific") or {}
    sev = ds.get("severity")
    if sev:
        return sev.upper()
    for s in v.get("severity") or []:
        if s.get("type", "").startswith("CVSS"):
            return f"CVSS {s.get('score')}"
    if str(v.get("id", "")).startswith("MAL-"):
        return "MALWARE"
    return "UNKNOWN"


def osv_fixed(v, name):
    fixed = []
    for a in v.get("affected") or []:
        if (a.get("package") or {}).get("name") != name:
            continue
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if "fixed" in e:
                    fixed.append(e["fixed"])
    return fixed


OSV_PAGES = 20


def osv_signals(name, ecosystem, version):
    out = {"ecosystem": ecosystem, "package": name, "version": version}
    if not name or not ecosystem:
        return out
    st, res = http_json("https://api.osv.dev/v1/query", "POST",
                        {"package": {"name": name, "ecosystem": ecosystem}, **({"version": version} if version else {})})
    if st != 200 or not isinstance(res, dict) or "_error" in res:
        out["error"] = f"OSV: HTTP {st} {res.get('_error', '') if isinstance(res, dict) else ''}".strip()
        return out
    affecting = res.get("vulns") or []
    out["affecting_version"] = [{"id": v.get("id"), "aliases": v.get("aliases"), "summary": v.get("summary"),
                                 "severity": osv_severity(v), "fixed_in": osv_fixed(v, name),
                                 "published": v.get("published")} for v in affecting]
    out["malware"] = [v["id"] for v in affecting if str(v.get("id", "")).startswith("MAL-")]
    hist, token, complete = [], None, True
    for _ in range(OSV_PAGES):  # OSV pages large result sets: follow next_page_token so the count is complete
        q = {"package": {"name": name, "ecosystem": ecosystem}, **({"page_token": token} if token else {})}
        st, allres = http_json("https://api.osv.dev/v1/query", "POST", q)
        if st != 200 or not isinstance(allres, dict) or "_error" in allres:
            complete = False
            break
        hist += allres.get("vulns") or []
        token = allres.get("next_page_token")
        if not token:
            break
    else:
        complete = False
    if hist or complete:
        out["historical_count"] = len(hist)
        out["historical_complete"] = complete
        out["historical_note"] = ("OSV 'published' is when the record entered OSV (often an import from GitHub or "
                                  "PyPA), not necessarily when the project disclosed it: use GitHub advisory dates.")
        out["historical"] = [{"id": v.get("id"), "aliases": v.get("aliases"), "severity": osv_severity(v),
                              "published": v.get("published"), "fixed_in": osv_fixed(v, name)} for v in hist[:25]]
        out["malware"] = sorted(set(out["malware"]) | {v["id"] for v in hist if str(v.get("id", "")).startswith("MAL-")})
    return out


def _npm_triple(v):
    m = re.match(r"^\s*v?=?\s*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(-[0-9A-Za-z.-]+)?(?:\+\S*)?\s*$", str(v))
    if not m:
        return None
    parts = [None if (g is None or g in "xX*") else int(g) for g in m.group(1, 2, 3)]
    return parts, bool(m.group(4))


def _npm_comparators(part):
    """One npm range term ('^1.2.3', '~1.2', '1.x', '>=1 <2', '1.0.0 - 1.4.0') as (op, (M, m, p)) pairs; None if unsupported."""
    part = part.strip()
    if part in ("", "*", "x", "X", "latest"):
        return []
    hy = re.match(r"^(\S+)\s+-\s+(\S+)$", part)
    if hy:
        lo, hi = _npm_comparators(">=" + hy.group(1)), _npm_comparators("<=" + hy.group(2))
        return None if lo is None or hi is None else lo + hi
    out = []
    for tok in re.findall(r"(?:[<>]=?|=|\^|~>?)?\s*[^\s<>=^~]+", part):
        m = re.match(r"^([<>]=?|=|\^|~>?)?\s*(.+)$", tok)
        op, ver = m.group(1) or "", m.group(2)
        t = _npm_triple(ver)
        if t is None:
            return None
        (M, mi, pa), _pre = t
        if M is None:
            continue
        lo = (M, mi or 0, pa or 0)
        if op in ("", "=") and (mi is None or pa is None):  # x-range: 1 or 1.2 or 1.2.x
            out += [(">=", lo), ("<", (M + 1, 0, 0) if mi is None else (M, mi + 1, 0))]
        elif op in ("", "="):
            out.append(("=", lo))
        elif op == "^":
            hi = (M + 1, 0, 0) if M > 0 or mi is None else ((0, mi + 1, 0) if mi > 0 or pa is None else (0, 0, pa + 1))
            out += [(">=", lo), ("<", hi)]
        elif op in ("~", "~>"):
            out += [(">=", lo), ("<", (M + 1, 0, 0) if mi is None else (M, mi + 1, 0))]
        elif op in (">", ">=", "<", "<="):
            if op == "<=" and (mi is None or pa is None):
                out.append(("<", (M + 1, 0, 0) if mi is None else (M, mi + 1, 0)))
            elif op == ">" and (mi is None or pa is None):
                out.append((">=", (M + 1, 0, 0) if mi is None else (M, mi + 1, 0)))
            else:
                out.append((op, lo))
    return out


def npm_max_satisfying(versions, rng):
    """Newest non-prerelease version that satisfies an npm range: what a fresh install without a lockfile gets.
    None if nothing matches or the range form isn't supported (git URLs, tags, file: and so on)."""
    alts = [_npm_comparators(p) for p in str(rng).split("||")]
    if any(a is None for a in alts):
        return None
    ops = {">=": lambda a, b: a >= b, ">": lambda a, b: a > b, "<": lambda a, b: a < b,
           "<=": lambda a, b: a <= b, "=": lambda a, b: a == b}
    best = None
    for v in versions:
        t = _npm_triple(v)
        if not t or t[1] or None in t[0]:
            continue
        key = tuple(t[0])
        if any(all(ops[o](key, b) for o, b in alt) for alt in alts) and (best is None or key > best[0]):
            best = (key, v)
    return best[1] if best else None


def osv_batch(queries):
    """[(name, version)] for one ecosystem as OSV querybatch queries; returns ([vulnerable...], error)."""
    vulnerable = []
    for i in range(0, len(queries), 500):
        chunk = queries[i:i + 500]
        st, res = http_json("https://api.osv.dev/v1/querybatch", "POST", {"queries": chunk})
        if st != 200 or not isinstance(res, dict):
            return vulnerable, f"OSV querybatch: HTTP {st}"
        for q, r in zip(chunk, res.get("results") or []):
            ids = [v.get("id") for v in (r.get("vulns") or [])]
            if ids:
                vulnerable.append({"package": q["package"]["name"], "version": q["version"], "advisories": ids})
    return vulnerable, None


def npm_direct_dependency_vulns(ranges):
    """Fallback when deps.dev hasn't indexed a release: resolve each DIRECT dependency's range to the newest
    matching version on npm and check those with OSV. No install, and nothing is run."""
    out = {"system": "npm", "method": "direct dependencies only, each resolved to the newest version its range allows",
           "note": ("Indirect dependencies were not checked, and a lockfile may pin older versions than these. "
                    "OSV batch results list IDs only; look up severities for any hit (https://osv.dev/vulnerability/<id>).")}
    queries, unresolved = [], []
    for dep, rng in sorted(ranges.items()):
        st, doc = http_json(f"https://registry.npmjs.org/{urllib.parse.quote(dep, safe='@')}")
        v = npm_max_satisfying((doc.get("versions") or {}).keys(), rng) if st == 200 and isinstance(doc, dict) else None
        if v:
            queries.append({"package": {"name": dep, "ecosystem": "npm"}, "version": v})
        else:
            unresolved.append(f"{dep}@{rng}")
    out["direct"] = len(ranges)
    out["resolved"] = [f"{q['package']['name']}@{q['version']}" for q in queries]
    if unresolved:
        out["unresolved"] = unresolved
    out["vulnerable_dependencies"], err = osv_batch(queries)
    if err:
        out["error"] = err
    return out


def go_mod_vulns(repo):
    """For a repository with a go.mod (a remote server's open-source core, say): check its required modules with
    OSV. The versions are exact, so no resolution is needed."""
    out = {"system": "go", "repo": repo, "method": "modules required in go.mod on the default branch"}
    st, text = http_text(f"https://raw.githubusercontent.com/{repo}/HEAD/go.mod")
    if st != 200 or not text:
        out["error"] = f"go.mod: HTTP {st}" + (" (none at the repository root)" if st == 404 else "")
        return out
    mods = []
    for line in re.sub(r"//[^\n]*", "", text).splitlines():
        m = re.match(r"^\s*(?:require\s+)?([A-Za-z0-9.\-_~/]+\.[A-Za-z0-9.\-_~/]+)\s+(v[0-9][^\s]*)\s*$", line)
        if m and not line.strip().startswith(("module", "go ", "toolchain", "replace", "exclude", "retract")):
            mods.append({"package": {"name": m.group(1), "ecosystem": "Go"}, "version": m.group(2)})
    out["direct"] = len(mods)
    out["vulnerable_dependencies"], err = osv_batch(mods)
    out["note"] = ("A hosted server may be built from a different commit, or with patched modules: whether the "
                   "running service is affected is a question for the operator. Look up severities for any hit.")
    if err:
        out["error"] = err
    return out


def dependency_vulns(system, name, version, limit=800, ranges=None):
    """Resolve the dependency graph with deps.dev and batch-query OSV for each node."""
    out = {"system": system}
    st, g = http_json(f"https://api.deps.dev/v3/systems/{system}/packages/{urllib.parse.quote(name, safe='')}"
                      f"/versions/{urllib.parse.quote(version, safe='')}:dependencies")
    if st != 200 or not isinstance(g, dict) or "_error" in g:
        out["error"] = f"deps.dev: HTTP {st}"
        if st == 404 and system == "npm" and ranges is not None:
            # A new release deps.dev hasn't indexed yet: check the direct dependencies instead (no install needed).
            fb = npm_direct_dependency_vulns(ranges)
            fb["deps_dev"] = f"HTTP 404: deps.dev has not indexed {name} {version} yet (new releases can take weeks)"
            return fb
        if st == 404:
            out["error"] += (f" (deps.dev has not indexed {name} {version}; new releases can take weeks to appear). "
                             "Dependency vulnerabilities were not checked: query OSV for the lockfile's or "
                             "requirements' pinned versions by hand (https://osv.dev/#use-the-api)")
        return out
    nodes = g.get("nodes") or []
    deps = [(n["versionKey"]["name"], n["versionKey"]["version"], n.get("relation")) for n in nodes
            if n.get("relation") in ("DIRECT", "INDIRECT")][:limit]
    out["direct"] = sum(1 for d in deps if d[2] == "DIRECT")
    out["total"] = len(deps)
    eco = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io", "maven": "Maven"}[system]
    queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v, _ in deps]
    vulnerable, err = osv_batch(queries)
    if err:
        out["error"] = err
    out["vulnerable_dependencies"] = vulnerable
    out["note"] = "OSV batch results list IDs only; look up severities for any hit (https://osv.dev/vulnerability/<id>)."
    return out


# ----------------------------------------------------------------------------- GitHub
ADVISORY_PAGES = 10   # up to 1,000 published advisories
ADVISORY_LIST = 30    # newest advisories listed in full; counts always cover all of them


def advisory_summary(advs, complete=True):
    """Counts over ALL of a repository's published GitHub security advisories, by year and severity.
    Use these counts (and GitHub's published dates) rather than counting the listed sample."""
    by_year, by_sev, by_month = {}, {}, {}
    for a in advs:
        pub = str(a.get("published_at") or "")
        y, sev = pub[:4] or "unknown", str(a.get("severity") or "unknown")
        by_year[y] = by_year.get(y, 0) + 1
        by_sev[sev] = by_sev.get(sev, 0) + 1
        if pub[:7]:
            by_month[pub[:7]] = by_month.get(pub[:7], 0) + 1
    last_year = sum(1 for a in advs if (age_days(a.get("published_at")) or 10**6) <= 365)
    return {"total": len(advs), "complete": complete, "last_365_days": last_year,
            "by_year": dict(sorted(by_year.items())), "by_severity": by_sev,
            "by_month": dict(sorted(by_month.items())),
            "listed": min(len(advs), ADVISORY_LIST),
            "note": "Counts cover every published advisory" + ("" if complete else " fetched (the list may be incomplete)")
                    + "; dates are GitHub's publication dates."}


_VPART = re.compile(r"[0-9]+|[A-Za-z]+")


def _vkey(v):
    """Comparable key for npm/PyPI-style versions: numeric release parts, then pre-releases before the release."""
    v = str(v).strip().lstrip("vV=").split("+", 1)[0]
    core, _, pre = v.partition("-")
    m = re.match(r"^([0-9][0-9.]*)([A-Za-z].*)?$", core)  # PEP 440 style: 1.0rc1
    if not m:
        return None
    nums = [int(x) for x in m.group(1).strip(".").split(".") if x != ""]
    pre = pre or (m.group(2) or "")
    while len(nums) < 4:
        nums.append(0)
    pre_parts = tuple((0, int(x)) if x.isdigit() else (1, x.lower()) for x in _VPART.findall(pre))
    return (tuple(nums[:6]), 0 if pre_parts else 1, pre_parts)


def version_in_range(version, rng):
    """True/False if `version` is in a GitHub advisory range such as '>= 1.0.0, < 2.2.2'; None if it can't tell."""
    vk = _vkey(version)
    if vk is None or not rng:
        return None
    for part in str(rng).split(","):
        m = re.match(r"^\s*(>=|<=|>|<|==|=)?\s*([^\s]+)\s*$", part)
        if not m:
            return None
        op, bound = m.group(1) or "=", _vkey(m.group(2))
        if bound is None:
            return None
        ok = {">=": vk >= bound, "<=": vk <= bound, ">": vk > bound, "<": vk < bound,
              "=": vk == bound, "==": vk == bound}[op]
        if not ok:
            return False
    return True


GH_ECOSYSTEM = {"npm": "npm", "PyPI": "pip"}


def match_advisories(advs, eco, package, version):
    """GitHub repository advisories that name this package and whose range covers this version. A monorepo's
    advisories for its other packages are ignored; ranges that can't be parsed are reported as 'unclear'."""
    affecting, unclear = [], []
    want_eco = GH_ECOSYSTEM.get(eco, eco)
    for a in advs:
        for v in a.get("vulnerabilities") or []:
            p = v.get("package") or {}
            if str(p.get("name") or "").lower() != str(package).lower() or (p.get("ecosystem") and p.get("ecosystem") != want_eco):
                continue
            rec = {"ghsa": a.get("ghsa_id"), "cve": a.get("cve_id"), "severity": a.get("severity"),
                   "published": a.get("published_at"), "summary": a.get("summary"),
                   "range": v.get("vulnerable_version_range"), "patched": v.get("patched_versions")}
            hit = version_in_range(version, v.get("vulnerable_version_range"))
            if hit:
                affecting.append(rec)
            elif hit is None:
                unclear.append(rec)
            break
    return affecting, unclear


def github_signals(repo, token=None, eco=None, package=None, version=None):
    out = {"repo": repo}
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"
    base = f"https://api.github.com/repos/{repo}"
    st, r = http_json(base, headers=hdr)
    if st != 200 or not isinstance(r, dict) or "_error" in r:
        out["error"] = f"GitHub: HTTP {st}" + (" (rate-limited or blocked; use web fetch instead)" if st in (0, 403, 429) else "")
        return out
    out.update({
        "full_name": r.get("full_name"), "owner_type": (r.get("owner") or {}).get("type"),
        "stars": r.get("stargazers_count"), "forks": r.get("forks_count"), "open_issues": r.get("open_issues_count"),
        "archived": r.get("archived"), "disabled": r.get("disabled"), "fork": r.get("fork"),
        "created_at": r.get("created_at"), "pushed_at": r.get("pushed_at"), "days_since_push": age_days(r.get("pushed_at")),
        "license": (r.get("license") or {}).get("spdx_id"), "default_branch": r.get("default_branch"),
        "homepage": r.get("homepage"), "topics": r.get("topics"),
    })
    if r.get("fork") and r.get("parent"):
        out["fork_of"] = (r.get("parent") or {}).get("full_name")
    st, rel = http_json(f"{base}/releases?per_page=5", headers=hdr)
    if st == 200 and isinstance(rel, list):
        out["releases"] = [{"tag": x.get("tag_name"), "published": x.get("published_at"), "prerelease": x.get("prerelease")} for x in rel]
        out["days_since_release"] = age_days(rel[0].get("published_at")) if rel else None
    st, con = http_json(f"{base}/contributors?per_page=100", headers=hdr)
    if st == 200 and isinstance(con, list):
        total = sum(c.get("contributions", 0) for c in con) or 1
        out["contributors"] = len(con)
        if len(con) >= 100:
            out["contributors_capped"] = True  # the first page only: at least this many
        out["top_contributor_share"] = round(con[0].get("contributions", 0) / total, 2) if con else None
    sec = False
    for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        st, _ = http_json(f"{base}/contents/{path}", headers=hdr)
        if st == 200:
            sec = path
            break
    out["security_policy"] = sec
    advs, complete = [], True
    for page in range(1, ADVISORY_PAGES + 1):  # page through ALL published advisories: a partial list gets miscounted
        st, adv = http_json(f"{base}/security-advisories?per_page=100&state=published&page={page}", headers=hdr)
        if st != 200 or not isinstance(adv, list):
            complete = False
            break
        advs += adv
        if len(adv) < 100:
            break
    else:
        complete = False
    if advs or complete:
        out["advisories"] = advisory_summary(advs, complete)
        newest = sorted(advs, key=lambda a: str(a.get("published_at") or ""), reverse=True)
        out["published_advisories"] = [{"ghsa": a.get("ghsa_id"), "cve": a.get("cve_id"), "severity": a.get("severity"),
                                        "published": a.get("published_at"), "summary": a.get("summary"),
                                        "patched": sorted({str(v.get("patched_versions")) for v in a.get("vulnerabilities") or []
                                                           if v.get("patched_versions")})}
                                       for a in newest[:ADVISORY_LIST]]
    if package:
        named = [a for a in advs if any(str((v.get("package") or {}).get("name") or "").lower() == str(package).lower()
                                        for v in a.get("vulnerabilities") or [])]
        out["advisories_naming_package"] = len(named)
    if complete and package and version:
        # OSV can lag a day or more behind GitHub: match the repository's own advisories to this package and version.
        out["affecting_version"], unclear = match_advisories(advs, eco, package, version)
        if unclear:
            out["affecting_unclear"] = unclear
    if out.get("owner_type") == "Organization":
        st, org = http_json(f"https://api.github.com/orgs/{repo.split('/')[0]}", headers=hdr)
        if st == 200 and isinstance(org, dict):
            out["org_verified_domain"] = org.get("is_verified")
            out["org_blog"] = org.get("blog")
    return out


def scorecard_signals(repo):
    out = {"repo": repo}
    for host in ("api.scorecard.dev", "api.securityscorecards.dev"):
        st, sc = http_json(f"https://{host}/projects/github.com/{repo}")
        if st == 200 and isinstance(sc, dict) and "score" in sc:
            out.update({"score": sc.get("score"), "date": sc.get("date"),
                        "checks": {c.get("name"): c.get("score") for c in sc.get("checks") or []}})
            low = [k for k, v in out["checks"].items() if isinstance(v, (int, float)) and 0 <= v < 5]
            out["weak_checks"] = low
            return out
        if st == 404:
            out["error"] = "not scored by OpenSSF Scorecard"
            return out
    out["error"] = "Scorecard API unavailable"
    return out


def _norm_url(u):
    u = urllib.parse.urlsplit(str(u or "").strip())
    return f"{(u.hostname or '').lower()}{u.path.rstrip('/')}"


def repo_from_npm(n):
    """The GitHub repository for an npm package. A deprecation message that names one wins: archived reference
    packages point their bugs URL at the active monorepo but their deprecation text at the archive. Then the
    version's repository, the package's repository, bugs and homepage."""
    dep = [u.rstrip(".,;:") for u in re.findall(r"https?://github\.com/[^\s)\]'\"]+", str(n.get("deprecated") or ""))]
    for cand in (*dep, n.get("version_repository"), n.get("repository"), n.get("bugs"), n.get("homepage")):
        r = parse_repo(cand)
        if r:
            return r
    return None


GENERIC_HOST_LABELS = ("www", "mcp", "api", "com", "io", "net", "org", "ai", "dev", "global", "app")


def host_terms(host):
    """Registry search terms from a remote server's host: its first meaningful label, the registrable name
    ("wolfram" in agenttools.wolfram.com) and the reverse-DNS namespace vendors use ("com.wolfram")."""
    labels = [p for p in (host or "").lower().split(".") if p]
    terms = [p for p in labels if p not in GENERIC_HOST_LABELS][:1]
    if len(labels) >= 2:
        if labels[-2] not in GENERIC_HOST_LABELS and labels[-2] not in terms:
            terms.append(labels[-2])
        terms.append(f"{labels[-1]}.{labels[-2]}")
    return terms


def registry_signals(terms, repo=None, package=None, remote_url=None):
    """Search the official MCP Registry with each term (the package's mcpName, the package, the repository, the
    owner, the remote host) and match on repository, package or remote URL. One row per server name: the
    latest version."""
    terms = [t for i, t in enumerate(terms) if t and t not in terms[:i]]
    out = {"search": terms}
    entries, errors = [], []
    for term in terms:
        st, res = http_json("https://registry.modelcontextprotocol.io/v0.1/servers?search="
                            f"{urllib.parse.quote(term)}&version=latest&limit=50")
        if st != 200 or not isinstance(res, dict) or "_error" in res:
            errors.append(f"{term}: HTTP {st}")
            continue
        entries += res.get("servers") or []
    if errors and not entries:
        out["error"] = "MCP Registry: " + "; ".join(errors)
        return out
    matches, by_name = [], {}
    for e in entries:
        srv = e.get("server") or {}
        meta = (e.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        repo_url = (srv.get("repository") or {}).get("url")
        pkgs = [p.get("identifier") for p in srv.get("packages") or []]
        name = srv.get("name", "")
        ns = name.split("/")[0]
        matches.append({
            "name": name, "version": srv.get("version"), "status": meta.get("status"), "is_latest": meta.get("isLatest"),
            "namespace": ns, "namespace_verification": "github-account" if ns.startswith("io.github.") else "domain (DNS/HTTP verified)",
            "repository": repo_url, "packages": pkgs, "remotes": [r.get("url") for r in srv.get("remotes") or []],
            "matches_repo": bool(repo and repo_url and (parse_repo(repo_url) or "").lower() == repo.lower()),
            "matches_package": bool(package and package in pkgs),
            "matches_remote": bool(remote_url and any(_norm_url(r.get("url")) == _norm_url(remote_url)
                                                      for r in srv.get("remotes") or [])),
        })
    for m in matches:  # the same server appears once per version: keep the latest (isLatest, else the newest key)
        cur = by_name.get(m["name"])
        if cur is None or (m["is_latest"] and not cur["is_latest"]) or (
                bool(m["is_latest"]) == bool(cur["is_latest"]) and (_vkey(m["version"]) or ()) > (_vkey(cur["version"]) or ())):
            by_name[m["name"]] = m
    uniq = list(by_name.values())
    # A repository match alone is not enough when a package or URL is known: a monorepo lists many servers.
    exact = [m for m in uniq if m["matches_package"] or m["matches_remote"] or (m["matches_repo"] and not (package or remote_url))]
    out["exact_matches"] = exact
    same_repo = [m["name"] for m in uniq if m["matches_repo"] and m not in exact]
    if same_repo:
        out["same_repository"] = same_repo
    out["results"] = exact + [m for m in uniq if m not in exact][:15 - min(len(exact), 15)]
    if errors:
        out["partial_errors"] = errors
    out["note"] = ("namespace_verification says how the registry checked the publisher's name; it is not an "
                   "organisation verification. Only exact_matches are this server.")
    return out


# ----------------------------------------------------------------------------- hints
def hints(sig):
    h = {}
    pkg = sig.get("npm") or sig.get("pypi") or {}
    gh = sig.get("github") or {}
    osv = sig.get("osv") or {}
    days = [d for d in (pkg.get("days_since_latest_publish"), gh.get("days_since_push"), gh.get("days_since_release")) if d is not None]
    if gh.get("archived") or pkg.get("deprecated"):
        h["GOV-2"] = "weak: archived or deprecated"
    elif days:
        d = min(days)
        contributors = gh.get("contributors")
        if d <= 90 and (contributors is None or contributors >= 2):
            h["GOV-2"] = f"strong: activity {d} days ago" + (f", {contributors} contributors" if contributors else "")
        elif d <= 365:
            h["GOV-2"] = f"partial: last activity {d} days ago" + (", single maintainer" if contributors == 1 else "")
        else:
            h["GOV-2"] = f"weak: no activity for {d} days"
    if "security_policy" in gh:
        h["GOV-3"] = "strong: security policy at " + gh["security_policy"] if gh["security_policy"] else "weak/partial: no SECURITY.md found"
        adv = gh.get("advisories") or {}
        if adv.get("total"):
            h["GOV-3"] += f"; {adv['total']} published GitHub advisories for the whole repository (by year: {adv['by_year']})"
            if "advisories_naming_package" in gh and gh["advisories_naming_package"] < adv["total"]:
                h["GOV-3"] += (f"; {gh['advisories_naming_package']} of them name this package, the rest are for other "
                               "packages in the same repository")
    if "provenance" in pkg:
        h["COD-1"] = ("strong: registry provenance/attestation present" if pkg["provenance"]
                      else "partial at best: no registry provenance linking package to source")
    if pkg.get("install_scripts"):
        h["COD-2"] = f"check: install scripts {pkg['install_scripts']}"
    if osv.get("malware"):
        h["GATE-G"] = f"TRIPPED candidate: malware advisories {osv['malware']}"
    if "affecting_version" in osv or "affecting_version" in gh:
        # One list from both sources, de-duplicated by GHSA/CVE id: OSV can lag GitHub by a day or more.
        seen, merged = set(), []
        for v in osv.get("affecting_version") or []:
            ids = {v.get("id")} | set(v.get("aliases") or [])
            seen |= ids
            merged.append({"id": v.get("id"), "severity": str(v.get("severity") or "").upper(), "fixed_in": v.get("fixed_in") or []})
        for v in gh.get("affecting_version") or []:
            if v["ghsa"] in seen or (v.get("cve") and v["cve"] in seen):
                continue
            merged.append({"id": v["ghsa"], "severity": str(v.get("severity") or "").upper(),
                           "fixed_in": [v["patched"]] if v.get("patched") else [], "source": "GitHub (not yet in OSV)"})
        hi = [v for v in merged if v["severity"] in ("HIGH", "CRITICAL") or v["severity"].startswith("CVSS")]
        ids = ", ".join(v["id"] for v in merged[:5])
        fixed = sorted({f for v in merged for f in v["fixed_in"]})
        gh_checked = "affecting_version" in gh
        osv_checked = "affecting_version" in osv
        unmaintained = gh.get("archived") or pkg.get("deprecated")
        if not merged and not unmaintained and not osv_checked:
            # OSV failed and GitHub found nothing: that is one source, not "no OSV or GitHub advisories".
            h["KNV-1"] = ("check: OSV could not be queried, so only GitHub's advisories were checked (none affect this "
                          "version). Query OSV by hand (osv.dev) or re-run when it is reachable, and search for CVEs "
                          "and write-ups by product name before rating")
        elif not merged and unmaintained:
            h["KNV-1"] = ("partial at most: no known advisories, but the project is archived or deprecated, so new "
                          "flaws get no advisory and no fix. Search for public write-ups and CVEs by product name")
        elif not merged:
            h["KNV-1"] = ("strong only if desk research agrees: no OSV or GitHub advisories affect this version. "
                          "Package advisories miss flaws reported only in write-ups or as CVEs without a package "
                          "mapping: search by product name before rating" if gh_checked else
                          "strong (OSV only) only if desk research agrees: no OSV advisories affect this version; "
                          "GitHub's advisories were not checked, and OSV can lag them by days: check the repository's "
                          "security advisories, and search for CVEs and write-ups by product name")
        elif hi:
            h["KNV-1"] = f"weak: {len(hi)} high/critical advisories affect this version ({ids})" + (
                f"; fixed in {fixed} (pin to fixed version, rate partial)" if fixed else "; NO FIX listed (GATE-K candidate)")
        else:
            h["KNV-1"] = f"partial: {len(merged)} lower-severity advisories affect this version ({ids})" + (
                f"; fixed in {fixed}: assess or require the fixed version" if fixed else "")
        if gh.get("affecting_unclear"):
            h["KNV-1"] += f"; check by hand: {len(gh['affecting_unclear'])} advisories for this package have ranges that couldn't be parsed"
    adv = gh.get("advisories") or {}
    if adv.get("last_365_days", 0) >= 5:
        named = gh.get("advisories_naming_package")
        h["KNV-1"] = (h.get("KNV-1", "check") + f"; repository history: {adv['last_365_days']} GitHub advisories in the "
                      f"last 12 months, {adv['total']} in all (all-time severity {adv['by_severity']})"
                      + (f", {named} of them naming this package" if named is not None else "")
                      + ": look for incomplete fixes and how fast they shipped")
    if not (sig.get("npm") or sig.get("pypi")) and gh and not gh.get("error"):
        h.setdefault("KNV-1", "check: no package was given, so only repository advisories were looked at. A hosted "
                              "service can have CVEs with no package mapping: search NVD and the vendor's advisories "
                              "by product name")
    dv = sig.get("dependencies") or {}
    if "vulnerable_dependencies" in dv:
        scope = "direct dependencies only" if dv.get("method", "").startswith("direct") else (
            "go.mod modules" if dv.get("system") == "go" else "resolved dependency tree")
        h["KNV-2"] = (f"strong: no advisories ({scope})" if not dv["vulnerable_dependencies"]
                      else f"check: {len(dv['vulnerable_dependencies'])} dependencies with advisories ({scope}; look up "
                           "severity and whether the vulnerable code is reachable)")
    sc = sig.get("scorecard") or {}
    if "score" in sc:
        h["COD (supporting)"] = f"OpenSSF Scorecard {sc['score']}/10; weak checks: {', '.join(sc.get('weak_checks') or []) or 'none'}"
    reg = sig.get("registry") or {}
    if reg.get("exact_matches"):
        m = reg["exact_matches"][0]
        h["GOV-1 (supporting)"] = f"MCP Registry listing {m['name']} ({m['namespace_verification']}), status {m['status']}"
    if gh.get("org_verified_domain"):
        h["GOV-1 (supporting)"] = (h.get("GOV-1 (supporting)", "") + "; GitHub org has a verified domain").strip("; ")
    return h


def resolve_token(a):
    """GitHub token from --github-token-file, a no-echo prompt (--github-token -), or the literal value.
    Never from environment variables."""
    if a.github_token_file:
        if os.name == "posix":
            try:
                if os.stat(a.github_token_file).st_mode & 0o077:
                    print(f"note: {a.github_token_file} is readable by other users; consider chmod 600", file=sys.stderr)
            except OSError:
                pass
        with open(a.github_token_file, encoding="utf-8") as fh:
            token = next((l.strip() for l in fh if l.strip()), "")
        if not token:
            raise ValueError(f"{a.github_token_file} is empty")
        return token
    if a.github_token == "-":
        token = getpass.getpass("GitHub token (input hidden): ").strip()
        if not token:
            raise ValueError("no token entered")
        return token
    return a.github_token or None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Collect public provenance/vulnerability signals for an MCP server.")
    ap.add_argument("--npm", help="npm package name (optionally name@version)")
    ap.add_argument("--pypi", help="PyPI package name (optionally name==version)")
    ap.add_argument("--github", help="owner/repo or GitHub URL")
    ap.add_argument("--version", help="version to assess (default: latest)")
    ap.add_argument("--registry-search", help="extra search term for the official MCP Registry")
    ap.add_argument("--remote-url", help="a remote server's URL: matched against the MCP Registry's remotes")
    tok = ap.add_mutually_exclusive_group()
    tok.add_argument("--github-token", help="GitHub token (raises the rate limit). Use '-' to be prompted without echo; "
                                            "a literal token is visible in shell history and the process list")
    tok.add_argument("--github-token-file", help="file whose first non-empty line is a GitHub token")
    ap.add_argument("--no-deps", action="store_true", help="skip dependency-tree vulnerability lookup")
    ap.add_argument("--out", help="write JSON here")
    a = ap.parse_args(argv)
    try:
        token = resolve_token(a)
    except (OSError, ValueError, EOFError, KeyboardInterrupt) as e:
        print(f"error: GitHub token: {e or type(e).__name__}", file=sys.stderr)
        return 2
    sig = {"collected_at": NOW.replace(microsecond=0).isoformat(), **provenance.stamp()}
    version = a.version
    repo = None
    if a.github:
        repo = parse_repo(a.github) if "github.com" in a.github else (a.github.strip("/") if a.github.count("/") == 1 else None)
    eco, pkgname = None, None
    if a.npm:
        name = a.npm
        if name.count("@") == 2 or (name.count("@") == 1 and not name.startswith("@")):
            name, _, version = name.rpartition("@")
        sig["npm"] = guarded("npm registry", npm_signals, name, version)
        eco, pkgname = "npm", name
        version = sig["npm"].get("version_assessed") or version
        n = sig["npm"]
        repo = repo or repo_from_npm(n)
    if a.pypi:
        name = a.pypi
        if "==" in name:
            name, version = name.split("==", 1)
        sig["pypi"] = guarded("PyPI", pypi_signals, name, version)
        eco, pkgname = "PyPI", name
        version = sig["pypi"].get("version_assessed") or version
        repo = repo or parse_repo(sig["pypi"].get("repository"))
    if eco:
        sig["osv"] = guarded("OSV", osv_signals, pkgname, eco, version)
        if not a.no_deps and version:
            sig["dependencies"] = guarded("dependencies", dependency_vulns, "npm" if eco == "npm" else "pypi", pkgname, version,
                                                   ranges=(sig.get("npm") or {}).get("dependency_ranges"))
    if repo:
        sig["github"] = guarded("GitHub", github_signals, repo, token, eco, pkgname, version)
        sig["scorecard"] = guarded("Scorecard", scorecard_signals, repo)
        if not eco and not a.no_deps:
            sig["dependencies"] = guarded("dependencies", go_mod_vulns, repo)
    elif eco:
        sig["github"] = {"error": "not resolved: the package names no GitHub repository (repository, bugs and homepage "
                                  "were checked). Archival, security policy, advisories and Scorecard were NOT checked: "
                                  "find the repository by hand and re-run with --github"}
    host = (urllib.parse.urlsplit(a.remote_url).hostname or "") if a.remote_url else ""
    host_term = host_terms(host)
    terms = [a.registry_search, (sig.get("npm") or {}).get("mcp_name"), pkgname, pkgname.split("/")[-1] if pkgname else None,
             repo.split("/")[-1] if repo else None, repo.split("/")[0] if repo else None, *host_term]
    if any(terms):
        sig["registry"] = guarded("MCP Registry", registry_signals, terms, repo, pkgname, a.remote_url)
    sig["unavailable_sources"] = [k for k, v in sig.items() if isinstance(v, dict) and v.get("error")]
    sig["hints"] = hints(sig)
    if a.out:
        # through a temporary file and a rename: a symbolic link at the destination is replaced, not followed
        library.write_atomic(a.out, json.dumps(sig, indent=2, ensure_ascii=False), like_open=True)
    # ASCII-only on the terminal: registry and repository text is untrusted and can carry bidi/invisible characters.
    print(json.dumps(sig, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
