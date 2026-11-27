#!/usr/bin/env python3
"""Gatecheck for MCP - which version of Gatecheck is running, and where it is running from.

Every record Gatecheck writes is stamped with this, so a reader can tell which release produced it and whether it
came from a marketplace install, a clone or a local folder with changes. Standard library only; reads files only
(never runs git or any other program) and never touches the network.

  * version      the skill's own SKILL.md (metadata: version), the single source of truth. It is present in the
                 plugin and in the uploaded skill zip alike. If the plugin's plugin.json disagrees, a warning says so.
  * rubric       assets/rubric.json (rubric_version), recorded separately so a changed score can be traced to a
                 changed rubric rather than a changed server.
  * produced_from
      install      marketplace        Claude Code's plugin cache (~/.claude/plugins/cache/<marketplace>/<plugin>/<ver>)
                   marketplace-clone  the clone Claude Code keeps under ~/.claude/plugins/marketplaces/<name>
                   local-folder       a plugin folder anywhere else (for example a git checkout)
                   skill-folder       a bare skill folder with no plugin.json (for example an uploaded zip)
      path         the skill folder, with the home folder shown as "~"
      commit       the git commit: from Claude Code's install record for marketplace installs, or from the checkout
      modified     true if files in the skill folder differ from the git index (unstaged or untracked changes);
                   false if they match; null if it can't tell (not a git checkout, or an index format not read here).
                   Staged-but-uncommitted changes are not detected: compare the fingerprint instead.
      fingerprint  sha256 over every file in the skill folder: identical code gives an identical fingerprint

Usage:
  python3 provenance.py            print the version and where it is running from
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"__pycache__", ".git"}
SKIP_FILES = {".DS_Store"}
_cache = {}


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return None


def skill_version(skill_dir=SKILL_DIR):
    """The version in SKILL.md's front matter (metadata: version: x.y.z), or 'unknown'."""
    text = _read(os.path.join(skill_dir, "SKILL.md")) or ""
    m = re.match(r"(?s)---\n(.*?)\n---", text)
    v = re.search(r"(?m)^\s+version:\s*([0-9A-Za-z.+-]+)\s*$", m.group(1)) if m else None
    return v.group(1) if v else "unknown"


def rubric_version(skill_dir=SKILL_DIR):
    try:
        return str(json.loads(_read(os.path.join(skill_dir, "assets", "rubric.json")) or "{}").get("rubric_version") or "unknown")
    except ValueError:
        return "unknown"


def plugin_root(skill_dir=SKILL_DIR):
    """The plugin folder holding this skill (<plugin>/skills/<skill>), if it has a .claude-plugin/plugin.json."""
    root = os.path.dirname(os.path.dirname(os.path.realpath(skill_dir)))
    return root if os.path.isfile(os.path.join(root, ".claude-plugin", "plugin.json")) else None


def plugin_version(skill_dir=SKILL_DIR):
    root = plugin_root(skill_dir)
    if not root:
        return None
    try:
        return json.loads(_read(os.path.join(root, ".claude-plugin", "plugin.json")) or "{}").get("version")
    except ValueError:
        return None


def _homes(home=None):
    """Home folders to hide: the one given (or $HOME), plus the account's real home from the system,
    because test runners and containers often point HOME somewhere else."""
    out = [home or os.path.expanduser("~")]
    if home is None:
        try:
            import pwd  # POSIX only
            out.append(pwd.getpwuid(os.getuid()).pw_dir)
        except (ImportError, KeyError, OSError, AttributeError):
            pass
        if os.environ.get("USERPROFILE"):
            out.append(os.environ["USERPROFILE"])
    homes = []
    for h in out:
        h = os.path.realpath(h) if h else ""
        if h and h != os.sep and len(h) > 3 and h not in homes:
            homes.append(h)
    return sorted(homes, key=len, reverse=True)  # the most specific match wins


def mask_home(path, home=None):
    path = os.path.realpath(path)
    for h in _homes(home):
        if path == h or path.startswith(h + os.sep):
            path = "~" + path[len(h):]
            break
    return path.replace(os.sep, "/")  # the same form on every platform


_ANY_HOME = re.compile(r"(?:[A-Za-z]:[\\/]+(?:Users|Documents and Settings)|/Users|/home|/export/home)[\\/]+[^\\/\s\"']+",
                       re.IGNORECASE)


def mask_any_home(value):
    """Hide ANYONE's home folder in text that came from another machine (an imported manifest, say), not just
    ours: /Users/alex/x, /home/alex/x and C:\\Users\\alex\\x all become ~/x. Recurses into lists and dicts."""
    if isinstance(value, str):
        return _ANY_HOME.sub("~", value).replace("~\\", "~/")
    if isinstance(value, list):
        return [mask_any_home(v) for v in value]
    if isinstance(value, dict):
        return {k: mask_any_home(v) for k, v in value.items()}
    return value


def fingerprint(skill_dir=SKILL_DIR):
    """sha256 over the relative path and bytes of every file in the skill folder (caches and .DS_Store excluded)."""
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(skill_dir):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            if fn in SKIP_FILES or fn.endswith(".pyc"):
                continue
            p = os.path.join(dp, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            h.update(os.path.relpath(p, skill_dir).replace(os.sep, "/").encode() + b"\0")
            with open(p, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return "sha256:" + h.hexdigest()[:16]


# --------------------------------------------------------------------------- git (read-only, no subprocess)
def _git_dir(start):
    """(worktree root, git dir) of the checkout containing start, or (None, None)."""
    d = os.path.realpath(start)
    while True:
        g = os.path.join(d, ".git")
        if os.path.isdir(g):
            return d, g
        if os.path.isfile(g):  # worktree or submodule: "gitdir: <path>"
            m = re.match(r"gitdir:\s*(.+)", (_read(g) or "").strip())
            if m:
                gd = m.group(1).strip()
                return d, os.path.realpath(gd if os.path.isabs(gd) else os.path.join(d, gd))
            return None, None
        parent = os.path.dirname(d)
        if parent == d:
            return None, None
        d = parent


def _common_dir(git_dir):
    c = (_read(os.path.join(git_dir, "commondir")) or "").strip()
    return os.path.realpath(os.path.join(git_dir, c)) if c else git_dir


def _head_commit(git_dir):
    head = (_read(os.path.join(git_dir, "HEAD")) or "").strip()
    if re.fullmatch(r"[0-9a-f]{40}", head):
        return head
    m = re.fullmatch(r"ref:\s*(refs/\S+)", head)
    if not m or ".." in m.group(1):
        return None
    common = _common_dir(git_dir)
    for base in (git_dir, common):
        sha = (_read(os.path.join(base, *m.group(1).split("/"))) or "").strip()
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            return sha
    for line in (_read(os.path.join(common, "packed-refs")) or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == m.group(1) and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
            return parts[0]
    return None


def _index_entries(git_dir):
    """{path: blob sha1 hex} from .git/index (versions 2 and 3), or None if it can't be read."""
    try:
        with open(os.path.join(git_dir, "index"), "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if len(data) < 12 or data[:4] != b"DIRC":
        return None
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3):
        return None
    out, off = {}, 12
    try:
        for _ in range(count):
            start = off
            sha = data[off + 40: off + 60].hex()
            flags = struct.unpack(">H", data[off + 60: off + 62])[0]
            off += 62
            if version == 3 and flags & 0x4000:
                off += 2
            end = data.index(b"\0", off)
            name = data[off:end].decode("utf-8", "surrogateescape")
            off = start + ((end - start + 8) & ~7)
            if not (flags >> 12) & 0x3:  # stage 0 only (ignore merge conflicts)
                out[name] = sha
    except (ValueError, struct.error, IndexError):
        return None
    return out


def _blob_sha1(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _matches_index(path, sha):
    """True if the file is what the index holds, allowing for CRLF checkouts (core.autocrlf on Windows)."""
    with open(path, "rb") as fh:
        data = fh.read()
    return _blob_sha1(data) == sha or (b"\r\n" in data and _blob_sha1(data.replace(b"\r\n", b"\n")) == sha)


def _modified(root, git_dir, skill_dir):
    entries = _index_entries(git_dir)
    if entries is None:
        return None
    prefix = os.path.relpath(os.path.realpath(skill_dir), root).replace(os.sep, "/") + "/"
    tracked = {k[len(prefix):]: v for k, v in entries.items() if k.startswith(prefix)}
    if not tracked:
        return None
    seen = set()
    for dp, dns, fns in os.walk(skill_dir):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if fn in SKIP_FILES or fn.endswith(".pyc"):
                continue
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, skill_dir).replace(os.sep, "/")
            seen.add(rel)
            if rel not in tracked or os.path.islink(p) or not _matches_index(p, tracked[rel]):
                return True
    return bool(set(tracked) - seen)


# --------------------------------------------------------------------------- where it runs from
def _installed_commit(plugins_dir, install_path):
    """Claude Code's record of the commit a marketplace plugin was installed from."""
    try:
        data = json.loads(_read(os.path.join(plugins_dir, "installed_plugins.json")) or "{}")
    except ValueError:
        return None
    want = os.path.realpath(install_path)
    for entries in (data.get("plugins") or {}).values():
        for e in entries if isinstance(entries, list) else []:
            if isinstance(e, dict) and e.get("installPath") and os.path.realpath(str(e["installPath"])) == want:
                sha = str(e.get("gitCommitSha") or "")
                return sha if re.fullmatch(r"[0-9a-f]{7,40}", sha) else None
    return None


def produced_from(skill_dir=SKILL_DIR, home=None):
    skill_dir = os.path.realpath(skill_dir)
    root = plugin_root(skill_dir)
    parts = skill_dir.replace(os.sep, "/").split("/")
    info = {"install": "skill-folder" if not root else "local-folder", "path": mask_home(skill_dir, home),
            "commit": None, "modified": None, "fingerprint": fingerprint(skill_dir)}
    for i in range(len(parts) - 2):
        if parts[i] == ".claude" and parts[i + 1] == "plugins":
            plugins_dir = "/".join(parts[: i + 2]) or "/"
            kind = parts[i + 2] if i + 2 < len(parts) else ""
            if kind == "cache" and root:
                info["install"] = "marketplace"
                info["commit"] = _installed_commit(plugins_dir, root)
                return info
            if kind == "marketplaces":
                info["install"] = "marketplace-clone"
            break
    wt, gd = _git_dir(skill_dir)
    if gd:
        info["commit"] = _head_commit(gd)
        info["modified"] = _modified(wt, gd, skill_dir)
    return info


def describe(pf):
    """'marketplace install, commit c1207ca' / 'local folder ~/x/plugin/skills/mcp-gatecheck, commit c1207ca, modified'."""
    label = {"marketplace": "marketplace install", "marketplace-clone": "marketplace clone",
             "local-folder": "local folder", "skill-folder": "skill folder"}.get(pf.get("install"), "unknown install")
    bits = [label if pf.get("install") == "marketplace" else f"{label} {pf.get('path')}"]
    if pf.get("commit"):
        bits.append(f"commit {pf['commit'][:7]}")
    if pf.get("modified"):
        bits.append("modified")
    return ", ".join(bits)


def info(skill_dir=SKILL_DIR):
    """Everything above, computed once per process."""
    if skill_dir not in _cache:
        v, pv = skill_version(skill_dir), plugin_version(skill_dir)
        if pv and pv != v:
            print(f"warning: SKILL.md says Gatecheck {v} but plugin.json says {pv}; records use {v}. "
                  "Reinstall or update the plugin so they agree.", file=sys.stderr)
        _cache[skill_dir] = {"gatecheck_version": v, "rubric_version": rubric_version(skill_dir),
                             "produced_from": produced_from(skill_dir)}
    return _cache[skill_dir]


def stamp():
    """The three fields every Gatecheck output carries."""
    i = info()
    return {"gatecheck_version": i["gatecheck_version"], "rubric_version": i["rubric_version"],
            "produced_from": dict(i["produced_from"])}


VERSION = skill_version()


def main(argv=None):
    i = info()
    print(json.dumps({**i, "summary": f"Gatecheck v{i['gatecheck_version']}, rubric v{i['rubric_version']}, "
                                      f"from {describe(i['produced_from'])}"}, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
