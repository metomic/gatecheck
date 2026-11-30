#!/usr/bin/env python3
"""Gatecheck for MCP - detect tool-definition drift ("rug pulls") against an approved baseline.

Compares a current manifest (from snapshot_tools.py) with the baseline captured
at approval time and classifies every change:

  high    re-inspect before continued use (new write/delete/execute/send/admin
          tool, new poisoning indicators in a tool, prompt or the server
          instructions, read-only annotation dropped, or added to a tool that
          looks write/delete/execute/send, new free-form command/URL/path
          parameter, capability escalation)
  medium  reviewer should read the change (reworded description, prompt or
          server instructions, schema change, new read-only tool or prompt)
  low     log it (tool or prompt removed, title/annotation cosmetic change)

Prompts and server instructions are compared only when both manifests carry them; otherwise the result says
so in a note.

The baseline can be a full manifest JSON, or a "lite" baseline that only holds
fingerprints: {"tools": {"tool_name": "sha256:<hex or hex-prefix>"}} - the form
embedded in Gatecheck's scheduled re-inspection prompts.

Usage:
  python3 diff_tools.py baseline.manifest.json current.manifest.json [--out drift.json]
  python3 diff_tools.py --library gatecheck-reports --server npm-mcp-remote current.manifest.json [--out drift.json]
      (compares against the server's approved baseline in the report library)
Exit code: 0 no drift, 1 low/medium drift, 2 high-severity drift, 3 error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import library  # noqa: E402  (sibling module: the report library layout)

RISKY = {"write", "destructive", "execute", "egress", "admin"}
SENSITIVE_PARAMS = {"command", "cmd", "script", "code", "sql", "shell", "expression", "program", "bash",
                    "url", "uri", "endpoint", "webhook", "webhook_url", "callback", "callback_url", "target_url",
                    "to", "cc", "bcc", "recipient", "recipients", "email", "path", "paths", "file", "filepath",
                    "file_path", "directory", "dir", "folder"}
ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}



def changed_span(a, b, context=40, limit=300):
    """The part of two descriptions that differs, with a little context: a change after character 200 used to
    be invisible because both sides were cut at the same point."""
    p = 0
    while p < min(len(a), len(b)) and a[p] == b[p]:
        p += 1
    q = 0
    while q < min(len(a), len(b)) - p and a[len(a) - 1 - q] == b[len(b) - 1 - q]:
        q += 1
    start = max(0, p - context)

    def part(x):
        end = min(len(x), len(x) - q + context)
        seg = x[start:end]
        if len(seg) > limit:
            seg = seg[:limit] + "…"
        return ("…" if start else "") + seg + ("…" if end < len(x) and not seg.endswith("…") else "")
    return part(a), part(b)

def tool_key(name):
    """A tool's name as a dictionary key. The name comes from the server: one that is not a string (a list, say)
    is keyed by its JSON text, so it is compared like any other name instead of crashing the comparison."""
    return name if isinstance(name, str) else json.dumps(name, sort_keys=True, ensure_ascii=False)


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    if isinstance(d.get("tools"), dict):  # lite baseline
        return {"lite": True, "server": d.get("server", {}), "fingerprint": d.get("manifest_fingerprint"),
                "gatecheck_version": d.get("gatecheck_version"), "resources": None, "prompts": None, "instructions": None,
                "tools": {k: {"name": k, "fingerprint": v} for k, v in d["tools"].items()}}
    tools = d.get("tools") or []
    res = d.get("resources")
    server = d.get("server") or {}
    prompts = d.get("prompts")
    # A live capture asks for prompts whenever the server offers them, so its empty list means "none offered"; an
    # imported tools/list usually leaves them out, so an empty list there means "not captured" (None).
    if not isinstance(prompts, list) or not (prompts or d.get("method") in ("http", "stdio")):
        prompts = None
    return {"lite": False, "server": server, "fingerprint": d.get("manifest_fingerprint"),
            "gatecheck_version": d.get("gatecheck_version"),
            # None = this manifest predates resource capture (v1.2.1), so resources can't be compared
            "resources": None if res is None else {tool_key(r.get("uri") or r.get("uriTemplate") or r.get("name")): r
                                                   for r in res if isinstance(r, dict)},
            "prompts": None if prompts is None else {tool_key(x.get("name")): x for x in prompts if isinstance(x, dict)},
            # The key is always written by a live capture (null when the server sent none); missing = not captured.
            "instructions": (server.get("instructions") or "") if "instructions" in server else None,
            "tools": {tool_key(t.get("name")): t for t in tools if isinstance(t, dict)}}


def same_fp(a, b):
    a, b = (a or "").replace("sha256:", ""), (b or "").replace("sha256:", "")
    if not a or not b:
        return False
    n = min(len(a), len(b))
    return n >= 12 and a[:n] == b[:n]


def high_flags(tool):
    return {f["detail"] for f in tool.get("flags", []) if f.get("kind") == "poisoning" and f.get("severity") in ("high", "medium")}


def text_flags(text):
    """Poisoning flags (high and medium) in a piece of server text, with the same checks as a tool description."""
    import snapshot_tools  # sibling module; imported here so a lite comparison doesn't need it
    return {d for s, d in snapshot_tools.poison_checks({"instructions": text}) if s in ("high", "medium")}


def compare_prompts_and_instructions(base, cur, add):
    """Prompts (by name and text) and the server's instructions, when both manifests carry them: they reach the AI
    like a tool description, so a change is rated the same way (new poisoning flags: high; reworded: medium).
    When only one side carries them they can't be compared, and that is a note, not a severity."""
    notes = []
    bp, cp = base.get("prompts"), cur.get("prompts")
    if bp is not None and cp is not None:
        for name, p in cp.items():
            label = f"prompt {name}"
            old = bp.get(name)
            if old is None:
                add("high" if high_flags(p) else "medium", label, "added", f"new prompt: {(p.get('description') or '')[:160]}")
                continue
            if json.dumps(old.get("arguments"), sort_keys=True) == json.dumps(p.get("arguments"), sort_keys=True) \
                    and (old.get("description") or "") == (p.get("description") or ""):
                continue
            new_flags = high_flags(p) - high_flags(old)
            if new_flags:
                add("high", label, "poisoning-indicator", "; ".join(sorted(new_flags))[:400])
            elif (old.get("description") or "") != (p.get("description") or ""):
                was, now = changed_span(old.get("description") or "", p.get("description") or "")
                add("medium", label, "description", f"was: {was!r} -> now: {now!r}")
            else:
                add("medium", label, "arguments", "prompt arguments changed")
        for name in bp:
            if name not in cp:
                add("low", f"prompt {name}", "removed", "prompt no longer offered")
    elif bp is not None or cp is not None:
        notes.append(f"Prompts were captured only in the {'baseline' if bp is not None else 'current manifest'}, "
                     "so they were not compared: read them.")
    bi, ci = base.get("instructions"), cur.get("instructions")
    if bi is not None and ci is not None:
        if bi != ci:
            new_flags = text_flags(ci) - text_flags(bi)
            if new_flags:
                add("high", "server instructions", "poisoning-indicator", "; ".join(sorted(new_flags))[:400])
            elif not ci:
                add("low", "server instructions", "removed", "the server no longer sends instructions")
            elif not bi:
                add("medium", "server instructions", "added", f"the server now sends instructions: {ci[:160]!r}")
            else:
                was, now = changed_span(bi, ci)
                add("medium", "server instructions", "changed", f"was: {was!r} -> now: {now!r}")
    elif bi is not None or ci is not None:
        notes.append(f"Server instructions were captured only in the "
                     f"{'baseline' if bi is not None else 'current manifest'}, so they were not compared: read them.")
    return notes


def compare(base, cur):
    changes = []

    def add(sev, tool, kind, detail):
        changes.append({"severity": sev, "tool": tool, "change": kind, "detail": detail})

    for name, ct in cur["tools"].items():
        bt = base["tools"].get(name)
        caps = set(ct.get("capabilities") or [])
        if bt is None:
            risky = sorted(caps & RISKY)
            if risky or high_flags(ct):
                add("high", name, "added", f"new tool with {', '.join(risky) or 'flagged'} capability: {(ct.get('description') or '')[:160]}")
            else:
                add("medium", name, "added", f"new read-only/unclassified tool: {(ct.get('description') or '')[:160]}")
            continue
        if same_fp(bt.get("fingerprint"), ct.get("fingerprint")):
            continue
        if base["lite"]:
            sev = "high" if (caps & RISKY or high_flags(ct)) else "medium"
            add(sev, name, "changed", "definition changed since approval (baseline holds fingerprints only; "
                f"current capabilities: {', '.join(sorted(caps))})")
            continue
        new_flags = high_flags(ct) - high_flags(bt)
        if new_flags:
            add("high", name, "poisoning-indicator", "; ".join(sorted(new_flags))[:400])
        bcaps = set(bt.get("capabilities") or [])
        esc = (caps - bcaps) & RISKY
        if esc:
            add("high", name, "capability-escalation", f"now looks {', '.join(sorted(esc))} (was {', '.join(sorted(bcaps))})")
        if (bt.get("description") or "") != (ct.get("description") or ""):
            was, now = changed_span(bt.get("description") or "", ct.get("description") or "")
            add("medium", name, "description", f"was: {was!r} -> now: {now!r}")
        bp = set((bt.get("inputSchema") or {}).get("properties", {}) or {})
        cp = set((ct.get("inputSchema") or {}).get("properties", {}) or {})
        added_p, removed_p = cp - bp, bp - cp
        if added_p & SENSITIVE_PARAMS:
            add("high", name, "parameters", f"new sensitive parameter(s): {', '.join(sorted(added_p & SENSITIVE_PARAMS))}")
        elif added_p or removed_p or (bt.get("inputSchema") != ct.get("inputSchema")):
            add("medium", name, "parameters", f"schema changed (added: {sorted(added_p) or '-'}, removed: {sorted(removed_p) or '-'})")
        ba, ca = bt.get("annotations") or {}, ct.get("annotations") or {}
        if ba.get("readOnlyHint") is True and ca.get("readOnlyHint") is not True:
            add("high", name, "annotations", "no longer annotated read-only")
        elif ca.get("destructiveHint") is True and ba.get("destructiveHint") is not True:
            add("high", name, "annotations", "now annotated destructive")
        elif ca.get("readOnlyHint") is True and ba.get("readOnlyHint") is not True and (caps | bcaps) & RISKY:
            # The annotation change most likely to make a client approve calls without asking.
            add("high", name, "annotations", f"newly annotated read-only although it looks "
                f"{', '.join(sorted((caps | bcaps) & RISKY))}: a client may now run it without asking")
        elif ba != ca:
            add("low", name, "annotations", f"{ba} -> {ca}")
        if (bt.get("title") or "") != (ct.get("title") or ""):
            add("low", name, "title", f"{bt.get('title')!r} -> {ct.get('title')!r}")
        if (bt.get("outputSchema") != ct.get("outputSchema")):
            add("low", name, "output-schema", "output schema changed")
    for name in base["tools"]:
        if name not in cur["tools"]:
            add("low", name, "removed", "tool no longer offered")
    if base.get("resources") is not None and cur.get("resources") is not None:
        br, cr = base["resources"], cur["resources"]
        for key, r in cr.items():
            label = f"resource {key}"
            if key not in br:
                add("high" if high_flags(r) else "medium", label, "added", "new resource listed")
                continue
            if r.get("fingerprint") != br[key].get("fingerprint"):
                new_flags = high_flags(r) - high_flags(br[key])
                if new_flags:
                    add("high", label, "poisoning-indicator", "; ".join(sorted(new_flags))[:400])
                elif (br[key].get("description") or "") != (r.get("description") or ""):
                    was, now = changed_span(br[key].get("description") or "", r.get("description") or "")
                    add("medium", label, "description", f"was: {was!r} -> now: {now!r}")
                else:
                    add("low", label, "changed", "resource definition changed")
        for key in br:
            if key not in cr:
                add("low", f"resource {key}", "removed", "resource no longer listed")
    notes = compare_prompts_and_instructions(base, cur, add)
    worst = max((ORDER[c["severity"]] for c in changes), default=0)
    level = [k for k, v in ORDER.items() if v == worst][0]
    action = {
        "none": "No drift: tool definitions match the approved baseline.",
        "low": "Minor drift: log it in the register; no re-review needed.",
        "medium": "Drift needs a reviewer to read the changes (within 5 working days) and refresh the baseline if acceptable.",
        "high": "Material drift: suspend or restrict the server and re-run a full Gatecheck before continued use.",
    }[level]
    bv, cv = base.get("gatecheck_version"), cur.get("gatecheck_version")
    method_note = None
    if bv != cv:
        method_note = (f"The baseline was captured by Gatecheck {('v' + bv) if bv else 'before v1.0.9 (version not recorded)'} "
                       f"and the current manifest by {('v' + cv) if cv else 'an unrecorded version'}. Fingerprints are "
                       "computed the same way across versions, but capability classes and poisoning flags can change "
                       "between releases: check whether a reported change comes from the server or from Gatecheck.")
    resources_note = None
    br_, cr_ = base.get("resources"), cur.get("resources")
    if (br_ is None) != (cr_ is None) and (br_ or cr_):
        which = "current manifest" if br_ is None else "baseline"
        resources_note = (f"Resources were not compared: only the {which} lists them (the other was captured "
                          "without resource listing, by an older Gatecheck or as a fingerprint-only baseline).")
    return {"baseline_gatecheck_version": bv, "current_gatecheck_version": cv, "method_note": method_note,
            "resources_note": resources_note,
            "baseline_fingerprint": base.get("fingerprint"), "current_fingerprint": cur.get("fingerprint"),
            "baseline_version": (base.get("server") or {}).get("version"), "current_version": (cur.get("server") or {}).get("version"),
            "severity": level, "action": action, "notes": notes,
            "changes": sorted(changes, key=lambda c: -ORDER[c["severity"]])}


md_text, md_code = library.md_text, library.md_code  # shared escaper for untrusted text in Markdown


def to_md(r):
    L = [f"# Tool drift report: {r['severity'].upper()}", "", r["action"], "",
         f"Baseline `{md_code(r['baseline_fingerprint'])}` (version {md_text(r['baseline_version'])}) vs current "
         f"`{md_code(r['current_fingerprint'])}` (version {md_text(r['current_version'])})", ""]
    if r.get("method_note"):
        L += [f"_Note: {md_text(r['method_note'])}_", ""]
    if r.get("resources_note"):
        L += [f"_Note: {md_text(r['resources_note'])}_", ""]
    for n in r.get("notes") or []:
        L += [f"_Note: {md_text(n)}_", ""]
    if r["changes"]:
        L += ["| Severity | Tool | Change | Detail |", "|---|---|---|---|"]
        for c in r["changes"]:
            L.append(f"| {c['severity']} | `{md_code(c['tool'])}` | {c['change']} | {md_text(c['detail'])} |")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Compare an MCP tool manifest with its approved baseline.")
    ap.add_argument("manifests", nargs="+", metavar="MANIFEST",
                    help="BASELINE CURRENT, or just CURRENT with --library and --server")
    ap.add_argument("--library", help="report library root (use with --server)")
    ap.add_argument("--server", help="server id in the library whose approved baseline to compare against")
    ap.add_argument("--out", help="write JSON result here (and a .md next to it)")
    a = ap.parse_args(argv)
    if bool(a.library) != bool(a.server):
        ap.error("--library and --server go together")
    if a.library and len(a.manifests) != 1:
        ap.error("with --library/--server give only the current manifest")
    if not a.library and len(a.manifests) != 2:
        ap.error("give BASELINE and CURRENT manifests (or --library/--server and CURRENT)")
    try:
        baseline = library.baseline_path(a.library, a.server) if a.library else a.manifests[0]
        r = compare(load(baseline), load(a.manifests[-1]))
    except Exception as e:  # noqa: BLE001
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}))
        return 3
    if a.out:
        # through a temporary file and a rename: a symbolic link at the destination is replaced, not followed
        library.write_atomic(a.out, json.dumps(r, indent=2, ensure_ascii=False), like_open=True)
        library.write_atomic(a.out.rsplit(".json", 1)[0] + ".md", to_md(r), like_open=True)
    # ASCII-only on the terminal: tool names and descriptions are untrusted and can carry bidi/invisible characters.
    print(json.dumps(r, indent=2, ensure_ascii=True))
    return {"none": 0, "low": 1, "medium": 1, "high": 2}[r["severity"]]


if __name__ == "__main__":
    sys.exit(main())
