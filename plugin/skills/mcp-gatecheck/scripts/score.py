#!/usr/bin/env python3
"""Gatecheck for MCP - deterministic scorer and report renderer.

Reads a findings JSON file (gates + criteria ratings + context, written by the
assessor), applies the GATECHECK rubric in ../assets/rubric.json, and writes:

  <out>/<slug>.scored.json   machine-readable result (verdict, score, conditions...)
  <out>/<slug>.report.md     decision record in Markdown
  <out>/<slug>.report.html   one-page printable decision record

The verdict logic is deliberately simple and transparent so that two reviewers
with the same evidence get the same answer:

  * any hard-fail gate tripped                         -> FAIL (blocked)
  * archived/deprecated with an official alternative,
    or no business use for the request                 -> FAIL (retired / no-use)
  * score below the 'conditional' threshold for tier   -> FAIL
  * score >= 'pass' threshold, no unknown gates, no
    required conditions outstanding                     -> PASS (deployment settings, priority
                                                           'setup', don't hold it back)
  * otherwise                                           -> CONDITIONAL
  * scope.status "out-of-scope" (not an MCP server, and
    nothing presents it as one), no gate tripped        -> NOT_ASSESSED (no verdict)

Unknown evidence scores zero ("fail closed") and becomes a question for the
vendor/maintainer. Standard library only; no network access.

Usage:
  python3 score.py findings.json --out-dir ./gatecheck-reports
  python3 score.py --template > findings.json      # blank findings skeleton
"""
from __future__ import annotations

import argparse
import calendar
import datetime as dt
import html
import json
import math
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import library  # noqa: E402  (sibling module: the report library layout)
import provenance  # noqa: E402  (sibling module: version and where it runs from)
DEFAULT_RUBRIC = os.path.join(HERE, "..", "assets", "rubric.json")
VERSION = provenance.VERSION  # read from SKILL.md, the single source of truth
TOOL_VERSION = f"gatecheck/{VERSION}"
ATTRIBUTION = ("Generated with Gatecheck for MCP, a free open-source skill from Metomic "
               "(metomic.io/gatecheck).")
DISCLAIMER = ("Decision support only: this record reflects the evidence available at the time "
              "of assessment and is not a guarantee of security. The decision rests with your organisation.")
VALID_RATINGS = {"strong", "partial", "weak", "unknown", "na"}
VALID_GATE = {"clear", "tripped", "unknown"}
VALID_PRIORITY = ("required", "setup", "recommended")  # also the display order
TIER_ORDER = ("public", "internal", "confidential", "restricted")
RISKY_CAPS = ("write", "destructive", "execute", "egress", "admin")
# When a criterion may be n/a (rubric.json "na_allowed"). An assessor's na anywhere else is scored as unknown.
NA_WHEN = {
    "self-operated": "when you operate the server yourself (local, internal or self-hosted)",
    "no-credentials": "when server.credentials is 'none' or 'ambient' (with a reason and GATE-A1 clear)",
    "credentials-none": "when server.credentials is 'none' (with a reason and GATE-A1 clear)",
    "hosted": "for a hosted server whose code can't be inspected",
    "hosted-definitions-unseen": "for a hosted server whose tool definitions weren't captured (GATE-E unknown)",
}
# Supplied evidence (v1.2.0): what the assessor must confirm before a document the user shared can carry a rating.
DOC_CHECKS = {
    "names_vendor": "it names the vendor's legal entity",
    "covers_product": "it covers this product or service (not just a similarly named one)",
    "in_date": "it is current (not expired; an audit report's period ended in the last 12 months)",
    "in_scope": "this server or service is within its stated scope",
}
SUPPLIER_ROLES = ("requester", "security", "procurement", "legal", "vendor", "other")
# Gates that supplied documents may help clear: only who operates the service. The others need technical evidence.
DOC_GATES = ("GATE-H",)


# --------------------------------------------------------------------------- helpers
def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "server").lower()).strip("-")
    return s[:60] or "server"


def add_months(d: dt.date, months: int) -> dt.date:
    m = d.month - 1 + months
    y = d.year + m // 12
    m = m % 12 + 1
    day = min(d.day, calendar.monthrange(y, m)[1])
    return dt.date(y, m, day)


def parse_date(s):
    if not s:
        return dt.date.today()
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return dt.date.today()


# --------------------------------------------------------------------------- template
def make_template(rubric):
    return {
        "schema": "gatecheck/findings@1",
        "server": {
            "name": "", "version": "", "source_type": "npm|pypi|github|docker|remote|binary|other",
            "source": "", "publisher": "",
            "archetype": "|".join(rubric["archetypes"].keys()),
            "transport": "stdio|streamable-http|sse", "official_alternative": "",
            "lifecycle": "active|archived|deprecated", "credentials": "needed|none|ambient", "credentials_basis": "", "approved_version": ""
        },
        "request": {
            "requested_by": "", "business_owner": "", "use_case": "", "clients": [],
            "users": "", "systems": [], "data_tier": "public|internal|confidential|restricted",
            "server_data_tier": "", "server_data_tier_basis": "",
            "write_needed": False, "business_use": True, "business_use_evidence": "", "assumptions": [],
            "client_auth": [{"client": "", "route": "per-user OAuth|PAT|shared key|none", "result": ""}],
            "access_scope": {"profile": "full|read-write|read-only|least-privilege", "granted": "", "narrower": ""}
        },
        "scope": {
            "status": "in-scope|out-of-scope", "presented_as_mcp": True,
            "evidence": "", "what_it_is": "", "suggested_route": ""
        },
        "assessment": {
            "assessor": "", "date": dt.date.today().isoformat(), "mode": "new|reinspection|update", "updates": "",
            "evidence_level": "desk|desk+source|desk+live-tools|desk+source+live-tools",
            "note": ""
        },
        "tools_summary": {
            "captured": False, "total": 0,
            "capabilities": {"read": 0, "write": 0, "destructive": 0, "execute": 0, "egress": 0, "admin": 0},
            "flagged": [], "manifest_fingerprint": "", "capture_note": "", "capability_note": ""
        },
        "gates": {g["id"]: {"status": "clear|tripped|unknown", "evidence": "", "evidence_refs": []} for g in rubric["gates"]},
        "criteria": {c["id"]: {"rating": "strong|partial|weak|unknown|na", "evidence": "", "evidence_refs": [],
                               "condition": "", "condition_priority": "", "condition_source": ""}
                     for c in rubric["criteria"]},
        "summary": {
            "headline": "", "plain_english": "", "strengths": [], "risks": [], "alternatives": []
        },
        "extra_conditions": [{"text": "", "priority": "required|setup|recommended", "source": ""}],
        "supplied_evidence": [{"id": "E1", "title": "", "kind": "dpa|soc2|iso27001|pentest|questionnaire|vendor-answer|contract|other",
                               "issuer": "", "covers": "", "dated": "", "valid_until": "", "supplied_by": "",
                               "supplier_role": "|".join(SUPPLIER_ROLES),
                               "obtained_from": "vendor-trust-portal|contract-system|vendor-email|requester|other",
                               "checks": {k: False for k in DOC_CHECKS}, "note": ""}],
        "assisted_checks": [{"check": "", "how": "", "settles": ""}],
        "vendor_questions": [],
        "evidence_links": [{"label": "", "url": ""}]
    }


# --------------------------------------------------------------------------- scoring
def shown_score(exact, lines):
    """Round half up for display, but never up across one of `lines` (a threshold the exact value is below)."""
    n = int(math.floor(exact + 0.5))
    for line in sorted(lines, reverse=True):
        if exact < line <= n:
            n = line - 1
    return n


def supplied_documents(findings, warnings):
    """Index the documents the user shared (findings.supplied_evidence) and decide which can be used.

    Gatecheck can check a document's relevance (vendor, product, date, scope), never its authenticity: a document
    is usable only when the assessor has confirmed all four checks, and every use is shown in the record."""
    docs = {}
    for i, d in enumerate(findings.get("supplied_evidence") or []):
        if not isinstance(d, dict) or not str(d.get("id") or "").strip():
            warnings.append(f"supplied_evidence[{i}] has no id; ignored.")
            continue
        did = str(d["id"]).strip()
        if not str(d.get("title") or "").strip():
            continue  # the template's blank placeholder; a reference to it is reported as missing
        if did in docs:
            warnings.append(f"supplied_evidence: duplicate id {did}; the first is used.")
            continue
        checks = d.get("checks") if isinstance(d.get("checks"), dict) else {}
        failed = [k for k in DOC_CHECKS if checks.get(k) is not True]
        role = str(d.get("supplier_role") or "").lower().strip()
        if role not in SUPPLIER_ROLES:
            if role:
                warnings.append(f"{did}: supplier_role '{role}' is not one of {', '.join(SUPPLIER_ROLES)}; treated as other.")
            role = "other"
        if not str(d.get("supplied_by") or "").strip():
            warnings.append(f"{did}: supplied_by is empty; say who supplied it.")
        docs[did] = {
            "id": did, **{k: str(d.get(k) or "").strip() for k in
                          ("title", "kind", "issuer", "covers", "dated", "valid_until", "supplied_by", "obtained_from", "note")},
            "supplier_role": role, "accepted": not failed, "failed_checks": failed, "used_by": [],
        }
    return docs


PLACEHOLDERS = {"none", "n/a", "na", "null", "nil", "-", "--", "no", "unknown", "tbd", "todo", "?"}
MODES = ("new", "reinspection", "update")


def _is_date(s):
    try:
        dt.date.fromisoformat(str(s)[:10])
        return True
    except ValueError:
        return False


def input_warnings(f, rubric, docs, warnings):
    """Warnings for values the scorer would otherwise accept silently. Warnings only: each value is still treated
    exactly as before (an unknown key ignored, a missing tier assumed confidential, and so on)."""
    gate_ids, crit_ids = [g["id"] for g in rubric["gates"]], {c["id"] for c in rubric["criteria"]}
    gates, crits = f.get("gates") or {}, f.get("criteria") or {}
    for k in gates:
        if k not in gate_ids:
            warnings.append(f"gates: '{k}' is not a rubric gate id; ignored.")
    for k in crits:
        if k not in crit_ids:
            warnings.append(f"criteria: '{k}' is not a rubric criterion id; ignored.")
    missing = [g for g in gate_ids if g not in gates]
    out_of_scope = str((f.get("scope") or {}).get("status", "")).lower().strip() == "out-of-scope"
    if missing and not out_of_scope:  # (something out of scope is not scored, so its gates don't matter)
        warnings.append(f"gates: {', '.join(missing)} not given; treated as unknown.")
    q, a, s, sc = f.get("request") or {}, f.get("assessment") or {}, f.get("server") or {}, f.get("scope") or {}
    if "business_use" in q and not isinstance(q["business_use"], bool):
        warnings.append(f"request.business_use should be true or false, not '{str(q['business_use'])[:40]}'; "
                        "only false counts as no business use.")
    if "status" in sc and str(sc["status"]).lower().strip() not in ("in-scope", "out-of-scope"):
        warnings.append(f"scope.status '{str(sc['status'])[:40]}' is not in-scope or out-of-scope; treated as in-scope.")
    if "data_tier" not in q:
        warnings.append("request.data_tier is missing; assuming 'confidential'.")
    if a.get("date") and not _is_date(a["date"]):
        warnings.append(f"assessment.date '{str(a['date'])[:40]}' is not a date (YYYY-MM-DD); today's date is used "
                        "for the review schedule.")
    alt = str(s.get("official_alternative") or "").strip()
    if alt.lower().rstrip(".") in PLACEHOLDERS:
        warnings.append(f"server.official_alternative '{alt[:40]}' looks like a placeholder; leave it empty when there "
                        "is no official alternative (any text counts as one).")
    mode = a.get("mode")
    if mode is not None and mode not in MODES:
        warnings.append(f"assessment.mode '{str(mode)[:40]}' is not new, reinspection or update; treated as new.")
    elif mode == "update" and not str(a.get("updates") or "").strip():
        warnings.append("assessment.mode is update but assessment.updates is empty: name the earlier run this updates.")
    for i, ca in enumerate(q.get("client_auth") or []):
        if not isinstance(ca, dict):
            warnings.append(f"request.client_auth[{i}] should be an object with client, route and result; ignored.")
    a_date = str(a.get("date") or "")[:10] if _is_date(a.get("date") or "") else None
    for d in docs.values():
        if not d["issuer"]:
            warnings.append(f"{d['id']}: issuer is empty; say who issued the document.")
        if not d["dated"]:
            warnings.append(f"{d['id']}: dated is empty; give the document's date.")
        if a_date and _is_date(d["valid_until"]) and d["valid_until"][:10] < a_date:
            warnings.append(f"{d['id']}: valid_until {d['valid_until'][:10]} is before the assessment date {a_date}.")


def _refs(raw):
    r = raw.get("evidence_refs") or []
    return [str(x).strip() for x in (r if isinstance(r, list) else [r]) if str(x).strip()]


FINDINGS_SECTIONS = ("server", "request", "assessment", "scope", "tools_summary", "summary", "gates", "criteria")
FINDINGS_LISTS = (("summary", "risks"), ("summary", "strengths"), ("summary", "alternatives"), ("request", "clients"),
                  ("request", "systems"), ("request", "assumptions"), ("request", "client_auth"), ("tools_summary", "flagged"),
                  (None, "extra_conditions"), (None, "vendor_questions"), (None, "evidence_links"),
                  (None, "supplied_evidence"), (None, "assisted_checks"))


def _as_text(v):
    """A condition written as a list of strings becomes one condition; any other value its string form."""
    if isinstance(v, list):
        return "; ".join(str(x).strip() for x in v if x is not None and str(x).strip())
    return str(v)


def normalise_findings(f, warnings):
    """Repair the shapes score() and the renderers rely on, in place, so a malformed findings file gives warnings
    naming the field instead of a traceback. A malformed piece counts as missing (a gate or criterion is then
    unknown, which fails closed); a well-formed file is left exactly as it is. Returns True when the capability
    counts were unreadable, so every risky capability is assumed present."""
    for k in FINDINGS_SECTIONS:
        if k in f and f[k] is None:
            f[k] = {}  # null: the same as leaving it out
        elif k in f and not isinstance(f[k], dict):
            warnings.append(f"{k} should be an object, not {type(f[k]).__name__}; ignored.")
            f[k] = {}
    for kind in ("gates", "criteria"):
        items = f.get(kind) or {}
        for item_id in list(items):
            if items[item_id] is not None and not isinstance(items[item_id], dict):
                what = "status" if kind == "gates" else "rating"
                warnings.append(f"{item_id}: should be an object with a {what}, not {type(items[item_id]).__name__}; "
                                "treated as unknown.")
                items[item_id] = {}
    for item_id, raw in (f.get("criteria") or {}).items():
        for k in ("condition", "condition_priority", "condition_source"):
            v = (raw or {}).get(k)
            if v and not isinstance(v, str):
                raw[k] = _as_text(v)
                warnings.append(f"{item_id}: {k} should be text, not {type(v).__name__}; read as '{raw[k][:80]}'.")
    for sect, k in FINDINGS_LISTS:
        holder = f if sect is None else (f.get(sect) or {})
        v = holder.get(k)
        if v is not None and not isinstance(v, (list, str, dict)):
            warnings.append(f"{k if sect is None else sect + '.' + k} should be a list, not {type(v).__name__}; ignored.")
            holder[k] = []
    if isinstance(f.get("extra_conditions"), str):
        # One condition written as a string: iterating it would make each character a required condition.
        f["extra_conditions"] = [f["extra_conditions"]]
        warnings.append("extra_conditions should be a list; the text was read as one condition.")
    for i, extra in enumerate(f.get("extra_conditions") or []):
        if isinstance(extra, dict) and extra.get("text") and not isinstance(extra["text"], str):
            extra["text"] = _as_text(extra["text"])
            warnings.append(f"extra_conditions[{i}].text should be text; read as '{extra['text'][:80]}'.")
    ts = f.get("tools_summary") or {}
    caps = ts.get("capabilities")
    if caps is not None and not isinstance(caps, dict):
        warnings.append("tools_summary.capabilities should be an object of counts; unreadable, so every risky "
                        "capability is assumed present.")
        ts["capabilities"] = {}
        return True
    for k, v in (caps or {}).items():
        if v is None or isinstance(v, (int, float)):  # (bool is an int)
            continue
        try:
            caps[k] = float(v) if "." in str(v) else int(str(v).strip())
        except ValueError:
            caps[k] = 1
            warnings.append(f"tools_summary.capabilities.{k} '{str(v)[:40]}' is not a number; treated as present.")
        else:
            warnings.append(f"tools_summary.capabilities.{k} should be a number, not text; read as {caps[k]}.")
    return False


def score(findings, rubric):
    warnings = []
    caps_unreadable = normalise_findings(findings, warnings)
    server = findings.get("server", {})
    request = findings.get("request", {})
    assess = findings.get("assessment", {})
    ver = str(server.get("version") or "")
    if len(ver) > 40 or re.search(r"\s", ver):
        warnings.append(f"server.version '{ver[:60]}' is not a version: put a short version string here (for a remote "
                        "server, serverInfo.version shortened, or leave it empty) and any explanation in the evidence.")
    tier_key = str(request.get("data_tier", "confidential")).lower().strip()
    if tier_key not in rubric["tiers"]:
        warnings.append(f"Unknown data_tier '{tier_key}', assuming 'confidential'.")
        tier_key = "confidential"
    tier = rubric["tiers"][tier_key]  # the request's tier: review dates and the trifecta cap
    # Thresholds use the data the server itself can reach when that is lower and the assessor says why
    # (a public-docs service in a Confidential request). What the agent sends it is handled by a condition.
    thr_key = tier_key
    sdt = str(request.get("server_data_tier") or "").lower().strip()
    if sdt:
        if sdt not in rubric["tiers"]:
            warnings.append(f"Unknown server_data_tier '{sdt}', ignored.")
        elif not str(request.get("server_data_tier_basis") or "").strip():
            warnings.append("server_data_tier is ignored without server_data_tier_basis (why the server can't reach "
                            "anything above that tier).")
        elif TIER_ORDER.index(sdt) < TIER_ORDER.index(tier_key):
            thr_key = sdt
    thr = rubric["tiers"][thr_key]
    arch_key = str(server.get("archetype", "")).lower().strip()
    arch = rubric["archetypes"].get(arch_key)
    if arch is None:
        warnings.append(f"Unknown archetype '{arch_key}', treating as third-party (not self-operated).")
        arch = {"label": arch_key or "Unspecified", "self_operated": False}
    self_operated = bool(arch.get("self_operated"))

    docs = supplied_documents(findings, warnings)
    input_warnings(findings, rubric, docs, warnings)

    def check_refs(item_id, refs):
        """True when every referenced document exists and passed its checks; records where each one is used."""
        ok = True
        for ref in refs:
            d = docs.get(ref)
            if d is None:
                warnings.append(f"{item_id}: evidence_refs names {ref}, which isn't in supplied_evidence.")
                ok = False
                continue
            d["used_by"].append(item_id)
            if not d["accepted"]:
                ok = False
        return ok

    # ---- gates
    gate_results = []
    for g in rubric["gates"]:
        raw = (findings.get("gates") or {}).get(g["id"], {}) or {}  # (normalise_findings: always a dict)
        status = str(raw.get("status", "unknown")).lower().strip()
        if status not in VALID_GATE:
            warnings.append(f"{g['id']}: invalid status '{status}', treated as unknown.")
            status = "unknown"
        refs = _refs(raw)
        if refs and status == "clear":
            if g["id"] not in DOC_GATES:
                warnings.append(f"{g['id']}: supplied documents can't clear this gate (it needs technical evidence); "
                                "treated as unknown.")
                status = "unknown"
            elif not check_refs(g["id"], refs):
                warnings.append(f"{g['id']}: cleared on a supplied document that failed its checks or doesn't exist; "
                                "treated as unknown.")
                status = "unknown"
        elif refs:
            check_refs(g["id"], refs)
        if not self_operated:  # a hosted server: you can't pin or deploy a version, the operator does
            g = {**g, "clears_when": g.get("clears_when_remote", g["clears_when"]),
                 "condition_if_unknown": g.get("condition_if_unknown_remote", g["condition_if_unknown"])}
        gate_results.append({**g, "status": status, "evidence": raw.get("evidence", "")})
    tripped = [g for g in gate_results if g["status"] == "tripped"]
    unknown_gates = [g for g in gate_results if g["status"] == "unknown"]

    # ---- scope: Gatecheck assesses MCP servers. Something that isn't one gets no verdict at all.
    scope = findings.get("scope") or {}
    if str(scope.get("status", "in-scope")).lower().strip() == "out-of-scope":
        why_not = None
        if tripped:
            why_not = "a hard-fail gate is tripped, so it is assessed (a tripped gate is never hidden)"
        elif scope.get("presented_as_mcp") is not False:
            why_not = ("it is presented as an MCP server (or presented_as_mcp is not false): assess it, and treat a "
                       "mismatch between what it claims and what the code does as GATE-C")
        elif not str(scope.get("evidence") or "").strip():
            why_not = "no evidence was given for the out-of-scope decision"
        if why_not:
            warnings.append(f"scope: out-of-scope ignored because {why_not}.")
        else:
            return not_assessed(findings, rubric, scope, tier_key, tier, arch_key, arch, warnings)

    # ---- server facts the v1.1.0 rules use
    creds = str(server.get("credentials") or "needed").lower().strip()
    if creds not in ("needed", "none", "ambient"):
        warnings.append(f"server.credentials '{creds}' is not 'needed', 'none' or 'ambient'; treated as needed.")
        creds = "needed"
    # none: nothing to authenticate or scope. ambient: a local server that takes no credentials but acts with the
    # user's own file or network access, so there is no sign-in to rate but its reach (AUT-2) still matters.
    # Neutral, not rewarded (v1.2.1): the criteria drop out rather than score full marks, because taking no
    # credentials removes one risk but is not a control. Allowed only with a stated reason and GATE-A1 clear, so
    # a server that should have authentication can't use it to avoid the AUT criteria.
    creds_basis = str(server.get("credentials_basis") or "").strip()
    if creds in ("none", "ambient"):
        a1 = next((g for g in gate_results if g["id"] == "GATE-A1"), None)
        if not creds_basis:
            warnings.append(f"server.credentials '{creds}' needs server.credentials_basis (why nothing needs "
                            "authenticating); ignored, so the AUT criteria are scored as rated.")
            creds = "needed"
        elif a1 is not None and a1["status"] != "clear":
            warnings.append(f"server.credentials '{creds}' is ignored because GATE-A1 is {a1['status']}: a server "
                            "that may expose non-public data or actions without authentication is scored as needing it.")
            creds = "needed"
    no_creds_rating = {"none": {"AUT-1": "na", "AUT-2": "na", "AUT-3": "na"},
                       "ambient": {"AUT-1": "na", "AUT-3": "na"}}.get(creds, {})
    # Hosted services (v1.3.0): their code and runtime dependencies can't be inspected, so an unknown COD-3 or
    # KNV-2 is not scored rather than scored zero; the operator's assurance (HST-1) and its advisory record
    # (KNV-1) carry that risk. Anything actually rated (an open-source core, a pen-test letter) stays scored.
    not_inspectable = ("COD-3", "KNV-2") if not self_operated else ()
    # Tool definitions never seen (a hosted server with GATE-E unknown): CHG-2 isn't scored on top of the gate, and TOL-2 can be at
    # most partial (from the vendor's tool documentation), since its annotations and schemas weren't read.
    # Hosted only: a local package's definitions can be read in its code even when GATE-E is still unknown.
    defs_unseen = not self_operated and any(g["id"] == "GATE-E" and g["status"] == "unknown" for g in gate_results)
    not_scored = []
    lifecycle = str(server.get("lifecycle") or "active").lower().strip()
    if lifecycle not in ("active", "archived", "deprecated"):
        warnings.append(f"server.lifecycle '{lifecycle}' is not active, archived or deprecated; treated as active.")
        lifecycle = "active"

    # n/a only where the rubric allows it (rubric.json na_allowed): an assessor's na anywhere else would drop the
    # criterion, and any cap or condition it carries, out of the score, so it is treated as unknown instead.
    na_ok = {"self-operated": self_operated, "no-credentials": creds in ("none", "ambient"),
             "credentials-none": creds == "none", "hosted": not self_operated, "hosted-definitions-unseen": defs_unseen}

    # ---- criteria
    crit_results = []
    for c in rubric["criteria"]:
        raw = (findings.get("criteria") or {}).get(c["id"], {}) or {}
        rating = str(raw.get("rating", "unknown")).lower().strip()
        if rating not in VALID_RATINGS:
            warnings.append(f"{c['id']}: invalid rating '{rating}', treated as unknown.")
            rating = "unknown"
        if rating == "na" and not na_ok.get(c.get("na_allowed"), False):
            when = NA_WHEN.get(c.get("na_allowed"))
            warnings.append(f"{c['id']}: rated na, but " + (f"it can be n/a only {when}" if when else
                            "n/a isn't allowed on this criterion") + "; treated as unknown. Rate what the evidence "
                            "shows: a risk that is absent is strong, not n/a.")
            rating = "unknown"
        if c.get("na_for_local") and self_operated and rating != "na":
            # Operator assurance is about a third party; when you run it yourself it does not apply.
            rating = "na"
        if c["id"] in no_creds_rating and rating != no_creds_rating[c["id"]]:
            # No credentials and no non-public data: there is nothing to authenticate or scope.
            if rating not in ("unknown",):
                warnings.append(f"{c['id']}: rated {rating}, but server.credentials is '{creds}', so it is "
                                f"{no_creds_rating[c['id']]}. If the server does hold credentials, fix server.credentials.")
            rating = no_creds_rating[c["id"]]
        if c["id"] in not_inspectable and rating in ("unknown", "na"):
            rating = "na"
            not_scored.append(c["id"])
        if defs_unseen and c["id"] == "CHG-2" and rating in ("unknown", "na"):
            rating = "na"
            not_scored.append(c["id"])
        if defs_unseen and c["id"] == "TOL-2" and rating == "strong":
            warnings.append("TOL-2: rated strong, but the tool definitions weren't seen (GATE-E unknown); at most "
                            "partial from the vendor's documentation.")
            rating = "partial"
        refs = _refs(raw)
        if refs and not check_refs(c["id"], refs) and rating in ("strong", "partial"):
            bad = [f"{x} ({', '.join(docs[x]['failed_checks'])} not confirmed)" if x in docs else f"{x} (missing)"
                   for x in refs if x not in docs or not docs[x]["accepted"]]
            warnings.append(f"{c['id']}: rated {rating} on supplied evidence that can't be used: {'; '.join(bad)}. "
                            "Treated as unknown.")
            rating = "unknown"
        value = rubric["ratings"][rating]
        if not self_operated:
            # A hosted server has no package, lockfile or container of yours: use the wording for remote servers.
            c = {**c, "condition": c.get("condition_remote", c.get("condition")),
                 "if_unknown": c.get("if_unknown_remote", c.get("if_unknown")),
                 "vendor_question": c.get("vendor_question_remote", c.get("vendor_question"))}
        elif arch_key in ("internal", "self-hosted-remote"):
            # Your own deployment: there may be no outside vendor to prefer or to ask.
            c = {**c, "condition": c.get("condition_internal", c.get("condition")),
                 "vendor_question": c.get("vendor_question_internal", c.get("vendor_question"))}
        crit_results.append({
            **c, "rating": rating, "value": value,
            "earned": None if value is None else c["weight"] * value,
            "evidence": raw.get("evidence", ""),
            "custom_condition": (raw.get("condition") or "").strip(),
            "custom_priority": (raw.get("condition_priority") or "").strip(),
            "custom_source": str(raw.get("condition_source") or "").strip(),
            "evidence_refs": refs,
        })

    applicable = [c for c in crit_results if c["value"] is not None]
    max_pts = sum(c["weight"] for c in applicable) or 1
    earned = sum(c["earned"] for c in applicable)
    # Thresholds are compared with the exact score. The whole number shown is rounded half up, but never across a
    # threshold, so it can't disagree with the verdict (59.5 shows as 59 against a line of 60; 35.9 shows as 36).
    exact = round(100.0 * earned / max_pts, 6)
    total = shown_score(exact, (thr["conditional"], thr["pass"]))
    unknown_exact = round(100.0 * sum(c["weight"] for c in applicable if c["rating"] == "unknown") / max_pts, 6)
    unknown_pts = shown_score(unknown_exact, (30,))
    # Open questions: the most the score could reach if every unknown criterion were answered favourably.
    # Information only: the verdict uses verified evidence.
    open_crit = [c for c in applicable if c["rating"] == "unknown"]
    potential_exact = round(100.0 * (earned + sum(c["weight"] for c in open_crit)) / max_pts, 6)

    # ---- areas
    areas = []
    for a in rubric["areas"]:
        cs = [c for c in applicable if c["area"] == a["code"]]
        gs = [g for g in gate_results if g["area"] == a["code"]]
        mx = sum(c["weight"] for c in cs)
        ea = sum(c["earned"] for c in cs)
        pct = round(100.0 * ea / mx) if mx else None
        all_unknown = bool(cs) and all(c["rating"] == "unknown" for c in cs)
        if any(g["status"] == "tripped" for g in gs):
            status = "blocked"
        elif not cs:
            status = "n/a"
        elif all_unknown:
            status = "unknown"
        elif pct >= 80:
            status = "good"
        elif pct >= 50:
            status = "attention"
        else:
            status = "poor"
        areas.append({**a, "pct": pct, "earned": ea, "max": mx, "status": status,
                      "gate_unknown": any(g["status"] == "unknown" for g in gs),
                      "has_unknown": any(g["status"] == "unknown" for g in gs) or any(c["rating"] == "unknown" for c in cs)})

    # ---- conditions
    conditions = []
    seen = set()
    loose = {}  # condition text with case, spacing and trailing punctuation normalised -> its index in conditions

    def add_cond(text, priority, source, custom=False, setting_source=""):
        key = text.strip().lower()
        if not text or key in seen:  # the same text (ignoring case): the first is kept, as always
            return
        seen.add(key)
        cond = {"text": text.strip(), "priority": priority, "source": source, "custom": custom}
        if priority == "setup":
            cond["setting_source"] = setting_source
        lkey = re.sub(r"[\s.;:,!]+$", "", " ".join(key.split()))
        if lkey in loose:
            # The same condition written with different spacing or a trailing full stop: one line, not two. Both used
            # to be listed, so the stricter priority is the one kept and the verdict can't become more lenient.
            i = loose[lkey]
            if VALID_PRIORITY.index(priority) < VALID_PRIORITY.index(conditions[i]["priority"]):
                conditions[i] = cond
            return
        loose[lkey] = len(conditions)
        conditions.append(cond)

    def check_prio(prio, where, setting_source, rating_ok=True):
        """A valid priority. 'setup' (a documented vendor setting) needs a source and a criterion rated strong or
        partial: a setting can't be what makes a weak or unverified criterion acceptable."""
        if prio and prio not in VALID_PRIORITY:
            warnings.append(f"{where}: priority '{prio}' is not required, setup or recommended; treated as required.")
            return "required"
        if prio == "setup" and not setting_source:
            warnings.append(f"{where}: a 'setup' condition needs a source (the vendor's page for the setting); "
                            "treated as required.")
            return "required"
        if prio == "setup" and not rating_ok:
            warnings.append(f"{where}: 'setup' is only for criteria rated strong or partial; treated as required.")
            return "required"
        return prio

    for g in unknown_gates:
        add_cond(g["condition_if_unknown"], "required", g["id"])
    forced_na = []
    for c in crit_results:
        if c["value"] is None and c["custom_condition"]:
            if c["id"] in no_creds_rating:
                # n/a because of server.credentials, not the assessor's rating: their condition (often a usage rule
                # such as "public data only") still applies.
                forced_na.append(c)
                continue
            warnings.append(f"{c['id']}: rated na, so its condition is not used. Put it in extra_conditions if it "
                            "still applies.")
    for c in sorted(applicable, key=lambda x: -x["weight"]):
        custom = c["custom_condition"]
        prio_custom = c["custom_priority"].lower()
        if prio_custom and not custom:
            prio_custom = ""
        prio_custom = check_prio(prio_custom, c["id"], c["custom_source"], c["rating"] in ("strong", "partial"))
        # The ratings that make a condition required (rubric.md: weight 4+ rated weak, weight 5+ or key rated
        # unknown). The assessor's own priority is honoured anywhere else, but can't lower these.
        floor = ((c["rating"] == "weak" and (c["weight"] >= 4 or c.get("key")))
                 or (c["rating"] == "unknown" and (c["weight"] >= 5 or c.get("key"))))
        if custom and floor and prio_custom and prio_custom != "required":
            why = "a key criterion" if c.get("key") else f"a criterion of weight {c['weight']}"
            warnings.append(f"{c['id']}: condition_priority '{prio_custom}' is ignored: {why} rated {c['rating']} "
                            "makes its condition required.")
            prio_custom = "required"
        if c["rating"] == "weak":
            prio = "required" if (custom or floor) else "recommended"
            if custom and prio_custom:
                prio = prio_custom
            add_cond(custom or c["condition"], prio, c["id"], bool(custom))
        elif c["rating"] == "unknown":
            prio = "required" if floor else "recommended"
            text = c.get("if_unknown") or f"Obtain evidence for {c['title'].lower()} ({c['id']}): {c['vendor_question']}"
            add_cond(custom or text, (prio_custom or prio) if custom else prio, c["id"], bool(custom))
        elif custom:
            # The assessor rated this criterion assuming a specific control: it is a condition of approval,
            # or a deployment setting when it is a documented vendor setting (priority 'setup' with a source).
            add_cond(custom, prio_custom or "required", c["id"], True, c["custom_source"])
        elif c["rating"] == "partial":
            add_cond(c["condition"], "recommended", c["id"])
    for c in forced_na:
        prio = c["custom_priority"].lower()
        prio = check_prio(prio, c["id"], c["custom_source"]) if prio else "required"
        add_cond(c["custom_condition"], prio, c["id"], True, c["custom_source"])
    for extra in findings.get("extra_conditions") or []:
        if isinstance(extra, str):
            add_cond(extra, "required", "assessor", True)
        elif isinstance(extra, dict) and str(extra.get("text") or "").strip():
            # "priority" and "condition_priority" are both accepted (the criteria use condition_priority).
            prio = str(extra.get("priority") or extra.get("condition_priority") or "required").lower().strip()
            src = str(extra.get("source") or extra.get("condition_source") or "").strip()
            prio = check_prio(prio, "extra_conditions", src)
            add_cond(extra.get("text", ""), prio, "assessor", True, src)
    if thr_key != tier_key:
        # Required (v1.2.1): the lower thresholds hold only if nothing more sensitive is sent to the server, and
        # that is a usage rule nobody can verify in advance, so the approval is conditional on it.
        add_cond(f"Keep {tier['label']} content out of what the agent sends to this server (search terms, questions, "
                 f"pasted text), and tell users so. It is scored against {thr['label']} thresholds because it can only "
                 f"reach {thr['label']} data: {str(request.get('server_data_tier_basis')).strip()}", "required", "TIER")
    conditions.sort(key=lambda x: VALID_PRIORITY.index(x["priority"]))  # stable: keeps weight order within groups
    required = [c for c in conditions if c["priority"] == "required"]
    setup = [c for c in conditions if c["priority"] == "setup"]
    conditions_all = list(conditions)

    # ---- capability / risk flags
    ts = findings.get("tools_summary") or {}
    caps = ts.get("capabilities") or {}
    risky_caps = list(RISKY_CAPS) if caps_unreadable else [k for k in RISKY_CAPS if (caps.get(k) or 0) > 0]
    if not ts.get("captured") and request.get("write_needed"):
        risky_caps = risky_caps or ["write"]
    key_weak = [c for c in applicable if c.get("key") and c["rating"] == "weak"]
    exp2 = next((c for c in crit_results if c["id"] == "EXP-2"), None)

    # ---- rules that fail a server whatever it scores (not gates: nothing is unsafe, it is the wrong thing to approve)
    fail_rules = []
    alt = str(server.get("official_alternative") or "").strip()
    if lifecycle in ("archived", "deprecated"):
        if alt:
            fail_rules.append({"id": "RETIRED", "title": f"{lifecycle.capitalize()}, with an official alternative",
                               "text": f"Use the official alternative instead: {alt}."})
        else:
            warnings.append(f"server.lifecycle is '{lifecycle}' but official_alternative is empty, so the RETIRED "
                            "rule doesn't apply; GOV-2 and GOV-3 carry it.")
    if request.get("business_use") is False:
        ev = str(request.get("business_use_evidence") or "").strip()
        if ev:
            fail_rules.append({"id": "NO-USE", "title": "No business use for this request",
                               "text": f"Don't connect it: {ev}"})
        else:
            warnings.append("request.business_use is false but business_use_evidence is empty; ignored.")

    # ---- verdict
    caps_reasons = []
    # What holds a result at CONDITIONAL whatever the score; also shown on a below-threshold FAIL, so an approver
    # can see whether PASS is reachable at all once the score rises.
    other_caps = []
    if unknown_gates:
        other_caps.append("hard-fail gate(s) could not be checked: " + ", ".join(g["id"] for g in unknown_gates))
    if key_weak:
        other_caps.append("key least-privilege control(s) weak: " + ", ".join(c["id"] for c in key_weak))
    if exp2 and exp2["rating"] == "weak" and tier_key in ("confidential", "restricted"):
        other_caps.append("lethal trifecta present with sensitive data")
    if required:
        other_caps.append(f"{len(required)} required condition(s) outstanding")
    if tripped:
        verdict, reason = "FAIL", "blocked"
    elif fail_rules:
        verdict, reason = "FAIL", ("retired" if fail_rules[0]["id"] == "RETIRED" else "no-use")
    elif exact < thr["conditional"]:
        verdict = "FAIL"
        reason = "insufficient-evidence" if unknown_exact >= 30 else "below-threshold"
    else:
        if exact < thr["pass"]:
            caps_reasons.append(f"score {total} is below the PASS threshold of {thr['pass']} for {thr['label']} data")
        caps_reasons += other_caps
        verdict = "PASS" if not caps_reasons else "CONDITIONAL"
        reason = "meets-threshold" if verdict == "PASS" else "conditions-required"

    if verdict == "FAIL" and reason == "blocked":
        # What clears each tripped gate, then the assessor's own extra actions (often the most useful lines on a
        # FAIL: "block these hosts"). Conditions the assessor wrote on individual criteria are kept separately,
        # as what is also needed once the gates clear; the rubric's generic ones are dropped until then.
        conditions = [{"text": f"{g['title']}: {g['clears_when']}", "priority": "required", "source": g["id"],
                       "custom": False} for g in tripped]
        conditions += [c for c in conditions_all if c["source"] == "assessor"]
        after_gates = [c for c in conditions_all if c["custom"] and c["source"] != "assessor"]
        vendor_qs_blocked = True
    elif verdict == "FAIL" and reason in ("retired", "no-use"):
        # Fixing the server isn't the route: the action is to use the alternative, or not connect it.
        conditions = [{"text": fr["text"], "priority": "required", "source": fr["id"], "custom": False}
                      for fr in fail_rules]
        conditions += [c for c in conditions_all if c["source"] == "assessor"]
        after_gates = []
        vendor_qs_blocked = True
    else:
        after_gates = []
        vendor_qs_blocked = False

    # ---- review cadence
    a_date = parse_date(assess.get("date"))
    review_reasons = []
    if verdict == "FAIL":
        months = None
        if reason == "blocked":
            review_reasons.append("Not recommended for approval: re-assess when the requester resubmits with the "
                                  "blocking issues resolved.")
        elif reason == "retired":
            review_reasons.append("Not recommended for approval: assess the official alternative instead.")
        elif reason == "no-use":
            review_reasons.append("Not recommended for approval: re-assess only if a real business use is put forward.")
        else:
            review_reasons.append("Not recommended for approval: re-assess when the requester resubmits with new "
                                  "evidence or a safer configuration that raises the score.")
    else:
        months = tier["base_review_months"]
        review_reasons.append(f"{tier['label']} data: baseline {months}-month review.")

        def cap(m, why):
            nonlocal months
            if m < months:
                months = m
                review_reasons.append(why)
        if verdict == "CONDITIONAL":
            cap(3, "Conditional approval: confirm the conditions are in place after 3 months.")
        if risky_caps and tier_key in ("confidential", "restricted"):
            cap(3, "Write/delete/execute/send capability over sensitive data: 3-month review.")
        if risky_caps:
            cap(6, "Write/delete/execute/send capability: at most 6 months between reviews.")
        if arch_key in ("community-local", "third-party-remote"):
            cap(6, "Not maintained by the system vendor: at most 6 months between reviews.")
        if arch_key == "reference":
            cap(6, "A reference server, not maintained as a product: at most 6 months between reviews.")
        if exp2 and exp2["rating"] in ("weak", "partial"):
            cap(6, "Prompt-injection exposure (two or more trifecta legs): at most 6 months between reviews.")
    next_review = add_months(a_date, months).isoformat() if months else None

    vendor_qs = []
    for c in ([] if vendor_qs_blocked else applicable):
        if c["rating"] == "weak" or (c["rating"] == "unknown" and not c.get("if_unknown")):
            vendor_qs.append(c["vendor_question"])
    # The assessor's own questions are kept even on FAIL: they say what would be needed to reconsider.
    for q in (findings.get("vendor_questions") or []):
        if q and q not in vendor_qs:
            vendor_qs.append(q)

    open_q = None
    if reason not in ("blocked", "retired", "no-use") and (open_crit or unknown_gates):
        # Reaching the line is not reaching PASS: a weak key criterion, the trifecta cap, an unknown gate or a
        # required condition that answering the open criteria wouldn't remove still holds it at CONDITIONAL.
        open_ids = {c["id"] for c in open_crit}
        still_capped = (key_weak or unknown_gates or (exp2 and exp2["rating"] == "weak" and tier_key in ("confidential", "restricted"))
                        or any(c["source"] not in open_ids for c in required))
        open_q = {"criteria": [c["id"] for c in open_crit], "gates": [g["id"] for g in unknown_gates],
                  "potential_score": shown_score(potential_exact, (thr["conditional"], thr["pass"])),
                  "reaches_pass_line": potential_exact >= thr["pass"] and not still_capped}
    pass_gap = None
    if verdict == "CONDITIONAL":
        # How far a CONDITIONAL is from the PASS line, and what each criterion below strong would add at strong.
        gains = sorted(((round(100.0 * c["weight"] * (1 - c["value"]) / max_pts, 1), i, c) for i, c in enumerate(applicable)
                        if c["value"] < 1), key=lambda x: (-x[0], x[1]))
        pass_gap = {"pass_line": thr["pass"], "points": math.ceil(max(0.0, thr["pass"] - exact) * 10) / 10,
                    "criteria": [{"id": c["id"], "rating": c["rating"], "points": pts} for pts, _, c in gains]}
    checks = []
    for i, ac in enumerate(findings.get("assisted_checks") or []):
        if isinstance(ac, dict) and str(ac.get("check") or "").strip():
            checks.append({k: str(ac.get(k) or "").strip() for k in ("check", "how", "settles")})
        elif ac and not isinstance(ac, dict):
            warnings.append(f"assisted_checks[{i}] should be an object with 'check', 'how' and 'settles'; ignored.")
    used = [d for d in docs.values() if d["accepted"] and d["used_by"]]

    return {
        "tool": TOOL_VERSION,
        "gatecheck_version": VERSION,
        "rubric_version": rubric.get("rubric_version"),
        "produced_from": provenance.stamp()["produced_from"],
        "scored_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "verdict": verdict,
        "verdict_reason": reason,
        "capped_because": caps_reasons,
        "score": total,
        "score_exact": round(exact, 1),
        "unknown_share": unknown_pts,
        "tier": {"key": thr_key, **thr},  # the thresholds used
        "request_tier": {"key": tier_key, **tier},  # the request's tier (review dates, trifecta cap)
        "archetype": {"key": arch_key, **arch},
        "fail_rules": fail_rules,
        "setup_conditions": sum(1 for c in conditions if c["priority"] == "setup"),
        "would_also_cap": other_caps if reason in ("below-threshold", "insufficient-evidence") else [],
        "evidence_basis": {"hosted": not self_operated, "not_scored": not_scored},
        "approved_version": str(server.get("approved_version") or "").strip(),
        "auth_not_scored": {"credentials": creds, "basis": creds_basis} if creds in ("none", "ambient") else None,
        "access_scope": access_scope(request),
        "supplied_evidence": list(docs.values()),
        "relies_on_supplied": [d["id"] for d in used],
        "requester_supplied": [d["id"] for d in used if d["supplier_role"] == "requester"],
        "open_questions": open_q,
        "pass_gap": pass_gap,
        "assisted_checks": checks,
        "gates": [{k: g[k] for k in ("id", "area", "title", "status", "evidence", "trips_when", "clears_when")}
                  for g in gate_results],
        "tripped_gates": [g["id"] for g in tripped],
        "unknown_gates": [g["id"] for g in unknown_gates],
        "areas": areas,
        "criteria": [{k: c.get(k) for k in ("id", "area", "title", "weight", "rating", "earned", "evidence", "evidence_refs")}
                     for c in crit_results],
        "conditions": conditions,
        "conditions_after_gates": after_gates,
        "vendor_questions": vendor_qs,
        "risky_capabilities": risky_caps,
        "review": {"months": months, "next_review": next_review, "reasons": review_reasons,
                   "event_triggers": rubric.get("event_triggers", [])},
        "warnings": warnings,
    }


def not_assessed(findings, rubric, scope, tier_key, tier, arch_key, arch, warnings):
    """Result for something that is not an MCP server: no verdict, score, conditions, baseline or review date."""
    return {
        "tool": TOOL_VERSION,
        "gatecheck_version": VERSION,
        "rubric_version": rubric.get("rubric_version"),
        "produced_from": provenance.stamp()["produced_from"],
        "scored_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "verdict": "NOT_ASSESSED",
        "verdict_reason": "out-of-scope",
        "scope": {k: scope.get(k) or "" for k in ("evidence", "what_it_is", "suggested_route")},
        "capped_because": [],
        "score": None,
        "unknown_share": None,
        "tier": {"key": tier_key, **tier},
        "request_tier": {"key": tier_key, **tier},
        "archetype": {"key": arch_key, **arch},
        "fail_rules": [], "setup_conditions": 0, "approved_version": "", "auth_not_scored": None, "access_scope": None,
        "would_also_cap": [], "evidence_basis": {"hosted": False, "not_scored": []},
        "supplied_evidence": [], "relies_on_supplied": [], "requester_supplied": [], "open_questions": None, "pass_gap": None,
        "assisted_checks": [],
        "gates": [], "tripped_gates": [], "unknown_gates": [], "areas": [], "criteria": [],
        "conditions": [], "vendor_questions": [], "risky_capabilities": [],
        "review": {"months": None, "next_review": None,
                   "reasons": ["Not an MCP server: no Gatecheck re-inspection is scheduled."], "event_triggers": []},
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- rendering
def short_version(r):
    """'Gatecheck v1.0.14': the one-line version shown under the title; the full details are at the bottom."""
    gv = r.get("gatecheck_version") or str(r.get("tool") or "").partition("/")[2] or "unknown"
    return f"Gatecheck v{gv}"


def with_version(note, r):
    """The record's note (if any) followed by 'Produced by Gatecheck vX.'"""
    note = str(note or "").strip()
    if note and not note.endswith((".", "!", "?")):
        note += "."
    return (note + " " if note else "") + f"Produced by {short_version(r)}."


def produced_by(r, full=False):
    """Which Gatecheck release and rubric produced a record, and where it ran from, e.g.
    'Gatecheck v1.0.9, rubric v1.0.0 (marketplace install, commit c1207ca)'. full=True adds the fingerprint."""
    gv = r.get("gatecheck_version") or str(r.get("tool") or "").partition("/")[2] or "unknown"
    text = f"Gatecheck v{gv}, rubric v{r.get('rubric_version') or 'unknown'}"
    pf = r.get("produced_from")
    if isinstance(pf, dict) and pf:
        where = provenance.describe(pf)
        if full and pf.get("fingerprint"):
            where += f", files {pf['fingerprint']}"
        text += f" ({where})"
    return text


VERDICT_TEXT = {
    "PASS": "Recommendation: approve",
    "CONDITIONAL": "Recommendation: approve only with the conditions below",
    "FAIL": "Recommendation: do not approve",
    "NOT_ASSESSED": "Not assessed: this is not an MCP server",
}
REASON_TEXT = {
    "blocked": "A hard-fail gate was tripped.",
    "below-threshold": "The score is below the minimum for this data classification.",
    "insufficient-evidence": "Too much could not be verified; resubmit with the answers to the questions below.",
    "meets-threshold": "Meets the bar for this data classification with no outstanding required controls.",
    "conditions-required": "",  # the recommendation already says this
    "retired": "The server is archived or deprecated, and an official alternative exists.",
    "no-use": "There is no legitimate business use for this server in this request.",
    "out-of-scope": ("Gatecheck assesses MCP servers only. This record makes no statement about whether the software "
                     "is safe to use, and it is not an approval."),
}
AREA_ICON = {"good": "✔", "attention": "!", "poor": "✖", "blocked": "✖", "unknown": "?", "n/a": "–"}
GATE_ICON = {"clear": "✔ Clear", "tripped": "✖ TRIPPED", "unknown": "? Not verified"}


def split_conditions(conds, max_recommended=6):
    req = [c for c in conds if c["priority"] in ("required", "setup")]
    rec = [c for c in conds if c["priority"] not in ("required", "setup")]
    return req + rec[:max_recommended], rec[max_recommended:]


SETUP_NOTE = ("Priority 'setup' is a documented vendor setting (read-only mode, toolsets, scopes, an exact version) "
              "to apply in the configuration before go-live. It doesn't hold the verdict back.")


def cond_heading(r):
    if r["verdict"] != "FAIL":
        return "Conditions of approval"
    return "What to do instead" if r["verdict_reason"] in ("retired", "no-use") else "What would need to change"


def verdict_text(r):
    if r["verdict"] == "PASS" and r.get("setup_conditions"):
        return "Recommendation: approve with the deployment settings below"
    return VERDICT_TEXT[r["verdict"]]


def tier_text(r):
    """'Confidential', or 'Public (the server only reaches Public data; the request is Confidential)'."""
    rt = r.get("request_tier") or r["tier"]
    if rt["key"] == r["tier"]["key"]:
        return r["tier"]["label"]
    return f"{r['tier']['label']} (the server only reaches {r['tier']['label']} data; the request is {rt['label']})"


def version_note(f, r):
    av, v = r.get("approved_version") or "", str((f.get("server") or {}).get("version") or "")
    if av and av != v:
        return f"Version to deploy: {av} (the assessment examined {v}; {av} was released during it)."
    return ""


SUPPLIED_NOTE = ("Documents supplied by the organisation were checked for relevance (vendor, product, date, scope), not "
                 "for authenticity; the organisation is responsible for the documents it provides.")


def supplied_text(r):
    """'Relies on 2 supplied documents (1 from the requester): ...' or ''."""
    n, q = len(r.get("relies_on_supplied") or []), len(r.get("requester_supplied") or [])
    if not n:
        return ""
    return (f"Relies on {n} supplied document{'s' if n != 1 else ''}"
            + (f" ({q} from the requester)" if q else "") + f": {SUPPLIED_NOTE}")


def client_auth(q):
    """request.client_auth: how each requested client signs in (the skill asks to rate auth for those clients)."""
    out = []
    for x in q.get("client_auth") or []:
        if isinstance(x, dict) and str(x.get("client") or "").strip():
            out.append({k: str(x.get(k) or "").strip() for k in ("client", "route", "result")})
    return out


def basis_text(r):
    """Why some criteria weren't scored: a hosted service's code can't be inspected; tool definitions unseen."""
    eb = r.get("evidence_basis") or {}
    ns = eb.get("not_scored") or []
    parts = []
    code = [x for x in ns if x in ("COD-3", "KNV-2")]
    if eb.get("hosted"):
        parts.append("Evidence basis: hosted service. Its code can't be inspected, so code and build criteria are rated "
                     "from the operator's assurance" + (f", and {' and '.join(code)} were not scored" if code else "") + ".")
    if "CHG-2" in ns:
        parts.append("The tool definitions weren't seen, so CHG-2 isn't scored until they are captured (GATE-E covers the gap).")
    return " ".join(parts)


def would_cap_text(r):
    w = r.get("would_also_cap") or []
    return ("Even above the PASS line it would be held at CONDITIONAL by: " + "; ".join(w) + ".") if w else ""


ACCESS_PROFILES = {"full": "all available scopes", "read-write": "read and write scopes",
                   "read-only": "read-only scopes", "least-privilege": "the minimum scopes for this use"}


def access_scope(request):
    """v1.4.2: the scopes (or toolsets, permissions) the assessment was made with. Many servers list only the tools
    the granted scopes allow, so the same server can score differently with a narrower or wider set."""
    a = request.get("access_scope")
    if not isinstance(a, dict):
        return None
    profile = str(a.get("profile") or "").strip().lower()
    if profile not in ACCESS_PROFILES:
        return None
    return {"profile": profile, "granted": str(a.get("granted") or "").strip()[:300],
            "narrower": str(a.get("narrower") or "").strip()[:300]}


def scope_text(r):
    """The note that the score holds for this access only: narrower scopes can score higher, wider ones lower."""
    a = r.get("access_scope")
    if not a:
        return ""
    head = f"Scored for the access in this request: {ACCESS_PROFILES[a['profile']]}" + (
        f" ({a['granted']})" if a["granted"] else "") + ". "
    if a["profile"] in ("read-only", "least-privilege"):
        return head + ("Granting wider scopes adds tools and can lower the score; re-assess before adding them.")
    return head + ("The tools and the risk depend on the scopes granted, so a narrower set can score differently"
                   + (f" ({a['narrower']})" if a["narrower"] else "") + ". "
                   "Assess a narrower configuration, such as read-only, as its own request.")


def auth_text(r):
    """The flag for a server whose authentication criteria were not scored, with the assessor's reason."""
    a = r.get("auth_not_scored")
    if not a:
        return ""
    if a["credentials"] == "ambient":
        return ("Sign-in not scored: this local server takes no credentials of its own and acts with the user's own "
                f"file or network access (reason: {a['basis']}). How far that access reaches is rated under AUT-2.")
    return ("Authentication not scored: this server takes no credentials (reason: " + a["basis"] + "). Anyone who can "
            "reach it can use it, and its actions can't be tied to a user.")


OPEN_CAVEAT = "This is not the score."


def open_text(r):
    """'Open questions: up to 74/100 if the 3 unverified items are answered favourably (PASS needs 70).' or ''."""
    oq = r.get("open_questions")
    if not oq:
        return ""
    n = len(oq["criteria"])
    parts = []
    if n:
        parts.append(f"up to {oq['potential_score']}/100 if the {n} unverified criteri{'a are' if n != 1 else 'on is'} "
                     f"answered favourably (PASS needs {r['tier']['pass']})")
    if oq["gates"]:
        parts.append(f"{len(oq['gates'])} gate{'s' if len(oq['gates']) != 1 else ''} still to check ({', '.join(oq['gates'])})")
    return "Open questions: " + "; ".join(parts) + ". " + OPEN_CAVEAT


def gap_text(r):
    """'Gap to PASS: 6.5 points below the PASS line of 80. At strong, each would add: EXP-2 +3.5, ...' or ''."""
    g = r.get("pass_gap")
    if not g:
        return ""
    if g["points"] > 0:
        t = f"Gap to PASS: {g['points']:.1f} points below the PASS line of {g['pass_line']}."
    else:
        t = f"Gap to PASS: the score is at or above the PASS line of {g['pass_line']}; the reasons above hold it at CONDITIONAL."
    if g["criteria"]:
        t += " At strong, each would add: " + ", ".join(f"{c['id']} +{c['points']:.1f}" for c in g["criteria"]) + "."
    return t


DOC_HEAD = ("ID", "Document", "Issuer", "Dated", "Supplied by", "From", "Checks", "Used for")


def doc_row(d):
    checks = "all confirmed" if d["accepted"] else "not used: " + ", ".join(d["failed_checks"]) + " not confirmed"
    who = d["supplied_by"] + (f" ({d['supplier_role']})" if d["supplier_role"] else "")
    return (d["id"], d["title"] + (f" [{d['kind']}]" if d["kind"] else ""), d["issuer"],
            d["dated"] + (f" (valid to {d['valid_until']})" if d["valid_until"] else ""), who, d["obtained_from"],
            checks, ", ".join(d["used_by"]) or "-")


def unverified_text(r):
    """'6% of points' plus any gates that couldn't be checked: an unchecked gate is unverified evidence too."""
    n = sum(1 for g in r.get("gates") or [] if g.get("status") == "unknown")
    return f"{r['unknown_share']}% of points" + (f", {n} gate{'s' if n != 1 else ''} not verified" if n else "")


# ATX heading, thematic break (---, ***, ___), or setext underline (=== or ---)
BLOCK_START = re.compile(r"\s{0,3}(#{1,6}(\s|$)|([-*_])(\s*\3){2,}\s*$|=+\s*$|-+\s*$)")


def md(x, inline=True):
    """Make untrusted text inert in Markdown: no raw HTML, no link or code syntax. Inline values also lose
    line breaks so they cannot start new blocks."""
    t = str(x if x is not None else "")
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    parts = t.split("`")
    if len(parts) % 2 == 0:  # unbalanced backticks: no code spans at all
        parts = ["'".join(parts)]
    out = []
    for i, p in enumerate(parts):
        if i % 2:
            # A code span shows its contents literally (no HTML, links or emphasis), so it is safe as is.
            code = " ".join(p.split("\n")).strip()
            out.append(f"`{code}`" if code else "''")
        else:
            p = p.replace("<", "&lt;")  # "<" is what opens raw HTML; a lone ">" is harmless
            out.append(p.replace("[", "\\[").replace("]", "\\]"))
    t = "".join(out)
    if inline:
        return " ".join(t.split("\n"))
    # A block value keeps its paragraphs, but no line may start a heading or a horizontal rule (or turn the line
    # above into a heading), which would let the text pose as a section of the record. The first character is
    # escaped, so the line still reads the same.
    return "\n".join(re.sub(r"^(\s{0,3})([#=*_-])", r"\1\\\2", ln) if BLOCK_START.match(ln) else ln
                     for ln in t.split("\n"))


def cell(x):
    """md() for a table cell: pipes escaped too."""
    return md(x).replace("|", "\\|")


def safe_url(u):
    """The URL if it is plain http(s), else None. Blocks javascript:, data:, file: and the like."""
    u = str(u or "").strip()
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not p.netloc or any(ord(c) < 33 for c in u):
        return None
    return u


def render_md(f, r):
    s = f.get("server", {})
    q = f.get("request", {})
    a = f.get("assessment", {})
    sm = f.get("summary", {})
    ts = f.get("tools_summary", {})
    L = []
    title = f"{s.get('name', 'MCP server')} {s.get('version', '')}".strip()
    if r["verdict"] == "NOT_ASSESSED":
        sc = r["scope"]
        L += [f"# Gatecheck record: {md(title)}", "",
              f"**{VERDICT_TEXT['NOT_ASSESSED']}.** {REASON_TEXT['out-of-scope']}", "",
              f"Checked {md(a.get('date', ''))} by {md(a.get('assessor', 'n/a'))} | source: {md(s.get('source', ''))} | "
              f"produced by {md(produced_by(r))}", ""]
        if sc.get("what_it_is"):
            L += ["## What it is", md(sc["what_it_is"], inline=False), ""]
        L += ["## Why it is out of scope", md(sc.get("evidence"), inline=False), ""]
        if sc.get("suggested_route"):
            L += ["## Suggested review route", md(sc["suggested_route"], inline=False), ""]
        if q.get("use_case") or q.get("requested_by"):
            L += ["## Request context", f"- Requested by: {md(q.get('requested_by', ''))}; use case: {md(q.get('use_case', ''))}", ""]
        L += ["---", f"Method: Gatecheck scope check. Produced by {md(produced_by(r, True))}. {DISCLAIMER}", "", f"_{ATTRIBUTION}_"]
        return "\n".join(L) + "\n"
    L.append(f"# Gatecheck decision record: {md(title)}")
    L.append("")
    L.append(f"**Verdict: {r['verdict']}** ({verdict_text(r)}). {REASON_TEXT.get(r['verdict_reason'], '')}".rstrip())
    if r["verdict_reason"] == "blocked":
        L.append(f"Blocked by hard-fail gate(s): **{md(', '.join(r['tripped_gates']))}**. Scoring is not meaningful once a gate trips.")
    for fr in r.get("fail_rules") or []:
        L.append(f"{'Also: ' if r['verdict_reason'] == 'blocked' else ''}**{md(fr['title'])}**. {md(fr['text'])}")
    if version_note(f, r):
        L.append(md(version_note(f, r)))
    if a.get("updates"):
        L.append(md(f"This record updates the assessment of {a['updates']} with new evidence or answers to its open questions."))
    L.append(f"Score **{r['score']}/100**. Data classification: **{md(tier_text(r))}**: PASS needs "
             f"{r['tier']['pass']}+, CONDITIONAL needs {r['tier']['conditional']}+. "
             f"Unverified evidence: {md(unverified_text(r))}.")
    if r["capped_because"]:
        L.append("Not a full PASS because: " + md("; ".join(r["capped_because"])) + ".")
    if would_cap_text(r):
        L.append(md(would_cap_text(r)))
    if basis_text(r):
        L.append(md(basis_text(r)))
    if auth_text(r):
        L.append(md(auth_text(r)))
    if scope_text(r):
        L.append(md(scope_text(r)))
    if open_text(r):
        L.append(md(open_text(r)))
    if gap_text(r):
        L.append(md(gap_text(r)))
    if supplied_text(r):
        L.append(md(supplied_text(r)))
    if r["review"]["next_review"]:
        L.append(f"Next re-inspection: **{md(r['review']['next_review'])}** ({md(r['review']['months'])} months).")
    L.append("")
    L.append(f"_{md(with_version(a.get('note'), r))}_")
    L.append("")
    if sm.get("headline") or sm.get("plain_english"):
        L.append("## Summary")
        if sm.get("headline"):
            L.append(f"**{md(sm['headline'])}**")
            L.append("")
        if sm.get("plain_english"):
            L.append(md(sm["plain_english"], inline=False))
        L.append("")
    L.append("## GATECHECK scorecard")
    L.append("")
    L.append("| | Area | Status | Score |")
    L.append("|---|---|---|---|")
    for ar in r["areas"]:
        pct = "n/a" if ar["pct"] is None else f"{ar['pct']}%"
        flag = " (some evidence not verified)" if ar["has_unknown"] and ar["status"] not in ("blocked", "unknown") else ""
        L.append(f"| **{cell(ar['letter'])}** | {cell(ar['title'])} | {AREA_ICON[ar['status']]} {ar['status']}{flag} | {pct} |")
    L.append("")
    L.append("## Hard-fail gates")
    L.append("")
    L.append("| Gate | Check | Result | Evidence |")
    L.append("|---|---|---|---|")
    for g in r["gates"]:
        L.append(f"| {cell(g['id'])} | {cell(g['title'])} | {GATE_ICON[g['status']]} | {cell(g['evidence'] or '')} |")
    L.append("")
    if r["conditions"]:
        main, extra = split_conditions(r["conditions"])
        L.append("## " + cond_heading(r))
        L.append("")
        L.append("| # | Priority | Condition | Ref | Owner | Due |")
        L.append("|---|---|---|---|---|---|")
        for i, c in enumerate(main, 1):
            L.append(f"| {i} | {cell(c['priority'])} | {cell(c['text'])} | {cell(c['source'])} | | |")
        L.append("")
        if any(c["priority"] == "setup" for c in main):
            L.append(SETUP_NOTE)
            L.append("")
        if extra:
            L.append("Further hardening (optional):")
            L += [f"- {md(c['text'])} ({md(c['source'])})" for c in extra]
            L.append("")
    if r.get("conditions_after_gates"):
        L.append("Also needed once the blocking issues are fixed:")
        L += [f"- {md(c['text'])} ({md(c['source'])})" for c in r["conditions_after_gates"]]
        L.append("")
    if r["tripped_gates"]:
        L.append("### Blocking issues")
        for g in r["gates"]:
            if g["status"] == "tripped":
                L.append(f"- **{md(g['id'])} {md(g['title'])}**: {md(g['evidence'])} To clear: {md(g['clears_when'])}")
        L.append("")
    if sm.get("risks"):
        L.append("## Key risks")
        L += [f"- {md(x)}" for x in sm["risks"]]
        L.append("")
    if sm.get("strengths"):
        L.append("## Strengths")
        L += [f"- {md(x)}" for x in sm["strengths"]]
        L.append("")
    if sm.get("alternatives"):
        L.append("## Safer alternatives")
        L += [f"- {md(x)}" for x in sm["alternatives"]]
        L.append("")
    if r.get("supplied_evidence"):
        L.append("## Supplied evidence")
        L.append("")
        L.append(SUPPLIED_NOTE)
        L.append("")
        L.append("| " + " | ".join(DOC_HEAD) + " |")
        L.append("|" + "---|" * len(DOC_HEAD))
        for d in r["supplied_evidence"]:
            L.append("| " + " | ".join(cell(x) for x in doc_row(d)) + " |")
        L.append("")
    if r.get("assisted_checks"):
        L.append("## Checks you can run to settle open items")
        L += [f"{i}. **{md(c['check'])}**" + (f" {md(c['how'])}" if c["how"] else "")
              + (f" (settles {md(c['settles'])})" if c["settles"] else "") for i, c in enumerate(r["assisted_checks"], 1)]
        L.append("")
    L.append("## Tool inventory")
    if ts.get("captured"):
        caps = ts.get("capabilities") or {}
        L.append(f"{md(ts.get('total', 0))} tools captured. " + ", ".join(f"{md(k)}: {md(v)}" for k, v in caps.items()) + ".")
        if ts.get("capture_note"):
            L.append("")
            L.append(md(ts["capture_note"]))
        if ts.get("capability_note"):
            L.append("")
            L.append("Capability counts corrected by the assessor: " + md(ts["capability_note"]))
        if ts.get("manifest_fingerprint"):
            L.append(f"Baseline fingerprint: `{md(ts['manifest_fingerprint'])}`")
        for fl in ts.get("flagged") or []:
            L.append(f"- {md(fl)}")
    else:
        L.append("Tool definitions were not captured. Gate E and drift monitoring depend on capturing them.")
    L.append("")
    if r["vendor_questions"]:
        L.append("## Questions for the vendor or maintainer")
        L += [f"{i}. {md(x)}" for i, x in enumerate(r["vendor_questions"], 1)]
        L.append("")
    L.append("## Re-inspection plan")
    for x in r["review"]["reasons"]:
        L.append(f"- {md(x)}")
    L.append("- Re-inspect immediately if any of these happen:")
    L += [f"  - {md(x)}" for x in r["review"]["event_triggers"]]
    L.append("")
    L.append("## Criteria detail")
    L.append("")
    L.append("| ID | Criterion | Weight | Rating | Evidence |")
    L.append("|---|---|---|---|---|")
    for c in r["criteria"]:
        L.append(f"| {cell(c['id'])} | {cell(c['title'])} | {cell(c['weight'])} | {cell(c['rating'])} | {cell(c['evidence'] or '')} |")
    L.append("")
    links = [l for l in (f.get("evidence_links") or []) if isinstance(l, dict) and l.get("url")]
    if links:
        L.append("## Evidence")
        for l in links:
            u = safe_url(l["url"])
            label = md(l.get("label") or l["url"])
            if u:
                # percent-encode anything that could end the link early and start a new one
                for ch, enc in (("(", "%28"), (")", "%29"), ("[", "%5B"), ("]", "%5D"), ("<", "%3C"), (">", "%3E")):
                    u = u.replace(ch, enc)
                L.append(f"- [{label}]({u})")
            else:
                L.append(f"- {label} (link removed: not an http(s) URL)")
        L.append("")
    L.append("## Request context")
    L.append(f"- Requested by: {md(q.get('requested_by', ''))}; business owner: {md(q.get('business_owner', ''))}")
    L.append(f"- Use case: {md(q.get('use_case', ''))}")
    L.append(f"- AI clients: {md(', '.join(map(str, q.get('clients') or [])))}; users: {md(q.get('users', ''))}")
    L.append(f"- Systems/data: {md(', '.join(map(str, q.get('systems') or [])))}; write access needed: {md(q.get('write_needed'))}")
    if q.get("assumptions"):
        L.append("- Assumed (not stated by the requester): " + "; ".join(md(x) for x in q["assumptions"]))
    for ca in client_auth(q):
        L.append(f"- Sign-in from {md(ca['client'])}: {md(ca['route'])}" + (f" ({md(ca['result'])})" if ca["result"] else ""))
    L.append("")
    L.append("---")
    L.append(f"Assessed {md(a.get('date', ''))} by {md(a.get('assessor', 'n/a'))} | evidence level: {md(a.get('evidence_level', 'n/a'))} | "
             f"server type: {md(r['archetype']['label'])} | source: {md(s.get('source', ''))}")
    L.append("")
    L.append(f"Method: GATECHECK rubric. Produced by {md(produced_by(r, True))}. {DISCLAIMER}"
             + (f" {SUPPLIED_NOTE}" if r.get("relies_on_supplied") else ""))
    L.append("")
    L.append(f"_{ATTRIBUTION}_")
    return "\n".join(L) + "\n"

# Metomic wordmark, from the Metomic Product design system (paints in currentColor). Inline SVG, so the
# report still loads nothing from outside and the Content-Security-Policy below is unchanged.
WORDMARK = ('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 235 31" fill="none" class="wordmark" role="img" aria-label="Metomic"><path d="M81.672 16.7335L79.0466 23.9894H78.6715L76.0028 16.7335L69.0643 0.0578613H62.1401V30.4231H67.0303V12.478L66.7562 7.40033H67.1601L68.9777 12.478L75.8297 28.6055H81.7153L88.5096 12.478L90.4137 7.40033H90.7311L90.558 12.478V30.4231H95.4049V0.0578613H88.4663L81.672 16.7335Z" fill="currentColor"></path><path d="M120.202 17.2385C120.202 11.0789 115.947 7.44373 109.873 7.44373C103.166 7.44373 98.9968 12.1608 98.9968 19.1426C98.9968 26.1245 102.488 30.8848 109.917 30.8848C115.99 30.8848 120.029 27.8988 120.029 23.2683V22.8644H115.182V23.225C115.182 25.259 113.725 26.5284 109.974 26.5284C105.257 26.5284 103.772 24.4367 103.584 20.3255H119.942C120.072 19.6475 120.216 18.4214 120.216 17.2385H120.202ZM103.613 17.051C103.887 13.56 105.517 11.5694 109.773 11.5694C113.624 11.5694 115.716 13.1994 115.528 17.051H103.613Z" fill="currentColor"></path><path d="M130.53 2.32315H126.765L125.727 7.89131H121.875V11.9737H125.64V23.485C125.64 28.5627 128.266 30.4236 133.3 30.4236C134.844 30.4236 136.387 30.2361 137.339 30.0197V26.0383H134.57C131.54 26.0383 130.53 25.6344 130.53 23.2687V11.9881H137.325V7.90574H130.53V2.32315Z" fill="currentColor"></path><path d="M150.163 7.44373C143.225 7.44373 138.926 12.1608 138.926 19.1426C138.926 26.1245 143.225 30.8848 150.163 30.8848C157.102 30.8848 161.228 26.1677 161.228 19.1426C161.228 12.1175 157.059 7.44373 150.163 7.44373ZM150.163 26.5284C145.403 26.5284 143.73 24.2203 143.73 19.1426C143.73 14.0649 145.403 11.8002 150.163 11.8002C154.924 11.8002 156.51 14.1082 156.51 19.1426C156.51 24.1771 154.88 26.5284 150.163 26.5284Z" fill="currentColor"></path><path d="M192.674 7.44373C188.231 7.44373 185.923 9.75177 184.885 12.1175H184.755C183.673 9.26131 181.221 7.44373 177.283 7.44373C172.984 7.44373 170.618 9.7085 169.58 12.1175H169.392V7.90534H164.906V30.4232H169.796V17.2818C169.796 13.1994 171.513 11.6559 175.234 11.6559C179.317 11.6559 180.543 13.3292 180.543 17.3683V30.4232H185.433V17.325C185.433 13.1994 187.15 11.6559 190.871 11.6559C194.954 11.6559 196.18 13.3292 196.18 17.3683V30.4232H201.07V16.2864C201.07 11.1654 198.488 7.44373 192.689 7.44373H192.674Z" fill="currentColor"></path><path d="M210.345 7.7608H205.455V30.4229H210.345V7.7608Z" fill="currentColor"></path><path d="M210.302 5.04901V0.0578613H205.412L205.455 5.04901H210.302Z" fill="currentColor"></path><path d="M234.912 16.9208V16.5168C234.912 11.1218 230.83 7.45776 224.901 7.45776C217.832 7.45776 213.707 12.1748 213.707 19.1999C213.707 26.2251 217.688 30.9421 224.728 30.9421C230.801 30.9421 234.926 27.2204 234.926 21.8831V21.4791H230.079V21.7532C230.079 25.0566 228.363 26.5136 224.598 26.5136C220.241 26.5136 218.568 24.1045 218.568 19.2144C218.568 14.3242 220.241 11.8719 224.598 11.8719C228.363 11.8719 230.079 13.3721 230.079 16.6755V16.9496H234.926L234.912 16.9208Z" fill="currentColor"></path><path d="M25.9038 0.0578613L22.9034 6.04436L19.9029 0.0578613H15.8061L0.558594 30.4375H45.2337L30.0006 0.0578613H25.9038ZM5.53532 27.3649L17.8401 2.81309L21.1723 9.46315L12.1998 27.3649H5.53532ZM15.633 27.3649L22.8889 12.8819L30.1449 27.3649H15.6186H15.633ZM33.5925 27.3649L24.62 9.46315L27.9522 2.81309L40.2714 27.3649H33.6069H33.5925Z" fill="currentColor"></path></svg>''')

# Light Metomic branding: Exosphere violet for accents, warm neutrals, Clash Grotesk for headings when it is
# installed on the reader's machine (the font file is not bundled). Verdict colours stay as they are.
CSS = """
:root{--pass:#137333;--pass-bg:#e6f4ea;--cond:#9a5b00;--cond-bg:#fef3e0;--fail:#b3261e;--fail-bg:#fce8e6;
--ink:#1a1a1a;--muted:#5c5c5c;--line:#e5e3dd;--soft:#f2f3ee;--canvas:#fafaf7;--brand:#5c4db3;--brand-soft:#efeafa;
--pass-line:#81c995;--cond-line:#e0a526;--fail-line:#f28b82;--brand-line:#c9c0ee;
--display:"Clash Grotesk",system-ui,-apple-system,"Segoe UI",sans-serif}
*{box-sizing:border-box}body{font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);margin:0;background:var(--canvas);border-top:3px solid var(--brand)}
main{max-width:980px;margin:0 auto;padding:22px 32px 40px}
.brand{display:flex;align-items:center;gap:10px;margin:0 0 18px;padding-bottom:12px;border-bottom:1px solid var(--line)}
.brand .wordmark{height:15px;width:auto;color:var(--ink)}.brand .product{font-family:var(--display);font-weight:500;
font-size:13px;color:var(--brand);padding-left:10px;border-left:1px solid var(--line)}
h1,h2,h3,.banner .v,.card .l{font-family:var(--display)}h1{font-size:23px;font-weight:600;letter-spacing:-.01em;margin:0 0 4px}
a{color:var(--brand)}table{background:#fff}h2{font-size:16px;margin:30px 0 10px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);font-size:12.5px}.banner{display:flex;gap:18px;align-items:center;border-radius:10px;padding:16px 20px;margin:16px 0 10px}
.banner .v{font-size:26px;font-weight:800;letter-spacing:.5px}.banner .s{font-size:13px}
.NOT_ASSESSED{background:#f1f3f4;color:var(--ink)}.PASS{background:var(--pass-bg);color:var(--pass)}.CONDITIONAL{background:var(--cond-bg);color:var(--cond)}.FAIL{background:var(--fail-bg);color:var(--fail)}
.banner .score{margin-left:auto;text-align:right;min-width:220px}.banner .score b{font-size:28px}
.plain{background:var(--brand-soft);border-left:4px solid var(--brand);padding:12px 16px;border-radius:4px}
ul{margin:6px 0 6px 20px;padding:0}
code{font-size:12px;background:var(--soft);padding:1px 4px;border-radius:3px;word-break:break-all}
.foot{margin-top:28px;font-size:11.5px;color:var(--muted);border-top:1px solid var(--line);padding-top:10px}

/* Status pills: always a word (and a mark where there is one) as well as a colour, so they survive greyscale. */
.pill{display:inline-block;padding:1px 8px;border-radius:10px;border:1px solid var(--line);background:#fff;color:var(--muted);
font-size:11.5px;font-weight:600;line-height:1.5;white-space:nowrap}
.pill.ok{background:var(--pass-bg);border-color:var(--pass-line);color:var(--pass)}
.pill.warn{background:var(--cond-bg);border-color:var(--cond-line);color:var(--cond)}
.pill.unk{background:#fff;border:1px dashed var(--cond);color:var(--cond)}
.pill.bad{background:var(--fail-bg);border-color:var(--fail-line);color:var(--fail);font-weight:700}
.pill.info{background:var(--brand-soft);border-color:var(--brand-line);color:var(--brand)}
.pill.quiet{background:var(--soft);font-weight:500}
.pill.none{background:transparent;border-style:dashed;font-weight:500}
.pill.zero{background:transparent;border-color:var(--line);color:var(--muted);font-weight:500}

/* At a glance: the record's key counts in one row under the verdict. */
.glance{display:grid;grid-template-columns:max-content minmax(0,.85fr) minmax(0,.85fr) minmax(0,1fr) minmax(0,1.45fr) minmax(0,1.35fr);border:1px solid var(--line);border-radius:10px;
background:var(--line);gap:1px;margin:0 0 14px;overflow:hidden}
.glance .g{padding:9px 12px;min-width:0;background:#fff}
.glance .k{font-size:10.5px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);margin-bottom:3px}
.glance .n{font-family:var(--display);font-size:20px;font-weight:700;line-height:1.15}.glance .n.zero{color:var(--muted);font-weight:500}
.glance .n.req{color:var(--fail)}.glance .n.set{color:var(--brand)}
.glance .x{font-size:12.5px;font-weight:600;line-height:1.35;overflow-wrap:anywhere}.glance .x small{font-weight:400;color:var(--muted);font-size:11.5px}
.glance .pill{margin:0 3px 3px 0}.glance .g:first-child .x{white-space:nowrap}
@media (max-width:1000px){.glance{grid-template-columns:repeat(3,minmax(0,1fr))}.glance .g:first-child .x{white-space:normal}}
.notes{border-left:3px solid var(--line);padding:1px 0 1px 12px;margin:0 0 6px}.notes p{margin:5px 0;font-size:12.5px}

/* How to read this: legends, definitions and method notes the renderer writes itself (never text from the findings).
   One treatment everywhere: muted, italic, a little smaller, led by an (i) mark, so guidance reads as secondary to
   the record's data in colour, greyscale and print. */
.guide{color:var(--muted);font-size:12px;font-style:italic;font-weight:400}
.guide::before{content:"ⓘ";font-style:normal;font-weight:700;font-size:1.15em;color:var(--brand);margin-right:.35em}
p.guide,div.guide{margin:2px 0 10px}.guide b{font-weight:600}
.banner .guide{color:var(--muted);margin:2px 0 0}.banner .guide .s{font-size:12px}
.foot .guide{font-size:11.5px}

/* Scorecard: one card per area, with a bar for points earned out of points possible. */
.cards{display:grid;grid-template-columns:repeat(9,1fr);gap:6px;margin-top:8px}
.card{border:1px solid var(--line);border-radius:8px;padding:8px 6px 9px;text-align:center;background:#fff}
.card .l{font-size:24px;font-weight:800}.card .t{font-size:10.5px;color:var(--muted);min-height:28px}
.card .p{font-size:12px;font-weight:600}
.card .bar{height:5px;border-radius:3px;background:rgba(0,0,0,.09);margin:6px 4px 0;overflow:hidden}
.card .bar i{display:block;height:100%;background:var(--muted)}
.card.good{border-color:var(--pass-line);background:var(--pass-bg)}.card.good .bar i{background:var(--pass)}
.card.attention{border-color:#fbbc04;background:var(--cond-bg)}.card.attention .bar i{background:var(--cond)}
.card.poor,.card.blocked{border-color:var(--fail-line);background:var(--fail-bg)}.card.poor .bar i,.card.blocked .bar i{background:var(--fail)}
.card.unknown{background:#f1f3f4}
.card.na{border-style:dashed;background:transparent;color:var(--muted)}
.card.na .bar{background:repeating-linear-gradient(135deg,rgba(0,0,0,.14) 0 2px,transparent 2px 5px)}
.card.blocked .bar{background:repeating-linear-gradient(135deg,var(--fail-line) 0 2px,transparent 2px 5px)}

/* Tables. A coloured edge and a light tint mark the rows that need attention. */
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:var(--soft);font-size:11.5px}td:first-child,td.ref,td.nw{white-space:nowrap}
td.id{font-weight:600}td.num{text-align:right;color:var(--muted)}
tr.flag-bad td{background:#fff6f5}tr.flag-bad td:first-child{box-shadow:inset 4px 0 0 var(--fail)}
tr.flag-warn td{background:#fffaf0}tr.flag-warn td:first-child{box-shadow:inset 4px 0 0 var(--cond-line)}
tr.area td{background:var(--soft);font-size:11.5px;color:var(--muted);padding:5px 9px;white-space:normal}
tr.area b{font-family:var(--display);font-size:13px;color:var(--ink);margin-right:6px}tr.area .ap{float:right;font-weight:600}
.tally{margin:0 0 8px}.tally .pill{margin-right:4px}

/* Conditions, grouped by priority: required first and strongest, recommended quietest. */
.cgroup{margin:0 0 16px;border-left:4px solid var(--line);padding-left:12px}
.cgroup h3{font-size:13.5px;font-weight:600;margin:0 0 6px;display:flex;align-items:center;gap:8px}
.cgroup h3 .ct{font-family:inherit;font-size:11.5px;font-weight:700;min-width:22px;text-align:center;padding:1px 7px;border-radius:10px;
background:var(--soft);color:var(--muted)}
.cgroup.req{border-left-color:var(--fail)}.cgroup.req h3{color:var(--fail)}.cgroup.req h3 .ct{background:var(--fail);color:#fff}
.cgroup.req th{background:var(--fail-bg)}.cgroup.req td.ctext{font-size:13px}
.cgroup.set{border-left-color:var(--brand)}.cgroup.set h3{color:var(--brand)}.cgroup.set h3 .ct{background:var(--brand);color:#fff}
.cgroup.set th{background:var(--brand-soft)}
.cgroup.rec h3{color:var(--muted)}.cgroup.rec td{color:#444}.cgroup.rec table{font-size:12px}
.cgroup p.meta{margin:0 0 8px}.cgroup table+p.meta{margin:12px 0 4px}
table.conds th:nth-child(1){width:34px}table.conds th:nth-child(2){width:108px}table.conds th:nth-child(4){width:84px}
table.conds th:nth-child(5),table.conds th:nth-child(6){width:64px}
.after{border-left:4px solid var(--line);padding:2px 0 2px 12px;margin:0 0 16px}.after p{margin:0 0 4px}

/* Risks beside strengths. */
.two{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:26px}
.panel{background:#fff;border:1px solid var(--line);border-top:3px solid var(--line);border-radius:6px;padding:12px 16px 10px}
.panel h2{margin:0 0 8px;border:0;padding:0}.panel.risk{border-top-color:var(--fail)}.panel.risk h2{color:var(--fail)}
.panel.strength{border-top-color:var(--pass)}.panel.strength h2{color:var(--pass)}.panel li{margin-bottom:4px}

/* Reference sections can be folded on screen; they start open and are always printed in full. */
details>summary{cursor:pointer;margin:30px 0 10px;padding-bottom:4px;border-bottom:1px solid var(--line);color:var(--muted)}
details>summary h2{display:inline;margin:0;padding:0;border:0;color:var(--ink)}

@media print{body{background:#fff}main{padding:0;max-width:none}h2,h3,summary,tr.area,tr.h{break-after:avoid}
tr,li,.card,.panel,.glance,.banner{break-inside:avoid}
.banner,.cards,.card,.plain,.pill,.glance,.cgroup,.cgroup h3 .ct,.panel,th,td,.bar,.bar i{-webkit-print-color-adjust:exact;print-color-adjust:exact}
details>summary{list-style:none;cursor:auto}details>summary::-webkit-details-marker{display:none}
details::details-content{content-visibility:visible;display:block}}
@media screen and (max-width:760px){main{padding:16px 16px 32px}.cards{grid-template-columns:repeat(3,1fr)}.two{grid-template-columns:1fr}
.banner{flex-direction:column;align-items:flex-start}.banner .score{margin-left:0;text-align:left;min-width:0}
.glance{grid-template-columns:repeat(2,minmax(0,1fr))}}
/* Phone width: each table row becomes a small card, so nothing scrolls sideways. */
@media screen and (max-width:640px){table.rows,table.rows tbody,table.rows tr,table.rows td{display:block;width:auto}
table.rows{background:transparent;border:0}table.rows tr.h{display:none}
table.rows tr{background:#fff;border:1px solid var(--line);border-radius:6px;margin:0 0 8px;padding:8px 10px}
table.rows td{border:0;padding:2px 0;white-space:normal;background:transparent!important;box-shadow:none!important;text-align:left}
table.rows td:empty{display:none}
table.rows td[data-l]::before{content:attr(data-l);display:block;font-size:10.5px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
table.rows td.in{display:inline-block;margin-right:8px}table.rows td.in[data-l]::before{display:inline;margin-right:4px}
table.conds td.ref{display:block}
table.rows td.blank:empty{display:inline-block;width:46%;margin:6px 3% 0 0;border-bottom:1px solid var(--line);min-height:20px}
table.rows tr.flag-bad{border-left:4px solid var(--fail);background:#fff6f5}table.rows tr.flag-warn{border-left:4px solid var(--cond-line);background:#fffaf0}
table.rows tr.area{background:var(--soft);padding:5px 10px;margin-top:14px}
table.kv,table.kv tbody,table.kv tr,table.kv th,table.kv td{display:block;width:auto}table.kv th{border-bottom:0}table.kv td{border-top:0}
.cgroup{padding-left:10px}}
"""


# The CSP blocks scripts, remote loads and forms outright, as a second line of defence behind escaping.
# Shared with the library page (library.py render_index_html), so both pages carry the same policy.
HEAD_META = ("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; "
             "img-src data:; base-uri 'none'; form-action 'none'\">"
             "<meta name='referrer' content='no-referrer'>"
             "<meta name='viewport' content='width=device-width,initial-scale=1'>")


def esc(x):
    return html.escape(str(x if x is not None else ""))


def rich(x):
    """esc() plus `code` spans as <code>: for evidence and conditions, which often quote code."""
    parts = str(x if x is not None else "").split("`")
    if len(parts) % 2 == 0:
        return esc("'".join(parts))
    return "".join(f"<code>{esc(p)}</code>" if i % 2 and p.strip() else esc(p) for i, p in enumerate(parts))


def ul(items):
    return "<ul>" + "".join(f"<li>{rich(i)}</li>" for i in items) + "</ul>" if items else "<p class='meta'>None recorded.</p>"


# Layout helpers for the HTML record. A status is always shown as its word (the same word the record used before)
# inside a coloured pill, so it reads the same in colour, in greyscale and aloud. The CSS class always comes from
# these tables, never from the findings.
GATE_PILL = {"clear": "ok", "unknown": "unk", "tripped": "bad"}
RATING_PILL = {"strong": "ok", "partial": "warn", "weak": "bad", "unknown": "unk", "na": "none"}
PRIORITY_STYLE = {"required": ("req", "bad"), "setup": ("set", "info")}  # anything else: ("rec", "quiet")
ROW_FLAG = {"tripped": "flag-bad", "weak": "flag-bad", "unknown": "flag-warn"}
GATE_TALLY = (("clear", "clear"), ("unknown", "not verified"), ("tripped", "tripped"))
CARD_CLASS = {"good": "good", "attention": "attention", "poor": "poor", "blocked": "blocked", "unknown": "unknown"}


def guide(text, tag="span"):
    """Guidance the renderer writes itself (a legend, a definition, a method note), shown in the one 'how to read
    this' style. Only ever called with the renderer's own strings: text from the findings never gets this class."""
    return f"<{tag} class='guide'>{esc(text)}</{tag}>"


def pill(text, kind):
    return f"<span class='pill {kind}'>{esc(text)}</span>"


def row_open(status):
    """A table row, marked when its status needs attention (tripped or weak: red edge; unknown: amber edge)."""
    return f"<tr class='{ROW_FLAG[status]}'>" if status in ROW_FLAG else "<tr>"


def gate_tally(r):
    """'8 clear', '1 not verified', '0 tripped' as pills. A count of zero is greyed out."""
    out = []
    for status, word in GATE_TALLY:
        n = sum(1 for g in r.get("gates") or [] if g.get("status") == status)
        out.append(pill(f"{n} {word}", GATE_PILL[status] if n else "zero"))
    return "".join(out)


def priority_group(c):
    return c["priority"] if c["priority"] in PRIORITY_STYLE else "recommended"


def not_scored_ids(r):
    """Criteria left out of the score (rather than rated not applicable by the assessor): the same ones the
    'Evidence basis' and 'not scored' lines under the verdict talk about."""
    ids = set((r.get("evidence_basis") or {}).get("not_scored") or [])
    if r.get("auth_not_scored"):
        ids |= {c["id"] for c in r["criteria"] if c.get("area") == "AUT" and c["rating"] == "na"}
    return ids


def glance(f, r):
    """The strip under the verdict: counts and dates the record already holds, gathered in one row."""
    a = f.get("assessment", {})
    main, _ = split_conditions(r["conditions"])
    req = sum(1 for c in main if priority_group(c) == "required")
    sett = sum(1 for c in main if priority_group(c) == "setup")

    def count(n, cls):
        return f"<div class='n {cls if n else 'zero'}'>{n}</div>"

    rv = r["review"]
    nxt = (f"{esc(rv['next_review'])} <small>({esc(rv['months'])} months)</small>" if rv["next_review"]
           else "Re-assess on resubmission")
    cells = (
        ("Hard-fail gates", f"<div class='x'>{gate_tally(r)}</div>"),
        ("Required actions" if r["verdict"] == "FAIL" else "Required conditions", count(req, "req")),
        ("Deployment settings", count(sett, "set")),
        ("Data classification", f"<div class='x'>{esc(r['tier']['label'])}</div>"),
        # A line may break after each '+' (desk+source+live-tools) rather than mid-word. <wbr> is not text.
        ("Evidence level", f"<div class='x'>{esc(a.get('evidence_level', 'n/a')).replace('+', '+<wbr>')}</div>"),
        ("Next re-inspection", f"<div class='x'>{nxt}</div>"),
    )
    return "<div class='glance'>" + "".join(f"<div class='g'><div class='k'>{k}</div>{v}</div>" for k, v in cells) + "</div>"


def conditions_html(r):
    """The conditions as up to three blocks (required, deployment settings, recommended), numbered straight through
    as before so 'condition 6' still means the same row."""
    main, extra = split_conditions(r["conditions"])
    numbered = list(enumerate(main, 1))
    names = (("required", "Required" if r["verdict"] == "FAIL" else "Required before go-live"),
             ("setup", "Deployment settings"), ("recommended", "Recommended"))
    H = []
    for key, name in names:
        rows = [(i, c) for i, c in numbered if priority_group(c) == key]
        if not rows:
            continue
        row_cls, pill_cls = PRIORITY_STYLE.get(key, ("rec", "quiet"))
        H.append(f"<div class='cgroup {row_cls}'><h3>{name} <span class='ct'>{len(rows)}</span></h3>")
        if key == "setup":
            H.append(guide(SETUP_NOTE, "p"))
        H.append("<table class='rows conds'><tr class='h'><th>#</th><th>Priority</th><th>Condition</th><th>Ref</th>"
                 "<th>Owner</th><th>Due</th></tr>")
        for i, c in rows:
            H.append(f"<tr class='{row_cls}'><td class='in num'>{i}</td><td class='in'>{pill(c['priority'], pill_cls)}</td>"
                     f"<td class='ctext'>{rich(c['text'])}</td><td class='ref in' data-l='Ref'>{esc(c['source'])}</td>"
                     "<td class='blank' data-l='Owner'></td><td class='blank' data-l='Due'></td></tr>")
        H.append("</table>")
        if key == "recommended" and extra:
            H.append("<p class='guide'><b>Further hardening (optional):</b></p><ul class='meta'>" +
                     "".join(f"<li>{rich(c['text'])} ({esc(c['source'])})</li>" for c in extra) + "</ul>")
        H.append("</div>")
    return "".join(H)


def render_html(f, r):
    s = f.get("server", {})
    q = f.get("request", {})
    a = f.get("assessment", {})
    sm = f.get("summary", {})
    ts = f.get("tools_summary", {})
    title = f"{s.get('name', 'MCP server')} {s.get('version', '')}".strip()
    v = r["verdict"]
    H = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>" + HEAD_META +
         f"<title>Gatecheck: {esc(title)} - {v}</title><style>{CSS}</style></head><body><main>"
         f"<header class='brand'>{WORDMARK}<span class='product'>Gatecheck for MCP</span></header>"]
    if v == "NOT_ASSESSED":
        sc = r["scope"]
        H.append(f"<h1>Gatecheck record: {esc(title)}</h1>")
        H.append(f"<div class='meta'>Checked {esc(a.get('date', ''))} by {esc(a.get('assessor', 'n/a'))} · source: {esc(s.get('source', ''))} · "
                 f"produced by {esc(produced_by(r))}</div>")
        H.append(f"<div class='banner NOT_ASSESSED'><div><div class='v'>NOT ASSESSED</div><div class='s'><b>{esc(VERDICT_TEXT[v])}.</b> "
                 f"{esc(REASON_TEXT['out-of-scope'])}</div></div></div>")
        if sc.get("what_it_is"):
            H.append(f"<h2>What it is</h2><p>{esc(sc['what_it_is'])}</p>")
        H.append(f"<h2>Why it is out of scope</h2><p>{esc(sc.get('evidence'))}</p>")
        if sc.get("suggested_route"):
            H.append(f"<h2>Suggested review route</h2><p>{esc(sc['suggested_route'])}</p>")
        if q.get("use_case") or q.get("requested_by"):
            H.append(f"<h2>Request context</h2><p>Requested by {esc(q.get('requested_by'))}. Use case: {esc(q.get('use_case'))}</p>")
        H.append(f"<div class='foot'><span class='guide'>Method: Gatecheck scope check. Produced by {esc(produced_by(r, True))}, {esc(r['scored_at'])}. "
                 f"{esc(DISCLAIMER)}<br>{esc(ATTRIBUTION)}</span></div></main></body></html>")
        return "".join(H)
    H.append(f"<h1>Gatecheck decision record: {esc(title)}</h1>")
    H.append(f"<div class='meta'>{esc(with_version(a.get('note'), r))}</div>")
    nxt = (f"Next re-inspection <b>{esc(r['review']['next_review'])}</b> ({r['review']['months']} months)"
           if r["review"]["next_review"] else "Re-assess on resubmission")
    capped = ("<div class='s'>Not a full PASS because: " + esc("; ".join(r["capped_because"])) + "</div>") if r["capped_because"] else ""
    rules = "".join(f"<div class='s'><b>{esc(fr['title'])}.</b> {rich(fr['text'])}</div>" for fr in r.get("fail_rules") or [])
    vnote = f"<div class='s'>{esc(version_note(f, r))}</div>" if version_note(f, r) else ""
    if a.get("updates"):
        vnote += (f"<div class='s'>Updates the assessment of {esc(a['updates'])} with new evidence or answers to its "
                  "open questions.</div>")
    H.append(f"<div class='banner {v}'><div><div class='v'>{v}</div><div class='s'><b>{esc(verdict_text(r))}.</b> "
             f"{esc(REASON_TEXT.get(r['verdict_reason'], ''))}</div>{rules}{capped}{vnote}<div class='s'>{nxt}</div></div>"
             + (f"<div class='score'><b>BLOCKED</b><div class='s'>Hard-fail gate(s): {esc(', '.join(r['tripped_gates']))}</div>"
                if r["verdict_reason"] == "blocked" else f"<div class='score'><b>{r['score']}</b>/100")
             + f"<div class='s'>Data classification: {esc(tier_text(r))}</div>"
             f"<div class='guide'><span class='s'>PASS needs {r['tier']['pass']}+</span><br>"
             f"<span class='s'>CONDITIONAL needs {r['tier']['conditional']}+</span></div>"
             f"<div class='s'>Unverified: {esc(unverified_text(r))}</div></div></div>")
    H.append(glance(f, r))
    # Each note is data about this record; the standing caveats inside two of them are guidance, split off unchanged.
    notes = [(x, "") for x in (would_cap_text(r), basis_text(r), auth_text(r), scope_text(r)) if x]
    if open_text(r):
        notes.append((open_text(r)[:-len(OPEN_CAVEAT)].rstrip(), OPEN_CAVEAT))
    if gap_text(r):
        notes.append((gap_text(r), ""))
    if supplied_text(r):
        notes.append((supplied_text(r)[:-len(SUPPLIED_NOTE)].rstrip(), SUPPLIED_NOTE))
    if notes:
        H.append("<div class='notes'>" + "".join(f"<p>{esc(x)}" + (f" {guide(g)}" if g else "") + "</p>"
                                                 for x, g in notes) + "</div>")
    if sm.get("headline") or sm.get("plain_english"):
        H.append("<h2>Summary</h2><div class='plain'>")
        if sm.get("headline"):
            H.append(f"<p><b>{esc(sm['headline'])}</b></p>")
        if sm.get("plain_english"):
            H.append("".join(f"<p>{rich(p)}</p>" for p in str(sm["plain_english"]).split("\n\n")))
        H.append("</div>")
    H.append("<h2>GATECHECK scorecard</h2>" + guide("✔ good (≥80%) · ! needs attention (50-79%) · ✖ poor or blocked by a gate · "
                                                    "? not verified (a trailing ? means some evidence in that area is missing "
                                                    "and was scored as zero)", "p") + "<div class='cards'>")
    for ar in r["areas"]:
        pct = "n/a" if ar["pct"] is None else f"{ar['pct']}%"
        if ar["status"] == "blocked":
            pct = "GATE"
        mark = AREA_ICON[ar["status"]] + ("?" if ar["has_unknown"] and ar["status"] not in ("blocked", "unknown") else "")
        # The bar is points earned out of points possible. An area that was not scored gets a dashed card and a
        # hatched bar, so it cannot be mistaken for an area that scored zero; an area blocked by a gate shows no
        # percentage, so its bar is hatched red rather than filled.
        fill = 0 if ar["pct"] is None or ar["status"] == "blocked" else max(0, min(100, int(ar["pct"])))
        H.append(f"<div class='card {CARD_CLASS.get(ar['status'], 'na')}' title='{esc(ar['question'])}'>"
                 f"<div class='l'>{esc(ar['letter'])}</div><div class='t'>{esc(ar['title'])}</div>"
                 f"<div class='p'>{mark} {pct}</div><div class='bar'><i style='width:{fill}%'></i></div></div>")
    H.append("</div>")
    if r["conditions"]:
        H.append("<h2>" + esc(cond_heading(r)) + "</h2>" + conditions_html(r))
    if r.get("conditions_after_gates"):
        H.append("<div class='after'><p><b>Also needed once the blocking issues are fixed:</b></p><ul>" +
                 "".join(f"<li>{rich(c['text'])} ({esc(c['source'])})</li>" for c in r["conditions_after_gates"]) + "</ul></div>")
    H.append(f"<h2>Hard-fail gates</h2><p class='tally'>{gate_tally(r)}</p>"
             "<table class='rows gates'><tr class='h'><th>Gate</th><th>Result</th><th>Check</th><th>Evidence</th></tr>")
    for g in r["gates"]:
        H.append(f"{row_open(g['status'])}<td class='id in'>{esc(g['id'])}</td>"
                 f"<td class='nw in'>{pill(GATE_ICON[g['status']], GATE_PILL[g['status']])}</td>"
                 f"<td>{esc(g['title'])}</td><td data-l='Evidence'>{rich(g['evidence'])}</td></tr>")
    H.append("</table>")
    H.append("<div class='two'><div class='panel risk'><h2>Key risks</h2>" + ul(sm.get("risks") or []) + "</div>"
             "<div class='panel strength'><h2>Strengths</h2>" + ul(sm.get("strengths") or []) + "</div></div>")
    if sm.get("alternatives"):
        H.append("<h2>Safer alternatives</h2>" + ul(sm["alternatives"]))
    if r.get("supplied_evidence"):
        H.append(f"<h2>Supplied evidence</h2>{guide(SUPPLIED_NOTE, 'p')}<table class='rows'><tr class='h'>"
                 + "".join(f"<th>{esc(h)}</th>" for h in DOC_HEAD) + "</tr>"
                 + "".join("<tr>" + "".join(f"<td data-l='{esc(h)}'>{esc(x)}</td>" for h, x in zip(DOC_HEAD, doc_row(d)))
                           + "</tr>" for d in r["supplied_evidence"])
                 + "</table>")
    if r.get("assisted_checks"):
        H.append("<h2>Checks you can run to settle open items</h2><ol>" + "".join(
            f"<li><b>{esc(c['check'])}</b> {rich(c['how'])}" + (f" <span class='meta'>(settles {esc(c['settles'])})</span>" if c["settles"] else "")
            + "</li>" for c in r["assisted_checks"]) + "</ol>")
    H.append("<h2>Tool inventory</h2>")
    if ts.get("captured"):
        caps = ts.get("capabilities") or {}
        H.append(f"<p>{esc(ts.get('total', 0))} tools captured · " + " · ".join(f"{esc(k)}: <b>{esc(n)}</b>" for k, n in caps.items()) + "</p>")
        if ts.get("capture_note"):
            H.append(f"<p class='meta'>{rich(ts['capture_note'])}</p>")
        if ts.get("capability_note"):
            H.append(f"<p class='meta'>Capability counts corrected by the assessor: {rich(ts['capability_note'])}</p>")
        if ts.get("manifest_fingerprint"):
            H.append(f"<p class='meta'>Baseline fingerprint <code>{esc(ts['manifest_fingerprint'])}</code></p>")
        if ts.get("flagged"):
            H.append(ul(ts["flagged"]))
    else:
        H.append("<p>Tool definitions were not captured, so poisoning (gate E) and future drift cannot be checked until they are.</p>")
    if r["vendor_questions"]:
        H.append("<h2>Questions for the vendor or maintainer</h2><ol>" +
                 "".join(f"<li>{rich(x)}</li>" for x in r["vendor_questions"]) + "</ol>")
    H.append("<h2>Re-inspection plan</h2>" + ul(r["review"]["reasons"]) +
             "<p class='guide'><b>Re-inspect immediately if:</b></p>" + ul(r["review"]["event_triggers"]))
    # The three reference sections fold on screen. They start open, and the print rules open them again, so a
    # printed or saved copy always has them in full.
    H.append("<details open><summary><h2>Criteria detail</h2></summary>"
             "<table class='rows crit'><tr class='h'><th>ID</th><th>Rating</th><th>Criterion</th><th>Wt</th><th>Evidence</th></tr>")
    areas, unscored, area = {ar["code"]: ar for ar in r["areas"]}, not_scored_ids(r), None
    for c in r["criteria"]:
        if c.get("area") != area and c.get("area") in areas:  # a heading row at the start of each scorecard area
            area, ar = c["area"], areas[c["area"]]
            pct = "GATE" if ar["status"] == "blocked" else "n/a" if ar["pct"] is None else f"{ar['pct']}%"
            H.append(f"<tr class='area'><td colspan='5'><b>{esc(ar['letter'])}</b> {esc(ar['title'])} "
                     f"<span class='ap'>{pct}</span></td></tr>")
        tag = " " + pill("not scored", "none") if c["id"] in unscored else ""
        H.append(f"{row_open(c['rating'])}<td class='id in'>{esc(c['id'])}</td>"
                 f"<td class='nw in'>{pill(c['rating'], RATING_PILL.get(c['rating'], 'quiet'))}{tag}</td>"
                 f"<td>{esc(c['title'])}</td><td class='num in' data-l='Wt'>{esc(c['weight'])}</td>"
                 f"<td data-l='Evidence'>{rich(c['evidence'])}</td></tr>")
    H.append("</table></details>")
    links = [l for l in (f.get("evidence_links") or []) if isinstance(l, dict) and l.get("url")]
    if links:
        items = []
        for l in links:
            u = safe_url(l["url"])
            label = esc(l.get("label") or l["url"])
            items.append(f"<li><a href='{esc(u)}' rel='noopener noreferrer'>{label}</a></li>" if u
                         else f"<li>{label} <span class='meta'>(link removed: not an http(s) URL)</span></li>")
        H.append("<details open><summary><h2>Evidence</h2></summary><ul>" + "".join(items) + "</ul></details>")
    H.append("<details open><summary><h2>Request context</h2></summary><table class='kv'>"
             f"<tr><th>Requested by</th><td>{esc(q.get('requested_by'))}</td><th>Business owner</th><td>{esc(q.get('business_owner'))}</td></tr>"
             f"<tr><th>Use case</th><td colspan='3'>{esc(q.get('use_case'))}</td></tr>"
             f"<tr><th>AI clients</th><td>{esc(', '.join(map(str, q.get('clients') or [])))}</td><th>Users</th><td>{esc(q.get('users'))}</td></tr>"
             f"<tr><th>Systems / data</th><td>{esc(', '.join(map(str, q.get('systems') or [])))}</td><th>Write needed</th><td>{esc(q.get('write_needed'))}</td></tr>"
             + (f"<tr><th>Assumed</th><td colspan='3'>{esc('; '.join(map(str, q['assumptions'])))}</td></tr>"
                if q.get("assumptions") else "")
             + "".join(f"<tr><th>Sign-in from {esc(ca['client'])}</th><td colspan='3'>{esc(ca['route'])}"
                       + (f" ({esc(ca['result'])})" if ca["result"] else "") + "</td></tr>" for ca in client_auth(q)) +
             "</table></details>")
    H.append(f"<div class='foot'>Assessed {esc(a.get('date', ''))} by {esc(a.get('assessor', 'n/a'))} · "
             f"{esc(r['archetype']['label'])} · source: {esc(s.get('source', ''))} · evidence level: {esc(a.get('evidence_level', 'n/a'))}<br>"
             f"<span class='guide'>Method: GATECHECK rubric. Produced by {esc(produced_by(r, True))}, scored {esc(r['scored_at'])}. "
             + (f"{esc(SUPPLIED_NOTE)} " if r.get("relies_on_supplied") else "") +
             f"{esc(DISCLAIMER)}<br>{esc(ATTRIBUTION)}</span></div></main></body></html>")
    return "".join(H)


# --------------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description="Score an MCP server against the GATECHECK rubric and render the decision record.")
    ap.add_argument("findings", nargs="?", help="findings JSON written by the assessor")
    ap.add_argument("--out-dir", default="gatecheck-reports", help="flat output folder (used when --library is not given)")
    ap.add_argument("--library", help="report library root: writes into servers/<server-id>/<date>_<version>_<mode>/ "
                                      "and updates runs.jsonl, server.json, index.md and index.html")
    ap.add_argument("--rubric", default=DEFAULT_RUBRIC)
    ap.add_argument("--template", action="store_true", help="print a blank findings template and exit")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    rubric = load_json(args.rubric)
    if args.template:
        json.dump(make_template(rubric), sys.stdout, indent=2)
        print()
        return 0
    if not args.findings:
        ap.error("findings file required (or --template)")
    try:
        findings = load_json(args.findings)
    except (OSError, ValueError) as e:  # missing file, invalid JSON or encoding
        print(f"error: cannot read findings {args.findings}: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if not isinstance(findings, dict):
        print(f"error: findings {args.findings} must be a JSON object (the shape of score.py --template), "
              f"not a {type(findings).__name__}", file=sys.stderr)
        return 2
    result = score(findings, rubric)

    s = findings.get("server", {})
    run = None
    if args.library:
        # Reuse the run folder if the findings already live in one (library.py start); otherwise allocate one.
        loc = library.run_location(args.library, os.path.dirname(os.path.abspath(args.findings)))
        try:
            if loc:
                sid, run_dir = loc
                new_sid, look_alike = library.resolve_server_id(args.library, sid, library.identity_from_findings(findings))
                if new_sid != sid:  # started under an id that belongs to another server: move the run to its own
                    sid, run_dir = new_sid, library.move_run(args.library, run_dir, new_sid)
            else:
                sid, look_alike = library.resolve_server_id(args.library, library.server_id_from_findings(findings),
                                                            library.identity_from_findings(findings))
                a = findings.get("assessment") or {}
                run_dir = library.new_run_dir(args.library, sid, a.get("date"), s.get("version"), a.get("mode"))
        except library.LibraryError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if look_alike:
            result["warnings"].append(look_alike)
            print(f"warning: {look_alike}", file=sys.stderr)
        findings_copy = os.path.join(run_dir, "findings.json")
        if os.path.realpath(findings_copy) != os.path.realpath(args.findings):
            library.write_json(findings_copy, findings)
        out_json, out_md, out_html = (os.path.join(run_dir, n) for n in ("scored.json", "report.md", "report.html"))
        run = (sid, run_dir)
    else:
        os.makedirs(args.out_dir, exist_ok=True)
        slug = slugify(f"{s.get('name', 'server')}-{s.get('version', '')}")
        out_json = os.path.join(args.out_dir, f"{slug}.scored.json")
        out_md = os.path.join(args.out_dir, f"{slug}.report.md")
        out_html = os.path.join(args.out_dir, f"{slug}.report.html")
    # Through a temporary file and a rename: a symbolic link planted in the run folder is replaced, not followed.
    library.write_atomic(out_json, json.dumps({"findings": findings, "result": result}, indent=2, ensure_ascii=False),
                         like_open=True)
    library.write_atomic(out_md, render_md(findings, result), like_open=True)
    library.write_atomic(out_html, render_html(findings, result), like_open=True)
    files = {"scored": out_json, "markdown": out_md, "html": out_html}
    if run:
        try:
            library.record_run(args.library, run[0], run[1], findings, result)
        except library.LibraryError as e:
            print(f"error: the record was written to {run[1]}, but the library was not updated: {e}", file=sys.stderr)
            return 2
        files.update({"server_id": run[0], "run_dir": run[1], "index": os.path.join(args.library, library.INDEX)})
    # The one link to give the user: html_url opens the report in a browser. Printed only, not stored in scored.json.
    files.update(library.report_links(out_html, args.library if run else None))

    if not args.quiet:
        print(json.dumps({
            "verdict": result["verdict"], "reason": result["verdict_reason"], "score": result["score"],
            "tier": result["tier"]["key"], "tripped_gates": result["tripped_gates"],
            "unknown_gates": result["unknown_gates"], "capped_because": result["capped_because"],
            "required_conditions": sum(1 for c in result["conditions"] if c["priority"] == "required"),
            "setup_conditions": result.get("setup_conditions", 0), "fail_rules": [x["id"] for x in result.get("fail_rules") or []],
            "next_review": result["review"]["next_review"], "warnings": result["warnings"],
            "produced_by": produced_by(result),
            "files": files,
        }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
