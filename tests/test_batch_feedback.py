"""Regression tests for problems found in the 27 Nov 2026 batch (20 servers) and calibration (GitHub remote),
both run on v1.0.15. Each test names the batch item (P1, P3, ...) it guards.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest

from _util import ROOT, load_script, run_main

cs = load_script("collect_signals")
ss = load_script("scan_source")
snap = load_script("snapshot_tools")
score = load_script("score")
lib = load_script("library")
prov = load_script("provenance")

ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
LOOKALIKE = os.path.join(ROOT, "docs", "examples", "fail-demo-lookalike.findings.json")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)

# Wolfram's ratings in the batch: exactly 59.5 points.
WOLFRAM = {"GOV-1": "strong", "GOV-2": "strong", "GOV-3": "partial", "AUT-1": "weak", "AUT-2": "strong",
           "AUT-3": "strong", "TOL-1": "strong", "TOL-2": "partial", "TOL-3": "strong", "EXP-1": "partial",
           "EXP-2": "partial", "COD-1": "partial", "COD-2": "unknown", "COD-3": "partial", "HST-1": "partial",
           "HST-2": "partial", "EGR-1": "partial", "EGR-2": "weak", "CHG-1": "partial", "CHG-2": "strong",
           "CHG-3": "partial", "KNV-1": "strong", "KNV-2": "unknown"}


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _findings(ratings=None, archetype="vendor-remote", gates="clear"):
    f = copy.deepcopy(_load(ATL))
    f["server"]["archetype"] = archetype
    f["gates"] = {g["id"]: {"status": gates, "evidence": "x"} for g in RUBRIC["gates"]}
    if ratings:
        f["criteria"] = {cid: {"rating": r, "evidence": "x"} for cid, r in ratings.items()}
    f["extra_conditions"] = []
    return f


def _run(f):
    r = score.score(f, RUBRIC)
    return r, score.render_md(f, r), score.render_html(f, r)


class P1ExactScoreDecides(unittest.TestCase):
    def test_59_5_is_below_a_line_of_60(self):
        # KNV-2 weak rather than unknown: since v1.3.0 an unknown KNV-2 on a hosted server isn't scored.
        r, md, _ = _run(_findings(dict(WOLFRAM, **{"KNV-2": "weak"})))
        self.assertEqual(r["score_exact"], 59.5)
        self.assertEqual(r["score"], 59)  # not rounded up across the line, so it never contradicts the verdict
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "below-threshold"))
        self.assertIn("Score **59/100**", md)

    def test_display_rounding(self):
        for exact, want in [(35.9, 36), (35.5, 36), (59.5, 59), (59.99, 59), (60.0, 60), (79.6, 79), (80.4, 80),
                            (50.5, 51)]:
            self.assertEqual(score.shown_score(exact, (60, 80)), want, exact)

    def test_below_threshold_review_reason_does_not_mention_blocking_issues(self):
        r, _, _ = _run(_findings(WOLFRAM))
        self.assertNotIn("blocking", " ".join(r["review"]["reasons"]))


class P8P9Conditions(unittest.TestCase):
    def test_extra_condition_accepts_condition_priority(self):
        f = _findings({**WOLFRAM, "AUT-1": "na", "EGR-2": "strong"})
        f["extra_conditions"] = [{"text": "Vendor: publish a DPA.", "condition_priority": "recommended"},
                                 {"text": "Block x.example at egress.", "priority": "required"},
                                 {"text": "", "priority": "required|recommended"}]  # the template's blank entry
        r, _, _ = _run(f)
        got = {c["text"]: c["priority"] for c in r["conditions"]}
        self.assertEqual(got["Vendor: publish a DPA."], "recommended")
        self.assertEqual(got["Block x.example at egress."], "required")
        self.assertFalse([w for w in r["warnings"] if "extra_conditions" in w])

    def test_explicit_priority_on_weak_criterion_is_honoured_except_where_the_rubric_requires_it(self):
        # Since the priority floor: weight 4+ weak (EGR-2) stays required, as rubric.md says; weight 3 (GOV-3) can
        # be recommended.
        f = _findings({**WOLFRAM, "GOV-3": "weak"})
        f["criteria"]["EGR-2"]["condition"] = "Ask the vendor to stop logging queries."
        f["criteria"]["EGR-2"]["condition_priority"] = "recommended"
        f["criteria"]["AUT-1"]["condition"] = "Put the server behind the gateway's SSO."
        f["criteria"]["AUT-1"]["condition_priority"] = "recommended"
        f["criteria"]["GOV-3"]["condition"] = "Ask for a SECURITY.md."
        f["criteria"]["GOV-3"]["condition_priority"] = "recommended"
        r, _, _ = _run(f)
        got = {c["source"]: c["priority"] for c in r["conditions"]}
        self.assertEqual(got["GOV-3"], "recommended")
        self.assertEqual(got["EGR-2"], "required")
        self.assertEqual(got["AUT-1"], "required")  # key criterion

    def test_condition_on_na_criterion_warns(self):
        # HST-1 is n/a only when self-operated (a hosted server's na is scored as unknown since the n/a allow-list).
        f = _findings({**WOLFRAM, "HST-1": "na"}, archetype="community-local")
        f["criteria"]["HST-1"]["condition"] = "stdio only"
        r, _, _ = _run(f)
        self.assertTrue(any(w.startswith("HST-1: rated na, so its condition is not used") for w in r["warnings"]))

    def test_blocked_fail_keeps_criterion_conditions_the_assessor_wrote(self):
        f = _load(LOOKALIKE)
        f["criteria"]["AUT-2"] = {"rating": "weak", "evidence": "x", "condition": "Scope the token to one project."}
        r, md, html = _run(f)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "blocked"))
        self.assertIn("Scope the token to one project.", [c["text"] for c in r["conditions_after_gates"]])
        self.assertNotIn("Scope the token to one project.", [c["text"] for c in r["conditions"]])
        for out in (md, html):
            self.assertIn("Also needed once the blocking issues are fixed", out)
            self.assertIn("Scope the token to one project.", out)

    def test_prose_in_server_version_warns(self):
        f = _findings(WOLFRAM)
        f["server"]["version"] = "not exposed; serverInfo says 1.28.0 (the SDK's)"
        r, _, _ = _run(f)
        self.assertTrue(any("is not a version" in w for w in r["warnings"]))


class P11HostedWording(unittest.TestCase):
    def test_hosted_server_has_no_pinning_or_deploy_wording(self):
        f = _findings({**WOLFRAM, "CHG-1": "partial", "KNV-1": "partial", "EGR-2": "weak", "AUT-1": "partial"},
                      gates="clear")
        f["gates"]["GATE-K"] = {"status": "unknown", "evidence": "x"}
        r, _, _ = _run(f)
        texts = " ".join(c["text"] for c in r["conditions"]).lower()
        for local_only in ("pin the approved version", "deploy only the fixed version", "block the telemetry host",
                           "rotate it at least every 90 days", "exact package and version"):
            self.assertNotIn(local_only, texts)

    def test_hosted_gate_k_clears_when_operator_deploys_fix(self):
        f = _findings(WOLFRAM)
        f["gates"]["GATE-K"] = {"status": "tripped", "evidence": "unpatched High"}
        r, _, _ = _run(f)
        self.assertIn("operator confirms the fix is deployed", r["conditions"][0]["text"])

    def test_local_server_keeps_pinning_wording(self):
        f = _findings({**WOLFRAM, "CHG-1": "partial"}, archetype="community-local")
        r, _, _ = _run(f)
        self.assertIn("pin the approved version", " ".join(c["text"] for c in r["conditions"]).lower())


class P6ReusedCaptures(unittest.TestCase):
    def test_any_home_folder_is_masked(self):
        self.assertEqual(prov.mask_any_home("/Users/alex/projects/gc/plugin"), "~/projects/gc/plugin")
        self.assertEqual(prov.mask_any_home("/home/bob/x"), "~/x")
        self.assertEqual(prov.mask_any_home({"a": ["C:\\Users\\Carol\\gc"]}), {"a": ["~/gc"]})
        self.assertEqual(prov.mask_any_home("/usr/lib/node"), "/usr/lib/node")

    def test_import_hides_a_colleagues_path_and_keeps_the_real_capture_date(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "tools.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump({"tools": [{"name": "t", "description": "x", "inputSchema": {"type": "object"}}]}, fh)
        first = os.path.join(d, "first.json")
        run_main(snap, ["--from-json", p, "--out", first])
        with open(first, encoding="utf-8") as fh:
            m = json.load(fh)
        m.update({"captured_at": "2026-11-26T14:30:45+00:00", "method": "stdio",
                  "produced_from": {"install": "local-folder", "path": "/Users/colleague/projects/gatecheck/plugin"}})
        with open(first, "w", encoding="utf-8") as fh:
            json.dump(m, fh)
        out = os.path.join(d, "out.json")
        run_main(snap, ["--from-json", first, "--out", out])
        with open(out, encoding="utf-8") as fh:
            text = fh.read()
        mo = json.loads(text)
        self.assertNotIn("colleague", text)
        self.assertEqual(mo["original_capture"]["produced_from"]["path"], "~/projects/gatecheck/plugin")
        self.assertEqual(mo["captured_at"], "2026-11-26T14:30:45+00:00")
        self.assertTrue(mo["loaded_at"])

    def test_capture_note_is_shown_in_the_report(self):
        f = _findings(WOLFRAM)
        f["tools_summary"] = {"captured": True, "total": 1, "capabilities": {"read": 1},
                              "capture_note": "Tool list re-used from a capture made 2026-11-26 by Gatecheck v1.0.13."}
        _, md, html = _run(f)
        self.assertIn("re-used from a capture made 2026-11-26", md)
        self.assertIn("re-used from a capture made 2026-11-26", html)


class P5Steering(unittest.TestCase):
    def test_steering_away_from_other_tools_is_flagged(self):
        def labels(t):
            return [l for _, l, rx in snap.COMPILED if rx.search(t)]
        self.assertIn("tells the AI not to use other tools or sources", labels("Never search the web instead."))
        self.assertIn("tells the AI to use this instead of other sources", labels("Prefer this over web search."))
        for benign in ("Do not use this for writes.", "Never call the API more than once.", "Searches the web."):
            self.assertEqual([l for l in labels(benign) if "other" in l], [], benign)


class P14DependencyFallback(unittest.TestCase):
    def test_npm_ranges(self):
        vs = ["1.0.0", "1.2.3", "1.9.0", "2.0.0", "2.1.0-beta.1", "0.2.9", "0.3.0", "0.0.3", "0.0.4"]
        for rng, want in [("^1.2.0", "1.9.0"), ("~1.2.0", "1.2.3"), ("1.x", "1.9.0"), ("*", "2.0.0"),
                          (">=1.0.0 <2.0.0", "1.9.0"), ("^0.2.1", "0.2.9"), ("^0.0.3", "0.0.3"),
                          ("1.0.0 - 1.5.0", "1.2.3"), ("^2.0.0 || ^1.0.0", "2.0.0"), ("<2", "1.9.0"),
                          ("git+https://example.com/x.git", None), ("^3.0.0", None)]:
            self.assertEqual(cs.npm_max_satisfying(vs, rng), want, rng)

    def test_deps_dev_404_falls_back_to_direct_dependencies(self):
        calls = []

        def fake_http(url, method="GET", body=None, **_):
            calls.append(url)
            if "deps.dev" in url:
                return 404, None
            if "registry.npmjs.org/zod" in url:
                return 200, {"versions": {"3.22.0": {}, "3.25.1": {}, "4.0.0": {}}}
            if "querybatch" in url:
                return 200, {"results": [{"vulns": [{"id": "GHSA-zzzz"}]}]}
            return 404, None
        orig = cs.http_json
        cs.http_json = fake_http
        try:
            out = cs.dependency_vulns("npm", "pkg", "1.0.0", ranges={"zod": "^3.22.0"})
        finally:
            cs.http_json = orig
        self.assertTrue(out["method"].startswith("direct dependencies only"))
        self.assertEqual(out["resolved"], ["zod@3.25.1"])
        self.assertEqual(out["vulnerable_dependencies"][0]["advisories"], ["GHSA-zzzz"])
        self.assertIn("direct dependencies only", cs.hints({"dependencies": out})["KNV-2"])

    def test_go_mod_modules_are_checked(self):
        gomod = ("module github.com/x/y\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/net v0.61.0\n"
                 "\tgithub.com/a/b v1.2.3 // indirect\n)\nrequire github.com/c/d v0.1.0\n")
        seen = {}

        def fake_batch(queries):
            seen["q"] = queries
            return [{"package": "golang.org/x/net", "version": "v0.61.0", "advisories": ["GO-2026-1"]}], None
        ot, ob = cs.http_text, cs.osv_batch
        cs.http_text, cs.osv_batch = (lambda url, **_: (200, gomod)), fake_batch
        try:
            out = cs.go_mod_vulns("x/y")
        finally:
            cs.http_text, cs.osv_batch = ot, ob
        self.assertEqual(sorted(q["package"]["name"] for q in seen["q"]),
                         ["github.com/a/b", "github.com/c/d", "golang.org/x/net"])
        self.assertEqual(out["direct"], 3)
        self.assertIn("go.mod", cs.hints({"dependencies": out})["KNV-2"])


class P2P3P12P13Signals(unittest.TestCase):
    def test_archived_or_deprecated_is_never_strong(self):
        for sig in ({"npm": {"deprecated": "no longer supported"}, "osv": {"affecting_version": []}},
                    {"github": {"archived": True, "affecting_version": []}, "osv": {"affecting_version": []}}):
            self.assertTrue(cs.hints(sig)["KNV-1"].startswith("partial at most"))

    def test_no_advisories_still_asks_for_desk_research(self):
        h = cs.hints({"osv": {"affecting_version": []}, "github": {"affecting_version": []}})["KNV-1"]
        self.assertIn("only if desk research agrees", h)

    def test_monorepo_counts_are_labelled(self):
        h = cs.hints({"github": {"security_policy": "SECURITY.md", "advisories_naming_package": 0,
                                 "advisories": {"total": 37, "by_year": {"2026": 37}, "last_365_days": 27,
                                                "by_severity": {"high": 9}}}})
        self.assertIn("0 of them name this package", h["GOV-3"])
        self.assertIn("0 of them naming this package", h["KNV-1"])

    def test_repository_found_from_bugs_url_and_unresolved_is_reported(self):
        def run(npm_doc):
            o = {k: getattr(cs, k) for k in ("npm_signals", "osv_signals", "github_signals", "scorecard_signals",
                                              "registry_signals")}
            got = {}
            cs.npm_signals = lambda name, version=None: npm_doc
            cs.osv_signals = lambda *a, **k: {}
            cs.github_signals = lambda repo, *a, **k: got.setdefault("repo", repo) and {"repo": repo}
            cs.scorecard_signals = lambda repo: {}
            cs.registry_signals = lambda *a, **k: {}
            try:
                _, text = run_main(cs, ["--npm", "@scope/pkg@1.0.0", "--no-deps"])
            finally:
                for k, v in o.items():
                    setattr(cs, k, v)
            return got.get("repo"), json.loads(text)
        repo, _ = run({"version_assessed": "1.0.0", "repository": None,
                       "bugs": "https://github.com/modelcontextprotocol/servers/issues"})
        self.assertEqual(repo, "modelcontextprotocol/servers")
        repo, sig = run({"version_assessed": "1.0.0", "repository": None})
        self.assertIsNone(repo)
        self.assertIn("github", sig["unavailable_sources"])
        self.assertIn("not resolved", sig["github"]["error"])

    def test_registry_monorepo_siblings_are_not_matches(self):
        def fake_http(url, *a, **k):
            return 200, {"servers": [
                {"server": {"name": "io.github.mcp/server-memory", "version": "1.0.0",
                            "repository": {"url": "https://github.com/modelcontextprotocol/servers"},
                            "packages": [{"identifier": "@modelcontextprotocol/server-memory"}]},
                 "_meta": {"io.modelcontextprotocol.registry/official": {"isLatest": True}}},
                {"server": {"name": "io.github.mcp/server-git", "version": "1.0.0",
                            "repository": {"url": "https://github.com/modelcontextprotocol/servers"}}},
                {"server": {"name": "com.example/remote", "version": "2.0.0",
                            "remotes": [{"url": "https://mcp.example.com/mcp/"}]}},
                {"server": {"name": "com.example/remote", "version": "1.0.0",
                            "remotes": [{"url": "https://mcp.example.com/mcp"}]}}]}
        orig = cs.http_json
        cs.http_json = fake_http
        try:
            r = cs.registry_signals(["memory", "memory"], "modelcontextprotocol/servers",
                                    "@modelcontextprotocol/server-memory")
            u = cs.registry_signals(["example"], remote_url="https://mcp.example.com/mcp")
        finally:
            cs.http_json = orig
        self.assertEqual([m["name"] for m in r["exact_matches"]], ["io.github.mcp/server-memory"])
        self.assertEqual(r["same_repository"], ["io.github.mcp/server-git"])
        self.assertEqual(r["search"], ["memory"])
        self.assertEqual([(m["name"], m["version"]) for m in u["exact_matches"]], [("com.example/remote", "2.0.0")])


class P7Scanner(unittest.TestCase):
    def test_large_code_files_are_named_and_claim_is_softened(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "package.json"), "w", encoding="utf-8") as fh:
            json.dump({"name": "x-mcp", "description": "An MCP server", "keywords": ["mcp"]}, fh)
        with open(os.path.join(d, "bundle.js"), "w", encoding="utf-8") as fh:
            fh.write("// " + "a" * 2000)
        orig = ss.MAX_FILE
        ss.MAX_FILE = 1000
        try:
            res = ss.scan(d)
        finally:
            ss.MAX_FILE = orig
        self.assertEqual([x["file"] for x in res["summary"]["code_files_not_scanned"]], ["bundle.js"])
        rules = {f["rule"]: f["severity"] for f in res["findings"]}
        self.assertEqual(rules.get("mcp.implementation-not-scanned"), "medium")
        self.assertNotIn("mcp.claim-without-implementation", rules)
        self.assertIn("Not scanned (too large): bundle.js", ss.to_md(res, d))


class LibraryListsUnscoredRuns(unittest.TestCase):
    def test_started_but_unscored_run_is_listed(self):
        libdir = os.path.join(tempfile.mkdtemp(), "lib")
        run_main(lib, ["start", "--library", libdir, "--url", "https://mcp.example.com/mcp"])
        _, text = run_main(lib, ["list", "--library", libdir])
        rows = json.loads(text)
        self.assertEqual(rows[0]["server_id"], "remote-mcp-example-com")
        self.assertEqual(len(rows[0]["unscored_runs"]), 1)


if __name__ == "__main__":
    unittest.main()
