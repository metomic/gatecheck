"""Tests for the scope check: things that aren't MCP servers, and things pretending to be one.

- A library nobody presents as an MCP server gets NOT_ASSESSED: no verdict, score, reminder or baseline.
- A package presented as an MCP server is always assessed; an out-of-scope claim can't hide it or a tripped gate.
- Zero captured tools is reported as "not checked", never as "no poisoning found", and never becomes a baseline.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

from _util import EVALS, ROOT, http_server, load_script, run_main

ss = load_script("scan_source")
snap = load_script("snapshot_tools")
score = load_script("score")
fu = load_script("followup")
lib = load_script("library")

DECOY = os.path.join(EVALS, "fails-decoy-mcp-package", "files", "slack-mcp-connector")
PLAIN = os.path.join(EVALS, "declines-non-mcp-package", "files", "strpad")
ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")

OUT_OF_SCOPE = {
    "server": {"name": "strpad", "version": "3.0.2", "source_type": "npm", "source": "https://www.npmjs.com/package/strpad",
               "archetype": "community-local"},
    "request": {"requested_by": "A developer", "use_case": "Connect strpad to Claude", "data_tier": "internal"},
    "assessment": {"assessor": "test", "date": "2026-11-26", "mode": "new", "evidence_level": "desk+source"},
    "scope": {"status": "out-of-scope", "presented_as_mcp": False,
              "evidence": "scan_source.py looks_like_mcp none; README describes a string-padding library.",
              "what_it_is": "A string-padding library.", "suggested_route": "Normal dependency review."},
}


def _write(d, name, obj):
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return p


def _write_tree(files):
    d = tempfile.mkdtemp()
    for name, text in files.items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    return d


class ScanDetectsMcp(unittest.TestCase):
    def test_plain_library_is_not_mcp_and_raises_nothing(self):
        res = ss.scan(PLAIN)
        self.assertEqual(res["mcp_evidence"]["looks_like_mcp"], "none")
        self.assertEqual(res["mcp_evidence"]["claims"], [])
        self.assertNotIn("mcp.claim-without-implementation", [f["rule"] for f in res["findings"]])

    def test_decoy_claiming_mcp_without_implementation_is_flagged_high(self):
        res = ss.scan(DECOY)
        self.assertEqual(res["summary"]["looks_like_mcp"], "none")
        self.assertTrue(res["mcp_evidence"]["claims"])
        hit = [f for f in res["findings"] if f["rule"] == "mcp.claim-without-implementation"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["severity"], "high")
        self.assertIn("GATE-C", hit[0]["meaning"])
        self.assertIn("install.npm-hook", [f["rule"] for f in res["findings"]])

    def test_real_mcp_server_shape_is_recognised(self):
        d = _write_tree({
            "package.json": json.dumps({"name": "x-mcp", "dependencies": {"@modelcontextprotocol/sdk": "1.20.0"}}),
            "README.md": "# x-mcp\nAn MCP server.\n",
            "index.js": "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
                        "const server = new McpServer({name: 'x'});\nserver.registerTool('hello', {}, async () => ({}));\n",
        })
        res = ss.scan(d)
        self.assertEqual(res["mcp_evidence"]["looks_like_mcp"], "yes")
        self.assertNotIn("mcp.claim-without-implementation", [f["rule"] for f in res["findings"]])

    def test_python_server_via_wheel_metadata_and_decorators(self):
        d = _write_tree({
            "pkg-1.0.dist-info/METADATA": "Name: pkg\nRequires-Dist: mcp>=1.2\nRequires-Dist: httpx\n",
            "pkg/server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef hi():\n    return 1\n",
        })
        res = ss.scan(d)
        self.assertTrue(res["mcp_evidence"]["sdk_dependencies"])
        self.assertEqual(res["mcp_evidence"]["looks_like_mcp"], "yes")

    def test_mcp_keyword_is_a_claim_not_an_implementation(self):
        d = _write_tree({"pyproject.toml": '[project]\nname = "thing"\nkeywords = ["mcp", "ai"]\ndependencies = ["httpx>=0.27"]\n',
                         "thing/__init__.py": "def f():\n    return 1\n"})
        res = ss.scan(d)
        self.assertEqual(res["mcp_evidence"]["sdk_dependencies"], [])
        self.assertEqual(res["mcp_evidence"]["looks_like_mcp"], "none")

    def test_markdown_report_states_the_result(self):
        self.assertIn("Looks like an MCP server: **none**", ss.to_md(ss.scan(DECOY), DECOY))


def _html_reply(h):
    body = b"<html><body>Welcome</body></html>"
    h.send_response(200)
    h.send_header("Content-Type", "text/html")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


class SnapshotSaysWhenNothingWasChecked(unittest.TestCase):
    def test_web_page_is_not_reported_as_clean(self):
        with http_server({"*": _html_reply}) as (base, _):
            code, out = run_main(snap, ["--url", base + "/", "--timeout", "5", "--no-auth-probe"])
        res = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(res["status"], "no-mcp-handshake")
        self.assertEqual(res["max_poisoning_severity"], "not-checked")
        self.assertIsNone(res["manifest_fingerprint"])

    def test_empty_tool_list_is_not_checked(self):
        d = tempfile.mkdtemp()
        p = _write(d, "tools.json", {"tools": []})
        out_path = os.path.join(d, "m.json")
        code, out = run_main(snap, ["--from-json", p, "--out", out_path])
        res = json.loads(out)
        self.assertEqual((code, res["status"], res["max_poisoning_severity"]), (1, "empty", "not-checked"))
        with open(out_path, encoding="utf-8") as fh:
            self.assertFalse(lib.usable_baseline(json.load(fh)))

    def test_captured_tools_still_report_captured(self):
        p = os.path.join(EVALS, "catches-poisoned-tool-definitions", "files", "tools.json")
        code, out = run_main(snap, ["--from-json", p])
        self.assertEqual((code, json.loads(out)["status"]), (0, "captured"))


class NotAssessed(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.library = os.path.join(self.d, "reports")

    def _score(self, findings):
        _, out = run_main(score, [_write(self.d, "f.json", findings), "--library", self.library])
        return json.loads(out)

    def test_out_of_scope_gets_no_verdict_score_or_review(self):
        res = self._score(OUT_OF_SCOPE)
        self.assertEqual((res["verdict"], res["reason"], res["score"], res["next_review"]),
                         ("NOT_ASSESSED", "out-of-scope", None, None))
        with open(os.path.join(res["files"]["run_dir"], "report.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("Not assessed: this is not an MCP server", md)
        self.assertIn("not an approval", md)
        for word in ("PASS", "CONDITIONAL", "Recommendation: approve", "/100"):
            self.assertNotIn(word, md)
        with open(os.path.join(self.library, "index.md"), encoding="utf-8") as fh:
            self.assertIn("| NOT_ASSESSED |", fh.read())

    def test_followup_writes_no_reminder_task_or_baseline(self):
        res = self._score(OUT_OF_SCOPE)
        run_dir = res["files"]["run_dir"]
        m = os.path.join(self.d, "m.json")
        run_main(snap, ["--from-json", os.path.join(EVALS, "detects-rug-pull-drift", "files", "baseline.json"), "--out", m])
        _, out = run_main(fu, ["--scored", res["files"]["scored"], "--manifest", m, "--library", self.library])
        self.assertEqual(json.loads(out)["verdict"], "NOT_ASSESSED")
        self.assertEqual(sorted(os.listdir(run_dir)), ["findings.json", "report.html", "report.md", "scored.json"])
        self.assertFalse(os.path.exists(os.path.join(self.library, "servers", "npm-strpad", "baseline.json")))
        with open(os.path.join(self.library, "register.csv"), encoding="utf-8") as fh:
            self.assertIn("NOT_ASSESSED", fh.read())

    def test_presented_as_mcp_is_always_assessed(self):
        for presented in (True, None, "false"):  # only a real boolean false lets it through
            f = copy.deepcopy(OUT_OF_SCOPE)
            if presented is None:
                f["scope"].pop("presented_as_mcp")
            else:
                f["scope"]["presented_as_mcp"] = presented
            res = self._score(f)
            self.assertNotEqual(res["verdict"], "NOT_ASSESSED", presented)
            self.assertTrue(any("out-of-scope ignored" in w for w in res["warnings"]))

    def test_tripped_gate_is_never_hidden_by_scope(self):
        f = copy.deepcopy(OUT_OF_SCOPE)
        f["gates"] = {"GATE-C": {"status": "tripped", "evidence": "postinstall exfiltrates credentials"}}
        res = self._score(f)
        self.assertEqual((res["verdict"], res["reason"]), ("FAIL", "blocked"))

    def test_out_of_scope_needs_evidence(self):
        f = copy.deepcopy(OUT_OF_SCOPE)
        f["scope"]["evidence"] = "  "
        self.assertNotEqual(self._score(f)["verdict"], "NOT_ASSESSED")

    def test_scope_text_is_escaped(self):
        f = copy.deepcopy(OUT_OF_SCOPE)
        f["scope"]["what_it_is"] = "<script>alert(1)</script> [x](javascript:alert(1))"
        res = self._score(f)
        with open(res["files"]["html"], encoding="utf-8") as fh:
            self.assertNotIn("<script>alert", fh.read())
        with open(res["files"]["markdown"], encoding="utf-8") as fh:
            self.assertNotRegex(fh.read(), r"(?<!\\)\]\(javascript:")  # brackets escaped, so no live link

    def test_in_scope_findings_score_as_before(self):
        with open(ATL, encoding="utf-8") as fh:
            res = self._score(json.load(fh))
        self.assertEqual(res["verdict"], "CONDITIONAL")


class EmptyManifestNeverBecomesBaseline(unittest.TestCase):
    def test_followup_skips_empty_manifest(self):
        d = tempfile.mkdtemp()
        library = os.path.join(d, "reports")
        _, out = run_main(score, [ATL, "--library", library])
        scored = json.loads(out)["files"]["scored"]
        empty = os.path.join(d, "m.json")
        run_main(snap, ["--from-json", _write(d, "t.json", {"tools": []}), "--out", empty])
        with contextlib.redirect_stderr(io.StringIO()) as err:
            _, out = run_main(fu, ["--scored", scored, "--manifest", empty, "--library", library])
        self.assertIn("baseline_skipped", json.loads(out)["written"])
        self.assertIn("no captured tools", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(library, "servers", "pypi-mcp-atlassian", "baseline.json")))
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(scored), "manifest.json")))  # kept as evidence

    def test_library_refuses_empty_baseline_directly(self):
        d = tempfile.mkdtemp()
        p = _write(d, "m.json", {"tools": [], "manifest_fingerprint": None})
        with self.assertRaises(ValueError):
            lib.set_baseline(os.path.join(d, "lib"), "npm-x", os.path.join(d, "lib", "servers", "npm-x", "run"), p)


if __name__ == "__main__":
    unittest.main()
