"""v1.3.0 (rubric v1.3.0): hosted services are assessed on the operator's assurance rather than penalised for code
that can't be inspected; tool definitions that couldn't be captured aren't counted twice; and smaller record
fixes from the Slack official calibration run (30 Nov 2026)."""
from __future__ import annotations

import copy
import json
import os
import unittest

from _util import ROOT, load_script

score = load_script("score")
snap = load_script("snapshot_tools")

ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
ALL_STRONG = {c["id"]: "strong" for c in RUBRIC["criteria"]}


def _findings(ratings=None, archetype="vendor-remote", gate_e="clear"):
    with open(ATL, encoding="utf-8") as fh:
        f = copy.deepcopy(json.load(fh))
    f["server"].update({"archetype": archetype, "official_alternative": ""})
    f["gates"] = {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]}
    f["gates"]["GATE-E"]["status"] = gate_e
    f["criteria"] = {cid: {"rating": r, "evidence": "x"} for cid, r in (ratings or ALL_STRONG).items()}
    f["extra_conditions"], f["vendor_questions"] = [], []
    return f


def _rating(r, cid):
    return next(c["rating"] for c in r["criteria"] if c["id"] == cid)


class HostedEvidenceBasis(unittest.TestCase):
    def test_uninspectable_code_is_not_scored_for_hosted_servers(self):
        f = _findings(dict(ALL_STRONG, **{"COD-3": "unknown", "KNV-2": "unknown"}))
        r = score.score(f, RUBRIC)
        self.assertEqual((_rating(r, "COD-3"), _rating(r, "KNV-2")), ("na", "na"))
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["evidence_basis"], {"hosted": True, "not_scored": ["COD-3", "KNV-2"]})
        md = score.render_md(f, r)
        self.assertIn("Evidence basis: hosted service. Its code can't be inspected", md)
        self.assertIn("COD-3 and KNV-2 were not scored", md)
        self.assertIn("Evidence basis: hosted service", score.render_html(f, r))

    def test_published_evidence_stays_scored(self):
        r = score.score(_findings(dict(ALL_STRONG, **{"KNV-2": "weak", "COD-3": "partial"})), RUBRIC)
        self.assertEqual((_rating(r, "COD-3"), _rating(r, "KNV-2")), ("partial", "weak"))

    def test_local_packages_are_unchanged(self):
        r = score.score(_findings(dict(ALL_STRONG, **{"COD-3": "unknown", "KNV-2": "unknown"}), archetype="community-local"), RUBRIC)
        self.assertEqual((_rating(r, "COD-3"), _rating(r, "KNV-2")), ("unknown", "unknown"))
        self.assertFalse(r["evidence_basis"]["hosted"])
        self.assertNotIn("Evidence basis", score.render_md(_findings(), score.score(_findings(archetype="community-local"), RUBRIC)))


class UnseenToolDefinitions(unittest.TestCase):
    def test_hosted_with_gate_e_unknown(self):
        f = _findings(dict(ALL_STRONG, **{"CHG-2": "unknown"}), gate_e="unknown")
        r = score.score(f, RUBRIC)
        self.assertEqual(_rating(r, "CHG-2"), "na")
        self.assertEqual(_rating(r, "TOL-2"), "partial")
        self.assertTrue(any("TOL-2: rated strong, but the tool definitions weren't seen" in w for w in r["warnings"]))
        self.assertIn("CHG-2 isn't scored until they are captured", score.render_md(f, r))

    def test_local_with_gate_e_unknown_is_unchanged(self):
        # A package's definitions can be read in its code even before a live capture clears GATE-E.
        r = score.score(_findings(dict(ALL_STRONG, **{"CHG-2": "unknown"}), archetype="community-local", gate_e="unknown"), RUBRIC)
        self.assertEqual((_rating(r, "CHG-2"), _rating(r, "TOL-2")), ("unknown", "strong"))


class FailRecordsShowWhatElseWouldCap(unittest.TestCase):
    def test_below_threshold_fail_lists_other_caps_and_setup_items(self):
        ratings = dict(ALL_STRONG, **{k: "weak" for k in ("GOV-1", "GOV-2", "GOV-3", "TOL-1", "TOL-2", "TOL-3",
                                                          "EXP-1", "EXP-2", "HST-1", "HST-2", "EGR-1")})
        f = _findings(ratings, gate_e="unknown")
        f["request"]["data_tier"] = "confidential"
        f["criteria"]["CHG-1"].update({"condition": "Pin it.", "condition_priority": "setup", "condition_source": "https://v.example"})
        r = score.score(f, RUBRIC)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "below-threshold"))
        self.assertIn("lethal trifecta present with sensitive data", r["would_also_cap"])
        self.assertTrue(any(c.startswith("hard-fail gate(s) could not be checked") for c in r["would_also_cap"]))
        self.assertEqual(r["setup_conditions"], 1)
        self.assertIn("Even above the PASS line it would be held at CONDITIONAL by:", score.render_md(f, r))

    def test_blocked_fail_has_no_would_cap_line(self):
        f = _findings()
        f["gates"]["GATE-T"]["status"] = "tripped"
        r = score.score(f, RUBRIC)
        self.assertEqual(r["would_also_cap"], [])


class ClientAuthAndProbe(unittest.TestCase):
    def test_client_auth_rendered_and_escaped(self):
        f = _findings()
        f["request"]["client_auth"] = [{"client": "Claude Code", "route": "per-user OAuth, PKCE, fixed client ID", "result": "works"},
                                       {"client": "Claude Desktop <b>", "route": "admin-approved connector", "result": ""},
                                       {"client": "", "route": "x"}]
        r = score.score(f, RUBRIC)
        md, html = score.render_md(f, r), score.render_html(f, r)
        self.assertIn("- Sign-in from Claude Code: per-user OAuth, PKCE, fixed client ID (works)", md)
        self.assertIn("Sign-in from Claude Desktop &lt;b&gt;", html)
        self.assertEqual(md.count("Sign-in from"), 2)

    def test_auth_server_notes(self):
        notes = snap.as_notes({"grant_types_supported": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
                               "token_endpoint_auth_methods_supported": ["client_secret_post"]})
        self.assertTrue(any("pre-registered app" in n for n in notes))
        self.assertTrue(any("enterprise-managed authorisation" in n for n in notes))
        self.assertEqual(snap.as_notes({"registration_endpoint": "https://as/register"}), [])


class Documented(unittest.TestCase):
    def test_rules_and_docs(self):
        self.assertEqual(RUBRIC["rubric_version"], "1.3.0")
        for k in ("hosted_evidence", "tool_definitions_unseen"):
            self.assertIn(k, RUBRIC["rules"])
        with open(os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "references", "rubric.md"), encoding="utf-8") as fh:
            self.assertIn("**Hosted services (v1.3.0).**", fh.read())


if __name__ == "__main__":
    unittest.main()
