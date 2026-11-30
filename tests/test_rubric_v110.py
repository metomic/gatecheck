"""Rubric v1.1.0 rules (30 Nov 2026), from the pilot, the 20-server batch and the GitHub calibration:
deployment settings, no-credentials servers, two data tiers, the retired and no-use FAIL rules, the reference
archetype, approved_version, and the rubric wording changes. Each test names the finding it answers.
"""
from __future__ import annotations

import copy
import json
import os
import unittest

from _util import ROOT, load_script

score = load_script("score")
followup = load_script("followup")

ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
ALL_STRONG = {c["id"]: "strong" for c in RUBRIC["criteria"]}


def _findings(ratings=None, archetype="vendor-local", gates="clear", tier="confidential"):
    with open(ATL, encoding="utf-8") as fh:
        f = copy.deepcopy(json.load(fh))
    f["server"]["archetype"] = archetype
    f["request"]["data_tier"] = tier
    f["gates"] = {g["id"]: {"status": gates, "evidence": "x"} for g in RUBRIC["gates"]}
    f["criteria"] = {cid: {"rating": r, "evidence": "x"} for cid, r in (ratings or ALL_STRONG).items()}
    f["extra_conditions"] = []
    f["vendor_questions"] = []
    return f


def _run(f):
    r = score.score(f, RUBRIC)
    return r, score.render_md(f, r), score.render_html(f, r)


class DeploymentSettings(unittest.TestCase):
    """Calibration and batch: the vendor's own least-privilege setup counted as required, so PASS was unreachable
    (sequential-thinking scored 95 and was CONDITIONAL)."""

    def _with_setting(self, rating="strong", source="https://vendor.example/docs#read-only"):
        ratings = dict(ALL_STRONG, **{"TOL-1": rating})
        f = _findings(ratings)
        f["criteria"]["TOL-1"].update({"condition": "Start it with `--read-only`.", "condition_priority": "setup",
                                       "condition_source": source})
        return f

    def test_a_documented_setting_does_not_hold_back_a_pass(self):
        r, md, html = _run(self._with_setting())
        self.assertEqual(r["verdict"], "PASS")
        self.assertEqual(r["setup_conditions"], 1)
        self.assertEqual([c["priority"] for c in r["conditions"]], ["setup"])
        self.assertEqual(r["conditions"][0]["setting_source"], "https://vendor.example/docs#read-only")
        self.assertIn("approve with the deployment settings below", md)
        self.assertIn("Priority 'setup' is a documented vendor setting", md)
        self.assertIn("class='set'", html)

    def test_a_setting_without_a_source_is_required(self):
        r, _, _ = _run(self._with_setting(source=""))
        self.assertEqual(r["verdict"], "CONDITIONAL")
        self.assertEqual(r["conditions"][0]["priority"], "required")
        self.assertTrue(any("needs a source" in w for w in r["warnings"]))

    def test_a_setting_cannot_rescue_a_weak_criterion(self):
        r, _, _ = _run(self._with_setting(rating="weak"))
        self.assertEqual(r["verdict"], "CONDITIONAL")  # TOL-1 weak is a key criterion as well
        self.assertNotIn("setup", [c["priority"] for c in r["conditions"]])
        self.assertTrue(any("only for criteria rated strong or partial" in w for w in r["warnings"]))

    def test_extra_conditions_can_be_settings_and_order_is_required_setup_recommended(self):
        f = _findings()
        f["extra_conditions"] = [{"text": "Advice.", "priority": "recommended"},
                                 {"text": "Pin 2.2.0 exactly.", "priority": "setup", "source": "https://npm.example"},
                                 {"text": "Block host x.", "priority": "required"}]
        r, _, _ = _run(f)
        self.assertEqual([c["priority"] for c in r["conditions"]], ["required", "setup", "recommended"])
        self.assertEqual(r["verdict"], "CONDITIONAL")  # the required one still counts

    def test_scheduled_task_lists_the_settings(self):
        f = self._with_setting()
        r = score.score(f, RUBRIC)
        text = followup.task_prompt(f, r, None, "owner")
        self.assertIn("Deployment settings at approval:", text)
        self.assertIn("required condition and deployment setting", text)


class NoCredentials(unittest.TestCase):
    """Batch P4 / pilot B11: AUT-1 was rated na, weak and partial for the same situation."""

    def test_none_makes_aut1_aut2_na_and_aut3_strong(self):
        ratings = dict(ALL_STRONG, **{"AUT-1": "weak", "AUT-2": "na", "AUT-3": "partial"})
        f = _findings(ratings)
        f["server"].update({"credentials": "none", "credentials_basis": "public documentation only"})
        r, _, _ = _run(f)
        got = {c["id"]: c["rating"] for c in r["criteria"]}
        self.assertEqual((got["AUT-1"], got["AUT-2"], got["AUT-3"]), ("na", "na", "na"))  # AUT-3 strong until v1.2.1
        self.assertEqual(r["verdict"], "PASS")  # no key-criterion cap from AUT-1
        self.assertTrue(any("AUT-1: rated weak" in w for w in r["warnings"]))

    def test_the_assessors_condition_on_a_forced_na_criterion_is_kept(self):
        f = _findings(dict(ALL_STRONG, **{"AUT-1": "weak"}))
        f["server"].update({"credentials": "none", "credentials_basis": "public dataset"})
        f["criteria"]["AUT-1"]["condition"] = "Public-data lookups only: no confidential text in queries."
        r, _, _ = _run(f)
        kept = [c for c in r["conditions"] if c["source"] == "AUT-1"]
        self.assertEqual([(c["text"][:18], c["priority"]) for c in kept], [("Public-data lookup", "required")])
        self.assertFalse(any("so its condition is not used" in w for w in r["warnings"]))

    def test_needed_is_the_default_and_bad_values_warn(self):
        f = _findings(dict(ALL_STRONG, **{"AUT-1": "weak"}))
        f["server"]["credentials"] = "needed|none"  # the template placeholder left in
        r, _, _ = _run(f)
        self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "AUT-1"), "weak")
        self.assertTrue(any("server.credentials" in w for w in r["warnings"]))


class TwoDataTiers(unittest.TestCase):
    """Batch P17 / pilot B15: public-data servers were held to Confidential thresholds."""

    RATINGS = dict(ALL_STRONG, **{"COD-1": "unknown", "COD-2": "unknown", "COD-3": "unknown", "HST-2": "partial"})

    def test_thresholds_use_the_server_tier_review_uses_the_request_tier(self):
        f = _findings(self.RATINGS, archetype="vendor-remote")
        f["request"]["server_data_tier"] = "public"
        f["request"]["server_data_tier_basis"] = "it only serves the vendor's public documentation"
        r, md, _ = _run(f)
        self.assertEqual((r["tier"]["key"], r["request_tier"]["key"]), ("public", "confidential"))
        self.assertIn("the server only reaches Public data; the request is Confidential", md)
        tier_cond = next(c for c in r["conditions"] if c["source"] == "TIER")
        self.assertEqual(tier_cond["priority"], "required")  # recommended until v1.2.1
        self.assertIn("Keep Confidential content out of what the agent sends", tier_cond["text"])
        self.assertIn("Confidential data: baseline 6-month review.", r["review"]["reasons"])

    def test_basis_is_required_and_a_higher_server_tier_never_raises_it(self):
        f = _findings(self.RATINGS)
        f["request"]["server_data_tier"] = "public"
        r, _, _ = _run(f)
        self.assertEqual(r["tier"]["key"], "confidential")
        self.assertTrue(any("server_data_tier_basis" in w for w in r["warnings"]))
        f["request"].update({"server_data_tier": "restricted", "server_data_tier_basis": "x"})
        self.assertEqual(score.score(f, RUBRIC)["tier"]["key"], "confidential")


class FailRules(unittest.TestCase):
    """Batch P15 (archived, with an official alternative) and P16 (no legitimate use)."""

    def test_archived_with_an_alternative_is_retired(self):
        f = _findings()
        f["server"].update({"lifecycle": "archived", "official_alternative": "Brave's official server"})
        f["extra_conditions"] = ["Remove any existing installs."]
        r, md, html = _run(f)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "retired"))
        self.assertEqual(r["conditions"][0]["source"], "RETIRED")
        self.assertIn("Use the official alternative instead: Brave's official server.", md)
        self.assertIn("## What to do instead", md)
        self.assertIn("Remove any existing installs.", md)
        self.assertIn("assess the official alternative instead", r["review"]["reasons"][0])
        self.assertIn("Archived, with an official alternative", html)

    def test_archived_without_an_alternative_only_warns(self):
        f = _findings()
        f["server"].update({"lifecycle": "archived", "official_alternative": ""})
        r, _, _ = _run(f)
        self.assertEqual(r["verdict"], "PASS")
        self.assertTrue(any("RETIRED rule doesn't apply" in w for w in r["warnings"]))

    def test_no_business_use_needs_evidence(self):
        f = _findings()
        f["request"]["business_use"] = False
        r, _, _ = _run(f)
        self.assertEqual(r["verdict"], "PASS")
        f["request"]["business_use_evidence"] = "a protocol test fixture with no business function"
        r, md, _ = _run(f)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "no-use"))
        self.assertIn("Don't connect it: a protocol test fixture", md)

    def test_a_tripped_gate_still_wins_and_the_rule_is_shown(self):
        f = _findings()
        f["gates"]["GATE-T"]["status"] = "tripped"
        f["server"].update({"lifecycle": "deprecated", "official_alternative": "X"})
        r, md, _ = _run(f)
        self.assertEqual(r["verdict_reason"], "blocked")
        self.assertIn("Also: **Deprecated, with an official alternative**", md)


class ReferenceArchetypeAndVersions(unittest.TestCase):
    """Batch P20 / pilot B16 (reference servers) and P21 / B17 (a fix shipped during the assessment)."""

    def test_reference_is_self_operated_with_a_6_month_cap(self):
        f = _findings(tier="public", archetype="reference")
        r, md, _ = _run(f)
        self.assertTrue(r["archetype"]["self_operated"])
        self.assertEqual(r["review"]["months"], 6)
        self.assertIn("Reference server from the MCP project", md)

    def test_approved_version_reaches_record_register_and_task(self):
        f = _findings()
        f["server"].update({"version": "2.2.1", "approved_version": "2.2.2"})
        r, md, html = _run(f)
        self.assertIn("Version to deploy: 2.2.2 (the assessment examined 2.2.1", md)
        self.assertIn("Version to deploy: 2.2.2", html)
        row = followup.register_row(f, r, None, "memory", "sid", "report.html", "2027-01-01")
        self.assertEqual((row["version"], row["approved_version"], row["request_data_tier"]),
                         ("2.2.1", "2.2.2", "confidential"))
        self.assertEqual(list(row), followup.REGISTER_FIELDS)
        self.assertIn("approved version to deploy: 2.2.2", followup.task_prompt(f, r, None, "o"))


class RubricWording(unittest.TestCase):
    """Calibration section 4 and the batch judgement-call table."""

    def setUp(self):
        self.g = {g["id"]: g for g in RUBRIC["gates"]}
        self.c = {c["id"]: c for c in RUBRIC["criteria"]}

    def test_version_and_rules(self):
        self.assertGreaterEqual(tuple(int(x) for x in RUBRIC["rubric_version"].split(".")), (1, 1, 0))
        for k in ("deployment_settings", "no_credentials", "server_data_tier", "retired", "no_business_use",
                  "code_reading_evidence"):
            self.assertIn(k, RUBRIC["rules"])
        self.assertIn("reference", RUBRIC["archetypes"])

    def test_lockdown_is_no_longer_the_example_of_strong(self):
        self.assertNotIn("lockdown", self.c["EXP-1"]["strong"].split("partial")[0].split("A best-effort")[0])
        self.assertIn("best-effort filter on some tools is partial", self.c["EXP-1"]["strong"])

    def test_tol2_follows_the_spec_default_and_search_strings_are_not_weak(self):
        self.assertIn("defaults to true", self.c["TOL-2"]["strong"])
        self.assertIn("A search string is not one", self.c["TOL-2"]["weak"])

    def test_gate_wording(self):
        self.assertIn("legal entity", self.g["GATE-H"]["trips_when"])
        self.assertIn("What the agent sends it counts", self.g["GATE-H"]["trips_when"])
        self.assertIn("organisation's non-public data", self.g["GATE-A1"]["trips_when"])
        self.assertIn("literal in the code", self.g["GATE-E"]["clears_when"])
        self.assertIn("won't fix", self.g["GATE-K"]["trips_when"])

    def test_chg_and_knv_wording(self):
        self.assertIn("can't be matched to a release", self.c["CHG-1"]["partial"])
        self.assertIn("A capture that failed in this assessment is not weak", self.c["CHG-2"]["weak"])
        self.assertIn("outside scrutiny", self.c["KNV-1"]["strong"])

    def test_template_has_the_new_fields(self):
        t = score.make_template(RUBRIC)
        for k in ("lifecycle", "credentials", "approved_version"):
            self.assertIn(k, t["server"])
        for k in ("server_data_tier", "server_data_tier_basis", "business_use", "business_use_evidence"):
            self.assertIn(k, t["request"])
        with open(os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "assets", "findings-template.json"),
                  encoding="utf-8") as fh:
            shipped = json.load(fh)
        self.assertEqual(set(shipped["server"]), set(t["server"]))
        self.assertEqual(set(shipped["request"]), set(t["request"]))


if __name__ == "__main__":
    unittest.main()
