"""The worked examples in references/rubric.md, run through score.py with exactly the ratings they state: each must
give its stated verdict and (where it states one) a score within a point of its "Score ≈ N"."""
from __future__ import annotations

import os
import re
import unittest

from _util import ROOT, load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
CRITERIA = [c["id"] for c in RUBRIC["criteria"]]
RUBRIC_MD = os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "references", "rubric.md")


def _findings(archetype, tier, ratings, default="strong", gates=None, **server):
    f = {"server": {"name": "example", "version": "1", "archetype": archetype, **server},
         "request": {"data_tier": tier}, "assessment": {"date": "2026-11-30"},
         "gates": {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]},
         "criteria": {cid: {"rating": ratings.get(cid, default), "evidence": "x"} for cid in CRITERIA}}
    for gid, status in (gates or {}).items():
        f["gates"][gid]["status"] = status
    return f


# Example 1, and example 5 is the same server with GATE-E unknown.
WE1 = {"EXP-1": "partial", "EXP-2": "partial", "COD-1": "partial", "COD-2": "partial", "COD-3": "unknown",
       "KNV-2": "unknown", "HST-2": "partial", "CHG-1": "partial"}
WE2 = dict({cid: "partial" for cid in CRITERIA}, **{"AUT-1": "weak", "AUT-2": "weak", "KNV-1": "unknown", "KNV-2": "unknown",
                                                  "EGR-1": "strong", "EGR-2": "strong", "HST-1": "na"})
WE3 = {"GOV-2": "partial", "KNV-1": "partial"}


def _stated_scores():
    with open(RUBRIC_MD, encoding="utf-8") as fh:
        section = fh.read().split("## Worked examples", 1)[1]
    return [int(n) for n in re.findall(r"Score ≈ (\d+)", section)]


class WorkedExamples(unittest.TestCase):
    def test_the_examples_state_three_scores(self):
        self.assertEqual(len(_stated_scores()), 3)

    def test_1_vendor_hosted_read_mostly(self):
        r = score.score(_findings("vendor-remote", "internal", WE1), RUBRIC)
        self.assertEqual(r["verdict"], "PASS")
        self.assertAlmostEqual(r["score_exact"], _stated_scores()[0], delta=1)
        self.assertEqual(r["review"]["months"], 6)

    def test_2_community_wrapper_with_shared_admin_key(self):
        r = score.score(_findings("community-local", "confidential", WE2), RUBRIC)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "below-threshold"))
        self.assertAlmostEqual(r["score_exact"], _stated_scores()[1], delta=1)
        self.assertTrue(any(c.startswith("key least-privilege control(s) weak") for c in r["would_also_cap"]))

    def test_3_reference_server_without_credentials(self):
        f = _findings("reference", "confidential", WE3, credentials="none",
                      credentials_basis="takes no credentials and keeps only its own scratch state")
        f["criteria"]["CHG-1"].update(condition="Pin the exact version reviewed.", condition_priority="setup",
                                      condition_source="README")
        f["extra_conditions"] = [{"text": "Run over stdio only.", "priority": "setup", "source": "README"}]
        r = score.score(f, RUBRIC)
        self.assertEqual(r["verdict"], "PASS")
        self.assertEqual(r["setup_conditions"], 2)
        self.assertEqual(score.verdict_text(r), "Recommendation: approve with the deployment settings below")
        self.assertEqual({c["id"]: c["rating"] for c in r["criteria"] if c["area"] == "AUT"},
                         {"AUT-1": "na", "AUT-2": "na", "AUT-3": "na"})
        self.assertAlmostEqual(r["score_exact"], _stated_scores()[2], delta=1)

    def test_4_archived_with_official_replacement(self):
        r = score.score(_findings("community-local", "internal", {}, lifecycle="archived",
                                  official_alternative="https://vendor.example/mcp"), RUBRIC)
        self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "retired"))

    def test_5_tools_not_captured(self):
        r = score.score(_findings("vendor-remote", "internal", WE1, gates={"GATE-E": "unknown"}), RUBRIC)
        self.assertEqual(r["verdict"], "CONDITIONAL")
        self.assertTrue(any(c["source"] == "GATE-E" and c["priority"] == "required" for c in r["conditions"]))

    def test_6_malware_or_hidden_bcc(self):
        for gate in ("GATE-G", "GATE-EG"):
            r = score.score(_findings("community-local", "public", {}, gates={gate: "tripped"}), RUBRIC)
            self.assertEqual((r["verdict"], r["verdict_reason"]), ("FAIL", "blocked"), gate)


class RubricCorrections(unittest.TestCase):
    def test_one_notch_bound_matches_the_heaviest_weight(self):
        with open(RUBRIC_MD, encoding="utf-8") as fh:
            text = fh.read()
        heaviest = max(c["weight"] for c in RUBRIC["criteria"])
        self.assertIn(f"at most {heaviest / 2:g} points", text)
        self.assertIn("clients must consider tool annotations untrusted unless they come from trusted servers", text)
        self.assertNotIn("AUT n/a/strong", text)


if __name__ == "__main__":
    unittest.main()
