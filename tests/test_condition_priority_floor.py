"""A condition's priority can't be lowered on the ratings rubric.md says make it required: a criterion of weight 4
or more rated weak, or one of weight 5 or more or a key criterion rated unknown."""
from __future__ import annotations

import os
import unittest

from _util import ROOT, load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)


def _findings(tier, cid, rating, priority, condition="Assessor's own condition."):
    f = {"server": {"name": "t", "version": "1", "archetype": "vendor-remote"},
         "request": {"data_tier": tier},
         "assessment": {"date": "2026-11-30"},
         "gates": {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]},
         "criteria": {c["id"]: {"rating": "strong", "evidence": "x"} for c in RUBRIC["criteria"]}}
    f["criteria"][cid] = {"rating": rating, "evidence": "x", "condition": condition, "condition_priority": priority}
    return f


def _prio(r, cid):
    return next(c["priority"] for c in r["conditions"] if c["source"] == cid)


class PriorityFloor(unittest.TestCase):
    def test_key_criterion_unknown_cannot_be_downgraded(self):
        # Before: TOL-1 unknown with its condition marked recommended passed at Confidential (94).
        r = score.score(_findings("confidential", "TOL-1", "unknown", "recommended"), RUBRIC)
        self.assertEqual((_prio(r, "TOL-1"), r["verdict"]), ("required", "CONDITIONAL"))
        self.assertIn("TOL-1: condition_priority 'recommended' is ignored: a key criterion rated unknown makes its "
                      "condition required.", r["warnings"])

    def test_lethal_trifecta_weak_cannot_be_downgraded(self):
        # Before: EXP-2 weak with its condition marked recommended passed at Internal (93).
        r = score.score(_findings("internal", "EXP-2", "weak", "recommended"), RUBRIC)
        self.assertEqual((_prio(r, "EXP-2"), r["verdict"]), ("required", "CONDITIONAL"))
        self.assertIn("EXP-2: condition_priority 'recommended' is ignored: a criterion of weight 7 rated weak makes "
                      "its condition required.", r["warnings"])

    def test_below_the_floor_the_assessors_priority_is_honoured(self):
        for cid, rating in (("GOV-3", "weak"), ("CHG-3", "weak"), ("EGR-2", "unknown"), ("GOV-2", "unknown")):
            r = score.score(_findings("internal", cid, rating, "recommended"), RUBRIC)
            self.assertEqual(_prio(r, cid), "recommended", cid)
            self.assertFalse([w for w in r["warnings"] if "is ignored" in w], cid)

    def test_strong_and_partial_are_unaffected(self):
        r = score.score(_findings("internal", "EXP-2", "partial", "recommended"), RUBRIC)
        self.assertEqual(_prio(r, "EXP-2"), "recommended")

    def test_docs_agree(self):
        with open(os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "SKILL.md"), encoding="utf-8") as fh:
            skill = fh.read()
        self.assertNotIn("honoured on every rating except `weak` on a key criterion", skill)
        self.assertIn("on a criterion of weight 4 or more rated `weak`, or one of weight 5 or more or a key criterion "
                      "(AUT-1, AUT-2, TOL-1) rated `unknown`, the condition is always required", skill)


if __name__ == "__main__":
    unittest.main()
