"""A CONDITIONAL record says how far it is from PASS: the gap to the PASS line in points, and what each criterion
below strong would add at strong. reaches_pass_line counts the caps that answering the open questions won't remove."""
from __future__ import annotations

import unittest

from _util import load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)


def _findings(ratings, tier="internal", gate_e="clear"):
    gates = {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]}
    gates["GATE-E"]["status"] = gate_e
    return {"server": {"name": "t", "version": "1", "archetype": "vendor-remote"},
            "request": {"data_tier": tier}, "assessment": {"date": "2026-11-30"}, "gates": gates,
            "criteria": {c["id"]: {"rating": ratings.get(c["id"], "strong"), "evidence": "x"} for c in RUBRIC["criteria"]}}


BELOW_LINE = {"GOV-2": "partial", "GOV-3": "partial", "AUT-1": "partial", "AUT-3": "partial", "TOL-2": "partial",
              "TOL-3": "partial", "EXP-1": "partial", "EXP-2": "partial", "COD-1": "partial", "COD-2": "partial",
              "CHG-1": "partial", "CHG-3": "partial"}


class PassGap(unittest.TestCase):
    def test_conditional_only_on_score_says_how_far(self):
        f = _findings(BELOW_LINE)
        r = score.score(f, RUBRIC)
        self.assertEqual((r["verdict"], r["score_exact"], len([c for c in r["conditions"] if c["priority"] == "required"])),
                         ("CONDITIONAL", 74.5, 0))
        g = r["pass_gap"]
        self.assertEqual((g["pass_line"], g["points"]), (75, 0.5))
        self.assertEqual(g["criteria"][0], {"id": "EXP-2", "rating": "partial", "points": 3.5})
        self.assertEqual([c["points"] for c in g["criteria"]], sorted((c["points"] for c in g["criteria"]), reverse=True))
        line = ("Gap to PASS: 0.5 points below the PASS line of 75. At strong, each would add: EXP-2 +3.5, AUT-1 +3.0, "
                "TOL-2 +2.5, EXP-1 +2.5, GOV-2 +2.0, AUT-3 +2.0, TOL-3 +2.0, COD-1 +2.0, COD-2 +2.0, GOV-3 +1.5, "
                "CHG-1 +1.5, CHG-3 +1.0.")
        self.assertIn(line, score.render_md(f, r))
        self.assertIn(line, score.render_html(f, r))

    def test_above_the_line_but_capped(self):
        r = score.score(_findings({}, gate_e="unknown"), RUBRIC)  # hosted, definitions unseen: TOL-2 at most partial
        self.assertEqual(r["verdict"], "CONDITIONAL")
        self.assertEqual(score.gap_text(r), "Gap to PASS: the score is at or above the PASS line of 75; the reasons "
                                            "above hold it at CONDITIONAL. At strong, each would add: TOL-2 +2.5.")

    def test_only_conditional_records_get_it(self):
        self.assertIsNone(score.score(_findings({}), RUBRIC)["pass_gap"])  # PASS
        self.assertIsNone(score.score(_findings({c["id"]: "weak" for c in RUBRIC["criteria"]}), RUBRIC)["pass_gap"])


class ReachesPassLine(unittest.TestCase):
    def test_weak_key_criterion_makes_pass_unreachable(self):
        # Before: True, although AUT-2 weak caps the verdict at CONDITIONAL whatever the score.
        r = score.score(_findings({"AUT-2": "weak", "HST-2": "unknown", "EGR-1": "unknown", "EGR-2": "unknown",
                                   "KNV-1": "unknown", "CHG-2": "unknown"}), RUBRIC)
        self.assertGreaterEqual(r["open_questions"]["potential_score"], 75)
        self.assertFalse(r["open_questions"]["reaches_pass_line"])

    def test_trifecta_and_unknown_gate_also_hold(self):
        r = score.score(_findings({"EXP-2": "weak", "HST-2": "unknown"}, tier="confidential"), RUBRIC)
        self.assertFalse(r["open_questions"]["reaches_pass_line"])
        r = score.score(_findings({"HST-2": "unknown"}, gate_e="unknown"), RUBRIC)
        self.assertFalse(r["open_questions"]["reaches_pass_line"])

    def test_required_conditions_from_open_criteria_do_not_count(self):
        r = score.score(_findings({"HST-2": "unknown", "KNV-1": "unknown"}), RUBRIC)
        self.assertTrue(r["open_questions"]["reaches_pass_line"])


if __name__ == "__main__":
    unittest.main()
