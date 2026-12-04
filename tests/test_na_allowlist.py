"""n/a only where the rubric allows it (rubric.json "na_allowed"). An assessor's na anywhere else used to drop the
criterion, and any cap or required condition it carries, out of the score; it is now scored as unknown."""
from __future__ import annotations

import unittest

from _util import load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
CRITERIA = [c["id"] for c in RUBRIC["criteria"]]


def _findings(ratings, archetype="vendor-remote", tier="confidential", credentials="needed", basis="", gate_e="clear"):
    gates = {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]}
    gates["GATE-E"]["status"] = gate_e
    return {"server": {"name": "t", "version": "1", "archetype": archetype, "credentials": credentials,
                       "credentials_basis": basis},
            "request": {"data_tier": tier},
            "assessment": {"date": "2026-11-30"},
            "gates": gates,
            "criteria": {cid: {"rating": ratings.get(cid, "strong"), "evidence": "x"} for cid in CRITERIA}}


def _rating(r, cid):
    return next(c["rating"] for c in r["criteria"] if c["id"] == cid)


class AllowList(unittest.TestCase):
    def test_allow_list_is_exactly_the_scorers_own_rules(self):
        got = {c["id"]: c.get("na_allowed") for c in RUBRIC["criteria"] if c.get("na_allowed")}
        self.assertEqual(got, {"AUT-1": "no-credentials", "AUT-2": "credentials-none", "AUT-3": "no-credentials",
                               "COD-3": "hosted", "HST-1": "self-operated", "CHG-2": "hosted-definitions-unseen",
                               "KNV-2": "hosted"})
        self.assertNotIn("TOL-3", got)  # "no destructive tools" is strong, not n/a (rubric.md, N/A sparingly)
        for when in got.values():
            self.assertIn(when, score.NA_WHEN)

    def test_every_criterion_na_but_one_is_no_longer_a_pass(self):
        # Before: PASS 100 at Restricted, with no warning.
        r = score.score(_findings({cid: "na" for cid in CRITERIA if cid != "GOV-1"}, tier="restricted"), RUBRIC)
        self.assertNotEqual(r["verdict"], "PASS")
        self.assertEqual(_rating(r, "TOL-3"), "unknown")
        self.assertTrue(any(w.startswith("TOL-3: rated na, but n/a isn't allowed on this criterion") for w in r["warnings"]))

    def test_key_criteria_and_trifecta_keep_their_caps(self):
        r = score.score(_findings({"AUT-1": "na", "AUT-2": "na", "TOL-1": "na", "EXP-2": "na"}), RUBRIC)
        for cid in ("AUT-1", "AUT-2", "TOL-1", "EXP-2"):
            self.assertEqual(_rating(r, cid), "unknown", cid)
        self.assertEqual(r["verdict"], "CONDITIONAL")
        self.assertEqual({c["source"] for c in r["conditions"] if c["priority"] == "required"},
                         {"AUT-1", "AUT-2", "TOL-1", "EXP-2"})
        self.assertTrue(any(w.startswith("AUT-1: rated na, but it can be n/a only when server.credentials is 'none' "
                                         "or 'ambient'") for w in r["warnings"]))

    def test_automatic_na_rules_are_unchanged(self):
        # HST-1 when self-operated, typed or not.
        r = score.score(_findings({"HST-1": "na"}, archetype="community-local"), RUBRIC)
        self.assertEqual(_rating(r, "HST-1"), "na")
        self.assertFalse([w for w in r["warnings"] if "rated na" in w])
        r = score.score(_findings({}, archetype="internal"), RUBRIC)
        self.assertEqual(_rating(r, "HST-1"), "na")
        # HST-1 typed na on a hosted server is the operator assurance being skipped: unknown.
        r = score.score(_findings({"HST-1": "na"}), RUBRIC)
        self.assertEqual(_rating(r, "HST-1"), "unknown")
        self.assertTrue(any(w.startswith("HST-1: rated na, but it can be n/a only when you operate the server "
                                         "yourself") for w in r["warnings"]))
        # No credentials.
        r = score.score(_findings({"AUT-1": "na", "AUT-2": "na", "AUT-3": "na"}, credentials="none",
                                  basis="public docs only"), RUBRIC)
        self.assertEqual([_rating(r, x) for x in ("AUT-1", "AUT-2", "AUT-3")], ["na", "na", "na"])
        self.assertFalse([w for w in r["warnings"] if "rated na" in w])
        # Ambient: AUT-2 still rates how far the user's access reaches.
        r = score.score(_findings({"AUT-1": "na", "AUT-2": "na", "AUT-3": "na"}, archetype="community-local",
                                  credentials="ambient", basis="uses the user's files"), RUBRIC)
        self.assertEqual([_rating(r, x) for x in ("AUT-1", "AUT-2", "AUT-3")], ["na", "unknown", "na"])
        # Hosted code that can't be inspected: not scored, and the record says so.
        r = score.score(_findings({"COD-3": "na", "KNV-2": "unknown"}), RUBRIC)
        self.assertEqual((_rating(r, "COD-3"), _rating(r, "KNV-2")), ("na", "na"))
        self.assertEqual(r["evidence_basis"]["not_scored"], ["COD-3", "KNV-2"])
        # ... but a local package's code can be read.
        r = score.score(_findings({"COD-3": "na"}, archetype="community-local"), RUBRIC)
        self.assertEqual(_rating(r, "COD-3"), "unknown")
        # Hosted tool definitions not seen.
        r = score.score(_findings({"CHG-2": "na"}, gate_e="unknown"), RUBRIC)
        self.assertEqual(_rating(r, "CHG-2"), "na")
        r = score.score(_findings({"CHG-2": "na"}), RUBRIC)
        self.assertEqual(_rating(r, "CHG-2"), "unknown")

    def test_rubric_md_states_the_allow_list(self):
        import os
        from _util import ROOT
        with open(os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "references", "rubric.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("**N/A only where the rubric allows it.**", text)


if __name__ == "__main__":
    unittest.main()
