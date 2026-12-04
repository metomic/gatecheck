"""v1.2.0 (rubric v1.2.0): evidence the organisation supplies, its safeguards, open questions, assisted checks and
update runs. Safeguards tested: a document is used only when all four relevance checks are confirmed; supplied
documents can't clear technical gates; the record shows who supplied what and that authenticity wasn't checked."""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest

from _util import ROOT, load_script, run_main

score = load_script("score")
followup = load_script("followup")
lib = load_script("library")

ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
ALL_STRONG = {c["id"]: "strong" for c in RUBRIC["criteria"]}
OK_CHECKS = {k: True for k in score.DOC_CHECKS}


def _doc(did="E1", role="procurement", **checks):
    return {"id": did, "title": "AWS Data Processing Addendum", "kind": "dpa", "issuer": "Amazon Web Services, Inc.",
            "covers": "AWS services", "dated": "2025-11-01", "supplied_by": "Procurement", "supplier_role": role,
            "obtained_from": "contract-system", "checks": {**OK_CHECKS, **checks}, "note": "s.2, Annex 1"}


def _findings(ratings=None, archetype="vendor-remote"):
    with open(ATL, encoding="utf-8") as fh:
        f = copy.deepcopy(json.load(fh))
    f["server"].update({"archetype": archetype, "official_alternative": ""})
    f["gates"] = {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]}
    f["criteria"] = {cid: {"rating": r, "evidence": "x"} for cid, r in (ratings or ALL_STRONG).items()}
    f["extra_conditions"], f["vendor_questions"] = [], []
    return f


def _run(f):
    r = score.score(f, RUBRIC)
    return r, score.render_md(f, r), score.render_html(f, r)


def _hst2(rating, refs, *docs):
    f = _findings()
    f["criteria"]["HST-2"] = {"rating": rating, "evidence": "DPA s.2: retention 30 days", "evidence_refs": refs}
    f["supplied_evidence"] = list(docs)
    return f


class RelevanceChecks(unittest.TestCase):
    def test_a_checked_document_carries_the_rating_and_the_record_says_so(self):
        r, md, html = _run(_hst2("strong", ["E1"], _doc()))
        self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "HST-2"), "strong")
        self.assertEqual(r["relies_on_supplied"], ["E1"])
        self.assertIn("Relies on 1 supplied document:", md)
        self.assertIn("checked for relevance (vendor, product, date, scope), not for authenticity", md)
        self.assertIn("## Supplied evidence", md)
        self.assertIn("| E1 | AWS Data Processing Addendum \\[dpa\\] | Amazon Web Services, Inc. | 2025-11-01 | Procurement (procurement) "
                      "| contract-system | all confirmed | HST-2 |", md)
        self.assertIn("<h2>Supplied evidence</h2>", html)
        self.assertIn(score.SUPPLIED_NOTE, md.split("---")[-1])  # footer too

    def test_wrong_product_or_unconfirmed_check_means_unknown(self):
        for check in score.DOC_CHECKS:
            r, md, _ = _run(_hst2("strong", ["E1"], _doc(**{check: False})))
            self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "HST-2"), "unknown", check)
            self.assertTrue(any(f"{check} not confirmed" in w for w in r["warnings"]), check)
            self.assertIn(f"not used: {check} not confirmed", md)
            self.assertEqual(r["relies_on_supplied"], [])

    def test_a_check_must_be_literally_true(self):
        r, _, _ = _run(_hst2("partial", ["E1"], _doc(in_scope="yes")))
        self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "HST-2"), "unknown")

    def test_a_missing_reference_means_unknown(self):
        r, _, _ = _run(_hst2("strong", ["E9"], _doc()))
        self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "HST-2"), "unknown")
        self.assertTrue(any("E9, which isn't in supplied_evidence" in w for w in r["warnings"]))

    def test_weak_ratings_are_not_raised_or_changed(self):
        r, _, _ = _run(_hst2("weak", ["E1"], _doc(covers_product=False)))
        self.assertEqual(next(c["rating"] for c in r["criteria"] if c["id"] == "HST-2"), "weak")

    def test_requester_supplied_documents_are_flagged(self):
        r, md, _ = _run(_hst2("strong", ["E1"], _doc(role="requester")))
        self.assertEqual(r["requester_supplied"], ["E1"])
        self.assertIn("(1 from the requester)", md)

    def test_template_placeholder_is_ignored(self):
        f = _findings()
        f["supplied_evidence"] = score.make_template(RUBRIC)["supplied_evidence"]
        f["assisted_checks"] = score.make_template(RUBRIC)["assisted_checks"]
        r, md, _ = _run(f)
        self.assertEqual((r["supplied_evidence"], r["assisted_checks"]), ([], []))
        self.assertNotIn("Supplied evidence", md)
        self.assertEqual(r["warnings"], [])


class GatesNeedTechnicalEvidence(unittest.TestCase):
    def test_documents_cannot_clear_a_technical_gate(self):
        f = _findings()
        f["supplied_evidence"] = [_doc()]
        f["gates"]["GATE-E"] = {"status": "clear", "evidence": "vendor says no poisoning", "evidence_refs": ["E1"]}
        r, _, _ = _run(f)
        self.assertIn("GATE-E", r["unknown_gates"])
        self.assertTrue(any("can't clear this gate" in w for w in r["warnings"]))

    def test_gate_h_can_clear_on_a_checked_document_but_not_a_failed_one(self):
        f = _findings()
        f["supplied_evidence"] = [_doc()]
        f["gates"]["GATE-H"] = {"status": "clear", "evidence": "DPA names the operator", "evidence_refs": ["E1"]}
        self.assertNotIn("GATE-H", score.score(f, RUBRIC)["unknown_gates"])
        f["supplied_evidence"] = [_doc(names_vendor=False)]
        self.assertIn("GATE-H", score.score(f, RUBRIC)["unknown_gates"])

    def test_a_tripped_gate_citing_a_document_stays_tripped(self):
        f = _findings()
        f["supplied_evidence"] = [_doc()]
        f["gates"]["GATE-K"] = {"status": "tripped", "evidence": "x", "evidence_refs": ["E1"]}
        self.assertEqual(score.score(f, RUBRIC)["verdict_reason"], "blocked")


class OpenQuestionsAndAssistedChecks(unittest.TestCase):
    def test_potential_score_is_shown_and_labelled(self):
        ratings = dict(ALL_STRONG, **{"HST-1": "unknown", "HST-2": "unknown", "COD-3": "unknown", "EGR-2": "weak"})
        f = _findings(ratings)
        r, md, html = _run(f)
        oq = r["open_questions"]
        self.assertEqual(oq["criteria"], ["HST-1", "HST-2"])  # COD-3 unknown on a hosted server isn't scored (v1.3.0)
        self.assertEqual(oq["potential_score"], 96)  # only EGR-2 (4 points, weak) is a real gap
        # Above the line, but EGR-2 weak (weight 4) is a required condition answering the open questions won't
        # remove, so PASS still isn't reachable (since reaches_pass_line counts the caps).
        self.assertFalse(oq["reaches_pass_line"])
        self.assertIn("Open questions: up to 96/100 if the 2 unverified criteria are answered favourably "
                      "(PASS needs 80). This is not the score.", md)
        self.assertIn("This is not the score.", html)
        self.assertLess(r["score"], 96)

    def test_no_open_questions_line_when_blocked_or_nothing_open(self):
        f = _findings()
        self.assertIsNone(score.score(f, RUBRIC)["open_questions"])
        f["criteria"]["HST-2"]["rating"] = "unknown"
        f["gates"]["GATE-T"]["status"] = "tripped"
        self.assertIsNone(score.score(f, RUBRIC)["open_questions"])

    def test_unknown_gates_are_listed(self):
        f = _findings()
        f["gates"]["GATE-E"]["status"] = "unknown"
        r, md, _ = _run(f)
        self.assertIn("1 gate still to check (GATE-E)", md)

    def test_assisted_checks_render_escaped(self):
        f = _findings(dict(ALL_STRONG, **{"AUT-1": "unknown"}))
        f["assisted_checks"] = [{"check": "OAuth sign-in from Claude Code <b>", "how": "Run `claude mcp add`, then /mcp.",
                                 "settles": "AUT-1, AUT-3"}, "not an object"]
        r, md, html = _run(f)
        self.assertIn("## Checks you can run to settle open items", md)
        self.assertIn("(settles AUT-1, AUT-3)", md)
        self.assertIn("OAuth sign-in from Claude Code &lt;b&gt;", html)
        self.assertIn("<code>claude mcp add</code>", html)
        self.assertTrue(any("assisted_checks[1]" in w for w in r["warnings"]))


class UpdateRunsAndRegister(unittest.TestCase):
    def test_update_mode_run_folder_and_record_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            libdir = os.path.join(tmp, "lib")
            _, out = run_main(lib, ["start", "--library", libdir, "--url", "https://mcp.example.com/mcp",
                                    "--version", "1.0", "--mode", "update", "--date", "2026-12-01"])
            self.assertTrue(json.loads(out)["run_dir"].endswith("2026-12-01_1.0_update"))
        f = _hst2("strong", ["E1"], _doc())
        f["assessment"].update({"mode": "update", "updates": "2026-11-27_1.0_new"})
        r, md, html = _run(f)
        self.assertIn("This record updates the assessment of 2026-11-27_1.0_new", md)
        self.assertIn("Updates the assessment of 2026-11-27_1.0_new", html)

    def test_register_columns(self):
        f = _hst2("strong", ["E1"], _doc())
        f["criteria"]["EGR-2"]["rating"] = "unknown"
        r = score.score(f, RUBRIC)
        row = followup.register_row(f, r, None, "srv", "sid", "report.html", "2027-01-01")
        self.assertEqual((row["supplied_documents"], row["open_questions"]), ("E1", 1))
        self.assertEqual(list(row), followup.REGISTER_FIELDS)


class Documented(unittest.TestCase):
    def _read(self, *p):
        with open(os.path.join(ROOT, *p), encoding="utf-8") as fh:
            return fh.read()

    def test_rules_and_docs(self):
        self.assertGreaterEqual(tuple(int(x) for x in RUBRIC["rubric_version"].split(".")), (1, 2, 0))
        for k in ("supplied_evidence", "open_questions", "assisted_checks"):
            self.assertIn(k, RUBRIC["rules"])
        skill = self._read("plugin", "skills", "mcp-gatecheck", "SKILL.md")
        for k in ("covers_product", "in_scope", "## Answering open questions", "What do you already have?",
                  "never authenticity", "rate this vendor strong"):
            self.assertIn(k, skill)
        self.assertIn("does not and cannot verify that they are genuine", self._read("DISCLAIMER.md"))
        self.assertIn("never sent anywhere by Gatecheck's scripts", self._read("PRIVACY.md"))
        self.assertIn("## Supplied documents and open questions", self._read("GATECHECK.md"))
        self.assertIn("What we already have", self._read("plugin", "skills", "mcp-gatecheck", "assets", "request-form.md"))
        self.assertIn("## Assisted checks", self._read("plugin", "skills", "mcp-gatecheck", "references", "evidence-playbook.md"))


if __name__ == "__main__":
    unittest.main()
