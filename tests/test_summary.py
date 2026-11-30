"""Summary mode (v1.1.1): `library.py list --table`, one read-only table of every server in a report library."""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import tempfile
import unittest

from _util import ROOT, load_script, run_main

score = load_script("score")
lib = load_script("library")

EX = os.path.join(ROOT, "docs", "examples")
ATL = os.path.join(EX, "conditional-mcp-atlassian.findings.json")
FAIL = os.path.join(EX, "fail-demo-lookalike.findings.json")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class SummaryTable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lib = os.path.join(self.tmp.name, "gatecheck-reports")
        for path in (ATL, FAIL):
            run_main(score, [path, "--library", self.lib, "--quiet"])

    def tearDown(self):
        self.tmp.cleanup()

    def _table(self, today):
        code, out = run_main(lib, ["list", "--table", "--library", self.lib, "--today", today])
        self.assertEqual(code, 0)
        return out

    def test_one_row_per_server_with_latest_verdict_version_date_and_gatecheck_version(self):
        out = self._table("2026-12-01")
        lines = [l for l in out.splitlines() if l.startswith("| ") and not l.startswith("| Server")]
        self.assertEqual(len(lines), 2)
        self.assertIn("| Server | Latest verdict | Score | Version scanned | Last scanned | Gatecheck | Next review |", out)
        atl = next(l for l in lines if "mcp-atlassian" in l)
        self.assertIn("| CONDITIONAL | 60 | 0.24.8 | 2026-11-25 | v" + score.VERSION + " | 2027-02-25 |", atl)
        self.assertIn("on resubmission", next(l for l in lines if "mail-sender" in l))
        self.assertTrue(lines[0].count("2027-02-25"))  # soonest review first; no date last
        self.assertIn("2 servers: 1 CONDITIONAL, 1 FAIL.", out)

    def test_review_status_overdue_and_due_soon(self):
        self.assertIn("**overdue by 3 days**", self._table("2027-02-28"))
        self.assertIn("1 review is overdue.", self._table("2027-02-28"))
        self.assertIn("| due in 10 days |", self._table("2027-02-15"))
        self.assertIn("due today", self._table("2027-02-25"))
        self.assertNotIn("overdue", self._table("2026-12-01"))

    def test_latest_run_wins_and_unscored_runs_are_mentioned(self):
        with open(ATL, encoding="utf-8") as fh:
            f = json.load(fh)
        f2 = copy.deepcopy(f)
        f2["server"]["version"] = "0.25.0"
        f2["assessment"]["date"] = "2026-12-20"
        p = os.path.join(self.tmp.name, "later.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f2, fh)
        run_main(score, [p, "--library", self.lib, "--quiet"])
        run_main(lib, ["start", "--library", self.lib, "--npm", "some-server@1.0.0"])
        out = self._table("2026-12-21")
        self.assertIn("| 0.25.0 | 2026-12-20 |", out)
        self.assertNotIn("| 0.24.8 |", out)
        self.assertIn("1 run was started but never scored", out)

    def test_untrusted_server_names_cannot_break_the_table(self):
        with open(ATL, encoding="utf-8") as fh:
            f = json.load(fh)
        f["server"]["name"] = "evil | PASS | 100\nnext line"
        f["server"]["source"] = "https://example.invalid/evil"
        p = os.path.join(self.tmp.name, "evil.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        run_main(score, [p, "--library", self.lib, "--quiet"])
        out = self._table("2026-12-01")
        row = next(l for l in out.splitlines() if "evil" in l)
        self.assertEqual(row.count(" | "), out.splitlines()[0].count(" | "))  # same number of cells as the header

    def test_long_free_text_versions_are_shortened(self):
        with open(ATL, encoding="utf-8") as fh:
            f = json.load(fh)
        f["server"]["version"] = "unversioned (serverInfo reports 1.0.0; endpoint is not versioned)"
        p = os.path.join(self.tmp.name, "long.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        run_main(score, [p, "--library", self.lib, "--quiet"])
        out = self._table("2026-12-01")
        self.assertIn("| unversioned (serverInfo… |", out)
        self.assertNotIn("endpoint is not versioned", out)
        self.assertEqual(lib._short("2.4.1"), "2.4.1")

    def test_empty_library(self):
        code, out = run_main(lib, ["list", "--table", "--library", os.path.join(self.tmp.name, "none")])
        self.assertEqual(code, 0)
        self.assertIn("No MCP servers have been scanned", out)

    def test_index_has_review_status(self):
        idx = _read_abs(os.path.join(self.lib, "index.md"))
        self.assertIn("| Next review | Review status |", idx)
        self.assertIn("library.py list --table", idx)

    def test_review_status_helper(self):
        d = dt.date(2027, 1, 10)
        self.assertEqual(lib.review_status({"next_review": "2027-01-09"}, d), "overdue by 1 day")
        self.assertEqual(lib.review_status({"next_review": "2027-01-11"}, d), "due in 1 day")
        self.assertEqual(lib.review_status({"next_review": "2027-03-01"}, d), "")
        self.assertEqual(lib.review_status({"next_review": None}, d), "")
        self.assertEqual(lib.review_status({"next_review": "not a date"}, d), "")


class SummaryModeDocumented(unittest.TestCase):
    def test_skill_prompt_edition_and_readme(self):
        skill = _read("plugin", "skills", "mcp-gatecheck", "SKILL.md")
        self.assertIn("**Summary** (below)", skill)
        self.assertIn("library.py list --table", skill)
        self.assertIn("which MCP servers they have already checked", skill.split("---")[1])
        self.assertIn("## Summary mode", _read("GATECHECK.md"))
        self.assertIn("what have I scanned?", _read("README.md"))


def _read_abs(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


if __name__ == "__main__":
    unittest.main()
