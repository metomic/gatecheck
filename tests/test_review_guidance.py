"""Assessor guidance: the flags and capability classes are keyword triage, a clean scan is not evidence, and
everything is read in full. These are the statements the skill, the playbook, the rubric and the prompt edition
must keep making."""
from __future__ import annotations

import json
import os
import unittest

from _util import ROOT

SKILL = os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck")


def _read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


class ReadEverything(unittest.TestCase):
    def test_skill(self):
        t = _read(SKILL, "SKILL.md")
        self.assertIn("they say what to read first, never what you may skip", t)
        self.assertIn("not that the definitions are clean", t)
        self.assertIn("don't rely on `readOnlyHint`", t)
        self.assertIn("JavaScript/TypeScript, Python and Go only", t)
        self.assertIn("no known pattern found in the files scanned", t)
        self.assertIn("misses hosts built at run time", t)
        self.assertNotIn("read the flagged tools and any write, delete, execute or send tools yourself", t)

    def test_playbook(self):
        t = _read(SKILL, "references", "evidence-playbook.md")
        self.assertIn("never what you may skip", t)
        self.assertIn("JavaScript/TypeScript, Python and Go only", t)
        self.assertIn("misses hosts built at run time", t)
        self.assertIn("not that the definitions are clean", t)

    def test_rubric_cod3_strong_needs_reading(self):
        self.assertIn("a scan with no hits is not enough", _read(SKILL, "references", "rubric.md"))
        cod3 = next(c for c in json.loads(_read(SKILL, "assets", "rubric.json"))["criteria"] if c["id"] == "COD-3")
        self.assertIn("A scan with no hits is not enough", cod3["strong"])
        self.assertIn("A scan with no hits is not enough", _read(ROOT, "GATECHECK.md"))

    def test_language_claim_matches_the_rule_table(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("ss", os.path.join(SKILL, "scripts", "scan_source.py"))
        ss = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ss)
        exec_langs = set()
        for rid, _, langs, _, _ in ss.R:
            if rid.startswith("exec.") and langs:
                exec_langs |= set(langs)
        self.assertEqual(exec_langs - (ss.PY | ss.JS | ss.GO), set())
        self.assertTrue(exec_langs & ss.PY and exec_langs & ss.JS and exec_langs & ss.GO)


if __name__ == "__main__":
    unittest.main()
