"""The threat guide labels research as research: every item under a threat says whether it is an incident or
published research, and the facts corrected on 30 Nov 2026 stay corrected."""
from __future__ import annotations

import os
import re
import unittest

from _util import ROOT

GUIDE = os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck", "references", "threat-guide.md")


class ThreatGuide(unittest.TestCase):
    def setUp(self):
        with open(GUIDE, encoding="utf-8") as fh:
            self.text = fh.read()

    def test_no_research_is_called_an_incident(self):
        self.assertNotIn("Seen in the wild", self.text)
        self.assertNotIn("real incidents", self.text)
        self.assertNotIn("Every incident below", self.text)

    def test_every_timeline_row_has_a_kind(self):
        rows = re.findall(r"^\| (?!When|---)[^|]+\|[^|]+\| ([^|]+) \|", self.text, re.M)
        self.assertEqual(len(rows), 13)
        self.assertEqual(set(r.strip() for r in rows), {"incident", "research", "specification"})

    def test_corrected_facts(self):
        self.assertIn("manually verified a sample of 119; all 119 listed their tools without authentication", self.text)
        self.assertNotIn("1,862 MCP servers answering unauthenticated requests", self.text)
        self.assertIn("CVE-2025-68143 was fixed in version 2025.9.25", self.text)
        self.assertIn("\"a best-effort content filter, not a security boundary\"", self.text)


if __name__ == "__main__":
    unittest.main()
