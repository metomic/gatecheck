"""The shipped scripts and tests must not contain literal bidi-control or invisible characters
("Trojan Source", CVE-2021-42574). Use \\u escapes in string literals instead."""
from __future__ import annotations

import glob
import os
import re
import unittest

from _util import ROOT

HIDDEN = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


class SourceHygiene(unittest.TestCase):
    def test_no_literal_hidden_characters(self):
        files = glob.glob(os.path.join(ROOT, "plugin", "**", "*"), recursive=True) + \
            glob.glob(os.path.join(ROOT, "tests", "*.py")) + glob.glob(os.path.join(ROOT, "*.md"))
        bad = []
        for p in files:
            if not os.path.isfile(p) or not p.endswith((".py", ".md", ".json", ".csv", ".html", ".ics")):
                continue
            with open(p, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if HIDDEN.search(line):
                        bad.append(f"{os.path.relpath(p, ROOT)}:{n}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
