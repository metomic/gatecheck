"""DISCLAIMER.md states the limits of an AI-run, non-invasive assessment, and keeps its acceptance line."""
from __future__ import annotations

import os
import unittest

from _util import ROOT


class Disclaimer(unittest.TestCase):
    def test_limits_are_stated(self):
        for path in (("DISCLAIMER.md",), ("plugin", "DISCLAIMER.md")):
            with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
                self._check(fh.read())

    def _check(self, text):
        for phrase in ("can be rated differently on another run or by another model",
                       "claims no detection accuracy or false-negative rate",
                       "**Not a penetration test.** Gatecheck never calls the server's tools",
                       "can carry instructions aimed at the assessing AI",
                       "A PASS means no blocking finding was found in the evidence checked. It is not a certification"):
            self.assertIn(phrase, text)
        self.assertTrue(text.rstrip().endswith("By using Gatecheck you accept these terms and the terms of the Apache License 2.0."))


if __name__ == "__main__":
    unittest.main()
