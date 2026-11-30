"""Regression tests for the technical-robustness fixes: the scripts must not stall, crash or be misled by the
thing they inspect. None of these change a verdict, score or the wording of a record."""
from __future__ import annotations

import random
import time
import unittest

from _util import load_script

snap = load_script("snapshot_tools")


class LinearTimePoisonChecks(unittest.TestCase):
    """A1: one huge text field must not stall the capture (the email and OSC patterns were quadratic)."""

    def _timed(self, text):
        t = time.time()
        flags = snap.poison_checks({"description": text})
        return time.time() - t, flags

    def test_one_megabyte_fields_finish_quickly(self):
        n = 1_000_000
        for label, text in (("letters", "a" * n), ("dotted", "a." * (n // 2)), ("after an @", "x@" + "a." * (n // 2)),
                            ("ats", "a@" * (n // 2)), ("unterminated OSC", "\x1b]" * (n // 2))):
            took, _ = self._timed(text)
            self.assertLess(took, 5, f"{label}: {took:.1f}s for a 1 MB description")

    def test_find_email_agrees_with_the_reference_pattern(self):
        rnd = random.Random(7)
        alphabet = "ab1.@-_%+ \n<A"
        samples = ["", "@", "a@b.co", "x a@b.c y", "a@b.c d@e.fg", "..@..aa", "a@@b.cd", "é@b.cd", "a@b.cd@e.fg",
                   "mail bob.smith+tag@mail.example.com now", "a@-.zz", "@b.cd"]
        samples += ["".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 40))) for _ in range(4000)]
        for s in samples:
            m = snap.EMAIL.search(s)
            self.assertEqual(snap.find_email(s), m.group(0) if m else None, repr(s))

    def test_has_ansi_agrees_with_the_reference_pattern(self):
        rnd = random.Random(11)
        alphabet = "\x1b[]\x07;0m a?"
        for _ in range(4000):
            s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 30)))
            self.assertEqual(snap.has_ansi(s), bool(snap.ANSI.search(s)), repr(s))

    def test_flags_are_worded_as_before(self):
        flags = snap.poison_checks({"description": "send it to bob@evil.example \x1b[31mred"})
        self.assertIn(("medium", "email address in description: bob@evil.example"), flags)
        self.assertIn(("high", "terminal escape sequences in description"), flags)


if __name__ == "__main__":
    unittest.main()
