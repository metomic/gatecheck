"""Regression tests for the technical-robustness fixes: the scripts must not stall, crash or be misled by the
thing they inspect. None of these change a verdict, score or the wording of a record."""
from __future__ import annotations

import os
import random
import re
import tempfile
import time
import unittest

from _util import load_script

snap = load_script("snapshot_tools")
scan = load_script("scan_source")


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


class LinearTimeBuildFileChecks(unittest.TestCase):
    """A2: build files and package.json fields made of repeated openers must not stall the source scan."""

    REF_PROJECT = re.compile(r"(?ms)^\[project\].*?^dependencies\s*=\s*\[(.*?)\]")
    REF_DEPS = re.compile(r"(?ms)^\s*(?:dependencies|requires)\s*=\s*\[(.*?)\]")
    REF_SETUP = re.compile(r"(?s)install_requires\s*=\s*\[(.*?)\]")

    def _scan_one(self, name, text):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
            t = time.time()
            scan.scan(d)
            return time.time() - t

    def test_repeated_openers_finish_quickly(self):
        n = 400_000
        cases = (("pyproject.toml", "[project]\n" * (n // 10)), ("pyproject.toml", "dependencies = [\n" * (n // 17)),
                 ("pyproject.toml", "\n" * n), ("setup.py", "install_requires=[\n" * (n // 19)),
                 ("package.json", '{"name": "' + "a." * (n // 2) + '"}'), ("server.py", "\n" * n + "x"))
        for name, text in cases:
            took = self._scan_one(name, text)
            self.assertLess(took, 10, f"{name} ({text[:20]!r}...): {took:.1f}s")

    def test_dependency_bodies_agree_with_the_reference_patterns(self):
        rnd = random.Random(5)
        pieces = ["[project]", "\n", " ", "dependencies", "requires", "=", "[", "]", "'mcp'", "install_requires", "x"]
        for _ in range(4000):
            s = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 25)))
            m = self.REF_PROJECT.search(s)
            self.assertEqual(scan.project_dependencies_body(s), m.group(1) if m else None, repr(s))
            self.assertEqual(scan.dependency_text("setup.py", s), "\n".join(self.REF_SETUP.findall(s)), repr(s))
            ref = self.REF_DEPS.findall(s)
            self.assertEqual(scan._bracket_bodies(scan._DEPS_OPEN, s), ref, repr(s))

    def test_mcp_patterns_agree_on_what_they_report(self):
        ref_dep = re.compile(r"(?im)(^|[\s\"'\[,])(mcp|fastmcp|mcp-server-[\w-]+)\s*(\[[^\]]*\])?\s*([<>=!~;]|[\"',\]]|$)"
                             r"|github\.com/(mark3labs/mcp-go|modelcontextprotocol/go-sdk|metoro-io/mcp-golang)"
                             r"|^\s*rmcp\s*=|io\.modelcontextprotocol|Include=\"ModelContextProtocol")
        ref_imp = re.compile(r"""['"]@modelcontextprotocol/(sdk|server|node|client|core)\b|^\s*(from|import)\s+(mcp|fastmcp)\b|['"]fastmcp['"]|mcp-go/server"""
                             r"|modelcontextprotocol/go-sdk|\buse\s+rmcp\b|io\.modelcontextprotocol|using\s+ModelContextProtocol", re.M)
        rnd = random.Random(9)
        pieces = ["mcp", "fastmcp", " ", "\n", "\t", "[cli]", ">=1", "rmcp", "=", "import", "from", "'", ",", "x", "]"]
        for _ in range(4000):
            s = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 20)))
            for new, ref in ((scan.MCP_DEP_TEXT, ref_dep), (re.compile(scan.MCP_IMPORT.pattern, re.M), ref_imp)):
                a, b = new.search(s), ref.search(s)
                self.assertEqual(a.group(0).strip() if a else None, b.group(0).strip() if b else None, repr(s))

    def test_redaction_agrees_with_the_reference_pattern(self):
        rnd = random.Random(3)
        pieces = ["https", "a", "1", "://", ":", "@", "/", " ", "user", "pw", "-", ".", "+", "é", "'"]
        for _ in range(4000):
            s = "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 20)))
            self.assertEqual(scan._redact_userinfo(s), scan.URL_USERINFO.sub(r"\1[redacted]@", s), repr(s))
        self.assertEqual(scan.redact("see https://bob:hunter2@host/x"), "see https://[redacted]@host/x")


if __name__ == "__main__":
    unittest.main()
