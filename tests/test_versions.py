"""Every place that states the Gatecheck version must agree, so reports are stamped with the right release."""
from __future__ import annotations

import json
import os
import re
import tempfile
import unittest

from _util import ROOT, SCRIPTS, load_script, run_main

score = load_script("score")
lib = load_script("library")
fu = load_script("followup")
ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def plugin_version():
    return json.loads(_read("plugin", ".claude-plugin", "plugin.json"))["version"]


def rubric_version():
    return json.loads(_read("plugin", "skills", "mcp-gatecheck", "assets", "rubric.json"))["rubric_version"]


class VersionsAgree(unittest.TestCase):
    def test_every_version_string_matches_plugin_json(self):
        v = plugin_version()
        self.assertEqual(score.VERSION, v)
        self.assertEqual(load_script("provenance").skill_version(), v)
        self.assertEqual(score.TOOL_VERSION, f"gatecheck/{v}")
        skill = _read("plugin", "skills", "mcp-gatecheck", "SKILL.md")
        self.assertRegex(skill, rf"(?m)^\s+version:\s*{re.escape(v)}\s*$")
        snap = load_script("snapshot_tools")
        self.assertEqual(snap.CLIENT_INFO["version"], v)
        self.assertIn(f"gatecheck-snapshot/{v} ", snap.UA)
        self.assertIn(f"gatecheck-signals/{v} ", load_script("collect_signals").UA)
        self.assertIn(f"(prompt edition) v{v} ", _read("GATECHECK.md"))
        self.assertIn(f"Gatecheck prompt edition v{v}, rubric v{rubric_version()}", _read("GATECHECK.md"))

    def test_changelog_top_entry_is_this_version(self):
        first = re.search(r"(?m)^## (\S+)", _read("CHANGELOG.md")).group(1)
        self.assertEqual(first, plugin_version())

    def test_rubric_version_agrees(self):
        rv = rubric_version()
        self.assertIn(f"# GATECHECK rubric (v{rv})", _read("plugin", "skills", "mcp-gatecheck", "references", "rubric.md"))
        gm = _read("GATECHECK.md")
        self.assertNotRegex(gm.replace(f"rubric v{rv}", ""), r"rubric v\d")  # no stale rubric version left

    def test_documented_criteria_count_matches_rubric(self):
        rubric = json.loads(_read("plugin", "skills", "mcp-gatecheck", "assets", "rubric.json"))
        n, gates = len(rubric["criteria"]), len(rubric["gates"])
        self.assertEqual(sum(c["weight"] for c in rubric["criteria"]), 100)
        for parts in (("README.md",), ("GATECHECK.md",), ("plugin", "skills", "mcp-gatecheck", "SKILL.md"),
                      ("plugin", "skills", "mcp-gatecheck", "references", "rubric.md")):
            text = _read(*parts)
            counts = {int(m) for m in re.findall(r"\b(\d+) (?:weighted )?criteria\b", text)}
            self.assertEqual(counts, {n}, f"{'/'.join(parts)} states {sorted(counts)} criteria; rubric.json has {n}")
        self.assertEqual(gates, 9)
        rubric_md = _read("plugin", "skills", "mcp-gatecheck", "references", "rubric.md")
        for c in rubric["criteria"]:  # every criterion is documented in the human-readable rubric and the prompt edition
            self.assertIn(c["id"], rubric_md)
            self.assertIn(c["id"], _read("GATECHECK.md"))

    def test_no_stale_version_in_scripts(self):
        v = plugin_version()
        for name in os.listdir(SCRIPTS):
            if name.endswith(".py"):
                with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                    for m in re.finditer(r"gatecheck(?:-\w+)?/(\d+\.\d+\.\d+)", fh.read()):
                        self.assertEqual(m.group(1), v, f"{name}: {m.group(0)}")


class ReportsSayWhichVersion(unittest.TestCase):
    def test_reports_library_and_register_carry_the_version(self):
        v, rv = plugin_version(), rubric_version()
        stamp = f"Gatecheck v{v}, rubric v{rv}"
        library = os.path.join(tempfile.mkdtemp(), "reports")
        _, out = run_main(score, [ATL, "--library", library])
        res = json.loads(out)
        self.assertTrue(res["produced_by"].startswith(stamp + " ("), res["produced_by"])  # then where it ran from
        for path in (res["files"]["html"], res["files"]["markdown"]):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertGreaterEqual(text.count(stamp), 1, path)  # full version, rubric and origin in the footer
            # The short version sits under the title, before the summary.
            self.assertLess(text.index(f"Produced by Gatecheck v{v}."), text.index("Summary"), path)
        with open(res["files"]["scored"], encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["result"]["gatecheck_version"], v)
        with open(os.path.join(library, "runs.jsonl"), encoding="utf-8") as fh:
            run = json.loads(fh.readline())
        self.assertEqual((run["gatecheck_version"], run["rubric_version"]), (v, rv))
        with open(os.path.join(library, "servers", res["files"]["server_id"], "server.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["latest"]["gatecheck_version"], v)
        with open(os.path.join(library, "index.md"), encoding="utf-8") as fh:
            self.assertRegex(fh.read(), rf"\| v{re.escape(v)}( [^|]*)? \|")  # version, then install type
        run_main(fu, ["--scored", res["files"]["scored"], "--library", library])
        import csv
        with open(os.path.join(library, "register.csv"), newline="", encoding="utf-8") as fh:
            row = next(csv.DictReader(fh))
        self.assertEqual((row["gatecheck_version"], row["rubric_version"]), (v, rv))

    def test_older_results_without_the_field_still_render(self):
        r = {"tool": "gatecheck/1.0.6", "rubric_version": "1.0.0"}
        self.assertEqual(score.produced_by(r), "Gatecheck v1.0.6, rubric v1.0.0")
        self.assertEqual(score.produced_by({}), "Gatecheck vunknown, rubric vunknown")

    def test_not_assessed_record_is_stamped_too(self):
        d = tempfile.mkdtemp()
        f = {"server": {"name": "strpad", "version": "3.0.2", "source_type": "npm"},
             "assessment": {"date": "2026-11-26"},
             "scope": {"status": "out-of-scope", "presented_as_mcp": False, "evidence": "no MCP code"}}
        p = os.path.join(d, "f.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        _, out = run_main(score, [p, "--out-dir", d])
        with open(json.loads(out)["files"]["markdown"], encoding="utf-8") as fh:
            self.assertIn(f"Gatecheck v{plugin_version()}", fh.read())


if __name__ == "__main__":
    unittest.main()
