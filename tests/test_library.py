"""Tests for the report library: one folder per server, one dated folder per run, nothing overwritten."""
from __future__ import annotations

import copy
import csv
import json
import os
import tempfile
import unittest

from _util import EVALS, ROOT, load_script, run_main

lib = load_script("library")
score = load_script("score")
fu = load_script("followup")
diff = load_script("diff_tools")
snap = load_script("snapshot_tools")

EX = os.path.join(ROOT, "docs", "examples")
ATL = os.path.join(EX, "conditional-mcp-atlassian.findings.json")
FAIL = os.path.join(EX, "fail-demo-lookalike.findings.json")
DRIFT = os.path.join(EVALS, "detects-rug-pull-drift", "files")


def _json(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def _runs(library):
    with open(os.path.join(library, "runs.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def _register(library):
    with open(os.path.join(library, "register.csv"), newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _manifest(src, out):
    run_main(snap, ["--from-json", src, "--out", out])
    return out


class ServerIds(unittest.TestCase):
    def test_ids_come_from_where_the_server_is_published(self):
        self.assertEqual(lib.server_id_from_findings(_json(ATL)), "pypi-mcp-atlassian")
        self.assertEqual(lib.server_id_from_findings(_json(FAIL)), "npm-postmark-mcp-lookalike")
        self.assertEqual(lib.server_id_from_findings({"server": {"source": "https://github.com/github/github-mcp-server"}}),
                         "github-github-github-mcp-server")
        self.assertEqual(lib.server_id_from_findings({"server": {"source_type": "remote", "source": "https://mcp.deepwiki.com/mcp"}}),
                         "remote-mcp-deepwiki-com")
        self.assertEqual(lib.server_id_from_findings({"server": {"name": "Some Server!"}}), "server-some-server")

    def test_display_name_changes_do_not_change_the_id(self):
        a, b = _json(ATL), _json(ATL)
        b["server"]["name"] = "Atlassian MCP (renamed)"
        self.assertEqual(lib.server_id_from_findings(a), lib.server_id_from_findings(b))

    def test_npm_specs(self):
        self.assertEqual(lib.split_npm_spec("mcp-remote@0.1.15"), ("mcp-remote", "0.1.15"))
        self.assertEqual(lib.split_npm_spec("@scope/pkg@1.2.3"), ("@scope/pkg", "1.2.3"))
        self.assertEqual(lib.split_npm_spec("@scope/pkg"), ("@scope/pkg", ""))


class PathSafety(unittest.TestCase):
    """Server ids and versions come from untrusted findings and package metadata."""

    def test_traversal_in_id_and_version_stays_inside_the_library(self):
        root = tempfile.mkdtemp()
        library = os.path.join(root, "lib")
        f = _json(ATL)
        f["server"].update({"id": "../../outside", "version": "../../../etc"})
        p = os.path.join(root, "f.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        run_main(score, [p, "--library", library, "--quiet"])
        self.assertFalse(os.path.exists(os.path.join(root, "outside")))
        for dp, _, fns in os.walk(root):
            for fn in fns:
                full = os.path.realpath(os.path.join(dp, fn))
                self.assertTrue(full.startswith(os.path.realpath(library) + os.sep) or full == os.path.realpath(p), full)

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_symlinked_server_folder_is_refused(self):
        root = tempfile.mkdtemp()
        library, outside = os.path.join(root, "lib"), os.path.join(root, "elsewhere")
        os.makedirs(os.path.join(library, "servers"))
        os.makedirs(outside)
        os.symlink(outside, os.path.join(library, "servers", "pypi-mcp-atlassian"))
        with self.assertRaises(ValueError):
            run_main(score, [ATL, "--library", library, "--quiet"])
        self.assertEqual(os.listdir(outside), [])


class Runs(unittest.TestCase):
    def setUp(self):
        self.library = os.path.join(tempfile.mkdtemp(), "reports")

    def test_score_allocates_a_dated_run_folder_and_catalogues_it(self):
        run_main(score, [ATL, "--library", self.library, "--quiet"])
        run_dir = os.path.join(self.library, "servers", "pypi-mcp-atlassian", "2026-11-25_0.24.8_new")
        for name in ("findings.json", "scored.json", "report.md", "report.html"):
            self.assertTrue(os.path.exists(os.path.join(run_dir, name)), name)
        runs = _runs(self.library)
        self.assertEqual(len(runs), 1)
        self.assertEqual((runs[0]["verdict"], runs[0]["version"], runs[0]["run"]),
                         ("CONDITIONAL", "0.24.8", "servers/pypi-mcp-atlassian/2026-11-25_0.24.8_new"))
        info = _json(os.path.join(self.library, "servers", "pypi-mcp-atlassian", "server.json"))
        self.assertEqual(info["latest"]["next_review"], "2027-02-25")
        with open(os.path.join(self.library, "index.md"), encoding="utf-8") as fh:
            self.assertIn("pypi-mcp-atlassian", fh.read())

    def test_rerun_never_overwrites(self):
        for _ in range(3):
            run_main(score, [ATL, "--library", self.library, "--quiet"])
        sdir = os.path.join(self.library, "servers", "pypi-mcp-atlassian")
        runs = sorted(d for d in os.listdir(sdir) if os.path.isdir(os.path.join(sdir, d)))
        self.assertEqual(runs, ["2026-11-25_0.24.8_new", "2026-11-25_0.24.8_new-2", "2026-11-25_0.24.8_new-3"])
        self.assertEqual(len(_runs(self.library)), 3)

    def test_start_then_score_uses_the_same_folder_and_rescoring_updates_one_line(self):
        _, out = run_main(lib, ["start", "--library", self.library, "--pypi", "mcp-atlassian==0.24.8",
                                "--date", "2026-11-25"])
        run_dir = json.loads(out)["run_dir"]
        f = os.path.join(run_dir, "findings.json")
        with open(ATL, encoding="utf-8") as src, open(f, "w", encoding="utf-8") as dst:
            dst.write(src.read())
        run_main(score, [f, "--library", self.library, "--quiet"])
        run_main(score, [f, "--library", self.library, "--quiet"])  # assessor corrected a rating and re-scored
        self.assertTrue(os.path.exists(os.path.join(run_dir, "report.html")))
        self.assertEqual(len(os.listdir(os.path.dirname(run_dir))), 2)  # the run folder + server.json
        self.assertEqual(len(_runs(self.library)), 1)

    def test_flat_out_dir_still_works(self):
        out = tempfile.mkdtemp()
        run_main(score, [ATL, "--out-dir", out, "--quiet"])
        self.assertTrue(any(n.endswith(".report.html") for n in os.listdir(out)))
        self.assertFalse(os.path.exists(os.path.join(out, "servers")))


class FollowupAndBaseline(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.library = os.path.join(self.root, "reports")

    def _scored(self, findings):
        _, out = run_main(score, [findings, "--library", self.library])
        return json.loads(out)["files"]["scored"]

    def test_approved_run_sets_baseline_and_writes_into_the_run(self):
        scored = self._scored(ATL)
        m = _manifest(os.path.join(DRIFT, "baseline.json"), os.path.join(self.root, "m.json"))
        run_main(fu, ["--scored", scored, "--manifest", m, "--library", self.library])
        run_dir = os.path.dirname(scored)
        for name in ("reinspect.ics", "scheduled-task.md", "manifest.json"):
            self.assertTrue(os.path.exists(os.path.join(run_dir, name)), name)
        sdir = os.path.join(self.library, "servers", "pypi-mcp-atlassian")
        self.assertTrue(os.path.exists(os.path.join(sdir, "baseline.json")))
        self.assertEqual(_json(os.path.join(sdir, "server.json"))["baseline"]["run"],
                         "servers/pypi-mcp-atlassian/2026-11-25_0.24.8_new")
        rows = _register(self.library)
        self.assertEqual(rows[0]["server_id"], "pypi-mcp-atlassian")
        self.assertEqual(rows[0]["report"], "servers/pypi-mcp-atlassian/2026-11-25_0.24.8_new/report.html")
        with open(os.path.join(run_dir, "scheduled-task.md"), encoding="utf-8") as fh:
            self.assertIn("--server pypi-mcp-atlassian", fh.read())

    def test_failed_run_never_becomes_the_baseline(self):
        scored = self._scored(FAIL)
        m = _manifest(os.path.join(DRIFT, "current.json"), os.path.join(self.root, "m.json"))
        run_main(fu, ["--scored", scored, "--manifest", m, "--library", self.library])
        self.assertFalse(os.path.exists(os.path.join(self.library, "servers", "npm-postmark-mcp-lookalike", "baseline.json")))

    def test_register_upsert_keeps_one_row_per_server_across_renames(self):
        run_main(fu, ["--scored", self._scored(ATL), "--library", self.library])
        f = _json(ATL)
        f["server"]["name"] = "Atlassian MCP (renamed)"
        p = os.path.join(self.root, "renamed.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        run_main(fu, ["--scored", self._scored(p), "--library", self.library])
        rows = _register(self.library)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["server"], "Atlassian MCP (renamed)")

    def test_scored_outside_the_library_is_rejected(self):
        out = tempfile.mkdtemp()
        run_main(score, [ATL, "--out-dir", out, "--quiet"])
        scored = next(os.path.join(out, n) for n in os.listdir(out) if n.endswith(".scored.json"))
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = run_main(fu, ["--scored", scored, "--library", self.library])
        self.assertEqual(code, 2)

    def test_drift_against_library_baseline(self):
        scored = self._scored(ATL)
        m = _manifest(os.path.join(DRIFT, "baseline.json"), os.path.join(self.root, "m.json"))
        run_main(fu, ["--scored", scored, "--manifest", m, "--library", self.library])
        cur = _manifest(os.path.join(DRIFT, "current.json"), os.path.join(self.root, "cur.json"))
        code, out = run_main(diff, ["--library", self.library, "--server", "pypi-mcp-atlassian", cur])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["severity"], "high")

    def test_drift_without_baseline_is_an_error_not_a_pass(self):
        cur = _manifest(os.path.join(DRIFT, "current.json"), os.path.join(self.root, "cur.json"))
        code, out = run_main(diff, ["--library", self.library, "--server", "npm-nothing-here", cur])
        self.assertEqual(code, 3)
        self.assertIn("no approved baseline", out)


class IndexSafety(unittest.TestCase):
    def test_index_neutralises_untrusted_names(self):
        root = tempfile.mkdtemp()
        library = os.path.join(root, "lib")
        f = copy.deepcopy(_json(ATL))
        f["server"]["name"] = "<img src=x onerror=alert(1)> | [x](javascript:alert(1))"
        p = os.path.join(root, "f.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(f, fh)
        run_main(score, [p, "--library", library, "--quiet"])
        with open(os.path.join(library, "index.md"), encoding="utf-8") as fh:
            idx = fh.read()
        self.assertNotIn("<img", idx)
        self.assertNotRegex(idx, r"(?<!\\)\]\(javascript:")  # brackets must be escaped, so no live link
        with open(os.path.join(library, "runs.jsonl"), encoding="utf-8") as fh:
            self.assertTrue(all(ord(c) < 128 for c in fh.read()))


if __name__ == "__main__":
    unittest.main()
