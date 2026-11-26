"""Tests for provenance.py: the version comes from SKILL.md, and every record says where Gatecheck ran from."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from _util import EVALS, ROOT, load_script, run_main

prov = load_script("provenance")
SKILL = os.path.join(ROOT, "plugin", "skills", "mcp-gatecheck")


def _copy_plugin(dest_plugin_root):
    """Copy the plugin (manifest + skill) to dest_plugin_root; return the copied skill folder."""
    shutil.copytree(os.path.join(ROOT, "plugin"), dest_plugin_root,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
    return os.path.join(dest_plugin_root, "skills", "mcp-gatecheck")


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Version(unittest.TestCase):
    def test_version_comes_from_skill_md(self):
        d = tempfile.mkdtemp()
        skill = _copy_plugin(os.path.join(d, "plugin"))
        path = os.path.join(skill, "SKILL.md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(f"  version: {prov.skill_version()}\n", "  version: 9.9.9\n"))
        self.assertEqual(prov.skill_version(skill), "9.9.9")
        self.assertEqual(prov.rubric_version(skill), prov.rubric_version())

    def test_mismatch_with_plugin_json_warns(self):
        d = tempfile.mkdtemp()
        skill = _copy_plugin(os.path.join(d, "plugin"))
        pj = os.path.join(d, "plugin", ".claude-plugin", "plugin.json")
        with open(pj, encoding="utf-8") as fh:
            data = json.load(fh)
        data["version"] = "0.0.1"
        with open(pj, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            prov.info(skill)
        self.assertIn("plugin.json says 0.0.1", err.getvalue())

    def test_bare_skill_folder_still_has_a_version(self):
        d = tempfile.mkdtemp()
        skill = os.path.join(d, "mcp-gatecheck")
        shutil.copytree(SKILL, skill, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.assertEqual(prov.skill_version(skill), prov.skill_version())
        self.assertEqual(prov.produced_from(skill)["install"], "skill-folder")


class WhereItRanFrom(unittest.TestCase):
    def test_marketplace_install_uses_claude_codes_record_of_the_commit(self):
        home = tempfile.mkdtemp()
        plugins = os.path.join(home, ".claude", "plugins")
        root = os.path.join(plugins, "cache", "metomic", "metomic-gatecheck", "1.0.9")
        skill = _copy_plugin(root)
        with open(os.path.join(plugins, "installed_plugins.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 2, "plugins": {"metomic-gatecheck@metomic": [
                {"installPath": root, "version": "1.0.9", "gitCommitSha": "a" * 40}]}}, fh)
        pf = prov.produced_from(skill, home=home)
        self.assertEqual(pf["install"], "marketplace")
        self.assertEqual(pf["commit"], "a" * 40)
        self.assertEqual(pf["path"], "~/.claude/plugins/cache/metomic/metomic-gatecheck/1.0.9/skills/mcp-gatecheck")
        self.assertEqual(prov.describe(pf), "marketplace install, commit aaaaaaa")

    def test_home_folder_is_masked(self):
        home = tempfile.mkdtemp()
        skill = _copy_plugin(os.path.join(home, "work", "plugin"))
        pf = prov.produced_from(skill, home=home)
        self.assertEqual(pf["install"], "local-folder")
        self.assertEqual(pf["path"], "~/work/plugin/skills/mcp-gatecheck")
        self.assertNotIn(os.path.realpath(home), json.dumps(pf))

    def test_fingerprint_changes_with_the_code(self):
        d = tempfile.mkdtemp()
        skill = _copy_plugin(os.path.join(d, "plugin"))
        before = prov.fingerprint(skill)
        self.assertEqual(before, prov.fingerprint(SKILL))  # same files, same fingerprint
        os.makedirs(os.path.join(skill, "scripts", "__pycache__"), exist_ok=True)
        with open(os.path.join(skill, "scripts", "__pycache__", "x.pyc"), "wb") as fh:
            fh.write(b"cache")
        self.assertEqual(prov.fingerprint(skill), before)  # caches don't count
        with open(os.path.join(skill, "scripts", "score.py"), "a") as fh:
            fh.write("\n# local change\n")
        self.assertNotEqual(prov.fingerprint(skill), before)

    @unittest.skipUnless(shutil.which("git"), "needs git to build a test checkout")
    def test_git_checkout_gives_commit_and_modified(self):
        d = tempfile.mkdtemp()
        skill = _copy_plugin(os.path.join(d, "plugin"))
        _git(d, "init", "-q")
        _git(d, "add", "-A")
        _git(d, "commit", "-q", "-m", "x")
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
        pf = prov.produced_from(skill)
        self.assertEqual((pf["install"], pf["commit"], pf["modified"]), ("local-folder", sha, False))
        with open(os.path.join(skill, "SKILL.md"), "a") as fh:
            fh.write("\nlocal edit\n")
        self.assertTrue(prov.produced_from(skill)["modified"])
        _git(d, "checkout", "--", ".")
        with open(os.path.join(skill, "scripts", "extra.py"), "w", encoding="utf-8") as fh:
            fh.write("x = 1\n")
        self.assertTrue(prov.produced_from(skill)["modified"])  # untracked file in the skill
        os.remove(os.path.join(skill, "scripts", "extra.py"))
        os.remove(os.path.join(skill, "assets", "request-form.md"))
        self.assertTrue(prov.produced_from(skill)["modified"])  # tracked file deleted

    def test_unrelated_parent_repo_without_index_entries_is_not_claimed(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, ".git"))
        with open(os.path.join(d, ".git", "HEAD"), "w", encoding="utf-8") as fh:
            fh.write("ref: refs/heads/main\n")
        skill = _copy_plugin(os.path.join(d, "vendor", "plugin"))
        self.assertIsNone(prov.produced_from(skill)["modified"])


class OutputsCarryTheStamp(unittest.TestCase):
    def test_manifest_baseline_and_drift_report_record_the_version(self):
        d = tempfile.mkdtemp()
        lib = os.path.join(d, "reports")
        score, fu, snap, diff = (load_script(n) for n in ("score", "followup", "snapshot_tools", "diff_tools"))
        drift = os.path.join(EVALS, "detects-rug-pull-drift", "files")
        m = os.path.join(d, "m.json")
        run_main(snap, ["--from-json", os.path.join(drift, "baseline.json"), "--out", m])
        with open(m, encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertEqual(manifest["gatecheck_version"], prov.VERSION)
        self.assertIn("install", manifest["produced_from"])
        _, out = run_main(score, [os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json"),
                                  "--library", lib])
        run_main(fu, ["--scored", json.loads(out)["files"]["scored"], "--manifest", m, "--library", lib])
        with open(os.path.join(lib, "servers", "pypi-mcp-atlassian", "server.json"), encoding="utf-8") as fh:
            info = json.load(fh)
        self.assertEqual(info["baseline"]["gatecheck_version"], prov.VERSION)
        self.assertEqual(info["latest"]["produced_from"]["fingerprint"], prov.fingerprint())
        # a baseline captured before 1.0.9 has no version: the drift report says so
        old = os.path.join(d, "old.json")
        manifest.pop("gatecheck_version")
        with open(old, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
        cur = os.path.join(d, "cur.json")
        run_main(snap, ["--from-json", os.path.join(drift, "current.json"), "--out", cur])
        _, out = run_main(diff, [old, cur])
        self.assertIn("before v1.0.9", json.loads(out)["method_note"])
        _, out = run_main(diff, [m, cur])
        self.assertIsNone(json.loads(out)["method_note"])

    def test_scan_and_flat_baseline_carry_it(self):
        ss, fu, score, snap = (load_script(n) for n in ("scan_source", "followup", "score", "snapshot_tools"))
        d = tempfile.mkdtemp()
        _, out = run_main(ss, [os.path.join(EVALS, "declines-non-mcp-package", "files", "strpad")])
        self.assertEqual(json.loads(out)["gatecheck_version"], prov.VERSION)
        run_main(score, [os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json"),
                         "--out-dir", d, "--quiet"])
        scored = next(os.path.join(d, n) for n in os.listdir(d) if n.endswith(".scored.json"))
        m = os.path.join(d, "m.json")
        run_main(snap, ["--from-json", os.path.join(EVALS, "detects-rug-pull-drift", "files", "baseline.json"), "--out", m])
        run_main(fu, ["--scored", scored, "--manifest", m, "--out-dir", d])
        base = next(os.path.join(d, n) for n in os.listdir(d) if n.endswith(".baseline.json"))
        with open(base, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["gatecheck_version"], prov.VERSION)


if __name__ == "__main__":
    unittest.main()
