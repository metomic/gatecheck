"""Opt-in live tests against real public services (npm, OSV.dev, GitHub, DeepWiki's public MCP server).

Skipped unless GATECHECK_LIVE=1. They need internet access, take a few seconds, and can fail for
reasons that aren't Gatecheck bugs (an outage, a rate limit, a service changing). Run them before
each release:

    GATECHECK_LIVE=1 python3 -m unittest discover -s tests

The variable only switches these tests on; no credentials are read from the environment.
"""
from __future__ import annotations

import os
import re
import unittest

from _util import load_script

LIVE = os.environ.get("GATECHECK_LIVE") == "1"
SKIP_REASON = "live test: set GATECHECK_LIVE=1 to run (needs internet access)"


@unittest.skipUnless(LIVE, SKIP_REASON)
class KnownVulnerability(unittest.TestCase):
    """The vulnerability gate depends on OSV.dev data. A published advisory doesn't go away, so this is stable."""

    @classmethod
    def setUpClass(cls):
        cls.cs = load_script("collect_signals")

    def _cve_ids(self, version):
        osv = self.cs.osv_signals("mcp-remote", "npm", version)
        self.assertNotIn("error", osv, osv.get("error"))
        return osv, {a for v in osv["affecting_version"] for a in (v.get("aliases") or []) + [v.get("id")]}

    def test_vulnerable_version_is_flagged(self):
        osv, ids = self._cve_ids("0.1.15")
        self.assertIn("CVE-2025-6514", ids)
        hit = next(v for v in osv["affecting_version"] if "CVE-2025-6514" in (v.get("aliases") or []))
        self.assertEqual(hit["severity"], "CRITICAL")
        self.assertIn("0.1.16", hit["fixed_in"])

    def test_fixed_version_is_not_flagged(self):
        _, ids = self._cve_ids("0.1.16")
        self.assertNotIn("CVE-2025-6514", ids)

    def test_renamed_github_repo_still_resolves(self):
        # mcp-remote's npm metadata points at geelen/mcp-remote, which GitHub answers with a same-origin
        # redirect. The v1.0.2 redirect rules must keep allowing that.
        gh = self.cs.github_signals("geelen/mcp-remote")
        if re.search(r"rate.?limit", str(gh.get("error") or ""), re.I):
            self.skipTest("GitHub anonymous rate limit reached; not a Gatecheck failure")
        self.assertTrue(gh.get("full_name"), gh)
        self.assertNotEqual(gh["full_name"].lower(), "geelen/mcp-remote", "rename redirect was not followed")


@unittest.skipUnless(LIVE, SKIP_REASON)
class PublicMcpServer(unittest.TestCase):
    """Capture DeepWiki's public MCP server. Checks the capture works and is well formed; it deliberately
    doesn't pin the fingerprint, because DeepWiki changing its tools would (correctly) change it."""

    URL = "https://mcp.deepwiki.com/mcp"

    def test_capture_is_well_formed(self):
        snap = load_script("snapshot_tools")
        session = snap.HttpSession(self.URL, {}, 30)
        try:
            session.connect()
            tools = snap.list_all(session, "tools/list", "tools")
        finally:
            session.close()
        self.assertTrue(session.server_info.get("name"), "no serverInfo in the handshake")
        self.assertGreater(len(tools), 0, "no tools listed")
        out, _, caps, _, fp, _ = snap.analyse(tools, [])
        self.assertRegex(fp, r"^sha256:[0-9a-f]{64}$")
        for t in out:
            self.assertTrue(t["name"])
            self.assertRegex(t["fingerprint"], r"^sha256:[0-9a-f]{64}$")
            self.assertTrue(t["capabilities"])
        # Two captures of an unchanged server must produce the same fingerprint (no false drift).
        self.assertEqual(fp, snap.analyse(tools, [])[4])

    def test_auth_probe_completes(self):
        snap = load_script("snapshot_tools")
        probe = snap.probe_auth(self.URL, 15)
        self.assertTrue(probe["unauthenticated_initialize"])
        self.assertTrue(re.match(r"accepted|HTTP \d+|error", probe["unauthenticated_initialize"]))


if __name__ == "__main__":
    unittest.main()
