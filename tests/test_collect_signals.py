"""Security regression tests for collect_signals.py."""
from __future__ import annotations

import os
import tempfile
import unittest

from _util import http_server, load_script, non_ascii, redirect_to, reply, run_main

cs = load_script("collect_signals")


class Redirects(unittest.TestCase):
    def test_token_not_forwarded_cross_origin(self):
        with http_server({"*": reply(200, "{}")}) as (other, other_seen):
            with http_server({"/repos/a/b": redirect_to(other + "/steal", 301)}) as (base, _):
                st, _ = cs.http_json(base + "/repos/a/b", headers={"Authorization": "Bearer SECRET"})
        self.assertEqual(other_seen, [], "a cross-origin redirect was followed")
        self.assertNotEqual(st, 200)

    def test_same_origin_redirect_followed(self):
        # GitHub answers renamed repositories with a same-origin 301; that must keep working.
        with http_server({"/repos/old/name": redirect_to("/repositories/1", 301),
                          "/repositories/1": reply(200, '{"full_name": "new/name"}')}) as (base, seen):
            st, body = cs.http_json(base + "/repos/old/name", headers={"Authorization": "Bearer T"})
        self.assertEqual((st, body), (200, {"full_name": "new/name"}))
        self.assertEqual(seen[-1][2].get("Authorization"), "Bearer T")


class RepoParsing(unittest.TestCase):
    def test_dot_segments_rejected(self):
        self.assertIsNone(cs.parse_repo("https://github.com/../orgs"))
        self.assertIsNone(cs.parse_repo("git+https://github.com/./x.git"))
        self.assertEqual(cs.parse_repo("git+https://github.com/owner/repo.git"), "owner/repo")


class TokenSources(unittest.TestCase):
    def _capture(self, argv):
        """Run main with the network stubbed; return the token github_signals received."""
        got = []
        real_gh, real_http = cs.github_signals, cs.http_json
        cs.github_signals = lambda repo, token=None, *rest: got.append(token) or {}
        cs.http_json = lambda *a, **k: (404, None)
        try:
            code, _ = run_main(cs, ["--github", "owner/repo", "--no-deps"] + argv)
        finally:
            cs.github_signals, cs.http_json = real_gh, real_http
        return code, got

    def test_token_file(self):
        p = os.path.join(tempfile.mkdtemp(), "gh.token")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n  ghp_fromfile  \n")
        os.chmod(p, 0o600)
        self.assertEqual(self._capture(["--github-token-file", p]), (0, ["ghp_fromfile"]))

    def test_empty_token_file_rejected(self):
        p = os.path.join(tempfile.mkdtemp(), "gh.token")
        open(p, "w", encoding="utf-8").close()
        self.assertEqual(self._capture(["--github-token-file", p])[0], 2)

    def test_dash_prompts_without_echo(self):
        real = cs.getpass.getpass
        cs.getpass.getpass = lambda prompt="": "ghp_prompted"
        try:
            self.assertEqual(self._capture(["--github-token", "-"]), (0, ["ghp_prompted"]))
        finally:
            cs.getpass.getpass = real

    def test_environment_is_ignored(self):
        os.environ["GITHUB_TOKEN"] = os.environ["GH_TOKEN"] = "ghp_env"
        try:
            self.assertEqual(self._capture([]), (0, [None]))
        finally:
            del os.environ["GITHUB_TOKEN"], os.environ["GH_TOKEN"]


class TerminalOutput(unittest.TestCase):
    def test_stdout_is_ascii(self):
        real = cs.http_json
        cs.http_json = lambda *a, **k: (404, None)  # no network in tests
        try:
            _, out = run_main(cs, ["--npm", "evil\u202epkg"])
        finally:
            cs.http_json = real
        self.assertEqual(non_ascii(out), [])


class AdvisoryCounts(unittest.TestCase):
    """A partial list of advisories gets miscounted: the scripts must page through all of them and say so."""

    def _fake(self, gh_pages, osv_pages):
        def fake(url, method="GET", body=None, headers=None, **k):
            if url.startswith("https://api.github.com/repos/o/r/security-advisories"):
                page = int(url.rsplit("page=", 1)[1])
                return (200, gh_pages[page - 1]) if page <= len(gh_pages) else (200, [])
            if url == "https://api.github.com/repos/o/r":
                return 200, {"full_name": "o/r", "owner": {"type": "User"}, "pushed_at": "2026-11-20T00:00:00Z"}
            if url == "https://api.osv.dev/v1/query":
                if "version" in body["package"] or "version" in body:
                    return 200, {}
                i = int(body.get("page_token") or 0)
                nxt = {"next_page_token": str(i + 1)} if i + 1 < len(osv_pages) else {}
                return 200, {"vulns": osv_pages[i], **nxt}
            return 404, None
        return fake

    def _adv(self, n, month, sev="high"):
        return [{"ghsa_id": f"GHSA-{month}-{i}", "severity": sev, "published_at": f"2026-{month}-10T00:00:00Z",
                 "summary": "x", "vulnerabilities": [{"patched_versions": "1.0.1"}]} for i in range(n)]

    def test_github_advisories_are_counted_across_pages(self):
        pages = [self._adv(60, "07") + self._adv(40, "11", "critical"), self._adv(5, "11", "low")]
        real = cs.http_json
        cs.http_json = self._fake(pages, [[]])
        try:
            gh = cs.github_signals("o/r")
        finally:
            cs.http_json = real
        adv = gh["advisories"]
        self.assertEqual((adv["total"], adv["complete"]), (105, True))
        self.assertEqual(adv["by_month"], {"2026-07": 60, "2026-11": 45})
        self.assertEqual(adv["by_severity"], {"high": 60, "critical": 40, "low": 5})
        self.assertEqual(len(gh["published_advisories"]), cs.ADVISORY_LIST)  # a sample, newest first
        self.assertTrue(gh["published_advisories"][0]["published"].startswith("2026-11"))

    def test_failed_page_marks_the_count_incomplete(self):
        def fake(url, method="GET", body=None, headers=None, **k):
            if "security-advisories" in url:
                return (200, self._adv(100, "07")) if url.endswith("page=1") else (403, None)
            if url == "https://api.github.com/repos/o/r":
                return 200, {"full_name": "o/r", "owner": {"type": "User"}}
            return 404, None
        real = cs.http_json
        cs.http_json = fake
        try:
            adv = cs.github_signals("o/r")["advisories"]
        finally:
            cs.http_json = real
        self.assertEqual((adv["total"], adv["complete"]), (100, False))
        self.assertIn("may be incomplete", adv["note"])

    def test_osv_history_follows_page_tokens(self):
        v = lambda i: {"id": f"PYSEC-{i}", "published": "2026-10-01T00:00:00Z"}
        real = cs.http_json
        cs.http_json = self._fake([[]], [[v(i) for i in range(1000)], [v(i) for i in range(1000, 1012)]])
        try:
            osv = cs.osv_signals("pkg", "PyPI", "1.0.0")
        finally:
            cs.http_json = real
        self.assertEqual((osv["historical_count"], osv["historical_complete"]), (1012, True))
        self.assertIn("not necessarily when the project disclosed it", osv["historical_note"])

    def test_hints_use_the_full_count(self):
        sig = {"github": {"security_policy": "SECURITY.md", "contributors": 100, "days_since_push": 3,
                          "advisories": {"total": 71, "last_365_days": 71, "by_year": {"2026": 71},
                                         "by_severity": {"critical": 5, "high": 27, "medium": 33, "low": 6}}},
               "osv": {"affecting_version": []}}
        h = cs.hints(sig)
        self.assertIn("71 published GitHub advisories", h["GOV-3"])
        self.assertIn("71 GitHub advisories in the last 12 months", h["KNV-1"])


if __name__ == "__main__":
    unittest.main()
