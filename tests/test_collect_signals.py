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
        cs.github_signals = lambda repo, token=None: got.append(token) or {}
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


if __name__ == "__main__":
    unittest.main()
