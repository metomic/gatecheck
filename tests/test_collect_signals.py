"""Security regression tests for collect_signals.py."""
from __future__ import annotations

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


class TerminalOutput(unittest.TestCase):
    def test_stdout_is_ascii(self):
        real = cs.http_json
        cs.http_json = lambda *a, **k: (404, None)  # no network in tests
        try:
            _, out = run_main(cs, ["--npm", "evil‮pkg"])
        finally:
            cs.http_json = real
        self.assertEqual(non_ascii(out), [])


if __name__ == "__main__":
    unittest.main()
