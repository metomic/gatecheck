"""v1.4.2: the score holds for the access assessed. Slack's official server lists only the tools the granted
scopes allow; with all 30 scopes it scored CONDITIONAL 61, and read-only scopes would score about 70. The record
now says which access it was scored for and that a narrower set is assessed as its own request."""
from __future__ import annotations

import unittest

from _util import load_script

score = load_script("score")


class AccessScope(unittest.TestCase):
    def test_full_scopes_note_points_to_a_narrower_request(self):
        a = score.access_scope({"access_scope": {"profile": "Full", "granted": "30 scopes",
                                                 "narrower": "read-only removes the send tools"}})
        self.assertEqual(a["profile"], "full")
        t = score.scope_text({"access_scope": a})
        self.assertIn("all available scopes (30 scopes)", t)
        self.assertIn("read-only removes the send tools", t)
        self.assertIn("as its own request", t)

    def test_read_only_note_warns_about_widening(self):
        t = score.scope_text({"access_scope": score.access_scope({"access_scope": {"profile": "read-only"}})})
        self.assertIn("read-only scopes", t)
        self.assertIn("re-assess before adding them", t)

    def test_absent_or_unknown_profile_adds_nothing(self):
        self.assertIsNone(score.access_scope({}))
        self.assertIsNone(score.access_scope({"access_scope": {"profile": "everything"}}))
        self.assertEqual(score.scope_text({"access_scope": None}), "")


if __name__ == "__main__":
    unittest.main()
