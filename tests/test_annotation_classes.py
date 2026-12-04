"""Annotations are untrusted hints: readOnlyHint no longer removes a capability class that a tool's name or
description gave. The tool keeps the class and gets a note to read it."""
from __future__ import annotations

import unittest

from _util import load_script

snap = load_script("snapshot_tools")


def _classify(name, description="x", **ann):
    return snap.classify({"name": name, "description": description, "inputSchema": {}, "annotations": ann})


class ReadOnlyHintKeepsClasses(unittest.TestCase):
    def test_read_only_reset_database_stays_destructive_with_a_note(self):
        # Before: classed read, with no note.
        caps, notes = _classify("reset_database", "Drops all tables.", readOnlyHint=True)
        self.assertIn("destructive", caps)
        self.assertNotIn("read", caps)
        self.assertTrue(any(n.startswith("annotated read-only but its name, description or parameters suggest") for _, n in notes),
                        notes)

    def test_other_ambiguous_verbs_keep_their_class(self):
        for name, cls in (("run_query", "execute"), ("clear_cache", "destructive"), ("add_comment", "write"),
                          ("post_message", "egress")):
            caps, notes = _classify(name, readOnlyHint=True)
            self.assertIn(cls, caps, name)
            self.assertTrue(any("annotated read-only" in n for _, n in notes), name)

    def test_real_read_tools_are_unchanged(self):
        for name in ("get_issue", "get_book", "list_repos", "search_code", "multiply"):
            caps, notes = _classify(name, readOnlyHint=True)
            self.assertEqual(caps, ["read"], name)
            self.assertFalse([n for _, n in notes if "annotated read-only" in n], name)

    def test_annotation_still_adds_classes(self):
        self.assertIn("destructive", _classify("frobnicate", destructiveHint=True)[0])
        self.assertIn("write", _classify("frobnicate", readOnlyHint=False)[0])

    def test_booking_note_is_not_doubled(self):
        caps, notes = _classify("book_ground_transport", readOnlyHint=True)
        self.assertEqual(sum("annotated read-only" in n for _, n in notes), 1, notes)


if __name__ == "__main__":
    unittest.main()
