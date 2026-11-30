"""type, select and hover (write verbs since v1.2.1) are browser actions only straight after a browser prefix;
elsewhere they are nouns, and a list or get tool that contains them is not a write."""
from __future__ import annotations

import unittest

from _util import load_script

snap = load_script("snapshot_tools")


def _caps(name, description="x"):
    return snap.classify({"name": name, "description": description, "inputSchema": {}})[0]


class BrowserOnlyVerbs(unittest.TestCase):
    def test_browser_actions_are_still_writes(self):
        for name in ("browser_type", "puppeteer_select", "playwright_hover", "browser_select_option",
                     "browser_hover", "puppeteer_click", "puppeteer_fill"):
            self.assertIn("write", _caps(name), name)
        self.assertIn("egress", _caps("puppeteer_navigate"))
        self.assertIn("read", _caps("puppeteer_screenshot"))

    def test_nouns_are_no_longer_writes(self):
        # Before: all four were classed write.
        self.assertEqual(_caps("issue_type_list", "Lists issue types."), ["read"])
        self.assertEqual(_caps("content_type_get"), ["read"])
        self.assertEqual(_caps("mouse_hover_info"), ["read"])
        self.assertNotIn("write", _caps("user_select_options"))  # no verb at all: unclassified, read it


if __name__ == "__main__":
    unittest.main()
