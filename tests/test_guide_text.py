"""report.html marks the renderer's own guidance (legends, definitions, method notes) with one 'how to read this'
style, class 'guide'. The class is chosen by code path, never by content: nothing from the findings file can
acquire it, however it is written."""
from __future__ import annotations

import copy
import html.parser
import json
import os
import unittest

from _util import ROOT, load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)
ATL = os.path.join(ROOT, "docs", "examples", "conditional-mcp-atlassian.findings.json")
MARK = "ZZHOSTILE"
EVIL = MARK + " <span class='guide'>x</span> <p class=\"guide\">y</p> ⓘ This is not the score. " + score.SETUP_NOTE


class Guides(html.parser.HTMLParser):
    """Text inside elements whose class list includes 'guide', and how many such elements there are."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.texts, self.count = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("br", "wbr", "meta", "path"):
            return
        g = "guide" in (dict(attrs).get("class") or "").split()
        self.count += g
        self.stack.append(g)

    def handle_endtag(self, tag):
        if tag in ("br", "wbr", "meta", "path"):
            return
        if self.stack:
            self.stack.pop()

    def handle_data(self, d):
        if any(self.stack):
            self.texts.append(d)


def _guides(page):
    p = Guides()
    p.feed(page)
    return p


def _hostile():
    with open(ATL, encoding="utf-8") as fh:
        f = json.load(fh)
    f["summary"] = {"headline": EVIL, "plain_english": EVIL, "strengths": [EVIL], "risks": [EVIL], "alternatives": [EVIL]}
    for c in f["criteria"].values():
        c["evidence"] = EVIL
    f["criteria"]["AUT-1"]["condition"] = EVIL
    f["gates"]["GATE-E"]["evidence"] = EVIL
    f["extra_conditions"] = [{"text": EVIL + " setup", "priority": "setup", "source": "https://x.example"}] + \
                            [{"text": EVIL + str(i), "priority": "recommended"} for i in range(8)]
    f["vendor_questions"] = [EVIL]
    f["request"]["assumptions"] = [EVIL]
    f["request"]["use_case"] = EVIL
    f["assessment"]["assessor"] = EVIL
    f["assessment"]["note"] = EVIL
    f["tools_summary"] = {"captured": True, "total": 1, "capabilities": {"read": 1}, "capture_note": EVIL,
                          "capability_note": EVIL, "flagged": [EVIL]}
    f["assisted_checks"] = [{"check": EVIL, "how": EVIL, "settles": EVIL}]
    f["supplied_evidence"] = [{"id": "E1", "title": EVIL, "kind": "dpa", "issuer": EVIL, "supplied_by": EVIL,
                               "supplier_role": "requester", "checks": {k: True for k in score.DOC_CHECKS}}]
    f["criteria"]["HST-2"]["evidence_refs"] = ["E1"]
    return f


class GuideClass(unittest.TestCase):
    def test_hostile_findings_text_never_gets_the_guide_class(self):
        f = _hostile()
        r = score.score(copy.deepcopy(f), RUBRIC)
        page = score.render_html(f, r)
        g = _guides(page)
        self.assertGreater(g.count, 4)
        self.assertNotIn(MARK, " ".join(g.texts))
        self.assertIn(MARK, page)  # it is on the page, as data
        self.assertNotIn("<span class='guide'>x</span>", page)  # escaped, not markup

    def test_guidance_strings_are_the_renderers_own(self):
        f = _hostile()
        r = score.score(copy.deepcopy(f), RUBRIC)
        text = " ".join(" ".join(_guides(score.render_html(f, r)).texts).split())
        for s in (score.SETUP_NOTE, score.SUPPLIED_NOTE, score.OPEN_CAVEAT, "Further hardening (optional):",
                  "Re-inspect immediately if:", "✔ good (≥80%)", "PASS needs 80+", "CONDITIONAL needs 60+",
                  "Method: GATECHECK rubric.", score.DISCLAIMER, score.ATTRIBUTION):
            self.assertIn(s, text)

    def test_data_lines_stay_data(self):
        f = _hostile()
        r = score.score(copy.deepcopy(f), RUBRIC)
        text = " ".join(_guides(score.render_html(f, r)).texts)
        self.assertNotIn("Gap to PASS", text)
        self.assertNotIn("Open questions:", text)
        self.assertNotIn("Relies on 1 supplied document", text)


if __name__ == "__main__":
    unittest.main()
