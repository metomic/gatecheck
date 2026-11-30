"""Tests for finding the finished report: the clickable link the scripts print, and the library page (index.html).

- score.py and followup.py print the report's absolute path and a file:// URL, so the assistant can give one link.
- The report library gets an index.html next to index.md: a static page listing every server with a link to its report.
  It shows text from records that may quote untrusted package metadata, so nothing in it may become markup or a link.
"""
from __future__ import annotations

import copy
import datetime as dt
import html.parser
import json
import os
import re
import tempfile
import unittest
import urllib.parse
import urllib.request

from _util import ROOT, load_script, run_main

lib = load_script("library")
score = load_script("score")
fu = load_script("followup")

EX = os.path.join(ROOT, "docs", "examples")
ATL = os.path.join(EX, "conditional-mcp-atlassian.findings.json")
FAIL = os.path.join(EX, "fail-demo-lookalike.findings.json")
ATL_REPORT = "servers/pypi-mcp-atlassian/2026-11-25_0.24.8_new/report.html"

# Every element the library page is built from. Anything else means untrusted text became markup.
PAGE_TAGS = {"html", "head", "meta", "title", "style", "body", "main", "header", "svg", "path", "span", "h1", "div",
             "p", "table", "tr", "th", "td", "b", "br", "code", "a"}


def _json(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def _read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _path_of(url):
    """The local path a file:// URL points at, as a browser would resolve it."""
    parts = urllib.parse.urlsplit(url)
    return os.path.realpath(urllib.request.url2pathname(parts.path))


class _Page(html.parser.HTMLParser):
    """Collects what a browser would treat as elements, attributes and link targets."""

    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.tags, self.attrs, self.hrefs, self.text = set(), set(), [], []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        for name, value in attrs:
            self.attrs.add(name)
            if name in ("href", "src", "action", "formaction", "srcset", "xlink:href"):
                self.hrefs.append((tag, name, value))

    def handle_data(self, data):
        self.text.append(data)


def _scored_library(findings, root=None):
    """Score one findings document into a fresh library. Returns (library, printed result)."""
    root = root or tempfile.mkdtemp()
    library = os.path.join(root, "lib")
    p = os.path.join(root, "f.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(findings, fh)
    _, out = run_main(score, [p, "--library", library])
    return library, json.loads(out)


class PrintedReportLink(unittest.TestCase):
    """score.py and followup.py say where the report is, as a link that opens it."""

    def test_out_dir_mode_prints_an_absolute_path_and_a_file_url(self):
        out_dir = os.path.join(tempfile.mkdtemp(), "my reports")  # a space must survive as %20
        _, out = run_main(score, [ATL, "--out-dir", out_dir])
        files = json.loads(out)["files"]
        self.assertTrue(os.path.isabs(files["html_path"]), files["html_path"])
        self.assertTrue(files["html_url"].startswith("file://"), files["html_url"])
        self.assertNotIn(" ", files["html_url"])
        self.assertIn("my%20reports", files["html_url"])
        self.assertEqual(_path_of(files["html_url"]), os.path.realpath(files["html"]))
        self.assertEqual(os.path.realpath(files["html_path"]), os.path.realpath(files["html"]))
        self.assertIn("<title>Gatecheck:", _read(_path_of(files["html_url"])))
        # A flat folder has no library page.
        self.assertNotIn("index_html_url", files)
        self.assertFalse(os.path.exists(os.path.join(out_dir, "index.html")))

    def test_library_mode_prints_the_report_and_the_library_page(self):
        library, res = _scored_library(_json(ATL))
        files = res["files"]
        self.assertEqual(_path_of(files["html_url"]), os.path.realpath(os.path.join(library, *ATL_REPORT.split("/"))))
        self.assertEqual(_path_of(files["index_html_url"]), os.path.realpath(os.path.join(library, "index.html")))
        self.assertTrue(os.path.isabs(files["index_html_path"]))
        self.assertTrue(os.path.isfile(files["index_html_path"]))
        # The keys the skill already relied on are unchanged.
        for key in ("scored", "markdown", "html", "server_id", "run_dir", "index"):
            self.assertIn(key, files)

    def test_a_relative_folder_still_gives_an_absolute_link(self):
        root = tempfile.mkdtemp()
        here = os.getcwd()
        os.chdir(root)
        try:
            _, out = run_main(score, [ATL, "--out-dir", "out"])
        finally:
            os.chdir(here)
        files = json.loads(out)["files"]
        self.assertFalse(os.path.isabs(files["html"]))  # as given, as before
        self.assertEqual(_path_of(files["html_url"]), os.path.realpath(os.path.join(root, files["html"])))

    def test_the_link_is_printed_only_and_not_stored_in_the_record(self):
        library, res = _scored_library(_json(ATL))
        for name in ("scored", "markdown", "html"):
            text = _read(res["files"][name])
            self.assertNotIn("html_url", text)
            self.assertNotIn("file://", text)
        self.assertNotIn("file://", _read(os.path.join(library, "runs.jsonl")))
        self.assertNotIn("file://", _read(os.path.join(library, "index.html")))  # relative links only: the folder can move

    def test_file_url_encodes_awkward_names(self):
        d = os.path.join(tempfile.mkdtemp(), "a b#c%d")
        os.makedirs(d)
        p = os.path.join(d, "report.html")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("x")
        url = lib.file_url(p)
        self.assertRegex(url, r"^file://[A-Za-z0-9/:._~%-]+$")  # nothing a terminal or browser would cut the link at
        self.assertEqual(_path_of(url), os.path.realpath(p))

    def test_followup_repeats_the_link_in_library_mode(self):
        library, res = _scored_library(_json(ATL))
        _, out = run_main(fu, ["--scored", res["files"]["scored"], "--library", library])
        report = json.loads(out)["report"]
        self.assertEqual(report["html_url"], res["files"]["html_url"])
        self.assertEqual(report["index_html_url"], res["files"]["index_html_url"])

    def test_followup_repeats_the_link_in_out_dir_mode(self):
        out_dir = os.path.join(tempfile.mkdtemp(), "out")
        _, out = run_main(score, [ATL, "--out-dir", out_dir])
        files = json.loads(out)["files"]
        _, out = run_main(fu, ["--scored", files["scored"], "--out-dir", out_dir])
        report = json.loads(out)["report"]
        self.assertEqual(report, {"html_path": files["html_path"], "html_url": files["html_url"]})

    def test_followup_gives_no_link_when_the_report_is_not_there(self):
        out_dir = os.path.join(tempfile.mkdtemp(), "out")
        _, out = run_main(score, [ATL, "--out-dir", out_dir])
        files = json.loads(out)["files"]
        os.unlink(files["html"])
        _, out = run_main(fu, ["--scored", files["scored"], "--out-dir", out_dir])
        self.assertEqual(json.loads(out)["report"], {})

    def test_summary_table_ends_with_the_library_page_link(self):
        library, res = _scored_library(_json(ATL))
        _, out = run_main(lib, ["list", "--table", "--library", library])
        self.assertTrue(out.rstrip().endswith("Library page (open or bookmark): " + res["files"]["index_html_url"]), out)
        os.unlink(os.path.join(library, "index.html"))  # a library from an earlier version: the summary stays read-only
        _, out = run_main(lib, ["list", "--table", "--library", library])
        self.assertNotIn("Library page", out)
        self.assertFalse(os.path.exists(os.path.join(library, "index.html")))


class LibraryPage(unittest.TestCase):
    """index.html at the library root: one row per server, linking to its latest report."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.library = os.path.join(self.root, "lib")
        run_main(score, [ATL, "--library", self.library, "--quiet"])
        run_main(score, [FAIL, "--library", self.library, "--quiet"])
        self.page = os.path.join(self.library, "index.html")

    def test_lists_each_server_with_its_latest_decision(self):
        text = _read(self.page)
        page = _Page(text)
        shown = " ".join(" ".join(page.text).split())
        info = _json(os.path.join(self.library, "servers", "pypi-mcp-atlassian", "server.json"))
        lt = info["latest"]
        for value in (info["name"], "pypi-mcp-atlassian", "CONDITIONAL", str(lt["score"]), "0.24.8", "2026-11-25",
                      "2027-02-25", "npm-postmark-mcp-lookalike", "FAIL", "on resubmission"):
            self.assertIn(value, shown)
        for head in ("Server", "Latest verdict", "Score", "Version", "Assessed", "Next review", "Review status", "Report"):
            self.assertIn(f"<th>{head}</th>", text)

    def test_links_are_relative_and_reach_the_reports(self):
        links = [v for tag, name, v in _Page(_read(self.page)).hrefs]
        self.assertEqual(len(links), 2)
        self.assertIn(ATL_REPORT, links)
        for href in links:
            self.assertTrue(os.path.isfile(os.path.join(self.library, *href.split("/"))), href)

    def test_same_content_security_policy_as_the_report_and_nothing_active(self):
        text = _read(self.page)
        report = _read(os.path.join(self.library, *ATL_REPORT.split("/")))
        csp = re.search(r"<meta http-equiv='Content-Security-Policy' content=\"[^\"]+\">", report).group(0)
        self.assertIn("default-src 'none'", csp)
        self.assertIn(csp, text)
        page = _Page(text)
        self.assertLessEqual(page.tags, PAGE_TAGS)
        self.assertFalse({"script", "iframe", "img", "link", "form", "object", "embed", "base"} & page.tags)
        self.assertFalse([a for a in page.attrs if a.startswith("on")])
        self.assertNotRegex(text, r"(?i)\b(?:src|href)\s*=\s*['\"]?(?:https?:)?//")  # nothing loaded from outside

    def test_review_status_uses_the_rebuild_date(self):
        lib.write_index(self.library, dt.date(2027, 3, 1))
        text = _read(self.page)
        self.assertIn("<td class='overdue'>overdue by 4 days</td>", text)
        self.assertIn("Review status as of 2027-03-01", text)
        lib.write_index(self.library, dt.date(2026, 12, 1))
        self.assertNotIn("overdue by", _read(self.page))

    def test_index_command_rebuilds_the_page(self):
        os.unlink(self.page)
        code, _ = run_main(lib, ["index", "--library", self.library])
        self.assertEqual(code, 0)
        self.assertIn("pypi-mcp-atlassian", _read(self.page))

    def test_followup_keeps_the_page(self):
        scored = os.path.join(self.library, *ATL_REPORT.split("/")[:-1], "scored.json")
        run_main(fu, ["--scored", scored, "--library", self.library])
        self.assertIn(ATL_REPORT, _read(self.page))

    def test_empty_library(self):
        empty = os.path.join(self.root, "empty")
        os.makedirs(empty)
        lib.write_index(empty)
        page = _Page(_read(os.path.join(empty, "index.html")))
        self.assertIn("No MCP servers have been scanned into this library yet.", " ".join(page.text))
        self.assertEqual(page.hrefs, [])


class LibraryPageSafety(unittest.TestCase):
    """Server names, versions and stored paths come from findings and package metadata: untrusted."""

    HOSTILE = ("<img src=x onerror=alert(1)><script>alert(1)</script>\"'>"
               "<a href=\"javascript:alert(1)\">click</a> [x](javascript:alert(1)) </td></tr></table><iframe src=//evil.example>")

    def _page_for(self, findings):
        library, _ = _scored_library(findings)
        text = _read(os.path.join(library, "index.html"))
        return library, text, _Page(text)

    def _assert_inert(self, text, page):
        self.assertLessEqual(page.tags, PAGE_TAGS)
        self.assertFalse({"script", "img", "iframe"} & page.tags)
        self.assertFalse([a for a in page.attrs if a.startswith("on")])
        for tag, name, value in page.hrefs:
            self.assertEqual((tag, name), ("a", "href"))
            self.assertRegex(value, r"^servers/[a-z0-9.-]+/[a-z0-9._-]+/report\.html$")
        self.assertNotRegex(text, r"(?i)href\s*=\s*['\"]?\s*javascript:")
        self.assertNotIn("<script", text.lower())

    def test_hostile_server_name_cannot_inject_markup_or_a_javascript_link(self):
        f = copy.deepcopy(_json(ATL))
        f["server"]["name"] = self.HOSTILE
        library, text, page = self._page_for(f)
        self._assert_inert(text, page)
        self.assertEqual(len(page.hrefs), 1)  # only the report link the library wrote itself
        self.assertIn(self.HOSTILE, "".join(page.text))  # shown, as text
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", text)

    def test_hostile_version_date_and_id_are_inert_too(self):
        f = copy.deepcopy(_json(ATL))
        f["server"]["version"] = "1.0'><script>alert(2)</script>"
        f["server"]["id"] = "x\"><script>alert(3)</script>"
        f["assessment"]["date"] = "2026-11-25<script>alert(4)</script>"
        _, text, page = self._page_for(f)
        self._assert_inert(text, page)

    def test_a_tampered_server_json_cannot_plant_a_link(self):
        library, _ = _scored_library(_json(ATL))
        sp = os.path.join(library, "servers", "pypi-mcp-atlassian", "server.json")
        for bad in ("javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,<script>alert(1)</script>",
                    "https://evil.example/report.html", "//evil.example/report.html", "/etc/passwd",
                    "file:///etc/passwd", "../../outside/report.html", "servers/../../x/report.html",
                    "servers/a/b/report.html?x=<script>", "servers/a/b/report.html' onclick='alert(1)",
                    "servers\\a\\b\\report.html", " servers/a/b/report.html", "servers/a/b/report.html\n"):
            info = _json(sp)
            info["latest"]["report"] = bad
            info["latest"]["verdict"] = "PASS' onmouseover='alert(1)"
            info["latest"]["next_review"] = "<b onclick=alert(1)>soon</b>"
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump(info, fh)
            lib.write_index(library)
            text = _read(os.path.join(library, "index.html"))
            page = _Page(text)
            self._assert_inert(text, page)
            self.assertEqual(page.hrefs, [], bad)
            self.assertNotIn("<a ", text, bad)

    def test_markdown_index_is_still_written_and_still_safe(self):
        f = copy.deepcopy(_json(ATL))
        f["server"]["name"] = self.HOSTILE
        library, _ = _scored_library(f)
        idx = _read(os.path.join(library, "index.md"))
        self.assertNotIn("<img", idx)
        self.assertNotRegex(idx, r"(?<!\\)\]\(javascript:")


if __name__ == "__main__":
    unittest.main()
