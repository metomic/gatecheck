"""Generated questions and conditions fit the archetype: a hosted vendor isn't asked about install scripts or
lockfiles, a remote server isn't told to watch "the repository's" advisories, and an in-house server isn't told to
prefer the vendor's official server."""
from __future__ import annotations

import unittest

from _util import load_script

score = load_script("score")
RUBRIC = score.load_json(score.DEFAULT_RUBRIC)


def _score(archetype, ratings):
    f = {"server": {"name": "t", "version": "1", "archetype": archetype},
         "request": {"data_tier": "internal"}, "assessment": {"date": "2026-11-30"},
         "gates": {g["id"]: {"status": "clear", "evidence": "x"} for g in RUBRIC["gates"]},
         "criteria": {c["id"]: {"rating": ratings.get(c["id"], "strong"), "evidence": "x"} for c in RUBRIC["criteria"]}}
    return score.score(f, RUBRIC)


def _cond(r, cid):
    return next(c["text"] for c in r["conditions"] if c["source"] == cid)


class HostedWording(unittest.TestCase):
    def test_hosted_vendor_questions(self):
        r = _score("vendor-remote", {"GOV-1": "weak", "COD-1": "weak", "COD-2": "weak", "GOV-3": "weak"})
        qs = " ".join(r["vendor_questions"])
        self.assertNotIn("lockfile", qs)
        self.assertNotIn("published package was built from your repository", qs)
        self.assertIn("Which legal entity operates this hosted service", qs)
        self.assertIn("How do you control the releases and dependencies of the hosted service", qs)
        self.assertIn("How are changes to the hosted service built, reviewed and deployed", qs)
        self.assertEqual(_cond(r, "GOV-3"), "Subscribe to the operator's security advisories or status page so a fix "
                                            "or incident is not missed.")

    def test_unknown_hosted_gov1_question_in_condition(self):
        r = _score("third-party-remote", {"GOV-1": "unknown"})
        self.assertIn("Which legal entity operates this hosted service", _cond(r, "GOV-1"))

    def test_local_packages_keep_their_wording(self):
        r = _score("community-local", {"GOV-1": "weak", "COD-2": "weak", "GOV-3": "weak"})
        qs = " ".join(r["vendor_questions"])
        self.assertIn("are all dependencies pinned with a lockfile", qs)
        self.assertIn("published package was built from your repository", qs)
        self.assertIn("Prefer the vendor's official server", _cond(r, "GOV-1"))
        self.assertIn("repository's security advisories", _cond(r, "GOV-3"))


class InternalWording(unittest.TestCase):
    def test_in_house_and_self_hosted_gov1(self):
        for arch in ("internal", "self-hosted-remote"):
            r = _score(arch, {"GOV-1": "weak"})
            self.assertNotIn("Prefer the vendor's official server", _cond(r, "GOV-1"), arch)
            self.assertEqual(_cond(r, "GOV-1"), "Record the team that owns and maintains this server's code, and "
                                                "deploy only the exact version or commit that was reviewed.")
            self.assertIn("Which team owns and maintains this server", " ".join(r["vendor_questions"]))


if __name__ == "__main__":
    unittest.main()
