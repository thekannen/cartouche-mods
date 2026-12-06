"""Tests for tools/companions.py. Run: python3 -m unittest tools/test_companions.py"""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import companions  # noqa: E402

HEX_A = "a" * 64
HEX_B = "b" * 64
SHA_A = "sha256:" + HEX_A
SHA_B = "sha256:" + HEX_B
TODAY = "2026-12-06"
REPO = "thekannen/worldmap-mcp"
EMPTY = {"format": 1, "approved": []}
NO_BLOCKS = {"format": 1, "blocked": []}


def mod_json(hex_sha=HEX_A, download="https://example.invalid/companion.zip"):
    return json.dumps(
        {
            "id": "worldmap-mcp",
            "companion": {"download": download, "sha256": hex_sha, "platform": "windows-x64"},
        }
    ).encode()


def fetch_for(body):
    def fetch(url):
        fetch.urls.append(url)
        return body

    fetch.urls = []
    return fetch


def lookup_with(reports):
    def lookup(sha):
        lookup.calls.append(sha)
        return reports.get(sha)

    lookup.calls = []
    return lookup


CLEAN = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60}}}}
FLAGGED = {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0}}}}
MODS = [{"app": "wonderdraft", "id": "worldmap-mcp", "repo": REPO}]


def entry(sha=SHA_A, by="virustotal", note=None, repo=REPO):
    e = {"app": "wonderdraft", "repo": repo, "sha256": sha, "date": "2026-12-01", "by": by}
    if note is not None:
        e["note"] = note
    return e


class LatestCompanion(unittest.TestCase):
    def test_reads_the_latest_release_mod_json_and_normalises_the_hash(self):
        fetch = fetch_for(mod_json("A" * 64))
        got = companions.latest_companion(REPO, fetch)
        self.assertEqual(
            fetch.urls, [f"https://github.com/{REPO}/releases/latest/download/mod.json"]
        )
        self.assertEqual(
            got, {"repo": REPO, "sha256": SHA_A, "download": "https://example.invalid/companion.zip"}
        )

    def test_no_companion_or_bad_json_is_none(self):
        self.assertIsNone(companions.latest_companion(REPO, lambda u: None))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: b"not json"))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: b'{"id": "x"}'))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: mod_json("abc")))


class Verdict(unittest.TestCase):
    def test_unknown_flagged_clean(self):
        self.assertEqual(companions.verdict(None), "unknown")
        self.assertEqual(companions.verdict(FLAGGED), "flagged")
        self.assertEqual(companions.verdict(CLEAN), "clean")
        suspicious = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 1}}}}
        self.assertEqual(companions.verdict(suspicious), "flagged")

    def test_a_file_not_yet_scanned_is_unknown_not_clean(self):
        def report(stats):
            return {"data": {"attributes": {"last_analysis_stats": stats}}}

        self.assertEqual(companions.verdict(report({})), "unknown")
        zeros = {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0,
                 "type-unsupported": 70, "timeout": 3}
        self.assertEqual(companions.verdict(report(zeros)), "unknown")
        self.assertEqual(companions.verdict(report({"undetected": 5})), "clean")
        self.assertEqual(companions.verdict(report({"malicious": 1})), "flagged")
        self.assertEqual(companions.verdict({"data": {"attributes": {}}}), "unknown")


class Run(unittest.TestCase):
    def test_clean_hash_is_approved(self):
        doc, flagged = companions.run(
            MODS, EMPTY, NO_BLOCKS, fetch_for(mod_json()), lookup_with({SHA_A: CLEAN}), TODAY
        )
        self.assertEqual(
            doc["approved"],
            [{"app": "wonderdraft", "repo": REPO, "sha256": SHA_A, "date": TODAY, "by": "virustotal"}],
        )
        self.assertEqual(doc["format"], 1)
        self.assertEqual(flagged, [])
        self.assertEqual(companions.validate(doc), [])

    def test_unknown_hash_waits(self):
        doc, flagged = companions.run(
            MODS, EMPTY, NO_BLOCKS, fetch_for(mod_json()), lookup_with({}), TODAY
        )
        self.assertEqual(doc["approved"], [])
        self.assertEqual(flagged, [])

    def test_flagged_hash_is_reported_not_approved(self):
        doc, flagged = companions.run(
            MODS, EMPTY, NO_BLOCKS, fetch_for(mod_json()), lookup_with({SHA_A: FLAGGED}), TODAY
        )
        self.assertEqual(doc["approved"], [])
        self.assertEqual(
            flagged,
            [{"repo": REPO, "sha256": SHA_A, "download": "https://example.invalid/companion.zip"}],
        )

    def test_blocked_hash_is_skipped(self):
        blocked = {
            "format": 1,
            "blocked": [
                {
                    "app": "wonderdraft", "id": "other", "repo": "x/other", "versions": "*",
                    "reason": "bad", "date": "2026-12-01", "hashes": [SHA_A],
                }
            ],
        }
        lookup = lookup_with({SHA_A: CLEAN})
        doc, flagged = companions.run(MODS, EMPTY, blocked, fetch_for(mod_json()), lookup, TODAY)
        self.assertEqual(doc["approved"], [])
        self.assertEqual(flagged, [])
        self.assertEqual(lookup.calls, [])

    def test_approved_hash_later_flagged_is_reported_and_kept(self):
        approved = {"format": 1, "approved": [entry()]}
        doc, flagged = companions.run(
            MODS, approved, NO_BLOCKS, fetch_for(mod_json()), lookup_with({SHA_A: FLAGGED}), TODAY
        )
        self.assertEqual(doc["approved"], [entry()])
        self.assertEqual([f["sha256"] for f in flagged], [SHA_A])

    def test_existing_and_maintainer_entries_are_kept(self):
        kept = [
            entry(SHA_B, by="maintainer", note="Reviewed by hand", repo="someone/else"),
            entry(),
        ]
        approved = {"format": 1, "approved": kept}
        doc, flagged = companions.run(
            MODS, approved, NO_BLOCKS, fetch_for(mod_json()), lookup_with({SHA_A: CLEAN}), TODAY
        )
        self.assertEqual(doc["approved"], kept)
        self.assertEqual(flagged, [])
        # the input is not mutated
        self.assertEqual(approved["approved"], kept)

    def test_new_hash_for_a_known_repo_is_added_beside_the_old_one(self):
        approved = {"format": 1, "approved": [entry()]}
        doc, _ = companions.run(
            MODS, approved, NO_BLOCKS, fetch_for(mod_json(HEX_B)), lookup_with({SHA_B: CLEAN}), TODAY
        )
        self.assertEqual([e["sha256"] for e in doc["approved"]], [SHA_A, SHA_B])

    def test_mod_without_companion_is_ignored(self):
        lookup = lookup_with({SHA_A: CLEAN})
        doc, flagged = companions.run(
            MODS, EMPTY, NO_BLOCKS, fetch_for(b'{"id": "worldmap-mcp"}'), lookup, TODAY
        )
        self.assertEqual(doc["approved"], [])
        self.assertEqual(flagged, [])
        self.assertEqual(lookup.calls, [])

    def test_one_hash_is_looked_up_once(self):
        mods = MODS + [{"app": "wonderdraft", "id": "twin", "repo": "x/twin"}]
        lookup = lookup_with({SHA_A: CLEAN})
        doc, _ = companions.run(mods, EMPTY, NO_BLOCKS, fetch_for(mod_json()), lookup, TODAY)
        self.assertEqual(lookup.calls, [SHA_A])
        self.assertEqual(len(doc["approved"]), 2)


class Validate(unittest.TestCase):
    def test_valid_documents(self):
        self.assertEqual(companions.validate(EMPTY), [])
        doc = {"format": 1, "approved": [entry(), entry(SHA_B, "maintainer", "Hand reviewed")]}
        self.assertEqual(companions.validate(doc), [])

    def test_validate_rejects_maintainer_without_note(self):
        for note in (None, "", "   "):
            doc = {"format": 1, "approved": [entry(by="maintainer", note=note)]}
            self.assertTrue(companions.validate(doc), note)

    def test_rejects_bad_shapes(self):
        bad = [
            [],
            {"format": 2, "approved": []},
            {"format": 1},
            {"format": 1, "approved": [], "extra": 1},
            {"format": 1, "approved": ["x"]},
            {"format": 1, "approved": [entry(sha="sha256:" + "A" * 64)]},
            {"format": 1, "approved": [entry(sha="a" * 64)]},
            {"format": 1, "approved": [entry(sha="sha256:" + "a" * 63)]},
            {"format": 1, "approved": [entry(by="robot")]},
            {"format": 1, "approved": [{**entry(), "date": "12/06/2026"}]},
            {"format": 1, "approved": [{**entry(), "app": ""}]},
            {"format": 1, "approved": [{**entry(), "repo": 5}]},
            {"format": 1, "approved": [{**entry(), "surprise": 1}]},
            {"format": 1, "approved": [{k: v for k, v in entry().items() if k != "date"}]},
            {"format": 1, "approved": [entry(note=5)]},
        ]
        for doc in bad:
            self.assertTrue(companions.validate(doc), doc)


class IssueTitle(unittest.TestCase):
    def test_issue_title_is_stable(self):
        self.assertEqual(
            companions.issue_title(REPO, SHA_A), f"Companion flagged: {REPO} sha256:" + "a" * 12
        )
        self.assertEqual(len(SHA_A[:19]), 19)


if __name__ == "__main__":
    unittest.main()
