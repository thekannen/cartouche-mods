"""Tests for tools/stats.py. Run: python3 -m unittest tools/test_stats.py"""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import stats  # noqa: E402


def release(*assets):
    return {"assets": [{"name": n, "download_count": c} for n, c in assets]}


class ZipDownloads(unittest.TestCase):
    def test_counts_only_zip_assets_across_releases(self):
        releases = [
            release(("uvtt-export-0.1.0.zip", 30), ("mod.json", 900)),
            release(("uvtt-export-0.0.9.ZIP", 11), ("notes.txt", 5)),
            release(),
        ]
        self.assertEqual(stats.zip_downloads(releases), 41)

    def test_no_releases_is_zero(self):
        self.assertEqual(stats.zip_downloads([]), 0)


class Collect(unittest.TestCase):
    MODS = {
        "format": 1,
        "mods": [
            {"app": "wonderdraft", "id": "a-mod", "repo": "owner/a"},
            {"app": "wonderdraft", "id": "b-mod", "repo": "owner/b"},
            {"app": "wonderdraft", "id": "bad", "repo": "../etc"},
        ],
    }

    def fake(self, failing=()):
        calls = []

        def get(path):
            calls.append(path)
            repo = path.split("/repos/", 1)[1].split("/releases")[0].split("?")[0]
            if repo in failing:
                raise OSError("boom")
            if "/releases" in path:
                page = int(path.rsplit("page=", 1)[1])
                if page == 1:
                    return [release(("x.zip", 7))] * 100
                if page == 2:
                    return [release(("x.zip", 1))]
                return []
            return {"stargazers_count": 3}

        return get, calls

    def test_stars_and_paged_zip_downloads_per_id(self):
        get, calls = self.fake()
        out = stats.collect(self.MODS, get, now="2026-12-06T00:30:00Z")
        self.assertEqual(out["format"], 1)
        self.assertEqual(out["updated"], "2026-12-06T00:30:00Z")
        self.assertEqual(out["mods"]["a-mod"], {"stars": 3, "downloads": 701})
        self.assertEqual(out["mods"]["b-mod"], {"stars": 3, "downloads": 701})

    def test_malformed_repo_is_never_requested(self):
        get, calls = self.fake()
        out = stats.collect(self.MODS, get, now="t")
        self.assertNotIn("bad", out["mods"])
        self.assertFalse(any("etc" in c for c in calls))

    def test_a_failing_repo_is_left_out_and_others_kept(self):
        get, _ = self.fake(failing=("owner/a",))
        out = stats.collect(self.MODS, get, now="t")
        self.assertNotIn("a-mod", out["mods"])
        self.assertIn("b-mod", out["mods"])
        self.assertEqual(out["failed"], 1)

    def test_a_failing_repo_keeps_yesterdays_numbers(self):
        get, _ = self.fake(failing=("owner/a",))
        previous = {"format": 1, "mods": {"a-mod": {"stars": 9, "downloads": 99}}}
        out = stats.collect(self.MODS, get, now="t", previous=previous)
        self.assertEqual(out["mods"]["a-mod"], {"stars": 9, "downloads": 99})
        self.assertEqual(out["failed"], 1)

    def test_bad_ids_are_skipped(self):
        get, calls = self.fake()
        mods = {"mods": [{"app": "wonderdraft", "id": "::error::x", "repo": "owner/a"}]}
        out = stats.collect(mods, get, now="t")
        self.assertEqual(out["mods"], {})
        self.assertEqual(calls, [])

    def test_a_malformed_release_fails_only_that_repo(self):
        def get(path):
            if "/releases" in path:
                if "owner/a" in path:
                    return [{"assets": [{"name": "x.zip", "download_count": None}]}]
                return []
            return {"stargazers_count": 1}

        out = stats.collect(self.MODS, get, now="t")
        self.assertIn("a-mod", out["mods"])
        self.assertEqual(out["mods"]["a-mod"]["downloads"], 0)
        self.assertIn("b-mod", out["mods"])

    def test_output_is_json(self):
        get, _ = self.fake()
        json.loads(json.dumps(stats.collect(self.MODS, get, now="t")))


class Publish(unittest.TestCase):
    def test_refuses_when_every_repo_failed(self):
        self.assertFalse(stats.worth_publishing({"mods": {}, "failed": 2, "tried": 2}))

    def test_publishes_when_some_repos_read(self):
        self.assertTrue(stats.worth_publishing({"mods": {"a": {}}, "failed": 1, "tried": 2}))

    def test_publishes_an_empty_list(self):
        self.assertTrue(stats.worth_publishing({"mods": {}, "failed": 0, "tried": 0}))


if __name__ == "__main__":
    unittest.main()
