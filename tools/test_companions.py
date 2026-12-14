"""Tests for tools/companions.py. Run: python3 -m unittest tools/test_companions.py"""

import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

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


DOWNLOAD = f"https://github.com/{REPO}/releases/download/v1/companion.zip"


def mod_json(hex_sha=HEX_A, download=DOWNLOAD):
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
            got, {"repo": REPO, "sha256": SHA_A, "download": DOWNLOAD}
        )

    def test_no_companion_or_bad_json_is_none(self):
        self.assertIsNone(companions.latest_companion(REPO, lambda u: None))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: b"not json"))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: b'{"id": "x"}'))
        self.assertIsNone(companions.latest_companion(REPO, lambda u: mod_json("abc")))


    def test_padded_hash_is_trimmed_and_approvable(self):
        for raw in ("  " + "A" * 64 + " ", HEX_A + "\n", "\t" + HEX_A):
            got = companions.latest_companion(REPO, fetch_for(mod_json(raw)))
            self.assertEqual(got["sha256"], SHA_A, repr(raw))
            self.assertNotIn("\n", got["sha256"])
        self.assertIsNone(companions.latest_companion(REPO, fetch_for(mod_json(HEX_A + "ab"))))
        self.assertIsNone(companions.latest_companion(REPO, fetch_for(mod_json(" " + "a" * 63))))

    def test_padded_hash_gets_approved(self):
        doc, _ = companions.run(
            MODS, EMPTY, NO_BLOCKS, fetch_for(mod_json(HEX_A + "\n")),
            lookup_with({SHA_A: CLEAN}), TODAY,
        )
        self.assertEqual([e["sha256"] for e in doc["approved"]], [SHA_A])
        self.assertEqual(companions.validate(doc), [])

    def test_deeply_nested_json_is_none(self):
        body = b"[" * 100000 + b"]" * 100000
        self.assertIsNone(companions.latest_companion(REPO, lambda u: body))
        body = b'{"companion": ' + b"[" * 100000 + b"]" * 100000 + b"}"
        self.assertIsNone(companions.latest_companion(REPO, lambda u: body))

    def test_duplicate_keys_in_mod_json_are_none(self):
        body = b'{"companion": {"download": "x", "sha256": "' + HEX_A.encode() + b'", "sha256": "' + HEX_B.encode() + b'"}}'
        self.assertIsNone(companions.latest_companion(REPO, lambda u: body))

    def test_unsafe_download_becomes_invalid(self):
        bad = [
            f"https://github.com/{REPO}/releases/download/v1/a`b.zip",
            f"https://github.com/{REPO}/releases/download/v1/a b.zip",
            f"https://github.com/{REPO}/releases/download/v1/a\nb.zip",
            "https://github.com/other/repo/releases/download/v1/a.zip",
            "https://example.invalid/companion.zip",
            f"https://github.com/{REPO}/releases/download/v1/" + "a" * 500,
        ]
        for url in bad:
            got = companions.latest_companion(REPO, fetch_for(mod_json(download=url)))
            self.assertEqual(got["download"], "(invalid)", url)
            self.assertEqual(got["sha256"], SHA_A)

    def test_good_download_is_kept(self):
        url = f"https://github.com/{REPO}/releases/download/v1/" + "a" * 400
        got = companions.latest_companion(REPO, fetch_for(mod_json(download=url)))
        self.assertEqual(got["download"], url)


HEX_C = "c" * 64
SHA_C = "sha256:" + HEX_C


def build(hex_sha, platform, name):
    return {
        "download": f"https://github.com/{REPO}/releases/download/v1/{name}",
        "sha256": hex_sha,
        "platform": platform,
    }


def builds_json(companion=None, companions=None):
    doc = {"id": "worldmap-mcp"}
    if companion is not None:
        doc["companion"] = companion
    if companions is not None:
        doc["companions"] = companions
    return json.dumps(doc).encode()


WIN = build(HEX_A, "windows-x64", "win.zip")
MAC = build(HEX_B, "macos-arm64", "mac.zip")


class LatestCompanions(unittest.TestCase):
    def hashes(self, body):
        return [f["sha256"] for f in companions.latest_companions(REPO, fetch_for(body))]

    def test_only_companion_is_one_build(self):
        self.assertEqual(self.hashes(builds_json(companion=WIN)), [SHA_A])

    def test_only_companions_gives_every_build(self):
        self.assertEqual(self.hashes(builds_json(companions=[WIN, MAC])), [SHA_A, SHA_B])

    def test_a_build_in_both_counts_once(self):
        # Worldmap MCP keeps its Windows build in `companion` for Cartouche 1.2.0.
        self.assertEqual(self.hashes(builds_json(companion=WIN, companions=[WIN, MAC])), [SHA_A, SHA_B])

    def test_a_malformed_build_does_not_lose_the_others(self):
        bad = build("abc", "linux-x64", "linux.zip")
        self.assertEqual(
            self.hashes(builds_json(companion=WIN, companions=[bad, "x", None, MAC])), [SHA_A, SHA_B]
        )

    def test_companions_not_a_list_is_ignored(self):
        self.assertEqual(self.hashes(builds_json(companion=WIN, companions={"0": MAC})), [SHA_A])
        self.assertEqual(self.hashes(builds_json(companions=MAC)), [])

    def test_nothing_readable_is_empty(self):
        self.assertEqual(companions.latest_companions(REPO, lambda u: None), [])
        self.assertEqual(companions.latest_companions(REPO, lambda u: b"[1]"), [])

    def test_every_build_is_approved_and_flagged_alone(self):
        body = builds_json(companion=WIN, companions=[WIN, MAC, build(HEX_C, "linux-x64", "l.zip")])
        lookup = lookup_with({SHA_A: CLEAN, SHA_B: CLEAN, SHA_C: FLAGGED})
        doc, flagged = companions.run(MODS, EMPTY, NO_BLOCKS, fetch_for(body), lookup, TODAY)
        self.assertEqual([e["sha256"] for e in doc["approved"]], [SHA_A, SHA_B])
        self.assertEqual([f["sha256"] for f in flagged], [SHA_C])
        self.assertEqual(sorted(lookup.calls), [SHA_A, SHA_B, SHA_C])
        self.assertEqual(companions.validate(doc), [])

    def test_a_blocked_build_is_skipped_alone(self):
        blocked = {"format": 1, "blocked": [{"hashes": [SHA_B]}]}
        lookup = lookup_with({SHA_A: CLEAN, SHA_B: CLEAN})
        doc, _ = companions.run(
            MODS, EMPTY, blocked, fetch_for(builds_json(companions=[WIN, MAC])), lookup, TODAY
        )
        self.assertEqual([e["sha256"] for e in doc["approved"]], [SHA_A])
        self.assertEqual(lookup.calls, [SHA_A])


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
            [{"repo": REPO, "sha256": SHA_A, "download": DOWNLOAD}],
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


def fetch_by_repo(bodies):
    def fetch(url):
        for repo, body in bodies.items():
            if f"github.com/{repo}/" in url:
                return body
        return None

    return fetch


def http_429():
    return urllib.error.HTTPError("https://vt.invalid", 429, "Too Many Requests", {}, None)


class RunErrors(unittest.TestCase):
    MODS3 = [{"app": "wonderdraft", "id": f"m{i}", "repo": f"x/m{i}"} for i in range(3)]
    HASHES = ["a" * 64, "b" * 64, "c" * 64]

    def setUp(self):
        for name in ("stdout", "stderr"):
            patcher = mock.patch.object(sys, name, io.StringIO())
            patcher.start()
            self.addCleanup(patcher.stop)

    def fetch(self):
        return fetch_by_repo(
            {f"x/m{i}": mod_json(h, f"https://github.com/x/m{i}/releases/download/v/c.zip")
             for i, h in enumerate(self.HASHES)}
        )

    def test_a_failing_lookup_does_not_stop_the_others(self):
        calls = []

        def lookup(sha):
            calls.append(sha)
            if sha == "sha256:" + self.HASHES[1]:
                raise ValueError("bad json")
            return CLEAN

        doc, flagged = companions.run(self.MODS3, EMPTY, NO_BLOCKS, self.fetch(), lookup, TODAY)
        self.assertEqual([e["sha256"][7:] for e in doc["approved"]], [self.HASHES[0], self.HASHES[2]])
        self.assertEqual(len(calls), 3)
        self.assertEqual(flagged, [])

    def test_a_429_stops_further_lookups_and_keeps_earlier_approvals(self):
        calls = []

        def lookup(sha):
            calls.append(sha)
            if sha == "sha256:" + self.HASHES[1]:
                raise http_429()
            return CLEAN

        doc, _ = companions.run(self.MODS3, EMPTY, NO_BLOCKS, self.fetch(), lookup, TODAY)
        self.assertEqual([e["sha256"][7:] for e in doc["approved"]], [self.HASHES[0]])
        self.assertEqual(calls, ["sha256:" + h for h in self.HASHES[:2]])

    def test_new_hashes_are_looked_up_before_approved_ones(self):
        old = entry("sha256:" + self.HASHES[0], repo="x/m0")
        approved = {"format": 1, "approved": [old]}
        lookup = lookup_with({})
        companions.run(self.MODS3, approved, NO_BLOCKS, self.fetch(), lookup, TODAY)
        self.assertEqual(lookup.calls, ["sha256:" + h for h in self.HASHES[1:]] + ["sha256:" + self.HASHES[0]])

    def test_a_quota_stop_before_rechecks_still_finds_new_approvals(self):
        old = entry("sha256:" + self.HASHES[0], repo="x/m0")
        approved = {"format": 1, "approved": [old]}

        def lookup(sha):
            if sha.endswith("c" * 64):
                raise http_429()
            return CLEAN

        doc, _ = companions.run(self.MODS3, approved, NO_BLOCKS, self.fetch(), lookup, TODAY)
        self.assertEqual([e["sha256"][7:] for e in doc["approved"]], [self.HASHES[0], self.HASHES[1]])

    def test_mods_of_another_app_are_skipped(self):
        mods = [{"app": "dungeondraft", "id": "dd", "repo": REPO}]
        fetch = fetch_for(mod_json())
        lookup = lookup_with({SHA_A: CLEAN})
        doc, _ = companions.run(mods, EMPTY, NO_BLOCKS, fetch, lookup, TODAY)
        self.assertEqual(doc["approved"], [])
        self.assertEqual((fetch.urls, lookup.calls), ([], []))
        doc, _ = companions.run([{"id": "x", "repo": REPO}], EMPTY, NO_BLOCKS, fetch_for(mod_json()),
                                lookup_with({SHA_A: CLEAN}), TODAY)
        self.assertEqual(len(doc["approved"]), 1)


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

    def test_rejects_what_cartouche_rejects(self):
        bad = {
            "trailing newline in sha256": entry(sha=SHA_A + "\n"),
            "trailing newline in date": {**entry(), "date": "2026-12-01\n"},
            "non-ASCII digits in date": {**entry(), "date": "\u0662\u0660\u0662\u0666-12-01"},
            "surrogate in note": entry(note="\ud800"),
        }
        for name, e in bad.items():
            self.assertTrue(companions.validate({"format": 1, "approved": [e]}), name)
        for fmt in (1.0, True):
            self.assertTrue(companions.validate({"format": fmt, "approved": []}), fmt)

    def test_loader_rejects_duplicate_keys_and_lone_surrogates(self):
        for text in (
            '{"format": 1, "format": 1, "approved": []}',
            '{"format": 1, "approved": [{"app": "a", "app": "b"}]}',
            '{"format": 1, "approved": [{"note": "\\ud800"}]}',
            '{"format": 1, "approved": [{"\\udc00": 1}]}',
        ):
            with self.assertRaises(ValueError, msg=text):
                companions.load_json(text)
        self.assertEqual(companions.load_json('{"a": "\\ud83d\\ude00"}'), {"a": "\U0001f600"})


class Main(unittest.TestCase):
    def setUp(self):
        for name in ("stdout", "stderr"):
            patcher = mock.patch.object(sys, name, io.StringIO())
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_main(self, companions_text, argv_extra=None):
        with tempfile.TemporaryDirectory() as d:
            paths = {n: os.path.join(d, n) for n in ("mods.json", "blocked.json", "companions.json", "flagged.json")}
            for n, text in (("mods.json", '{"mods": []}'), ("blocked.json", '{"blocked": []}'),
                            ("companions.json", companions_text)):
                with open(paths[n], "w", encoding="utf-8") as f:
                    f.write(text)
            argv = ["companions.py"] + list(paths.values()) + (argv_extra or [])
            with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}):
                return companions.main(argv)

    def test_unparseable_companions_json_exits_2(self):
        for text in ("not json", '{"format": 1, "format": 1, "approved": []}',
                     '{"format": 1, "approved": [{"note": "\\ud800"}]}', "[" * 100000):
            self.assertEqual(self.run_main(text), 2, text[:30])

    def test_valid_companions_json_exits_0(self):
        self.assertEqual(self.run_main('{"format": 1, "approved": []}'), 0)

    def test_wrong_argument_count_exits_64(self):
        self.assertEqual(companions.main(["companions.py", "a"]), 64)
        self.assertEqual(self.run_main('{"format": 1, "approved": []}', ["extra"]), 64)


ROOT = pathlib.Path(__file__).resolve().parent.parent


class Workflows(unittest.TestCase):
    """Text checks on the workflow files: they cannot be run here."""

    def companions_yml(self):
        return (ROOT / ".github/workflows/companions.yml").read_text(encoding="utf-8")

    def test_malformed_issue_dedupes_on_open_issues_only(self):
        text = self.companions_yml()
        malformed = text.split("Report a malformed companions.json")[1].split("Publish companions.json")[0]
        self.assertIn("--state open", malformed)
        self.assertNotIn("--state all", malformed)
        flagged = text.split("Open issues for flagged companions")[1]
        self.assertIn("--state all", flagged)

    def test_no_stray_spaces_before_redirects(self):
        for line in self.companions_yml().splitlines():
            self.assertNotRegex(line, r"\S {2,}>")

    def test_check_workflow_runs_every_test_and_watches_the_script(self):
        text = (ROOT / ".github/workflows/check.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -m unittest discover -s tools", text)
        pr = text.split("pull_request:")[1].split("push:")[0]
        for path in ("tools/companions.py", "tools/test_companions.py"):
            self.assertIn(path, pr)

    def test_check_workflow_gives_the_summary_script_no_stdin(self):
        text = (ROOT / ".github/workflows/check.yml").read_text(encoding="utf-8")
        line = next(l for l in text.splitlines() if "companion_summary.sh" in l and "bash" in l)
        self.assertRegex(line, r"< */dev/null")


class ShellScripts(unittest.TestCase):
    def test_summary_script_has_unix_line_endings(self):
        # a carriage return after `set -u` makes bash refuse the script on Linux
        self.assertNotIn(b"\r", (ROOT / "tools/companion_summary.sh").read_bytes())


class IssueTitle(unittest.TestCase):
    def test_issue_title_is_stable(self):
        self.assertEqual(
            companions.issue_title(REPO, SHA_A), f"Companion flagged: {REPO} sha256:" + "a" * 12
        )


if __name__ == "__main__":
    unittest.main()
