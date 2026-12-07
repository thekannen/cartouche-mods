"""Tests for tools/companion_summary.sh. Run: python3 -m unittest tools/test_companion_summary.py

curl and gh are stubbed through PATH; there is no network.
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "companion_summary.sh"
BODY = b"companion program bytes"
GOOD = hashlib.sha256(BODY).hexdigest()
BAD = "0" * 64
URL = "https://github.com/owner/mod/releases/download/v1/c.exe"
LINE = "companion: sha256:" + GOOD + " " + URL + chr(10)

CURL = """#!/bin/bash
# stub: write BODY to the file named after -o
echo "curl $*" >> "$STUB_LOG"
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift;; esac
  shift
done
[ -n "$STUB_READ_STDIN" ] && cat > /dev/null
if [ -n "$STUB_CURL_FAIL" ]; then exit 22; fi
printf 'companion program bytes' > "$out"
"""
GH = """#!/bin/bash
echo "gh $*" >> "$STUB_LOG"
[ -n "$STUB_READ_STDIN" ] && cat > /dev/null
[ -n "$STUB_GH_FAIL" ] && { echo "no attestations found"; echo second; exit 1; }
exit 0
"""


class CompanionSummary(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, text in (("curl", CURL), ("gh", GH)):
            p = self.bin / name
            p.write_text(text, newline="\n")
            p.chmod(0o755)
        self.summary = self.tmp / "summary.md"
        self.log = self.tmp / "gh.log"

    def run_script(self, output, **extra):
        out = self.tmp / "check.txt"
        out.write_text(output, newline="\n")
        env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                   GITHUB_STEP_SUMMARY=str(self.summary), STUB_LOG=str(self.log), **extra)
        return subprocess.run(["bash", str(SCRIPT), "owner/mod", str(out)], env=env,
                              cwd=self.tmp, capture_output=True, text=True)

    def text(self):
        return self.summary.read_text() if self.summary.exists() else ""

    def test_no_companion_line_leaves_summary_empty(self):
        r = self.run_script("ok: release looks fine\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.text(), "")
        self.assertFalse(self.log.exists())

    def test_companion_line_shows_virustotal_link_and_attestation(self):
        r = self.run_script(f"companion: sha256:{GOOD} https://github.com/owner/mod/releases/download/v1/c.exe\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"https://www.virustotal.com/gui/file/{GOOD}", self.text())
        self.assertIn("build attestation: found", self.text())
        self.assertIn("--repo owner/mod", self.log.read_text())

    def test_missing_attestation_is_reported_without_failing(self):
        r = self.run_script(f"companion: sha256:{GOOD} https://github.com/owner/mod/releases/download/v1/c.exe\n", STUB_GH_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("build attestation: none (or could not check)", self.text())
        self.assertIn("no attestations found", r.stdout)
        self.assertNotIn("no attestations found", self.text())
        self.assertNotIn("second", r.stdout)

    def test_hash_mismatch_is_reported_and_fails(self):
        r = self.run_script(f"companion: sha256:{BAD} https://github.com/owner/mod/releases/download/v1/c.exe\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("HASH MISMATCH", self.text())
        self.assertIn(f"https://www.virustotal.com/gui/file/{BAD}", self.text())
        self.assertNotIn("gh attestation", self.log.read_text())

    def test_download_failure_is_reported_without_failing(self):
        r = self.run_script(f"companion: sha256:{GOOD} https://github.com/owner/mod/releases/download/v1/c.exe\n", STUB_CURL_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("could not download", self.text())

    def test_curl_is_limited(self):
        self.run_script(LINE)
        log = self.log.read_text()
        for flag in ("--proto =https", "--proto-redir =https", "--max-time 300", "--max-filesize 268435456"):
            self.assertIn(flag, log)

    def test_url_is_in_backticks(self):
        self.run_script(LINE)
        self.assertIn("`" + URL + "`", self.text())

    def test_malformed_or_off_repo_lines_are_skipped_not_failed(self):
        lines = (
            "companion: sha256:" + "z" * 64 + " " + URL + "\n"
            "companion: sha256:" + GOOD + " " + URL.replace("https", "http") + "\n"
            "companion: sha256:" + GOOD + " " + URL.replace("owner/mod", "other/mod") + "\n"
            "companion: sha256:" + GOOD + " https://evil.example.com/c.exe\n"
        )
        r = self.run_script(lines)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.text().count("skipped"), 4)
        self.assertFalse(self.log.exists())

    def test_curl_and_gh_do_not_read_the_line_loop_stdin(self):
        other = hashlib.sha256(b"x").hexdigest()
        r = self.run_script(LINE + "companion: sha256:" + other + " " + URL + "2" + chr(10), STUB_READ_STDIN="1")
        self.assertIn("/file/" + other, self.text())

    def test_two_companion_lines_each_get_a_section(self):
        other = hashlib.sha256(b"x").hexdigest()
        r = self.run_script(LINE + "companion: sha256:" + other + " " + URL + "2\n")
        self.assertIn("/file/" + GOOD, self.text())
        self.assertIn("/file/" + other, self.text())
        self.assertIn("HASH MISMATCH", self.text())
        self.assertEqual(self.text().count("build attestation: found"), 1)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
