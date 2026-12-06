"""Approves companion programs for companions.json, on the `companions` branch.

Run hourly by .github/workflows/companions.yml. For each listed mod, read the
`companion` block of its latest release's mod.json, look the hash up on
VirusTotal, and approve it (`by: "virustotal"`) only when VirusTotal knows the
file and no engine calls it malicious or suspicious. An unknown hash waits for
the next run; a flagged one is reported (the workflow opens an issue) and never
approved. Hashes in any blocked.json entry are skipped. The job only adds
entries: an approved hash is looked up again so a later detection is reported,
but it is never removed here, and maintainer entries are kept untouched.

    python3 tools/companions.py mods.json blocked.json companions.json flagged.json
    (VIRUSTOTAL_API_KEY required; rewrites companions.json when it changed,
    writes the flagged entries to flagged.json; exits 2 when companions.json
    is malformed, writing nothing)
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

APP = "wonderdraft"
HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
BARE_HASH = re.compile(r"^[0-9a-fA-F]{64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ENTRY_FIELDS = {"app", "repo", "sha256", "date", "by"}
BY = ("virustotal", "maintainer")
VT_FILES = "https://www.virustotal.com/api/v3/files/"
VT_PAUSE = 16  # seconds: the free API allows 4 lookups a minute
TIMEOUT = 30
MAX_BYTES = 1_000_000


def latest_companion(repo, fetch):
    """The `companion` block of the repo's latest release mod.json, as
    {"repo", "sha256": "sha256:<lowercase hex>", "download"}; None if absent.
    `fetch(url)` returns the body bytes, or None when it can't be read."""
    body = fetch(f"https://github.com/{repo}/releases/latest/download/mod.json")
    if body is None:
        return None
    try:
        block = json.loads(body).get("companion")
    except (ValueError, AttributeError):
        return None
    if not isinstance(block, dict):
        return None
    sha, download = block.get("sha256"), block.get("download")
    if not isinstance(sha, str) or not BARE_HASH.match(sha):
        return None
    if not isinstance(download, str) or not download:
        return None
    return {"repo": repo, "sha256": "sha256:" + sha.lower(), "download": download}


def verdict(report):
    """"unknown" (VirusTotal has no such file, or has not scanned it yet),
    "flagged" or "clean". Clean needs at least one engine to have looked at
    the file and found nothing: empty or all-zero stats are not a result."""
    if report is None:
        return "unknown"
    attributes = (report.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    if int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0)) > 0:
        return "flagged"
    if int(stats.get("harmless", 0)) + int(stats.get("undetected", 0)) > 0:
        return "clean"
    return "unknown"


def validate(doc):
    """Problems with a companions.json document, as strings; [] when valid."""
    if not isinstance(doc, dict) or set(doc) != {"format", "approved"}:
        return ['top level must be exactly {"format": 1, "approved": [...]}']
    problems = []
    if doc["format"] != 1 or isinstance(doc["format"], bool):
        problems.append("format must be 1")
    if not isinstance(doc["approved"], list):
        return problems + ["approved must be a list"]
    for i, e in enumerate(doc["approved"]):
        where = f"approved[{i}]"
        if not isinstance(e, dict):
            problems.append(f"{where}: must be an object")
            continue
        extra = set(e) - ENTRY_FIELDS - {"note"}
        missing = ENTRY_FIELDS - set(e)
        if extra:
            problems.append(f"{where}: unknown fields {sorted(extra)}")
        if missing:
            problems.append(f"{where}: missing fields {sorted(missing)}")
        for key in ("app", "repo"):
            if key in e and not (isinstance(e[key], str) and e[key]):
                problems.append(f"{where}: {key} must be a non-empty string")
        if "sha256" in e and not (isinstance(e["sha256"], str) and HASH.match(e["sha256"])):
            problems.append(f"{where}: sha256 must match {HASH.pattern}")
        if "date" in e and not (isinstance(e["date"], str) and DATE.match(e["date"])):
            problems.append(f"{where}: date must be YYYY-MM-DD")
        if "by" in e and e["by"] not in BY:
            problems.append(f"{where}: by must be one of {list(BY)}")
        if "note" in e and not isinstance(e["note"], str):
            problems.append(f"{where}: note must be a string")
        if e.get("by") == "maintainer" and not (isinstance(e.get("note"), str) and e["note"].strip()):
            problems.append(f"{where}: a maintainer entry needs a non-empty note")
    return problems


def issue_title(repo, sha):
    return f"Companion flagged: {repo} {sha[:19]}"


def run(mods, approved, blocked, fetch, lookup, today):
    """Returns (new companions.json content, flagged list). `lookup(sha)` takes
    "sha256:<hex>" and returns VirusTotal's file report, or None when unknown."""
    entries = [dict(e) for e in approved["approved"]]
    known = {(e["repo"], e["sha256"]) for e in entries}
    blocked_hashes = {h for b in blocked.get("blocked", []) for h in b.get("hashes", [])}
    verdicts, flagged = {}, []
    for mod in mods:
        found = latest_companion(mod["repo"], fetch)
        if found is None or found["sha256"] in blocked_hashes:
            continue
        sha = found["sha256"]
        if sha not in verdicts:
            verdicts[sha] = verdict(lookup(sha))
        if verdicts[sha] == "flagged":
            flagged.append(found)
        elif verdicts[sha] == "clean" and (found["repo"], sha) not in known:
            known.add((found["repo"], sha))
            entries.append(
                {"app": APP, "repo": found["repo"], "sha256": sha, "date": today, "by": "virustotal"}
            )
    return {"format": 1, "approved": entries}, flagged


def http_get(url, headers=None):
    """Body bytes, or None on a 404. Other failures raise."""
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.read(MAX_BYTES)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def fetch_release(url):
    try:
        return http_get(url)
    except Exception as e:  # one mod's trouble must not stop the others
        print(f"skipped {url}: {type(e).__name__}", file=sys.stderr)
        return None


def make_lookup(api_key, pause=VT_PAUSE, sleep=time.sleep):
    state = {"first": True}

    def lookup(sha):
        if not state["first"]:
            sleep(pause)
        state["first"] = False
        body = http_get(VT_FILES + sha.split(":", 1)[1], {"x-apikey": api_key})
        return None if body is None else json.loads(body)

    return lookup


def main(argv):
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    mods_path, blocked_path, approved_path, flagged_path = argv[1:]
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        print("VIRUSTOTAL_API_KEY is empty: set the secret; nothing was approved.", file=sys.stderr)
        return 1
    with open(approved_path, encoding="utf-8") as f:
        approved = json.load(f)
    problems = validate(approved)
    if problems:
        print("companions.json is malformed; nothing was written:", file=sys.stderr)
        print("\n".join(problems), file=sys.stderr)
        return 2
    with open(mods_path, encoding="utf-8") as f:
        mods = json.load(f)["mods"]
    with open(blocked_path, encoding="utf-8") as f:
        blocked = json.load(f)
    today = time.strftime("%Y-%m-%d", time.gmtime())
    doc, flagged = run(mods, approved, blocked, fetch_release, make_lookup(api_key), today)
    if validate(doc):  # never write a file Cartouche would refuse
        print("refusing to write an invalid companions.json:", file=sys.stderr)
        print("\n".join(validate(doc)), file=sys.stderr)
        return 1
    if doc != approved:
        with open(approved_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
    with open(flagged_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(flagged, f, indent=2)
        f.write("\n")
    print(f"{len(doc['approved'])} approved, {len(flagged)} flagged")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
