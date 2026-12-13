"""Approves companion programs for companions.json, on the `companions` branch.

Run hourly by .github/workflows/companions.yml. For each listed mod, read
every companion build its latest release's mod.json declares (the
`companion` object and each object in the `companions` list, one build per
platform from Cartouche 1.2.1), look each hash up on
VirusTotal, and approve it (`by: "virustotal"`) only when VirusTotal knows the
file and no engine calls it malicious or suspicious. An unknown hash waits for
the next run; a flagged one is reported (the workflow opens an issue) and never
approved. Hashes in any blocked.json entry are skipped. The job only adds
entries: an approved hash is looked up again so a later detection is reported,
but it is never removed here, and maintainer entries are kept untouched.

    python3 tools/companions.py mods.json blocked.json companions.json flagged.json
    (VIRUSTOTAL_API_KEY required; rewrites companions.json when it changed,
    writes the flagged entries to flagged.json; exits 2 when companions.json
    is malformed, writing nothing, and 64 on a wrong argument count)
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

APP = "wonderdraft"
HASH = re.compile(r"sha256:[0-9a-f]{64}")
BARE_HASH = re.compile(r"[0-9a-fA-F]{64}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
MAX_DOWNLOAD = 500
ENTRY_FIELDS = {"app", "repo", "sha256", "date", "by"}
BY = ("virustotal", "maintainer")
VT_FILES = "https://www.virustotal.com/api/v3/files/"
VT_PAUSE = 16  # seconds: the free API allows 4 lookups a minute
TIMEOUT = 30
MAX_BYTES = 1_000_000


def _reject_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key in an object")
    return dict(pairs)


def _lone_surrogate(value):
    """Whether any string in a loaded document holds a lone surrogate, which
    serde_json (and so Cartouche) refuses."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if any("\ud800" <= c <= "\udfff" for c in v):
                return True
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


def load_json(text):
    """json.loads that refuses what Cartouche's parser refuses: duplicate
    keys and lone surrogates. Raises ValueError (RecursionError for absurd
    nesting; callers catch both)."""
    doc = json.loads(text, object_pairs_hook=_reject_duplicates)
    if _lone_surrogate(doc):
        raise ValueError("lone surrogate in a string")
    return doc


def latest_companions(repo, fetch):
    """Every companion build of the repo's latest release mod.json: the
    `companion` object, then each object in the `companions` list, each as
    {"repo", "sha256": "sha256:<lowercase hex>", "download"}. A malformed
    build is left out without losing the others; a hash appears once.
    [] when there is none. `fetch(url)` returns the body bytes, or None when
    it can't be read."""
    body = fetch(f"https://github.com/{repo}/releases/latest/download/mod.json")
    if body is None:
        return []
    try:
        doc = load_json(body)
        blocks = [doc.get("companion")]
        listed = doc.get("companions")
    except Exception:  # bad JSON, absurd nesting, a non-object: no companion
        return []
    if isinstance(listed, list):
        blocks.extend(listed)
    found, seen = [], set()
    for block in blocks:
        build = _build(repo, block)
        if build is not None and build["sha256"] not in seen:
            seen.add(build["sha256"])
            found.append(build)
    return found


def latest_companion(repo, fetch):
    """The first of `latest_companions`, or None."""
    found = latest_companions(repo, fetch)
    return found[0] if found else None


def _build(repo, block):
    """One companion object as {"repo", "sha256", "download"}, or None when
    it is malformed."""
    if not isinstance(block, dict):
        return None
    sha, download = block.get("sha256"), block.get("download")
    if not isinstance(sha, str) or not BARE_HASH.fullmatch(sha.strip()):
        return None
    sha = sha.strip()
    if not isinstance(download, str) or not download:
        return None
    # The text goes into an issue body: keep only our own release assets, short
    # and free of anything that could break out of a code span.
    if not (
        download.startswith(f"https://github.com/{repo}/releases/download/")
        and len(download) <= MAX_DOWNLOAD
        and not re.search(r"[\s`]", download)
    ):
        download = "(invalid)"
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
    if _lone_surrogate(doc):
        problems.append("a string holds a lone surrogate")
    if type(doc["format"]) is not int or doc["format"] != 1:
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
        if "sha256" in e and not (isinstance(e["sha256"], str) and HASH.fullmatch(e["sha256"])):
            problems.append(f"{where}: sha256 must match {HASH.pattern}")
        if "date" in e and not (isinstance(e["date"], str) and DATE.fullmatch(e["date"])):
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


def _is_quota(error):
    return isinstance(error, urllib.error.HTTPError) and error.code == 429


def run(mods, approved, blocked, fetch, lookup, today):
    """Returns (new companions.json content, flagged list). `lookup(sha)` takes
    "sha256:<hex>" and returns VirusTotal's file report, or None when unknown.
    A lookup that raises leaves that hash unknown for this run; an HTTP 429
    (quota) stops all further lookups. New hashes are looked up before
    approved ones are re-checked, so a short quota goes to the new ones."""
    entries = [dict(e) for e in approved["approved"]]
    known = {(e["repo"], e["sha256"]) for e in entries}
    blocked_hashes = {h for b in blocked.get("blocked", []) for h in b.get("hashes", [])}
    found_all = []
    for mod in mods:
        if mod.get("app", APP) != APP:
            continue
        for found in latest_companions(mod["repo"], fetch):
            if found["sha256"] not in blocked_hashes:
                found_all.append(found)
    found_all.sort(key=lambda f: (f["repo"], f["sha256"]) in known)  # stable
    verdicts, flagged, out_of_quota = {}, [], False
    for found in found_all:
        sha = found["sha256"]
        if sha not in verdicts:
            if out_of_quota:
                continue
            try:
                verdicts[sha] = verdict(lookup(sha))
            except Exception as e:  # one hash's trouble must not stop the others
                print(f"lookup failed for {sha[:19]}: {type(e).__name__}", file=sys.stderr)
                verdicts[sha] = "unknown"
                out_of_quota = _is_quota(e)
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
        return 64
    mods_path, blocked_path, approved_path, flagged_path = argv[1:]
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        print("VIRUSTOTAL_API_KEY is empty: set the secret; nothing was approved.", file=sys.stderr)
        return 1
    try:
        with open(approved_path, encoding="utf-8") as f:
            approved = load_json(f.read())
    except (ValueError, RecursionError) as e:  # UnicodeDecodeError is a ValueError
        print(f"companions.json is malformed; nothing was written: {e}", file=sys.stderr)
        return 2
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
