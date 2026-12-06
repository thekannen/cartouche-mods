"""Writes stats.json: each listed mod's GitHub stars and release downloads.

Run once a day by .github/workflows/stats.yml. Downloads count only release
assets ending in .zip, over every release: Cartouche fetches a mod's
mod.json on each update check, so counting it would inflate the number.
A repository that can't be read keeps the numbers from the last file
(`previous`); if no repository can be read, nothing is published.

    python3 tools/stats.py mods.json [previous-stats.json] > stats.json
    (GITHUB_TOKEN optional; exits 1 without output when every repo failed)
"""

import datetime
import json
import os
import re
import sys
import urllib.request

API = "https://api.github.com"
ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
PER_PAGE = 100
MAX_PAGES = 20


def repo_ok(repo):
    return isinstance(repo, str) and bool(REPO.match(repo)) and repo.split("/", 1)[1] not in (".", "..")


def zip_downloads(releases):
    return sum(
        int(a.get("download_count") or 0)
        for r in releases
        for a in r.get("assets") or []
        if str(a.get("name", "")).lower().endswith(".zip")
    )


def collect(mods, get, now, previous=None):
    """`get(path)` returns the parsed JSON of an API path or raises.
    `failed` and `tried` are for the caller; main() drops them."""
    old = (previous or {}).get("mods") or {}
    out, failed, tried = {}, 0, 0
    for entry in mods.get("mods", []):
        repo, mod_id = entry.get("repo"), entry.get("id")
        if not repo_ok(repo) or not isinstance(mod_id, str) or not ID.match(mod_id):
            continue
        tried += 1
        try:
            stars = int(get(f"/repos/{repo}")["stargazers_count"])
            releases = []
            for page in range(1, MAX_PAGES + 1):
                batch = get(f"/repos/{repo}/releases?per_page={PER_PAGE}&page={page}")
                releases.extend(batch)
                if len(batch) < PER_PAGE:
                    break
            out[mod_id] = {"stars": stars, "downloads": zip_downloads(releases)}
        except Exception as e:  # one repo's failure must not stop the others
            failed += 1
            print(f"skipped {mod_id}: {type(e).__name__}", file=sys.stderr)
            if isinstance(old.get(mod_id), dict):
                out[mod_id] = old[mod_id]
    return {"format": 1, "updated": now, "mods": out, "failed": failed, "tried": tried}


def worth_publishing(result):
    """Not when every repository failed (an API outage): yesterday's file is
    better than an empty one."""
    return result["tried"] == 0 or result["failed"] < result["tried"]


def github_get(path):
    request = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cartouche-mods-stats",
    })
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def load_previous(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        mods = json.load(f)
    previous = load_previous(sys.argv[2]) if len(sys.argv) > 2 else None
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = collect(mods, github_get, now, previous)
    if not worth_publishing(result):
        print("every repository failed; nothing published", file=sys.stderr)
        sys.exit(1)
    del result["failed"], result["tried"]
    json.dump(result, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
