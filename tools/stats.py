"""Writes stats.json: each listed mod's GitHub stars and release downloads.

Run once a day by .github/workflows/stats.yml. Downloads count only release
assets ending in .zip, over every release: Cartouche fetches a mod's
mod.json on each update check, so counting it would inflate the number.
A repository that can't be read is left out of that day's file.

    python3 tools/stats.py mods.json > stats.json   (GITHUB_TOKEN optional)
"""

import datetime
import json
import os
import re
import sys
import urllib.request

API = "https://api.github.com"
REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
PER_PAGE = 100
MAX_PAGES = 20


def repo_ok(repo):
    return isinstance(repo, str) and bool(REPO.match(repo)) and repo.split("/", 1)[1] not in (".", "..")


def zip_downloads(releases):
    return sum(
        a.get("download_count", 0)
        for r in releases
        for a in r.get("assets", [])
        if str(a.get("name", "")).lower().endswith(".zip")
    )


def collect(mods, get, now):
    """`get(path)` returns the parsed JSON of an API path or raises."""
    out = {}
    for entry in mods.get("mods", []):
        repo, mod_id = entry.get("repo"), entry.get("id")
        if not repo_ok(repo) or not isinstance(mod_id, str):
            continue
        try:
            stars = int(get(f"/repos/{repo}")["stargazers_count"])
            releases = []
            for page in range(1, MAX_PAGES + 1):
                batch = get(f"/repos/{repo}/releases?per_page={PER_PAGE}&page={page}")
                releases.extend(batch)
                if len(batch) < PER_PAGE:
                    break
        except Exception as e:  # one repo's failure must not stop the others
            print(f"skipped {mod_id} ({repo}): {e}", file=sys.stderr)
            continue
        out[mod_id] = {"stars": stars, "downloads": zip_downloads(releases)}
    return {"format": 1, "updated": now, "mods": out}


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


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        mods = json.load(f)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    json.dump(collect(mods, github_get, now), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
