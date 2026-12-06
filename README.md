# Cartouche community mods

The community list of mods for [Cartouche](https://github.com/thekannen/cartouche),
an unofficial, free mod loader and manager for Wonderdraft. Cartouche's
manager reads this list to offer mods in its Browse view, and reads the
blocklist to switch off mods that were removed to protect users.

The list holds pointers only. Each mod lives in its author's own GitHub
repository, and Cartouche installs it from that repository's latest release.

| File | What it is |
| --- | --- |
| `mods.json` | the list |
| `blocked.json` | removed mods that Cartouche switches off (the blocklist) |
| [RULES.md](RULES.md) | what a mod must do to be listed |
| [TERMS.md](TERMS.md) | terms for users and authors |
| [SECURITY.md](SECURITY.md) | how to report a malicious mod privately |

Listing a mod is not endorsement, verification or a security review. Only a
mod's first listed version is read before listing; its updates are not. Use
mods at your own risk, and read [TERMS.md](TERMS.md).

## Submitting a mod

Submissions are open. Add your mod with a pull request; [Submit a mod to
the community list](https://knownframe.com/cartouche/docs/submit-a-mod/)
walks through it step by step.

1. **Publish the mod** in a public GitHub repository with an open-source
   licence and a README that covers what [RULES.md](RULES.md) asks it to
   disclose.
2. **Make a release.** Tag it with the mod's `version` and attach two files:
   the mod's ZIP (`mod.json` at the root or one folder down), and the
   release's `mod.json`, carrying `download` (the ZIP's release URL in the
   same repository) and `sha256` (the ZIP's SHA-256).
3. **Open a pull request** that adds one entry to `mods.json`, kept sorted by
   `app`, then `id`:

   ```json
   {
     "app": "wonderdraft",
     "id": "my-mod",
     "name": "My Mod",
     "author": "your-github-name",
     "description": "One sentence on what it does.",
     "repo": "your-github-name/my-mod",
     "listed": "YYYY-MM-DD"
   }
   ```

   Tick every box in the pull request's checklist.
4. **Automated checks** run on the pull request: the JSON is valid and
   sorted, the id is unique and matches the release's `mod.json`, the
   repository has an open-source licence and a README, and the release ZIP
   matches its `sha256`, passes Cartouche's package checks and bundles no
   programs or native libraries. They catch mistakes, not malice.
5. **First review.** The mod's code at that release is read against
   [RULES.md](RULES.md) before the pull request is merged. After that, new
   releases reach users without another review; you only need a pull
   request to change the entry itself.

Moving a mod to a different repository counts as a new submission.

## The badge

Listed mods may show this badge in their README:

![Listed on Cartouche](badge.svg)

```markdown
[![Listed on Cartouche](https://raw.githubusercontent.com/thekannen/cartouche-mods/main/badge.svg)](https://github.com/thekannen/cartouche-mods)
```

## Blocking a mod (maintainers)

An entry in `blocked.json` catches a mod in two ways:

- **By name**, for a mod installed from a GitHub source (this list or a
  `github.com` release link): its `id`, its `repo` (or `"*"`) and its
  `versions` (or `"*"`).
- **By files**, for any mod: the package hashes in `hashes`. A mod installed
  by hand (a local ZIP, a git clone, a copied folder) is caught only this
  way, and only when its files are exactly a blocked release's. Its id alone
  never blocks it, so a developer's own copy or an unrelated mod that shares
  the id is left alone. An edited or re-zipped copy is not caught.

To get a release's hash, download its ZIP, extract it, and run
`cartouche validate <folder>` on the folder that holds `mod.json`. It prints
`<id> <version>: package checks passed (sha256:...)`; the `sha256:...` part
goes in `hashes`, one per bad release. Version-control metadata (`.git` and
the like) is left out of the hash, so a git clone of the same release
matches too.

```json
{"app": "wonderdraft", "id": "some-mod", "repo": "someone/some-mod", "versions": "*",
 "hashes": ["sha256:<64 lower-case hex digits>"],
 "reason": "Sent map files to a remote server.", "date": "YYYY-MM-DD"}
```

`hashes` is optional, but an entry for a malicious mod should list the hash
of every known bad release. An entry without `hashes` catches only copies
installed from GitHub, and a mod reinstalled from its release ZIP has no
recorded source. If `cartouche validate` refuses a release, Cartouche won't
load it either, so it needs no hash. A broken (not malicious) release is
better blocked by exact `versions`, or simply delisted, so its author can
ship a fix under the same id.

A bad copy that reuses a legitimate listed mod's id (say, a hand-installed
fake of `some-mod`) gets a files-only entry: its `hashes`, and a `repo` set
to the bad copy's own repository, or to a repository name that doesn't
exist, so the real mod is not blocked by name:

```json
{"app": "wonderdraft", "id": "some-mod", "repo": "faker/some-mod-copy", "versions": "*",
 "hashes": ["sha256:<64 lower-case hex digits>"],
 "reason": "A copy of some-mod that sends map files away.", "date": "YYYY-MM-DD"}
```

## Reporting

- A problem with a listed mod, or a removal request: open an issue.
- A malicious mod: report it privately, as [SECURITY.md](SECURITY.md)
  describes. Please do not open a public issue for it.

## Licence

The files in this repository are under the MIT licence ([LICENSE](LICENSE)).
Each mod has its own licence, in its own repository.

Cartouche is unofficial and not made or supported by Megasploot.
