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
| [CHANGELOG.md](CHANGELOG.md) | changes to the format, rules and checks |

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

   If your mod runs only on some systems, add `"platforms"`, the same list
   as in its release's `mod.json`, such as `["windows"]` (any of `windows`,
   `macos`, `linux`). Leave it out when it runs everywhere, as plain GDScript
   does. Cartouche shows the mod on other systems but doesn't offer to
   install it there.

   Tick every box in the pull request's checklist that applies. Tick the
   companion box only if your mod has a companion program.
4. **Automated checks** run on the pull request: the JSON is valid and
   sorted, the id is unique, the id and any platforms match the release's
   `mod.json`, the repository has an open-source licence and a README, and
   the release ZIP matches its `sha256`, passes Cartouche's package checks
   and bundles no programs or native libraries. They catch mistakes, not
   malice. If the release declares a companion program, the check also shows
   a VirusTotal report link for it in the check's summary (see "Companion
   programs" below).
5. **First review.** The mod's code at that release is read against
   [RULES.md](RULES.md) before the pull request is merged. After that, new
   releases reach users without another review; you only need a pull
   request to change the entry itself.

Moving a mod to a different repository counts as a new submission.

### A companion program

A mod may declare one companion program, such as a helper that runs next to
Wonderdraft. [RULES.md](RULES.md) (rule 2) says what it must be: open source,
published in the same repository's release, never run by Cartouche or the
mod, and never downloading or updating itself or other programs.

1. Add a `companion` object to the release's `mod.json`, next to `download`
   and `sha256`:

   ```json
   "companion": {
     "download": "https://github.com/<repo>/releases/download/<tag>/<file>.zip",
     "sha256": "<64 hex digits>",
     "platform": "windows-x64"
   }
   ```

2. Upload the companion's file to [VirusTotal](https://www.virustotal.com)
   before you submit. The website needs no account.
3. Tick the companion box in the pull request's checklist. The check
   downloads the companion, verifies its hash and shows the VirusTotal report
   link for it in the check's summary. It also says whether the file has a
   GitHub build attestation from your repository. That is information only; it
   is not required.

Users get the companion only after the list has approved its hash (see below).
Until then Cartouche installs the mod alone and says the companion is waiting.

**One build per platform.** To offer builds for more than one system, list
them in `companions`, an array of the same objects, one per `platform`
(`windows-x64`, `linux-x64`, `macos-arm64`, `macos-x64` or
`macos-universal`). Cartouche 1.2.1 and later offer the build for the
user's computer. Cartouche 1.2.0 reads only `companion`, so keep one build
there too; the list approves each hash once.

## Changes for mod authors

The list's format, rules and checks change rarely. Each change that can
affect authors is a release of this repository, with notes in
[CHANGELOG.md](CHANGELOG.md). To hear about them, watch this repository for
releases only (**Watch → Custom → Releases**). Adding, updating or removing a
mod's entry is not a release.

Releases are numbered `MAJOR.MINOR.PATCH`:

- **Patch:** wording, clarifications, and check fixes that accept and refuse
  the same mods as before.
- **Minor:** something new that no listed mod has to act on, such as an
  optional field, or a new check that every listed mod already passes.
- **Major:** something a listed mod or its entry may have to change for, such
  as a new required field, a stricter rule or check, or a field whose meaning
  changes. A major release is published at least 30 days before it is
  enforced. Its notes say what to change.

**Format numbers.** `mods.json` and `blocked.json` each start with
`"format": 1`. An installed Cartouche reads them from this repository's `main`
branch and refuses a format it doesn't know, so the format number of a file
that exists never changes:

- A new optional field keeps the format. Older Cartouche versions ignore
  fields they don't know, as they did when `platforms` was added.
- A change that older versions can't read goes in a new file next to the old
  one (such as `mods.v2.json`). The old file is kept up to date for as long as
  Cartouche versions that read it are in use.
- `blocked.json` stays readable by every released Cartouche, because it
  protects users.

The fields of a mod's own `mod.json` (its package and its release file) belong
to Cartouche. Changes to them come with Cartouche's releases.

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

## Companion programs (maintainers)

A scheduled job (`.github/workflows/companions.yml`) runs every hour. For each
listed mod it reads the latest release's `mod.json` and looks each companion
build up (`companion` and every entry in `companions`) on VirusTotal **by its
SHA-256 only**. Each build is approved or flagged on its own. It never uploads
a file.

- **Approved.** If VirusTotal has scanned the hash and no engine flags it
  (malicious or suspicious), the job adds an entry to `companions.json` on the
  `companions` branch. Cartouche installs a companion only when its hash is in
  that file.
- **Unknown.** A hash VirusTotal has not seen waits. The author uploads the
  file to VirusTotal, and the next run picks it up.
- **Flagged.** A flagged hash is not approved. The job opens an issue labelled
  `companion-flagged`, once per hash. It blocks nothing by itself; the
  maintainer decides.
- **The job only adds.** It never removes an approval. To take a companion
  away, block it.
- **Malformed file.** If `companions.json` is malformed (for example, a
  maintainer entry without a note), the job stops without writing anything
  and opens a `companion-malformed` issue. No approvals happen until it is
  fixed.

Approval means VirusTotal found nothing on that hash. It does not mean anyone
reviewed the program.

Each `companions.json` entry has `app`, `repo`, `sha256` (`sha256:` and 64
lower-case hex digits), `date` (`YYYY-MM-DD`), `by` (`"virustotal"` or
`"maintainer"`) and, for a maintainer entry, a `note`.

**Approving a false positive by hand.** After looking into the detection,
commit an entry to `companions.json` on the `companions` branch (not `main`)
with `"by": "maintainer"` and a non-empty `note` saying why:

```json
{"app": "wonderdraft", "repo": "someone/some-mod",
 "sha256": "sha256:<64 lower-case hex digits>", "date": "YYYY-MM-DD",
 "by": "maintainer", "note": "Flagged by one engine; checked the source and the build."}
```

The job never removes a maintainer entry. A maintainer entry without a note
is rejected as malformed.

**Blocking a companion.** Add an entry to `blocked.json` and put the
companion's `sha256:` hash in `hashes`. Cartouche matches `hashes` against
companions as well as mod folders, and deletes a blocked companion's folder.
The job skips any hash that appears in `blocked.json`. Blocking a mod also
covers its companion.

## Reporting

- A problem with a listed mod, or a removal request: open an issue.
- A malicious mod: report it privately, as [SECURITY.md](SECURITY.md)
  describes. Please do not open a public issue for it.

## Licence

The files in this repository are under the MIT licence ([LICENSE](LICENSE)).
Each mod has its own licence, in its own repository.

Cartouche is unofficial and not made or supported by Megasploot.
