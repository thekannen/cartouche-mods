# Changelog

Changes to the list's format, rules and checks that can affect mod authors.
Adding, updating or removing a mod is not listed here. How versions are
numbered, and how a breaking change is handled, is in the README under
"Changes for mod authors".

## 1.1.0 (unreleased)

- **One companion build per platform.** A release's `mod.json` may also
  list builds in `companions`, an array of the same objects as `companion`,
  one per `platform` (`windows-x64`, `linux-x64`, `macos-arm64`,
  `macos-x64`, `macos-universal`). The hourly job approves every build's
  hash on its own; a build in both `companion` and `companions` counts
  once. Cartouche 1.2.1 and later offer the build for the user's computer;
  1.2.0 reads only `companion`, so keep one build there for its users.
  Nothing changes for listed mods.
- **The pull-request check runs Cartouche 1.2.1's `check-listing`**
  (was 1.2.0), which checks every build in `companion` and `companions` and
  prints a `companion:` line for each; each gets its VirusTotal link in the
  check's summary. Every listed mod passes it as before.

## 1.0.0 (2026-12-13)

The first numbered release. It describes the list as it already is; nothing
changes for listed mods.

- **`mods.json`, format 1.** Each entry has `app`, `id`, `name`, `author`,
  `description`, `repo` and `listed`, sorted by `app`, then `id`. Optional:
  `platforms`, any of `windows`, `macos` and `linux`, matching the release's
  `mod.json`; leave it out when the mod runs everywhere. Cartouche 1.2.0 and
  later read it; older versions ignore it.
- **`blocked.json`, format 1.** Each entry has `app`, `id`, `repo`,
  `versions`, `reason` and `date`. Optional: `hashes`.
- **Companion programs.** A release's `mod.json` may declare one `companion`
  (`download`, `sha256`, `platform`). Cartouche 1.1.0 and later install it once
  its hash is approved in `companions.json` on the `companions` branch.
- **Checks on a pull request:** the JSON is valid and sorted, the id is unique,
  the id and any platforms match the release's `mod.json`, the repository has
  an open-source licence and a README, and the release ZIP matches its
  `sha256`, passes Cartouche's package checks and bundles no programs or
  native libraries. A declared companion is downloaded, its hash checked, and
  its VirusTotal report linked in the check's summary.
- **Rules:** [RULES.md](RULES.md), rules 1 to 10.
