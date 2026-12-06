# Listing rules

A mod on this list follows every rule below. The first submission is read
against them before it is listed; later releases are not read (see
TERMS.md).

1. **Public and open.** A public GitHub repository with an open-source
   licence, a README and at least one release in the format the README
   describes.
2. **Readable code only.** No obfuscated or minified scripts. No bundled
   programs or native libraries (`.exe`, `.dll`, `.so`, `.dylib`, `.gdnlib`,
   `.gdns`, `.pck`, `.jar`). The mod does not download, install or update its
   own code while it runs. One exception: a mod may declare one companion
   program, a separate program that is not part of the mod ZIP. It must be
   open source and published in the same repository's release, with its
   SHA-256 pinned in that release's `mod.json`. Cartouche and the mod never
   run it. It must not download, install or update itself or other programs;
   it updates only as new releases. Rules 3 and 6 apply to it too.
3. **Disclosure.** The README says what network services the mod uses and
   why, any account it needs, and any files it touches outside its own data
   folder.
4. **No tracking.** No analytics or telemetry sent from users' computers.
5. **Respect Wonderdraft.** No Wonderdraft files, scripts or art in the mod.
   Nothing that extracts Wonderdraft's internal art. Nothing that lets people
   without Wonderdraft build or render maps. The mod follows Wonderdraft's
   EULA and works only with a licensed copy.
6. **Respect users.** No AI training on anyone's art or asset packs.
   Anything that listens for commands takes them only from the user's own
   computer (127.0.0.1), and only with authentication.
7. **Rights.** The author owns, or has the rights to, everything the mod
   ships.
8. **Its own name.** A unique id. The mod does not use "Wonderdraft" or
   "Cartouche" as if it were official; "for Wonderdraft" as a plain
   description is fine.
9. **Free.** No payment is required to use a listed mod.
10. **Removal.** A mod may be removed after its author has had time to fix a
    problem; at once for malicious code; and when it is abandoned or broken.
    Removed mods go on the blocklist (`blocked.json`) when users need
    protecting.

Moving a listed mod to a different repository counts as a new submission:
new code is read again before it is listed.
