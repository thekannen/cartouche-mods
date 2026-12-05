# Reporting a malicious mod

If you think a listed mod is harmful (it steals files or passwords, sends
data it does not disclose, downloads code, damages maps or anything else
that puts users at risk), report it privately. Do not open a public issue:
that warns the mod's author before users are protected.

Email: security@knownframe.com

Please include:

- the mod's id and repository;
- the version or versions you saw it in;
- what it does, and where in its code (file and line) if you know;
- how you found it, and any logs or files that show it;
- whether you have told anyone else.

What happens next:

1. The mod is added to the blocklist (`blocked.json`) first, if users need
   protecting while it is looked into. Cartouche turns blocked mods off the
   next time it reads the list. A copy installed by hand (not from GitHub)
   is caught only when its files are exactly a blocked release's.
2. Then the report is investigated, and the author is contacted unless that
   would put users at risk.
3. The mod is removed, or unblocked if the report turns out to be wrong. You
   hear back either way.

For bugs and other problems that put no one at risk, open a public issue
instead.
