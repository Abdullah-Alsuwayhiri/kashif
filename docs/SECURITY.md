# Security policy

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 1.1.x (the latest release) | ✓ |
| < 1.1 | – |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private
[security advisory form](../../security/advisories/new) for this repository ("Report a vulnerability"). Include the
version, the edition (Lite or Full), steps to reproduce and the impact you expect. You should get an answer within
7 days. Fixes are released as a patch version and credited in the changelog unless you prefer otherwise.

## Security design

- **Local only by default.** Every port is published on `127.0.0.1`. Exposing Kashif on a network is an
  explicit choice (`KASHIF_BIND`), see the README.
- **No accounts yet.** Kashif has no login. If you expose it, put it behind your reverse proxy with single
  sign-on, or restrict it with a firewall. There are no default credentials anywhere.
- **Nothing leaves the machine.** No telemetry, no update checks, no calls to online services at run time.
  ATT&CK and every other reference set are inside the image. Kashif looks up three names, those of the Full edition's containers.
  The compose file gives it no other name server (`dns: 127.0.0.1`), so Docker does not ask your network's name server for them.
  The official Navigator and DeTT&CT Editor pages link fonts, icons and help text on other sites. Their files are not
  changed, but Kashif's web servers tell the browser to load nothing from outside (Content-Security-Policy).
- **Kashif's own pages** may only be shown in a frame by Kashif itself (`frame-ancestors 'self'`, `X-Frame-Options:
  SAMEORIGIN`), are never guessed to be another type of file (`nosniff`) and do not tell other sites the address you came from
  (`Referrer-Policy: same-origin`). They have no wider Content-Security-Policy: the pages use small scripts of their own inside
  the page.
- **The Navigator reads its layers and nothing else.** Its address may read `output/navigator/*.json` of a run; every other file
  of a run is for Kashif's own pages only.
- **A data folder is not a safe thing to take from somebody else.** It is a git repository, and git can be told inside the folder
  to start programs. Kashif starts git without hooks, without a file-system monitor and without the machine's own git settings,
  and it stops when the settings of the folder name a program. It keeps its ATT&CK cache (Python pickles, which could run code)
  outside the data folder. This closes the ways we know. Your own git, or another tool, run by hand in that folder has none of these
  checks. Open a data folder only when you trust the person it comes from.
- **Containers run as an unprivileged user** (UID 1000), without `pip` in the runtime image.
- **PDF service** (Full edition) has no published port and refuses every network request made by the
  document it prints.
- **Requests from other web sites are refused**: Kashif answers only to an IP address, `localhost`, a short name or a
  name in `KASHIF_ALLOWED_HOSTS`, and a change must come from Kashif's own pages. A browser
  that says the request comes from another site (`Sec-Fetch-Site: cross-site`) is refused, also when it leaves out the origin.
- **Uploads** are size-limited (5 MB; 20 MB for technique files; 40 MB for a threat report, 120 MB for all reports together) and
  Kashif stops receiving at the limit. They are parsed as data only (ruamel.yaml safe and round-trip loaders, which build no Python
  objects; CSV and XLSX readers) and nothing uploaded is executed. There are limits on what a small file can unpack to: 1,000,000
  YAML values, 500 levels, 64 MB of an Excel file, 50,000 rows. A PDF is read in a process of its own, with at most 60 seconds and
  1 GB of memory.
- **Upstream tools are run unchanged** at pinned versions with checksums (DeTT&CT 2.2.0, ATT&CK Navigator
  5.3.2, ATT&CK 18.1).

Kashif stores your log-source descriptions, rule names and reports in its data folder. Treat that folder,
and any backup or offline bundle made from it, as sensitive.
