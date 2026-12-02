# Security policy

## Supported versions

Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 1.0.x | ✓ |
| < 1.0 | – |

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
  ATT&CK and every other reference set are inside the image.
- **Containers run as an unprivileged user** (UID 1000), without `pip` in the runtime image.
- **PDF service** (Full edition) has no published port and refuses every network request made by the
  document it prints.
- **Uploads** are size-limited (5 MB) and parsed as data only (ruamel.yaml safe and round-trip loaders, which build no Python objects; CSV and XLSX readers); nothing
  uploaded is executed.
- **Upstream tools are run unchanged** at pinned versions with checksums (DeTT&CT 2.0.0, ATT&CK Navigator
  4.9.5, ATT&CK 16.1).

Kashif stores your log-source descriptions, rule names and reports in its data folder. Treat that folder,
and any backup or offline bundle made from it, as sensitive.
