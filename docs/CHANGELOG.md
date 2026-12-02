# Changelog

All notable changes to Kashif are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.0] – 2026-12-02

First public release.

### Added
- **Guided threat assessment** in four steps: pick a threat (ATT&CK group or campaign, a saved scenario, an
  uploaded DeTT&CT group file, or techniques you pick), pick your log sources, score detection per technique
  (prefilled from your own rules), read the results.
- **Coverage check** of one log-source set against all of ATT&CK Enterprise 16.1, with an ATT&CK-style matrix
  and the techniques you cannot see.
- **Log sources** editor in DeTT&CT's data-source format: systems, products, the five data-quality scores with
  the official DeTT&CT scoring texts, warnings, every save a new version with restore.
- **My rules**: your own detection rules with the techniques they cover and a score; upload from CSV or Excel;
  used to prefill detection scores.
- **Results**: three matrices (visibility, detection, both), a plain summary, gaps, "what to do next", Sigma
  rule suggestions for the gaps (read-only, SigmaHQ).
- **Reports**: generated and editable text with a live preview, A4-readable matrices, HTML and PDF.
- **Runs** with every input, command and output kept, compare two runs, export ATT&CK layer files.
- Delete to Trash with restore, rename (old links keep working), duplicate, on every list.
- Sample data of a fictional company, removable in one click.
- Light and dark themes with colour-blind-safe matrix palettes.
- **Two editions** from one compose file: Lite (default, one container) and Full (adds server-side PDF, ATT&CK
  Navigator 4.9.5 and the DeTT&CT Editor 2.0.0, unmodified).
- Container images on GitHub Container Registry, install with one compose file, offline bundle for isolated
  networks.
- Friendly error pages.

### Engine and data
- DeTT&CT 2.0.0 run unchanged, with ATT&CK loaded once and outputs reused by input checksum
  (a typical assessment takes seconds).
- Reference data pinned and checksummed: MITRE ATT&CK 16.1 (Enterprise, ICS, Mobile), DeTT&CT data-source
  lists and scoring table, SigmaHQ rules at a pinned commit, CTID Sensor Mappings to ATT&CK.

[1.0.0]: https://github.com/abdullah-alsuwayhiri/kashif/releases/tag/v1.0.0
