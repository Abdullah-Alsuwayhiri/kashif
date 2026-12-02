# Architecture

Kashif is a FastAPI application with server-rendered pages (Jinja2, a little plain JavaScript, no front-end
build). It does not re-implement the analysis: every visibility and detection calculation is done by the
official [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) 2.0.0 command line, run unchanged as a subprocess,
on MITRE ATT&CK® 16.1 kept on disk. Kashif's job is the workflow around it: guided input, checks, versioning,
matrices, gaps and the report.

```
 browser ──HTTP──▶  web/        one router per area: pages and forms only, no logic
                      │
                      ▼
                    services/   the logic of each area (wizard, assessment, coverage, report, matrix, rules …)
                      │      ╲
                      ▼       ▼
                    engine/   storage/
                    DeTT&CT,  data folder (git-versioned files),
                    ATT&CK,   Trash and renames, preferences
                    reference data
```

Rules the code keeps:

- **Routes never call DeTT&CT or read ATT&CK directly.** Only `engine/` does; `services/` use it.
- **Services never touch HTTP** (no `Request`, no responses); they take and return plain values.
- **Storage is the only code that writes to the data folder**, and every save is a git commit there, so any
  earlier version can be shown or restored.
- **Reference data is read-only** and checked against a manifest of SHA-256 checksums (Settings → Reference data).
- No module is longer than about 600 lines; `ruff` and `ruff format` run in pre-commit and CI.

## Packages

| Package | What it holds |
|---|---|
| `kashif/main.py` | Builds the app: routers, static files, error pages, start-up warm-up, redirects for renamed items |
| `kashif/web/` | `home`, `datasources`, `rules`, `threats`, `techniques`, `assess`, `coverage`, `reports`, `runs`, `sigma`, `settings`, `items` routers; `common.py` (render, filters, stores) |
| `kashif/services/` | `wizard` (guided threat assessment), `assessment` (threat × visibility × detection), `coverage`, `report`, `matrix` (ATT&CK-style SVG), `myrules` (your detection rules), `datasources` and `editing` (log-source files), `techfiles`, `threats`, `sigma` (read-only suggestions), `compare`, `overview`, `samples`, `suggest` |
| `kashif/engine/` | `dettect.py` (CLI wrapper), `dettect_fast.py` (the same CLI with ATT&CK loaded once), `runs.py` (one folder per analysis, with inputs, commands and outputs), `attack.py` (tactics, techniques, groups, campaigns), `core.py` (reference data and manifest), `warm.py` |
| `kashif/storage/` | `store.py` (versioned files), `items.py` (delete to Trash, restore, rename with redirect, duplicate), `prefs.py` |
| `kashif/edition.py` | Detects the edition by probing which optional services answer (no dead buttons) |
| `pdf/` | Full edition: small HTTP service that prints a report page to PDF with headless Chromium; refuses any network fetch from the document |
| `navigator/` | Full edition: configuration of the official ATT&CK Navigator 4.9.5, offline on ATT&CK 16.1 |

## Data

| Folder | Contents | Written by |
|---|---|---|
| reference data (`/srv/core` in the image) | ATT&CK 16.1 STIX bundles, DeTT&CT data-source lists and scoring table, SigmaHQ rules, CTID sensor mappings, `manifest.yaml` with checksums | `scripts/collect_core.py`, at image build time |
| data folder (`/data`, a volume) | `datasources/`, `groups/` (threat scenarios), `techniques/`, `rules/`, `reports/`, `runs/`, `.trash/`, `moves.yaml`, `prefs.yaml`; a git repository | Kashif |
| `cache/` inside the data folder | ATT&CK loaded once, DeTT&CT outputs by input checksum | Kashif; safe to delete |

File formats are DeTT&CT's own (data-source administration 1.1, technique administration 1.2, group
administration), so every file Kashif writes opens in the DeTT&CT Editor and the DeTT&CT command line.

## How an assessment runs

1. The wizard saves the threat (a DeTT&CT group file), the chosen log-source set and the detection scores.
2. `engine/runs.py` creates `runs/<id>/` with a copy of every input and the exact commands.
3. DeTT&CT builds the visibility from the log sources (`ds -y`, then the manual overrides with their reasons),
   the threat layer (`g`), and the visibility and detection comparison against the threat.
4. Outputs are cached by the checksum of the inputs: the same inputs return in about a second.
5. `services/assessment.py` reads the outputs into matrices, tables, gaps and next steps; `services/report.py`
   turns them into the report. Numbers in a report always come from a run, never from typed text.

Techniques that a group or campaign has in ATT&CK for ICS or Mobile are looked up in those bundles and listed
apart; they are not counted in Enterprise averages.

## Editions

One image of the app serves both editions. The Full edition adds three containers on the same compose
network: `pdf`, `navigator` and `dettect` (the Editor). `edition.py` probes them every 30 s, so a service that
starts later is found without a restart.

## Tests

- `app/tests/` – pytest (about 300 tests) in the dev image: every page, the wizard end to end through the real
  form fields, and **golden files**: the same sample inputs run through Kashif and through the plain DeTT&CT
  command line (`app/tests/golden/*.sh`) must give the same outputs.
- `e2e/` – Playwright browser tests and a usability walk on a fresh, empty instance (`e2e/usability.sh`).
