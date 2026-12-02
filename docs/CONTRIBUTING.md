# Contributing

Thanks for your interest in Kashif. Issues and pull requests are welcome.

## Before you start

- For a bug, open an issue with the version (Settings → About), the edition, steps to reproduce and what you
  expected. Remove anything about your own environment you do not want to publish.
- For a new feature, open an issue first so we can agree on the approach.
- Security problems: see [SECURITY.md](SECURITY.md), not a public issue.

## Development setup

```bash
git clone https://github.com/abdullah-alsuwayhiri/kashif.git && cd kashif
bash scripts/fetch_vendor.sh                                # pinned upstream sources into vendor/ (not committed)
python3 scripts/collect_core.py --data "$HOME/kashif-ref"   # reference data + checksums -> ~/kashif-ref/core
printf 'COMPOSE_FILE=docker-compose.build.yml\nKASHIF_CORE_SRC=%s\n' "$HOME/kashif-ref/core" > .env
docker compose up -d --build                                # Lite, built from source; Full: --profile full
```

The images get the same names as the published ones. Your data stays in the `kashif-data` volume unless you set
`KASHIF_DATA` (see `.env.example`).

## Checks (the same ones CI runs)

```bash
pip install pre-commit && pre-commit install          # ruff + ruff format on every commit
docker compose --profile dev run --rm test           # pytest (in the dev image)
bash e2e/usability.sh lite                            # optional: browser walk on a fresh instance
bash e2e/demo.sh                                      # README images (GIF + screenshots) from the sample
```

## Rules of the code base

- Keep the layers: `web/` (HTTP only) → `services/` (logic) → `engine/` (every DeTT&CT and ATT&CK call) →
  `storage/` (files). See [architecture.md](architecture.md).
- **Upstream tools are wrapped, never modified.** DeTT&CT, ATT&CK Navigator and the reference data are used
  at pinned versions, unchanged.
- **Official names only.** Technique, tactic, group and data-source names come from the official ATT&CK and
  DeTT&CT files; never type a name or a mapping by hand.
- **Suggestions are never applied without the user's approval** (Sigma suggestions, generated text).
- Every change in behaviour comes with a test. Analysis changes are checked against the golden files made with
  the plain DeTT&CT command line (`app/tests/golden/`).
- Public functions have type hints and a short docstring.

## Pull requests

Small, focused pull requests are easiest to review. Describe what changes for the user and how you tested it.
By contributing you agree that your contribution is licensed under the GNU GPL v3.0.
