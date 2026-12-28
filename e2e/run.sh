#!/bin/bash
# Browser tests against the running stack (docker compose up -d first).
# Uses the official Playwright image; host network so the same URLs as a user are used.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${KASHIF_HOST:-$(hostname -I | awk '{print $1}')}"
OUT="${E2E_OUT:-$PWD/e2e/out}"
mkdir -p "$OUT"
docker image inspect kashif/e2e:1.49.1 >/dev/null 2>&1 || docker build -q -t kashif/e2e:1.49.1 -f e2e/Dockerfile e2e
# right after "docker compose up" the app needs a few seconds: wait until it answers (one minute at most)
for _ in $(seq 60); do curl -fsS -o /dev/null "http://$HOST:${KASHIF_PORT:-8000}/healthz" 2>/dev/null && break; sleep 1; done
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e KASHIF_URL="http://$HOST:${KASHIF_PORT:-8000}" \
  -e EDITOR_URL="http://$HOST:${DETTECT_EDITOR_PORT:-8080}" \
  -e NAVIGATOR_URL="http://$HOST:${NAVIGATOR_PORT:-4200}" \
  -e E2E_OUT=/out -e FIXTURES=/fixtures -e SAMPLES=/samples -e EDITOR_FILES=/editor-files.sha256 \
  -v "$PWD/e2e:/e2e:ro" -v "$OUT:/out" -v "$PWD/app/tests/fixtures:/fixtures" -v "$PWD/samples:/samples:ro" -v "$PWD/editor/FILES.sha256:/editor-files.sha256:ro" \
  kashif/e2e:1.49.1 \
  bash -c "cd /tmp && python -m pytest -q -p no:cacheprovider /e2e $*"
