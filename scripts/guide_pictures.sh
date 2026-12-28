#!/bin/bash
# Makes the pictures of the first-time guide again: app/kashif/static/guide/*.webp and boxes.json. Run it when tests/test_guide.py says that a
# page changed. It starts this source tree on port 8017 with an empty data folder and invented data, takes the pictures in light and dark
# with the browser of the e2e image, and removes everything else. Your data is not touched, and nothing is loaded from the internet.
#
#   PY=python KASHIF_CORE=/opt/core DETTECT_HOME=/opt/DeTTECT bash scripts/guide_pictures.sh
#
# E2E_IMAGE = an image built from e2e/Dockerfile (docker build -t kashif/e2e:1.49.1 e2e).
set -euo pipefail
cd "$(dirname "$0")/.."
W=$(mktemp -d); PORT=${PORT:-8017}; PY=${PY:-python}; IMAGE=${E2E_IMAGE:-kashif/e2e:1.49.1}
mkdir "$W/data" "$W/out"
cd app
KASHIF_DATA=$W/data KASHIF_EDITION=lite $PY -m uvicorn kashif.main:app --host 127.0.0.1 --port "$PORT" > "$W/log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$W"' EXIT
for _ in $(seq 120); do curl -sf "127.0.0.1:$PORT/healthz" > /dev/null && break; sleep .5; done
$PY -m tests.guide_pages "http://127.0.0.1:$PORT" "$W/pages.json" || { tail -30 "$W/log"; exit 1; }
chmod 755 "$W"
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$W:/w" -v "$PWD/../scripts:/s:ro" "$IMAGE" python /s/guide_shots.py "http://127.0.0.1:$PORT" /w
cp "$W"/out/* kashif/static/guide/
ls -l kashif/static/guide
