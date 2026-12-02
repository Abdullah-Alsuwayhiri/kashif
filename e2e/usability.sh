#!/bin/bash
# Usability walk on a FRESH Kashif (empty data folder) of one edition:  bash e2e/usability.sh [lite|full] [pytest args]
# Runs the images named in docker-compose.yml (the public compose file), which must exist locally: build them with
# docker-compose.build.yml first. The stack runs as its own compose project (kashif-walk-<edition>) on
# 127.0.0.1:8001 (Navigator 4201, Editor 8081); the user's data folder and running stack are never used.
# Screenshots: e2e/out/walk-<edition>/*.png.  WALK_TEST=<file in e2e/> runs another walk (e2e/demo.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
EDITION="${1:-lite}"; shift || true
case "$EDITION" in lite|full) ;; *) echo "usage: $0 [lite|full]" >&2; exit 2;; esac
OUT="${E2E_OUT:-$PWD/e2e/out}"
DATA="$(mktemp -d "${TMPDIR:-/tmp}/kashif-walk-XXXX")"
mkdir -p "$OUT/walk-$EDITION"
P="kashif-walk-$EDITION"
export KASHIF_DATA="$DATA" KASHIF_PORT=8001 NAVIGATOR_PORT=4201 DETTECT_EDITOR_PORT=8081 KASHIF_BIND=127.0.0.1
export UID GID="$(id -g)" COMPOSE_PROFILES=""
[ "$EDITION" = full ] && COMPOSE_PROFILES=full
dc() { docker compose --env-file /dev/null -f docker-compose.yml -p "$P" "$@"; }
cleanup() { dc down -v --remove-orphans >/dev/null 2>&1 || true; chmod -R u+w "$DATA"; rm -rf "$DATA"; }
trap cleanup EXIT
t0=$(date +%s.%N)
dc up -d --pull never >/dev/null
for i in $(seq 120); do curl -sf "http://127.0.0.1:8001/healthz" >/dev/null && break; sleep 0.5; done
t1=$(date +%s.%N)
if [ "$EDITION" = full ]; then      # the optional services are part of "started"
  for i in $(seq 240); do
    curl -sf http://127.0.0.1:4201/ >/dev/null && curl -sf http://127.0.0.1:8081/ >/dev/null \
      && dc exec -T kashif python -c "from kashif import edition; assert edition.info(force=True)['name']=='Full'" 2>/dev/null && break
    sleep 1; done
fi
t2=$(date +%s.%N)
printf 'startup %s: app healthy %.1f s, all services ready %.1f s\n' "$EDITION" "$(echo "$t1-$t0" | bc)" "$(echo "$t2-$t0" | bc)" | tee "$OUT/walk-$EDITION/startup.txt"
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e KASHIF_URL="http://127.0.0.1:8001" -e KASHIF_WALK=1 -e KASHIF_EDITION="${EDITION^}" -e E2E_OUT=/out -e WALK_DIR="walk-$EDITION" -e SAMPLES=/samples \
  -v "$PWD/e2e:/e2e:ro" -v "$OUT:/out" -v "$PWD/samples:/samples:ro" \
  kashif/e2e:1.49.1 bash -c "cd /tmp && python -m pytest -q -p no:cacheprovider /e2e/${WALK_TEST:-test_usability_walk.py} $*"
