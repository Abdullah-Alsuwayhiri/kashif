#!/bin/bash
# Make an offline bundle of Kashif for an isolated network: the images (with the reference data built in:
# ATT&CK 16.1, DeTT&CT lists, SigmaHQ, CTID mappings), the compose file and an install script, in one archive.
#   bash scripts/offline_bundle.sh [lite|full] [version]          (default: lite, the version in the app)
# Run it on a machine with Docker and internet access (or with the images already built locally).
# Install on the isolated machine: see docs/offline-install.md.
set -euo pipefail
cd "$(dirname "$0")/.."
EDITION="${1:-lite}"
VERSION="${2:-$(sed -n "s/^__version__ = ['\"]\(.*\)['\"]/\1/p" app/kashif/__init__.py)}"
IMAGE="${KASHIF_IMAGE:-$(sed -n 's/.*KASHIF_IMAGE:-\([^}]*\)}.*/\1/p' docker-compose.yml | head -1)}"
case "$EDITION" in
  lite) TAGS=("$VERSION") ;;
  full) TAGS=("$VERSION" "pdf-$VERSION" "navigator-$VERSION" "dettect-$VERSION") ;;
  *) echo "edition must be lite or full" >&2; exit 1 ;;
esac
NAME="kashif-$VERSION-offline-$EDITION"
OUT="${OUT_DIR:-dist}"; WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT" "$WORK/$NAME"

imgs=()
for t in "${TAGS[@]}"; do
  ref="$IMAGE:$t"
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref"
  imgs+=("$ref")
done
echo "saving ${#imgs[@]} image(s): ${imgs[*]}"
docker save "${imgs[@]}" | gzip -1 > "$WORK/$NAME/images.tar.gz"

cp docker-compose.yml LICENSE NOTICE "$WORK/$NAME/"
cp docs/offline-install.md "$WORK/$NAME/README.md"
cat > "$WORK/$NAME/.env" <<ENV
KASHIF_IMAGE=$IMAGE
KASHIF_VERSION=$VERSION
$([ "$EDITION" = full ] && echo COMPOSE_PROFILES=full)
# KASHIF_BIND=127.0.0.1      # listen address; see README.md
# KASHIF_DATA=/srv/kashif-data   # a folder instead of the Docker volume "kashif-data"
ENV
cat > "$WORK/$NAME/install.sh" <<'SH'
#!/bin/bash
# Load the images and start Kashif. No internet needed.
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
gunzip -c images.tar.gz | docker load
docker compose up -d
echo "Kashif is starting: open http://127.0.0.1:${KASHIF_PORT:-8000}/"
SH
chmod +x "$WORK/$NAME/install.sh"
(cd "$WORK/$NAME" && sha256sum images.tar.gz docker-compose.yml install.sh > SHA256SUMS)
tar -C "$WORK" -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
ls -lh "$OUT/$NAME.tar.gz"; cat "$OUT/$NAME.tar.gz.sha256"
