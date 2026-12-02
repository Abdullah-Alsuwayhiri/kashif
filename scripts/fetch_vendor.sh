#!/bin/bash
# Fetch the official upstream sources Kashif wraps, at pinned commits, into vendor/.
# vendor/ is not committed (git-ignored). Upstream code is never modified.
# Usage: bash scripts/fetch_vendor.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p vendor

# name | repo | ref | expected commit
PINS=(
  "DeTTECT|https://github.com/rabobank-cdc/DeTTECT.git|v2.0.0|07b3d3b1388cb46ea6f32f08383141b93df4eba5"
  "attack-navigator|https://github.com/mitre-attack/attack-navigator.git|v4.9.5|3f337121e3635c148689bd581b5291c56aedbd67"
  "sigma|https://github.com/SigmaHQ/sigma.git|698f0912f571d5fac3bf8c51f5421139834a011c|698f0912f571d5fac3bf8c51f5421139834a011c"
  "smap|https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack.git|17617f08420941583593746cd2d611ef4f428afb|17617f08420941583593746cd2d611ef4f428afb"
  "sigma-spec|https://github.com/SigmaHQ/sigma-specification.git|ba9251aa834b11a70dbf80836b453dba99c5159e|ba9251aa834b11a70dbf80836b453dba99c5159e"
)

for p in "${PINS[@]}"; do
  IFS='|' read -r name repo ref commit <<<"$p"
  dir="vendor/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone -q --filter=blob:none --no-checkout "$repo" "$dir"
  fi
  git -C "$dir" fetch -q --tags origin || true
  git -C "$dir" -c advice.detachedHead=false checkout -q "$ref"
  got=$(git -C "$dir" rev-parse HEAD)
  if [ "$got" != "$commit" ]; then
    echo "[FAIL] $name: expected $commit, got $got" >&2; exit 1
  fi
  echo "[OK] $name @ $ref ($got)"
done
