#!/bin/bash
# Fetch the official upstream sources Kashif wraps, at pinned commits, into vendor/.
# vendor/ is not committed (git-ignored). Upstream code is never modified.
# Usage: bash scripts/fetch_vendor.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p vendor

# name | repo | ref | expected commit
PINS=(
  "DeTTECT|https://github.com/rabobank-cdc/DeTTECT.git|v2.2.0|ada07a5f04d3a52f7dddf89867a15da73aed98a3"
  "attack-navigator|https://github.com/mitre-attack/attack-navigator.git|v5.3.2|76bf61f12f68b80a1eaeb3a2f9d3a816efc22ce1"
  "sigma|https://github.com/SigmaHQ/sigma.git|0e3b749e0d85cd943706ed610a1447f0d54e8388|0e3b749e0d85cd943706ed610a1447f0d54e8388"
  "splunk|https://github.com/splunk/security_content.git|v5.26.0|8c50bcae820ab961c017fd9c65e0d037d0e050ab"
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

# the DeTT&CT Editor files are exactly the ones listed in editor/FILES.sha256
(cd vendor/DeTTECT/editor/dist/dettect-editor && sha256sum -c --quiet ../../../../../editor/FILES.sha256)
echo "[OK] DeTT&CT Editor files match editor/FILES.sha256"

# Material Symbols Outlined (icon font of ATT&CK Navigator): two files of a very large repository, so no clone.
# name in vendor/material-symbols | path in the repository | sha256
SYMBOLS=https://raw.githubusercontent.com/google/material-design-icons/10ecc14790612ca8fd164e3f4ffe9c16fc50d5b7
FONT_FILES=(
  "MaterialSymbolsOutlined.woff2|variablefont/MaterialSymbolsOutlined%5BFILL%2CGRAD%2Copsz%2Cwght%5D.woff2|3ae08513a06396b0258cf1d1a1091c2d336977518fb755ea5b4a13aacdbdc6ef"
  "LICENSE|LICENSE|58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd"
)
mkdir -p vendor/material-symbols
for p in "${FONT_FILES[@]}"; do
  IFS='|' read -r name path sum <<<"$p"
  dest="vendor/material-symbols/$name"
  echo "$sum  $dest" | sha256sum -c --quiet >/dev/null 2>&1 || curl -fsSL --retry 5 -o "$dest" "$SYMBOLS/$path"
  echo "$sum  $dest" | sha256sum -c --quiet || { echo "[FAIL] $dest: wrong checksum" >&2; exit 1; }
done
echo "[OK] Material Symbols Outlined @ 10ecc147"

# CTID Summiting the Pyramid: the implementation catalogue ("ways") and the licence; nothing else of the repository is used.
STP=https://raw.githubusercontent.com/center-for-threat-informed-defense/summiting-the-pyramid/9110b92961af6686955b666db4a8b720150ab4e4
STP_FILES=(
  "DCC/implementation_catalog_with_attack_components.xlsx|ce48b90be8f898ad7e223afbfca99afd681bceb536e201794beb06310b52231d"
  "LICENSE|c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
)
for p in "${STP_FILES[@]}"; do
  IFS='|' read -r path sum <<<"$p"
  dest="vendor/stp/$path"; mkdir -p "$(dirname "$dest")"
  echo "$sum  $dest" | sha256sum -c --quiet >/dev/null 2>&1 || curl -fsSL --retry 5 -o "$dest" "$STP/$path"
  echo "$sum  $dest" | sha256sum -c --quiet || { echo "[FAIL] $dest: wrong checksum" >&2; exit 1; }
done
echo "[OK] Summiting the Pyramid catalogue @ 9110b929"
