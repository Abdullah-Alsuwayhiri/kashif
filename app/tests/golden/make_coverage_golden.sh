#!/bin/bash
# Golden files for coverage, made WITHOUT Kashif: the plain DeTT&CT commands (+ Navigator copies)
# run in a shell on samples/sample-datasources-email.yaml.
# Run inside the kashif container:  bash /srv/app/tests/golden/make_coverage_golden.sh /out
set -e
OUT="$1"; STIX=${KASHIF_CORE:-/srv/core}/attack/stix-18.1; PY=${PYTHON:-python}; D="$PY ${DETTECT_HOME:-/opt/DeTTECT}/dettect.py"; SAMPLES=${KASHIF_SAMPLES:-/srv/samples}; TESTS=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONHASHSEED=0 TZ=UTC DeTTECT_DOCKER_CONTAINER=1
for variant in all workstations; do
  W=$(mktemp -d); mkdir -p "$W/cache" "$W/output"; cd "$W"
  cp $SAMPLES/sample-datasources-email.yaml ds.yaml
  A=""; [ "$variant" != all ] && A="-a $variant"
  $D ds -fd ds.yaml --health
  $D ds -fd ds.yaml $A -l --local-stix-path $STIX -of datasources-layer
  $D ds -fd ds.yaml $A -y -ya --local-stix-path $STIX -of techniques
  $D v -ft output/techniques.yaml -l --local-stix-path $STIX -of visibility-layer
  # Navigator copy: versions.attack = '18' for Navigator
  $PY - <<'PY'
import json
for n in ('datasources-layer', 'visibility-layer'):
    l = json.load(open(f'output/{n}.json')); l['versions']['attack'] = '18'
    json.dump(l, open(f'output/{n}-nav.json', 'w'))
PY
  mkdir -p "$OUT/$variant"; cp output/* "$OUT/$variant/"
  cd /; rm -rf "$W"
done
