#!/bin/bash
# Golden files for coverage, made WITHOUT Kashif: the plain DeTT&CT commands (+ Navigator copies)
# run in a shell on samples/sample-datasources-email.yaml.
# Run inside the kashif container:  bash /srv/app/tests/golden/make_coverage_golden.sh /out
set -e
OUT="$1"; STIX=${KASHIF_CORE:-/srv/core}/attack/stix-16.1; D="python /opt/DeTTECT/dettect.py"
export PYTHONHASHSEED=0
for variant in all workstations; do
  W=$(mktemp -d); mkdir -p "$W/cache" "$W/output"; cd "$W"
  cp /srv/samples/sample-datasources-email.yaml ds.yaml
  A=""; [ "$variant" != all ] && A="-a $variant"
  $D ds -fd ds.yaml --health
  $D ds -fd ds.yaml $A -l --local-stix-path $STIX -of datasources-layer
  $D ds -fd ds.yaml $A -y -ya --local-stix-path $STIX -of techniques
  $D v -ft output/techniques.yaml -l --local-stix-path $STIX -of visibility-layer
  # Navigator copy: versions.attack = '16' for Navigator
  python - <<'PY'
import json
for n in ('datasources-layer', 'visibility-layer'):
    l = json.load(open(f'output/{n}.json')); l['versions']['attack'] = '16'
    json.dump(l, open(f'output/{n}-v16.json', 'w'))
PY
  mkdir -p "$OUT/$variant"; cp output/* "$OUT/$variant/"
  cd /; rm -rf "$W"
done
