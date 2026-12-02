#!/bin/bash
# Golden files for the assessment, made WITHOUT Kashif: the plain DeTT&CT command chain + Navigator copies
# on samples/sample-datasources-email.yaml and samples/sample-groups-email.yaml.
# The technique file = `ds -y` output filled by scripts/fill_detection.py (manual step), kept in inputs/.
# Run inside the kashif container:  bash /srv/app/tests/golden/make_assessment_golden.sh /out
set -e
OUT="$1"; STIX=${KASHIF_CORE:-/srv/core}/attack/stix-16.1; D="python /opt/DeTTECT/dettect.py"
export PYTHONHASHSEED=0
W=$(mktemp -d); mkdir -p "$W/cache" "$W/output" "$W/inputs"; cd "$W"
cp /srv/samples/sample-datasources-email.yaml inputs/ds.yaml
cp /srv/samples/sample-groups-email.yaml inputs/groups.yaml
$D ds -fd inputs/ds.yaml -y --local-stix-path $STIX
python /srv/app/tests/oracles/fill_detection.py output/techniques-administration-harbor-pine-email-and-endpoint.yaml inputs/techniques.yaml
rm output/techniques-administration-harbor-pine-email-and-endpoint.yaml
$D ds -fd inputs/ds.yaml --health
$D d -ft inputs/techniques.yaml --health
$D g -g inputs/groups.yaml --local-stix-path $STIX -of threat
$D g -g inputs/groups.yaml -o inputs/techniques.yaml -t visibility --local-stix-path $STIX -of threat-visibility
$D g -g inputs/groups.yaml -o inputs/techniques.yaml -t detection --local-stix-path $STIX -of threat-detection
$D ds -fd inputs/ds.yaml -l --local-stix-path $STIX -of datasources-layer
$D v -ft inputs/techniques.yaml -l --local-stix-path $STIX -of visibility-layer
$D d -ft inputs/techniques.yaml -l --local-stix-path $STIX -of detection-layer
python - <<'PY'
import json
for n in ('threat', 'threat-visibility', 'threat-detection', 'datasources-layer', 'visibility-layer', 'detection-layer'):
    l = json.load(open(f'output/{n}.json')); l['versions']['attack'] = '16'
    json.dump(l, open(f'output/{n}-v16.json', 'w'))
PY
mkdir -p "$OUT/inputs" "$OUT/output"; cp inputs/* "$OUT/inputs/"; cp output/* "$OUT/output/"
cd /; rm -rf "$W"
