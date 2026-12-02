#!/bin/bash
# README images from a FRESH Lite instance with the fictional sample (e2e/test_demo_capture.py):
#   bash e2e/demo.sh            -> docs/images/demo.gif, results-light.png, results-dark.png, detection-step.png, report.png
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${E2E_OUT:-$PWD/e2e/out}"
if [ -z "${ONLY_IMAGES:-}" ]; then          # ONLY_IMAGES=1: remake docs/images from the last capture
  rm -rf "$OUT/demo"
  WALK_TEST=test_demo_capture.py bash e2e/usability.sh lite
fi
mkdir -p docs/images
docker run --rm -i --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$OUT/demo:/in:ro" -v "$PWD/docs/images:/img" \
  kashif/e2e:1.49.1 python3 - <<'PY'
import glob, os, re
from PIL import Image

W = 960                       # GIF width: sharp on GitHub, small file
SLOT = 1300                   # ms per frame slot
frames, durations = [], []
for p in sorted(glob.glob('/in/frame-*.png')):
    hold = int(re.match(r'frame-\d+-(\d+)-', os.path.basename(p)).group(1))
    im = Image.open(p).convert('RGB')
    im = im.resize((W, round(im.height * W / im.width)), Image.LANCZOS)
    frames.append(im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE))
    durations.append(hold * SLOT)
frames[0].save('/img/demo.gif', save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
for name in ('results-light', 'results-dark', 'detection-step', 'report'):
    im = Image.open(f'/in/{name}.png').convert('RGB')
    im.save(f'/img/{name}.png', optimize=True)
for f in sorted(os.listdir('/img')):
    print(f'{f}: {os.path.getsize("/img/" + f) // 1024} KB')
PY
