"""Which past runs may show another run's results? (fault of Kashif 1.0.0, see docs/known-issue-1.0.0.md)

    docker compose exec -T kashif python - < scripts/check_old_runs.py          (reads only, changes nothing)
    python scripts/check_old_runs.py <data folder>

A run is listed when a step that was REUSED from an earlier run brought files other than its own: only then can old
files of another run have come in. Listed runs may still be right (the old file can have the same content).
"""

import json
import os
import shlex
import sys

data = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('KASHIF_DATA', '/data')
root = os.path.join(data, 'runs')
checked, listed = 0, []
for run in sorted(os.listdir(root)) if os.path.isdir(root) else []:
    try:
        with open(os.path.join(root, run, 'commands.json')) as f:
            steps = json.load(f)
    except (OSError, ValueError):
        continue
    checked += 1
    foreign = set()
    for step in steps:
        words = shlex.split(step.get('command') or '')
        if step.get('reused_from') and '-of' in words:
            own = words[words.index('-of') + 1]
            foreign |= {f for f in step.get('files') or [] if os.path.splitext(f)[0] != own}
    if foreign:
        listed.append((run, sorted(foreign)))
for run, files in listed:
    print(f'MAKE AGAIN  {run}\n            files from an earlier run: {", ".join(files)}')
print(f'{checked} runs checked, {len(listed)} to make again.')
