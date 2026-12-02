"""Run the official DeTT&CT CLI on a data-source file and return its outputs, normalised for comparison."""

import json
import os
import re
import subprocess
import sys
import tempfile

from tests.conftest import CORE, DETTECT

STIX = os.path.join(CORE, 'attack', 'stix-16.1')


def outputs(path):
    """{'layer': <ds layer json>, 'techniques': <technique-admin yaml, dates masked>, 'health': stdout}."""
    with tempfile.TemporaryDirectory() as work:
        os.makedirs(os.path.join(work, 'cache'))
        os.makedirs(os.path.join(work, 'output'))
        # DeTT&CT iterates Python sets, so list order in its output depends on the string-hash seed.
        # A fixed seed makes the output reproducible, so it can be compared byte for byte.
        env = {**os.environ, 'PYTHONHASHSEED': '0'}
        run = lambda *a: subprocess.run(
            [sys.executable, os.path.join(DETTECT, 'dettect.py'), *a],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=900,
            env=env,
        )
        h = run('ds', '-fd', path, '--health')
        layer = run('ds', '-fd', path, '-l', '--local-stix-path', STIX, '-of', 'layer')
        y = run('ds', '-fd', path, '-y', '--local-stix-path', STIX, '-of', 'techniques')
        for p in (layer, y):
            assert p.returncode == 0, p.stdout + p.stderr
        out = {'health': h.stdout}
        files = sorted(os.listdir(os.path.join(work, 'output')))
        for f in files:
            text = open(os.path.join(work, 'output', f)).read()
            if f.endswith('.json'):
                out['layer'] = json.dumps(json.loads(text), indent=1, sort_keys=True)
            else:
                # the technique file stamps today's date/time in score_logbook: mask it
                out['techniques'] = re.sub(r'date: .*', 'date: <DATE>', text)
        out['files'] = files
        return out
