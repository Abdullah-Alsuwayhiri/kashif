"""Sigma suggestions per technique (read-only). Oracle: oracles/sig_scan.py (the manual step) on the
same SigmaHQ 0e3b749 folder."""

import html
import json
import os
import re
import subprocess
import sys

from kashif import main
from kashif.engine import runs as runsmod
from kashif.services import sigma as sig
from kashif.web import common
from tests.conftest import CORE
from tests.shown import shown

TECHS = [
    't1566.001',
    't1566.002',
    't1204',
    't1204.001',
    't1204.002',
    't1071',
    't1071.001',
    't1071.004',
    't1020',
    't1048.003',
    't1132.001',
]


def sig_scan_counts(folder):
    p = subprocess.run(
        [
            sys.executable,
            os.path.join(os.path.dirname(__file__), 'oracles', 'sig_scan.py'),
            os.path.join(CORE, 'sigma', folder),
        ],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert p.returncode == 0, p.stderr
    return {m.group(1): int(m.group(2)) for m in re.finditer(r'=== (t[\d.]+): (\d+)', p.stdout)}


def test_counts_equal_sig_scan():
    idx = sig.index(CORE)['by_tech']
    for folder in ('rules', 'rules-threat-hunting', 'rules-emerging-threats'):
        want = sig_scan_counts(folder)
        for t in TECHS:
            got = sum(1 for r in idx.get(t.upper(), []) if r['folder'] == folder)
            assert got == want[t], (folder, t, got, want[t])


def test_deprecated_left_out_and_fields():
    rules = sig.index(CORE)['rules']
    assert rules and not any('deprecated' in r['path'] for r in rules)
    r = next(r for r in rules if 'T1566.001' in r['techniques'])
    assert {'title', 'status', 'level', 'product', 'category', 'service', 'path'} <= set(r)


def fake_assessment(client):
    client.get('/datasources')
    r = runsmod.Run.create(common.S(), 'assessment', 'email', {})
    res = {
        'totals': {},
        'techniques': [
            {
                'id': 'T1566.001',
                'name': 'Spearphishing Attachment',
                'visibility': 3,
                'detection': 0,
                'available': ['Email', 'File Creation'],
                'missing': [],
            },
            {
                'id': 'T1204.001',
                'name': 'Malicious Link',
                'visibility': 2,
                'detection': 1,
                'available': ['Web'],
                'missing': ['Network Traffic Content'],
            },
        ],
    }
    json.dump(res, open(os.path.join(r.dir, 'output', 'assessment.json'), 'w'))
    r.finish('done', {})
    return r.id


def test_page_from_assessment_run(client, data_dir):
    rid = fake_assessment(client)
    t = html.unescape(client.get(f'/sigma?run={rid}').text)
    assert 'Log:' in t and 'Not tested' in t
    assert 'id="sig-T1566.001"' in t and 'id="sig-T1204.001"' in t
    n = len(sig.index(CORE)['by_tech'].get('T1204.001', []))
    assert shown(t, 'published_rules', 'T1204.001') == str(n) and 'T1204.001</code> Malicious Link <span' in t
    assert 'T1204 only: ' in t
    assert 'missing logs: Network Traffic Content' in t
    path = re.search(r'/sigma/rule\?path=([^"]+)"', t).group(1)
    v = client.get(f'/sigma/rule?path={path}')
    assert v.status_code == 200 and 'id="file-code"' in v.text and 'logsource' in v.text
    assert client.get('/sigma/rule?path=../manifest.yaml').status_code == 404
    assert client.get('/sigma/rule?path=rules/../../manifest.yaml').status_code == 404
    assert 'id="sigma-link"' not in client.get('/sigma').text


def test_page_by_typed_ids_and_link_from_assessment(client):
    t = html.unescape(client.get('/sigma?t=T1071.004,T9999').text)
    assert 'id="sig-T1071.004"' in t and 'id="sig-T9999"' not in t
    tpl = open(os.path.join(os.path.dirname(main.__file__), 'templates', 'run_assessment.html')).read()
    assert '/sigma?run={{ run.id }}' in tpl
