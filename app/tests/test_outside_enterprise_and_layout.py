"""Techniques outside ATT&CK Enterprise, full-width coverage matrix,
readable report matrices, correct Home counts, report name / action bar / headings."""

import html
import json
import os
import re
import subprocess

import pytest

from kashif import main
from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import assessment as asm
from kashif.services import report as rpt
from kashif.services.matrix import svg
from kashif.web import common
from tests.conftest import CORE, FIXTURES

GOLD = os.path.join(FIXTURES, 'golden', 'assessment')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def put(client, data_dir, folder, name, text):
    client.get('/datasources')
    d = data_dir / folder
    d.mkdir(exist_ok=True)
    (d / f'{name}.yaml').write_text(text)
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(data_dir)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', f'install {folder}/{name}'], check=True)


# ---------------------------------------------------------------- 1a  techniques outside Enterprise
def test_outside_enterprise_lookup_uses_official_bundles():
    att = attack(CORE)
    assert 'T0895' not in att.techniques
    assert att.outside('T0895') == {'id': 'T0895', 'name': 'Autorun Image', 'domain': 'ICS'}
    assert att.outside('T1566') is None
    assert att.name('T0895') == 'Autorun Image (ICS, outside Enterprise)'
    assert att.name('T9999') == 'not in ATT&CK 18.1'
    assert att.name('T1566') == 'Phishing'


def test_old_results_with_question_mark_are_normalised():
    """A result saved before the fix (T0895 with tactic '?') is split the same way, and the averages exclude it."""
    t = lambda i, vis, det, tac='Execution': {
        'id': i,
        'name': 'x',
        'tactic': tac,
        'tactic_order': 1,
        'groups': 1,
        'visibility': vis,
        'auto': vis,
        'override': False,
        'override_reason': '',
        'detection': det,
        'basis': [],
        'det_comment': '',
        'available': [],
        'missing': [],
        'in_file': True,
    }
    old = {
        'techniques': [t('T1059.001', 4, 5), t('T0895', 0, -1, '?')],
        'totals': {'groups': 1, 'techniques': 2, 'visibility_pct': 50},
        'per_tactic': [],
        'groups': [],
        'missing_sources': [],
        'threat': {'kind': 'all'},
    }
    res = asm.normalize(old, CORE)
    assert [x['id'] for x in res['techniques']] == ['T1059.001']
    assert res['outside'] == [{'id': 'T0895', 'name': 'Autorun Image', 'domain': 'ICS', 'groups': 1}]
    assert res['totals']['techniques'] == 1 and res['totals']['visibility_pct'] == 100
    assert res['totals']['detection_pct'] == 100 and res['totals']['outside'] == 1
    assert all(p['tactic'] != '?' for p in res['per_tactic'])
    g = rpt.generated(res)
    assert (
        'Outside Enterprise ATT&CK, not counted (ICS): T0895.' in g['threat_intro']
        and 'not counted' in g['threat_intro']
    )
    assert '?' not in ' '.join(g.values())


def test_campaign_with_ics_technique_end_to_end(client, data_dir, sync_runs):
    """2022 Ukraine Electric Power Attack (C0034): DeTT&CT's threat layer also lists T0895 (ATT&CK for ICS)."""
    put(client, data_dir, 'datasources', 'email-sample', open(f'{GOLD}/inputs/ds.yaml').read())
    put(client, data_dir, 'techniques', 'email-det', open(f'{GOLD}/inputs/techniques.yaml').read())
    r = client.post(
        '/assess',
        data={'mode': 'attack', 'actor': ['C0034'], 'ds': 'email-sample', 'tech': 'email-det'},
        follow_redirects=False,
    )
    assert r.status_code == 303, html.unescape(r.text)[-1500:]
    rid = r.headers['location'].rsplit('/', 1)[1]
    run = runsmod.Run(common.S(), rid)
    assert run.meta()['status'] == 'done', run.meta().get('error')
    with open(os.path.join(run.dir, 'output', 'threat.json')) as f:
        assert 'T0895' in {t['techniqueID'] for t in json.load(f)['techniques']}  # from DeTT&CT, unchanged
    with open(os.path.join(run.dir, 'output', 'assessment.json')) as f:
        res = json.load(f)
    assert 'T0895' not in {t['id'] for t in res['techniques']}
    assert [o['id'] for o in res['outside']] == ['T0895'] and res['outside'][0]['domain'] == 'ICS'
    assert all(t['tactic'] in {x['name'] for x in attack(CORE).tactics} for t in res['techniques'])
    assert res['totals']['techniques'] == len(res['techniques'])
    page = html.unescape(client.get(f'/runs/{rid}').text)
    assert 'Outside Enterprise ATT&CK (ICS):' in page and 'T0895 Autorun Image (ICS)' in re.sub(r'<[^>]+>', '', page)
    assert '>?<' not in page
    r = client.post(
        '/reports/new',
        data={'run': rid, 'name': 'ukraine', 'title': 'Ukraine', 'author': '', 'date': '2026-12-02'},
        follow_redirects=False,
    )
    assert r.status_code == 303
    doc = html.unescape(client.get('/reports/ukraine/export.html').text)
    text = re.sub(r'<[^>]+>', ' ', doc)
    assert 'Outside Enterprise ATT&CK (ICS):' in text and 'Autorun Image' in text
    assert 'The weakest tactics are ?' not in text and ' ? ' not in text
    assert 'T0895' not in re.search(r'id="r-gaps".*?</section>', doc, re.S).group(0)
    assert 'data-id="T0895"' not in doc  # not in any matrix


# ---------------------------------------------------------------- 1b  coverage matrix uses the full width
def test_coverage_matrix_has_its_legend_above_and_fits(client, data_dir, sync_runs):
    put(client, data_dir, 'datasources', 'email-sample', open(f'{GOLD}/inputs/ds.yaml').read())
    r = client.post('/coverage', data={'file': 'email-sample', 'system': ''}, follow_redirects=True)
    page = client.get(r.url.path.replace('/coverage/result/', '/runs/')).text  # beside the files of the run
    assert page.index('<div class="legend">') < page.index('id="cov-matrix"')  # the legend above, not beside
    assert (
        page.split('id="cov-matrix"')[1].split('<div class="grid2">')[0].count('<section>') == 12
    )  # tactics, PRE hidden
    css = open(os.path.join(os.path.dirname(main.__file__), 'static', 'kashif.css')).read()
    assert (
        'grid-template-columns:repeat(auto-fit, minmax(104px, 1fr))' in css
    )  # as many columns as fit, and never a sideways scroll


# ---------------------------------------------------------------- 1c  report matrices readable on A4
A4_CONTENT_PX = (210 - 24) / 25.4 * 96  # A4 width minus the 12 mm side margins of the PDF service


def _rows(n_tactics, per=2):
    tac = [t['name'] for t in attack(CORE).tactics][:n_tactics]
    return [
        {'id': f'T1{i:03d}', 'name': 'Some Technique Name Long', 'tactic': t, 'value': i % 5}
        for i, t in enumerate(x for x in tac for _ in range(per))
    ]


def test_report_matrix_fits_a4_with_text_of_10pt():
    scale = [
        {'value': v, 'name': n} for v, n in ((4, 'Excellent'), (3, 'Good'), (2, 'Medium'), (1, 'Minimal'), (0, 'None'))
    ]
    for n in (3, 7, 12):
        s = svg(
            '',
            'Average visibility: 50% of the maximum score. Colour = score (legend below).',
            _rows(n),
            scale,
            'v',
            4,
            'visibility',
            layout='print',
        )
        width = float(re.search(r'viewBox="0 0 ([\d.]+)', s).group(1))
        assert width <= A4_CONTENT_PX, (n, width)  # shown at 100 %: never scaled down on A4
        sizes = [float(x) for x in re.findall(r'font-size="([\d.]+)"', s)]
        assert min(sizes) >= 13, sizes  # 13 px = 9.75 pt
        tactic_x = {
            float(x)
            for x in re.findall(r'<text class="tx2" x="([\d.]+)" y="[\d.]+" fill="[^"]+" font-weight="600">', s)
        }
        assert len(tactic_x) <= 4  # at most 4 tactics per row; more go to a second row
        assert '<text class="tx" x="10" y="26"' not in s  # no title: the report section heading names it


def test_report_uses_print_layout_and_one_visibility_heading():
    res = {
        'techniques': [
            {
                'id': 'T1059.001',
                'name': 'PowerShell',
                'tactic': 'Execution',
                'groups': 1,
                'visibility': 2,
                'auto': 2,
                'override': False,
                'detection': 1,
            }
        ],
        'totals': {'max_groups': 1, 'visibility_pct': 50, 'detection_pct': 20, 'no_visibility': 0, 'overrides': 0},
    }
    m = asm.matrices(res, CORE, 'print')
    assert '>Visibility<' not in m['visibility'] and '>Detection<' not in m['detection']
    assert 'legend below' in m['visibility']
    assert '>Visibility<' in asm.matrices(res, CORE)['visibility']  # app pages keep the title


# ---------------------------------------------------------------- 1d  Home counts
def test_home_counts_ready_not_scored_and_sample_apart(client, data_dir):
    """A sample loaded under an older name (sample-email-logs) is still the sample, not one of your sets."""
    ds = open(f'{GOLD}/inputs/ds.yaml').read()
    put(client, data_dir, 'datasources', 'mine-ready', ds)
    put(client, data_dir, 'datasources', 'sample-email-logs', ds)
    put(
        client,
        data_dir,
        'datasources',
        'mine-empty',
        re.sub(r'(device_completeness|data_field_completeness|timeliness|' r'consistency|retention): \d', r'\1: 0', ds),
    )
    (data_dir / 'sample.yaml').write_text('datasource: sample-email-logs\nthreat: sample-email-phishing\nrules: []\n')
    page = html.unescape(client.get('/').text)
    assert '<b>mine-ready</b>' in page and 'Sample data loaded' in page and 'no quality scores' not in page
    # the three counts the bar on Home had: 1 ready, 1 not scored yet, 1 of the sample
    picker = client.get('/coverage').text
    ready = re.findall(r'<input type="radio" name="file" value="([^"]+)"', picker)
    assert [n for n in ready if not n.startswith('sample-')] == ['mine-ready']
    assert re.findall(r'class="pick empty-set" data-name="([^"]+)"', picker) == ['mine-empty']
    assert client.get('/datasources').text.count('</span> sample</span>') == 1
    ds_list = client.get('/datasources').text
    assert re.search(
        r'sample-email-logs</b></a> <span class="tag information"><span aria-hidden="true">i</span> sample', ds_list
    )


# ---------------------------------------------------------------- 1e  report name, action bar
def test_report_name_cut_at_word_boundary():
    assert common.slug_name('report-2022 Ukraine Electric Power Attack', 40) == 'report-2022-ukraine-electric-power'
    assert common.slug_name('report-short', 40) == 'report-short'
    assert common.slug_name('x' * 50, 40) == 'x' * 40
    assert len(common.slug_name('report-' + 'word ' * 30, 40)) <= 40


def test_report_editor_has_one_action_bar():
    t = open(os.path.join(os.path.dirname(main.__file__), 'templates', 'report_edit.html')).read()
    assert t.count('id="report-actions"') == 1 and '<p class="actions">' not in t
