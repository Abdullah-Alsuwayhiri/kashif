"""Steps 1 and 2 of an assessment: opening a step starts nothing and writes nothing, whatever version of Kashif made the assessment,
and the headline, the cells and the table say the same."""

import os
import re

import pytest

from kashif.engine import runs as runsmod
from kashif.services import states, threatmap
from kashif.services import wizard as wz
from kashif.web import common

from .conftest import CORE
from .shown import shown
from .test_rule_sets import IDS, assess, logs, rule, save

T = 'T1059.001'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def every_file(folder):
    """{path: content} of the data folder, without what only speeds Kashif up."""
    out = {}
    for d, dirs, files in os.walk(folder):
        dirs[:] = [x for x in dirs if x not in ('.git', 'cache')]
        for f in files:
            with open(os.path.join(d, f), 'rb') as h:
                out[os.path.join(d, f)] = h.read()
    return out


def older(settings, run_id, no_layer):
    """The same run as an older version of Kashif left it."""
    run = runsmod.Run(settings, run_id)
    meta = run.meta()
    run.update(loader=None, reuse=3)
    assert meta
    if no_layer:
        os.remove(os.path.join(run.dir, 'output', 'datasources-layer.json'))


@pytest.mark.parametrize('made_by', ['now', '1.1.0 and earlier', '1.0.0'])
def test_opening_every_step_starts_nothing_and_changes_no_file(client, data_dir, monkeypatch, made_by):
    logs(client)
    common.save_rules([rule('PS', T, 3)], 'x')
    aid = assess(client, 'Paper Fox')
    client.get(f'/assess/{aid}/detection')
    doc = save(client, aid, {T: 4})
    if made_by != 'now':
        older(common.S(), doc['techgen_run'], made_by == '1.0.0')
    before = every_file(data_dir)
    monkeypatch.setattr(runsmod, 'start', lambda *a, **kw: pytest.fail('a page started a run'))
    monkeypatch.setattr(runsmod.Run, 'dettect', lambda *a, **kw: pytest.fail('a page started DeTT&CT'))
    for step in ('threat', 'logs', 'logs?change=1', 'logs?then=detection', 'rules', 'detection', 'results', ''):
        r = client.get(f'/assess/{aid}/{step}')
        assert r.status_code == 200, step
    assert every_file(data_dir) == before
    page = client.get(f'/assess/{aid}/logs').text
    assert ('id="old-visibility"' in page) is (made_by != 'now')
    assert ('id="no-layer"' in page) is (made_by == '1.0.0')


def test_scores_that_were_deleted_are_made_only_when_somebody_asks(client, data_dir):
    logs(client)
    common.save_rules([rule('PS', T, 3)], 'x')
    aid = assess(client, 'Paper Fox')
    os.remove(data_dir / 'techniques' / 'logs.yaml')
    before = every_file(data_dir)
    assert 'Not calculated' in client.get(f'/assess/{aid}/logs').text
    assert 'Not calculated' in client.get(f'/assess/{aid}/detection').text
    assert every_file(data_dir) == before
    assert client.post(f'/assess/{aid}/calculate', follow_redirects=False).status_code == 303
    assert 'id="vis-table"' in client.get(f'/assess/{aid}/logs').text


def test_the_headline_the_cells_and_the_table_of_step_2_say_the_same(client):
    logs(client)
    aid = assess(client, 'Paper Fox')
    page = client.get(f'/assess/{aid}/logs')
    cells = threatmap.cells(CORE, threatmap.of_assessment(common.S(), wz.get(common.S(), aid)))
    counts = states.count(c.state for c in cells)
    assert int(shown(page, 'well')) + int(shown(page, 'little')) == counts['you_see']
    assert shown(page, 'techniques') == str(len(IDS))
    map_ = page.text.split('id="cells"')[1].split('<div class="legend"')[0]
    drawn = dict(re.findall(r'<a class="kc (v[p\d][ b\d]*)" href="#(T[\d.]+)"', map_)[::-1])
    drawn = {t: g for g, t in re.findall(r'<a class="kc (v[p\d][ b\d]*)" href="#(T[\d.]+)"', map_)}
    assert sorted(drawn) == sorted(c.id for c in cells)
    for c in cells:
        assert drawn[c.id] == c.ground and f'id="{c.id}"' in page.text
        assert shown(page, 'visibility', c.id) == str(c.number)
        assert (c.ground == 'v0') is (c.state.sight == states.DARK)
    assert ('Not visible' in map_) == any(c.ground == 'v0' for c in cells)


def test_a_threat_shows_how_many_of_its_groups_use_a_technique(client):
    text = open(os.path.join(common.SAMPLES_DIR, 'sample-groups-email.yaml'), 'rb').read()
    client.post('/threats/import', files={'file': ('mail.yaml', text)})
    page = client.get('/threats/mail')
    _, lines = threatmap.use(CORE, text.decode())
    assert shown(page, 'threat_techniques') == str(len(lines)) == '10'
    for x in lines:
        assert f'class="kc g{min(x["n"], 3)}" href="#{x["id"]}"' in page.text
        assert f'{x["id"]} {x["name"]}: used by {x["n"]} of 3 groups' in page.text.replace('&amp;', '&')
    assert max(x['n'] for x in lines) > 1
    assert '>10</span>' in client.get('/threats').text
