"""Log sources that still have their starting quality: every page that shows visibility from them says so, and no number changes."""

import json
import os

import pytest

from kashif.engine import runs as runsmod
from kashif.services import datasources as dsf
from kashif.services import report as rpt
from kashif.web import common
from tests.shown import said
from tests.test_rule_sets import assess, logs, rule, save

SAYS = 'Logs not reviewed: '


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def starting(name, n):
    """Give the first n scored entries of a file their starting quality of 3 back."""
    doc, done = dsf.load(common.store().read(name)), 0
    names = []
    for ds in doc['data_sources']:
        d = ds['data_source'][0]
        if done < n and any(d['data_quality'].values()):
            d['data_quality'], d['comment'] = dict.fromkeys(dsf.DQ_DIMENSIONS, 3), dsf.START_NOTE.format(3)
            done += 1
            names.append(ds['data_source_name'].split(' [')[0])  # without DeTT&CT's suffix
    common.store().save_version(name, dsf.dump(doc), 'test')
    return names


def test_every_page_with_visibility_says_what_nobody_reviewed(client):
    logs(client)
    names = starting('logs', 30)[:-1]  # all but one
    common.store().save_version(
        'logs', common.store().read('logs')[::-1].replace('not reviewed yet'[::-1], 'checked'[::-1], 1)[::-1], 'x'
    )
    common.save_rules([rule('PS', 'T1059.001', 3)], 'x')
    aid = assess(client, 'one')
    doc = save(client, aid)
    # The number of the log sources that see these techniques, not of the whole file
    result = json.load(open(os.path.join(runsmod.Run(common.S(), doc['run']).dir, 'output', 'assessment.json')))
    used = {x for t in result['techniques'] for x in t['available']}
    whole = f'{SAYS}{len(names)} of {len(names) + 1}'
    here = f'{SAYS}{len(used & set(names))} of {len(used)}'
    line = here
    assert 1 < len(used) < len(names) and line != whole
    for url in (f'/assess/{aid}/logs', f'/assess/{aid}/detection', f'/assess/{aid}/results', f'/runs/{doc["run"]}'):
        assert line in said(client.get(url)), url
    pages = []
    r = client.post('/coverage', data={'file': 'logs'}, follow_redirects=False)
    pages += [r.headers['location'], r.headers['location'].replace('/coverage/result/', '/runs/')]
    pages += [f'/techniques/{doc["techniques"]}']
    for url in pages:
        assert whole in said(client.get(url)), url

    # the report: the same in words for a reader, and the starting values marked in the figure of data quality
    name = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'].rsplit('/', 1)[1]
    printed = client.get(f'/reports/{name}/print').text
    assert f'{here}. The visibility is true only if they are really collected.' in said(printed)
    run = runsmod.Run(common.S(), doc['run'])
    marked = sum(r['start'] for r in rpt.context(common.S(), run, rpt.load(common.rstore().read(name)))['quality'])
    assert printed.count('>not reviewed</div>') == marked
    assert here == f'{SAYS}6 of 6' and f'{SAYS}6 of 6. 3 is a starting value, not a measurement.' in said(printed)

    # a run keeps what was true then; the pages of now follow the file
    totals = run.meta()['summary']
    common.store().save_version('logs', common.store().read('logs').replace('not reviewed yet', 'checked'), 'test')
    assert line in said(client.get(f'/runs/{doc["run"]}')) and SAYS not in client.get(f'/assess/{aid}/detection').text
    again = save(client, aid)
    assert SAYS not in client.get(f'/assess/{aid}/results').text
    assert runsmod.Run(common.S(), again['run']).meta()['summary'] == totals  # the line changes no number
    compared = client.get(f'/runs/compare?a={doc["run"]}&b={again["run"]}').text
    assert compared.count(SAYS) == 1 and 'Run A:' in compared and 'Run B:' not in compared
