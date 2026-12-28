"""Log sources that still have their starting quality: every page that shows visibility from them says so, and no number changes."""

import json
import os

import pytest

from kashif.engine import runs as runsmod
from kashif.services import datasources as dsf
from kashif.services import report as rpt
from kashif.web import common
from tests.test_rule_sets import assess, logs, rule, save

SAYS = 'this is what you could see if every one of them is really collected'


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
    says = lambda n, m, of='': f'{n}{of} log sources{" matter for this threat" if of else ""}, ' + (
        'none of them reviewed yet' if n == m else f'{m} of them not reviewed yet'
    )
    whole = f'Based on {says(len(names) + 1, len(names))}: {SAYS}'
    # How many of all: "Based on 14 log sources" read as if the user had only 14
    here = says(len(used), len(used & set(names)), f' of your {len(names) + 1}')
    line = f'{here}: {SAYS}'
    assert 1 < len(used) < len(names) and line != whole
    for url in (f'/assess/{aid}/logs', f'/assess/{aid}/detection', f'/assess/{aid}/results', f'/runs/{doc["run"]}'):
        assert line in client.get(url).text, url
    pages = []
    r = client.post('/coverage', data={'file': 'logs'}, follow_redirects=False)
    pages += [r.headers['location'], r.headers['location'].replace('/coverage/result/', '/runs/')]
    pages += [f'/techniques/{doc["techniques"]}']
    for url in pages:
        assert whole in client.get(url).text, url

    # the report: the same in words for a reader, and the starting values marked in the figure of data quality
    name = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'].rsplit('/', 1)[1]
    printed = client.get(f'/reports/{name}/print').text
    here = here.replace('your', 'the')
    assert f'{here}: this is what could be seen' in printed and f'{here}.' in printed
    run = runsmod.Run(common.S(), doc['run'])
    marked = sum(r['start'] for r in rpt.context(common.S(), run, rpt.load(common.rstore().read(name)))['quality'])
    assert printed.count('>not reviewed</div>') == marked
    assert (
        here == says(6, 6, f' of the {len(names) + 1}')
        and 'None of these 6 log sources has been reviewed: 3 is a starting value' in printed
    )

    # a run keeps what was true then; the pages of now follow the file
    totals = run.meta()['summary']
    common.store().save_version('logs', common.store().read('logs').replace('not reviewed yet', 'checked'), 'test')
    assert line in client.get(f'/runs/{doc["run"]}').text and SAYS not in client.get(f'/assess/{aid}/detection').text
    again = save(client, aid)
    assert SAYS not in client.get(f'/assess/{aid}/results').text
    assert runsmod.Run(common.S(), again['run']).meta()['summary'] == totals  # the line changes no number
    compared = client.get(f'/runs/compare?a={doc["run"]}&b={again["run"]}').text
    assert compared.count(SAYS) == 1 and 'Run A:' in compared and 'Run B:' not in compared
