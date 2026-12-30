"""The Environment report as a plugin: through the same process, limits and checks as any other, and as a page. Its logic has its own tests
(test_ext_environment.py). Invented data."""

import csv
import io
import json
import os
import re

from kashif.config import load_settings
from kashif.services.ext import data, permission, response, runner
from kashif.web import common
from tests import ext_env as env
from tests import lab
from tests.shown import said
from tests.test_ext_environment import ids, real, run, table
from tests.test_no_internet import LOADS

NAME = 'environment-report'
plugin = lambda: permission.overview(load_settings()).entries[NAME].plugin


def through(parts, params=env.PARAMS):
    return runner.run(plugin(), params, parts).doc


def test_the_launcher_changes_nothing(data_dir, tmp_path):
    """The answer of the invented environment, whose rows were worked out by hand, comes through the process as it is."""
    parts = env.parts()
    assert set(plugin().manifest.reads) == set(parts)
    got = through(parts)
    assert got == json.loads(json.dumps(run(tmp_path, parts)))
    assert response.check(got, common.S().core, parts, env.PARAMS['environment'])


def test_the_lab_as_a_page(client, tmp_path):
    lab.build(client)
    parts, answer = real(tmp_path, 'lab-logs', 'lab-rules')
    params = {'environment': {'log_sources': 'lab-logs', 'rules': 'lab-rules'}, 'weak': '2'}
    assert through(parts, params) == json.loads(json.dumps(answer))

    start = client.get(f'/other-reports/{NAME}').text
    assert '2 or lower</option>' in start and 'id="no-scores"' not in start
    r = client.post(f'/other-reports/{NAME}', data={'logs': 'lab-logs', 'rules': 'lab-rules', 'weak': '2'})
    page = r.text
    assert r.status_code == 200 and re.search(r'<h1>Environment report</h1>', page)
    assert 'Logs not reviewed: 42 of 42' in said(page)

    # "Start here": its own order, the tag, the advice, and the scores Kashif filled in
    part = page[page.index('id="t-start"') :]
    rows = re.findall(r'(?s)<tr>(.*?)</tr>', part[: part.index('</table>')])[1:]
    assert [re.search(r'T\d{4}(\.\d{3})?', x)[0] for x in rows] == [x['t'] for x in table(answer, 'start')]
    assert len(rows) == 10 and '<details class="more' not in rows[0]
    assert 'Write rule' in rows[0]

    # what is long opens with a click, everything together is a file, and a technique leads to its row in the table
    assert re.search(
        r'<details class="part"><summary><h2>Visible, no rule</h2><span class="mid">\d+</span></summary>',
        page,
    )
    assert '/rules?set=lab-rules&amp;q=T1059.001"' in page  # no map was calculated in the lab: the rule that names it
    assert '/sigma?set=lab-rules&amp;t=T1204.002"' in page  # no rule names this one
    every = client.get(re.search(r'href="(/other-reports/results/[^"]+/all-techniques\.csv)"', page)[1])
    lines = {x['ID']: x for x in csv.DictReader(io.StringIO(every.text.lstrip('\ufeff')))}
    views = {t['id']: t['groups'][0]['visibility']['score'] for t in parts['scores']['pairs'][0]['techniques']}
    assert {tid: int(x['Visibility'].split()[0]) for tid, x in lines.items()} == {
        tid: v or 0 for tid, v in views.items()
    }

    # the first page on paper
    paper = client.get(f'{r.url}/print').text
    first = paper[: paper.index('<details class="part">')]
    assert (
        'id="t-start"' in first
        and 'Logs not reviewed: 42 of 42' in first
        and not LOADS.search(paper)
        and '<a ' not in paper
    )
    assert ids(answer, 'watch') and 'id="t-watch"' not in first
    assert 'id="first-page"' in page
    assert 'data-head="Techniques not visible"' in page  # the label on a phone has no tag in it
    only = client.get(f'{r.url}/print?first=1').text
    assert '#in-part' not in only  # no link to a list that is not on this page
    assert 'id="t-start"' in only and 'id="t-add"' in only and '<details class="part"' not in only


def test_it_says_which_scores_it_uses(client, tmp_path):
    """The pair of an assessment has saved detection scores; another rule set with the same logs only has the map, or nothing."""
    lab.build(client)
    s = common.S()
    assert data.pair(s, 'lab-logs', 'lab-rules').source == 'assessment'
    other = next((p for p in data.pairs(s) if p.logs == 'lab-logs' and p.source != 'assessment'), None)
    r = client.post(f'/other-reports/{NAME}', data={'logs': 'lab-logs', 'rules': 'lab-rules', 'weak': '2'})
    assert 'no detection score saved' not in r.text.lower().split('id="part-', 1)[1].split('id="t-start"')[0]
    if other:
        r = client.post(f'/other-reports/{NAME}', data={'logs': other.logs, 'rules': other.rules, 'weak': '2'})
        assert r.status_code == 200


def test_the_day_of_the_scores_is_the_day_the_pages_show():
    assert data.local_time('2026-12-29T23:20:00+00:00') == '2026-12-30T02:20:00+03:00' and data.local_time('') == ''


def test_this_step_needed_nothing_else(data_dir):
    """The plugin reads JSON and writes JSON: no import of Kashif in its files."""
    for name in os.listdir(plugin().folder):
        if name.endswith('.py'):
            with open(os.path.join(plugin().folder, name)) as f:
                assert not re.search(r'(?m)^\s*(from|import) (kashif\b|\.)', f.read())
