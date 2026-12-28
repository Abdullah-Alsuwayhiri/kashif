"""Words that made a number easy to misread."""

import glob
import html
import os
import re

import kashif
from kashif.services import myrules
from kashif.storage.store import Store
from kashif.web import common
from tests.test_numbers import IDS, WS, _wait, assessed, logs, two_groups  # noqa: F401

said = lambda r: ' '.join(re.sub(r'<[^>]+>', ' ', html.unescape(r.text)).split())


def test_the_results_say_what_each_number_is(client):
    two_groups()
    aid, _, res = assessed(client, IDS)
    page = client.get(f'/assess/{aid}/results')
    text = said(page)
    m = re.search(r'(\d+) of your (\d+) log sources matter for this threat', text)
    every = len(common.dsf.summary(common.dsf.load(Store(common.S()).read('logs'))))
    assert m and int(m[1]) == len({a for t in res['techniques'] for a in t['available']}) and int(m[2]) == every
    assert re.search(r'average detection .{0,300}?\(-1 counts as 0\)', re.sub(r'title="[^"]*"', '', text))
    assert re.search(r'title="[^"]*\nData quality is not part of this number\."', html.unescape(page.text))
    step = said(client.get(f'/assess/{aid}/detection'))
    assert 'Ways : one attack technique can be carried out in several ways' in step


def test_ways_and_techniques_stand_on_two_lines(client):
    """ "5 of 14 known ways have a rule (5 of 6 techniques reviewed)" has two different fives in one sentence."""
    from kashif.web.common import templates

    m = templates.env.from_string(
        "{% import '_macros.html' as m %}{{ m.ways_of({'reviewed': 5, 'of': 6, 'none': 0}, 6) }}"
    )
    assert m.render() == '5 of 6 techniques reviewed'
    source = templates.env.loader.get_source(templates.env, 'wz_results.html')[0]
    ways = source[source.index('id="ways-summary"') : source.index('id="ways-reviewed"')]
    assert 'known ways have a rule' in ways and 'ways_of' not in ways


def test_machines_and_tools_have_one_name_each(client):
    logs([WS], {'Process Creation': ['workstations']})
    pages = [
        '/datasources',
        '/datasources/new',
        '/datasources/logs',
        '/rules',
        '/rules/add',
        '/rules/upload',
        '/coverage',
    ]
    for url in pages:
        page = client.get(url)
        assert page.status_code == 200, url
        text = said(page)
        for old in (
            'Groups of machines',
            'groups of machines',
            'System name',
            'Add system',
            'Where it runs',
            'Applies to',
        ):
            assert old not in text, (url, old)
    assert 'Machine groups' in said(client.get('/datasources/logs')) and 'Tool' in said(client.get('/rules/add'))
    new = client.get('/datasources/new')
    assert 'Leave empty to include every platform' in said(new) and 'none ticked' not in new.text
    assert 'The number in brackets says how many kinds of logs' in said(new)
    assert '<title>Detection scores · Kashif</title>' in client.get('/techniques').text
    for url in ('/', '/datasources'):
        assert 'how good' not in said(client.get(url)).lower()


def test_rule_files_with_every_older_column_name_are_read():
    for tool, groups in (('tool', 'machine groups'), ('where the rule runs', 'applies_to'), ('system', 'applies to')):
        rows, errors = myrules.parse_upload(
            'r.csv', f'name,{tool},techniques,score,{groups}\nA,SIEM,T1059,2,servers\n'.encode()
        )
        assert not errors and rows[0]['system'] == 'SIEM' and rows[0]['applies_to'] == 'servers', tool
    assert myrules.example_csv().splitlines()[0] == 'name,tool,techniques,score,note,machine groups,ways,looks for'


def test_a_waiting_page_does_not_promise_another_speed_than_it_has():
    """The assessment pages look every second, the others every 3 seconds; the shared text said 3 for all."""
    folder = os.path.join(os.path.dirname(kashif.__file__), 'templates')
    said = open(os.path.join(folder, '_progress.html')).read()
    speeds = set()
    for f in glob.glob(os.path.join(folder, '*.html')):
        speeds |= set(re.findall(r'http-equiv="refresh" content="(\d+)"', open(f).read()))
    assert 'updates' in said and len(speeds) > 1 and not re.search(r'every \d+ second', said)
