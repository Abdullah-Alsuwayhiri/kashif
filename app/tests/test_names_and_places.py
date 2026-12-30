"""Small things a person looks for: the name of a threat, the time of a report, the button for the logs nobody reviewed, and the
visibility of each machine group in a column of its own."""

import re

import pytest

from kashif.services import threats as thr
from kashif.services import words
from kashif.web import common
from tests.shown import said
from tests.test_map import calculate, set_of
from tests.test_same_answer import part, report_of, result_of, three_groups


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def test_the_logs_to_review_stand_under_the_figures(client):
    three_groups(client)
    home = calculate(client, 'three').text
    line = re.search(
        r'Logs not reviewed: <span[^>]*>4</span> of <span[^>]*>4</span>\s*<a[^>]*href="([^"]+)"[^>]*>Review</a>',
        home,
        re.S,
    )
    assert line and home.index('data-k="well"') < line.start() < home.index('id="map-find"')  # figures, line, search
    assert client.get(line[1].split('#')[0].replace('&amp;', '&')).status_code == 200
    assert 'Logs to review' not in home  # one place, not two


def test_the_title_of_a_threat_is_its_name(client):
    three_groups(client)
    result_of(client)
    name = 'one-threat'
    page = client.get(f'/threats/{name}').text
    assert re.search(r'<h1[^>]*>(<[^>]+>)*One threat', page)
    assert f'<code>{name}</code>' in page.split('id="threat-files"')[1]
    assert name not in said(page.split('<main')[1].split('id="threat-files"')[0])
    assert '>One threat<' in client.get('/threats').text
    # a file with several groups has no other name than that of the file
    assert thr.title({'groups': [{'group_name': 'A'}, {'group_name': 'B'}]}, 'both') == 'both'
    assert thr.title({}, 'empty') == 'empty' and thr.title({'groups': [{}]}, 'none') == 'none'


def test_two_reports_of_one_day_have_their_time(client):
    three_groups(client)
    calculate(client, 'three')
    report_of(client)
    assert re.search(r'\d{1,2} \w{3} \d{4}, \d\d:\d\d', said(client.get('/reports').text))
    assert words.moment('2026-12-30 10:51:07') == '30 Dec 2026, 10:51'
    assert words.moment('2026-12-30') == '30 Dec 2026'


def heads(page):
    return [said(x) for x in re.findall(r'(?s)<th[^>]*>(.*?)</th>', part(page, 'start'))]


def test_the_priorities_have_one_column_for_each_machine_group(client):
    three_groups(client)
    calculate(client, 'three')
    page = report_of(client).text
    assert heads(page)[:4] == ['Technique', 'workstations', 'servers', 'kiosks']
    first = re.search(r'(?s)<tbody>.*?<tr[^>]*>(.*?)</tr>', part(page, 'start'))[1]
    cells = [said(x) for x in re.findall(r'(?s)<td[^>]*>(.*?)</td>', first)]
    assert re.fullmatch(r'[34] \w+', cells[1]) and re.fullmatch(r'\d \w+', cells[2]) and cells[3] == 'no logs'


@pytest.mark.parametrize(('n', 'columns'), [(1, False), (2, True), (4, True), (5, False)])
def test_more_than_four_machine_groups_stay_in_one_column(client, n, columns):
    groups = {f'sys-{i}-{k}': v for i in range(n) for k, v in (('name', f'group{i}'), ('platform', 'Windows'))}
    set_of(client, 'three', ('Process Creation', 'Command Execution', 'File Creation'), **groups)
    calculate(client, 'three')
    of_groups = [x for x in heads(report_of(client).text) if x.startswith('group')]
    assert of_groups == ([f'group{i}' for i in range(n)] if columns else [])
