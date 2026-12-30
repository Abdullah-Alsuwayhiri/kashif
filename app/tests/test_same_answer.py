"""One question has one answer. The same invented data (three machine groups; the kiosks have no log) is read from every page that shows a
number about it: the map, its table, the Rules page, the result of an assessment and the Environment report."""

import html
import re

import pytest

from kashif.services import datasources as dsf
from kashif.services import rulesets
from kashif.web import common
from tests.shown import said, shown
from tests.test_map import GROUPS, calculate, set_of, squares
from tests.test_rule_sets import rule, save

IDS = ['T1059.001', 'T1003.001', 'T1105', 'T1547.001']
LOGS = ('Process Creation', 'Command Execution', 'Process Access', 'File Creation')
THREE = {**GROUPS, 'sys-2-name': 'kiosks', 'sys-2-platform': 'Windows'}


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def three_groups(client):
    """Each log comes from the workstations and the servers. Two rules run on every machine, one on the workstations only."""
    set_of(client, 'three', LOGS, **THREE)
    st = common.store()
    text = st.read('three')
    st.save_version(
        'three',
        re.sub(r'applicable_to: \[?all\]?|applicable_to:\s*\n\s*- all', 'applicable_to: [workstations, servers]', text),
        'x',
    )
    assert 'kiosks' not in st.read('three').split('data_sources:')[1]
    here = {**rule('PowerShell', 'T1059.001', 3), 'applies_to': ['workstations']}
    rulesets.save(common.S(), [here, rule('LSASS dump', 'T1003.001', 2), rule('Tool copy', 'T1105', 0)], 'x')


def result_of(client):
    r = client.post('/assess/new/build', data={'group_name': 'One threat', 'technique': IDS}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'three'}, follow_redirects=False)
    client.post(f'/assess/{aid}/rules', data={'rules': 'my-rules'})
    save(client, aid)
    return aid, client.get(f'/assess/{aid}/results')


def report_of(client):
    r = client.post('/other-reports/environment-report', data={'logs': 'three', 'rules': 'my-rules', 'weak': '2'})
    assert '/other-reports/results/' in str(r.url), r.text[-800:]
    return r


def apart(page):
    """The words of a page, with a space where one element ends and the next starts."""
    return said(re.sub(r'(?=<)', ' ', page.split('<main')[-1]))


def part(page, id_):
    return re.search(rf'(?s)<section id="part-{id_}".*?</section>', page)[0]


def test_a_rule_that_cannot_fire_is_the_same_on_every_page(client):
    three_groups(client)
    home = calculate(client, 'three')
    # by hand: two rules run on the kiosks, and the kiosks have no log. The rule for the workstations is not one of them
    assert shown(home, 'cannot') == '2'
    table = client.get(html.unescape(re.search(r'href="([^"]+)" id="map-table"', home.text)[1]) + '&show=cannot')
    assert set(re.findall(r'<tr id="(T[\d.]+)"', table.text)) == {'T1003.001', 'T1105'}
    look = {t: x for t, _, x in squares(home)}
    assert all('not on kiosks: no logs' in look[t].lower() for t in ('T1003.001', 'T1105'))
    assert 'not on' not in look['T1059.001']

    rules = client.get('/rules', params={'set': 'my-rules', 'tab': 'cannot'})
    assert re.search(r'data-tab="cannot">Rules? without logs <span[^>]*>2<', rules.text)
    body = said(rules.text.split('<main')[1])
    assert 'Techniques: 2' in body and 'kiosks' in body
    assert 'LSASS dump' in body and 'Tool copy' in body and 'PowerShell' not in body.split('Techniques: 2')[1]

    aid, result = result_of(client)
    text = said(result.text.split('<main')[1])
    assert shown(result, 'cannot') == '2' and 'Rules without logs 2' in text, text[:900]

    report = apart(report_of(client).text)
    assert 'Rules without logs: 2' in report


def test_seen_well_is_counted_in_one_way(client):
    three_groups(client)
    home = calculate(client, 'three')
    n = {k: shown(home, k) for k in ('techniques', 'well', 'little', 'some', 'dark')}
    table = client.get(html.unescape(re.search(r'href="([^"]+)" id="map-table"', home.text)[1]))
    assert {k: shown(table, k) for k in n} == n
    # the foot of the table counts DeTT&CT's one score for all groups together, and says how many more the headline has
    foot = said(''.join(re.findall(r'<p id="cov-seen-means">.*?</p>', table.text)))
    lost = re.search(r'weak on one group: (\d+)', foot)
    assert int(n['well']) + int(n['little']) == int(shown(table, 'techniques_seen').split()[0]) + int(
        lost[1] if lost else 0
    )
    assert shown(table, 'gaps') == n['dark']
    numbers = apart(part(report_of(client).text, 'about'))
    assert all(re.search(rf'\b{n[k]}\b', numbers) for k in ('well', 'little', 'some', 'dark')), numbers

    # the assessment: its techniques have on the result the same place as on the map
    look = {t: x for t, _, x in squares(home)}
    levels = {t: [int(v) for v in re.findall(r'(\d) [A-Z]', look[t])] for t in IDS}
    _, result = result_of(client)
    assert shown(result, 'well') == str(sum(max(v, default=0) >= 3 for v in levels.values()))
    assert shown(result, 'little') == str(sum(0 < max(v, default=0) < 3 for v in levels.values()))
    assert 'DeTT&CT' in said(result.text)


def test_the_kinds_of_logs_are_the_same_in_the_list_the_set_and_the_assessment(client):
    """One log on two rows (other machines, other quality) is one kind of log."""
    three_groups(client)
    st = common.store()
    text = st.read('three')
    doc = dsf.load(text)
    d = next(x for x in doc['data_sources'] if x['data_source_name'] == 'Process Creation')
    one = d['data_source'][0] if isinstance(d['data_source'], list) else d['data_source']
    d['data_source'] = [{**one, 'applicable_to': ['workstations']}, {**one, 'applicable_to': ['servers']}]
    st.save_version('three', dsf.dump(doc), 'two rows')
    n = str(len(LOGS))
    page = client.get('/datasources/three')
    assert shown(page, 'logs') == n and shown(page, 'machine_groups') == '3'
    lists = apart(client.get('/datasources').text)
    assert re.search(rf'three .*?\b{n}\b', lists), lists[-600:]
    r = client.post('/assess/new/build', data={'group_name': 'One threat', 'technique': IDS}, follow_redirects=False)
    step = apart(client.get(r.headers['location']).text)
    assert re.search(rf'three .{{0,120}}?Logs: {n}\b', step), step[-900:]
    calculate(client, 'three')
    report = report_of(client).text
    assert f'Logs not reviewed: {n} of {n}' in apart(report) or re.search(
        rf'\b{n}\b', apart(part(report, 'new'))
    ), apart(report)


# the labels that stand on the Map or a result, and in a report. A new label on two of them belongs into this list
LABELS = {
    'well': 'Visible',
    'little': 'Weak visibility',
    'dark': 'Not visible',
    'with_rule': 'With a rule',
    'some': 'Some machines only',
    'cannot': 'Rules without logs',
    'records': 'Records only',
    'no_score': 'Rule without score',
    'no_rule': 'Visible, no rule',
    'part': 'Rule on some machines',
}


def numbers_of(page):
    """{label: every number that stands with it}: figures, the line under them, and the lists with their count."""
    out = {}
    said_once = 'Weak visibility: 1 or 2. Not visible: 0. '  # what the words mean, not how many there are
    text = page.split('<main', 1)[1]
    pairs = [(b, a) for a, b in re.findall(r'<dt>(.*?)</dt><dd[^>]*>(\d+)</dd>', text)]
    pairs += [(b, a) for a, b in re.findall(r'<summary><h2>(.*?)</h2><span class="mid">(\d+)</span>', text)]
    for n, label in pairs:
        out.setdefault(said(label), set()).add(int(n))
    for label in LABELS.values():
        for n in re.findall(rf'\b{re.escape(label)}:? (\d+)\b', apart(page).replace(said_once, '')):
            out.setdefault(label, set()).add(int(n))
    return out


def test_the_same_label_has_the_same_number_on_the_map_and_in_every_report(client):
    """Visible 430 on the Map is Visible 430 in the report. By hand, of the four techniques: the rule for T1059.001 runs on the workstations
    only and the one for T1003.001 on every machine but the kiosks have no log; T1105 only records; no rule names T1547.001."""
    three_groups(client)
    save_rules = [*rulesets.read(common.S(), 'my-rules'), {**rule('No score yet', 'T1053.005', -1)}]
    rulesets.save(common.S(), save_rules, 'x')
    home = calculate(client, 'three')
    url = html.unescape(re.search(r'href="([^"]+)" id="map-table"', home.text)[1])
    filters = dict(
        re.findall(
            r'<option value="(\w+)"[^>]*>[^<(]*\((\d+)\)',
            client.get(url).text.split('name="show"')[1].split('</select>')[0],
        )
    )
    on_map = {k: int(filters[k]) for k in LABELS if k in filters}
    on_map |= {
        k: int(shown(home, k)) for k in ('well', 'little', 'dark', 'with_rule', 'some', 'cannot', 'records', 'no_score')
    }
    assert on_map['records'] == on_map['no_score'] == 1 and on_map['with_rule'] == 2 and on_map['no_rule'] > 100
    report = report_of(client).text
    in_report = numbers_of(report)
    on_map['part'] = 2
    for key, label in LABELS.items():
        assert in_report.get(label) == {on_map[key]}, (label, in_report.get(label), on_map[key])
    # and the lists add up; of "Rules without logs" only what stands in no other list counts
    lists = [
        int(n)
        for n in re.findall(
            r'(?:Visible, no rule|Rule on some machines|Records only|Rule without score|Not visible|With a rule[^:]*): (\d+)\.',
            apart(part(report, 'numbers')),
        )
    ]
    every, also = re.search(
        r'Rules without logs: (\d+)\. Of these, also in a list above: (\d+)\.', apart(part(report, 'numbers'))
    ).groups()
    assert sum(lists) + int(every) - int(also) == int(shown(home, 'techniques'))

    # an assessment: its result and its report
    aid, result = result_of(client)
    sheet = client.get(
        client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'].split('?')[0] + '/preview'
    )
    for key in ('well', 'little', 'dark', 'with_rule', 'some', 'cannot', 'records'):
        assert shown(sheet, key) == shown(result, key), key
    of_result = {
        said(a): int(b)
        for a, b in re.findall(r'>([^<>]*?) (\d+)</a>', result.text.split('aria-label="Show"')[1].split('</span>')[0])
    }
    gaps = apart(sheet.text.split('id="r-gaps"')[1])
    assert f'Visible, no rule: {of_result["Visible, no rule"]}.' in gaps, gaps[:300]


def test_the_report_of_an_assessment_shows_the_best_machine_group_as_the_result_does(client):
    three_groups(client)
    aid, result = result_of(client)
    url = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'].split('?')[0]
    sheet = client.get(f'{url}/preview').text
    body, maps = sheet.split('id="r-maps"')
    best = dict(re.findall(r'data-k="best_visibility" data-t="(T[\d.]+)">(\d)<', body))
    squares_ = dict(re.findall(r'<a class="kc[^"]*" href="#(T[\d.]+)".*?class="vn-of"[^>]*>(\d)<', result.text))
    assert best == squares_ and set(best) == set(IDS)
    drawn = maps.split('k-v">')[1].split('k-d">')[0]
    assert dict(re.findall(r'data-id="(T[\d.]+)" data-value="(\d)"', drawn)) == best
    for value in set(best.values()):
        assert re.search(rf'>{value} \w+ · \d+% · {list(best.values()).count(value)} of 4<', drawn), value
    # DeTT&CT's number for all machine groups together is one column of the appendix, and the same as on the result
    together = {t: shown(sheet, 'visibility', t, 'r-detection-details') for t in IDS}
    assert together == {t: shown(result, 'visibility', t) for t in IDS}
    assert 'All machines together' in body.split('id="r-detection-details"')[1] and maps.count('matrix-svg') == 3
    assert not re.search(r'(?<![\w-])-1(?!\d)', said(re.sub(r'(?s)<style.*?</style>', '', sheet)))
    # what to do first names its techniques, with the number of published rules
    first = said(body.split('id="p1-team"')[1].split('</section>')[0])
    assert re.search(r'Registry Run Keys / Startup Folder \(T1547\.001\), \d+ published rules', first), first
