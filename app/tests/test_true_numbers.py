"""No headline says more than its map, no percentage says "all" or "nothing" when it is not, one thing is not in the plural, and a
published rule is an idea and never one of my rules."""

import html
import re

import pytest

from kashif.services import lightmap, matrix, percent, presets, rule_sources, states
from kashif.web import common
from tests.conftest import CORE
from tests.shown import shown
from tests.test_map import calculate, set_of, two_groups


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def words(page):
    return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', page)).split())


def heading(page):
    return re.sub(r' ([.,])', r'\1', words(re.search(r'<h1.*?</h1>', page, re.S).group(0)))


# ---------------------------------------------------------------- A1: seen on some machine groups only
def test_the_headline_says_how_many_are_seen_on_some_machine_groups_only(client):
    two_groups(client)
    page = calculate(client).text
    n = {k: int(shown(page, k)) for k in ('well', 'little', 'some', 'techniques')}
    assert 0 < n['some'] <= n['well'] + n['little']
    link = html.unescape(re.search(r'id="map-table"|href="([^"]+)" id="map-table"', page).group(1))
    table = client.get(link).text
    assert {k: int(shown(table, k)) for k in n} == n
    # DeTT&CT’s one score for all machine groups together can be 0 where one group sees a little: the table says how many
    lost = n['well'] + n['little'] - int(shown(table, 'techniques_seen').split()[0])
    assert not lost or f'Score 0 for all machine groups together, weak on one group: {lost}' in words(table)


def test_with_one_machine_group_the_headline_has_no_such_part(client):
    set_of(client)
    assert 'data-k="some"' not in calculate(client).text


# ---------------------------------------------------------------- A2: 100% is everything, 0% is nothing
@pytest.mark.parametrize(
    ('part', 'whole', 'says'),
    [
        *((471, 472, '99.8%'), (472, 472, '100%'), (0, 472, '0%'), (1, 472, '0.2%'), (1, 2, '50%')),
        *((9999, 10000, 'more than 99%'), (1, 10000, 'less than 1%'), (199, 200, '99.5%'), (1, 200, '0.5%')),
        (0, 0, 'nothing to count'),
    ],
)
def test_only_everything_is_100_and_only_nothing_is_0(part, whole, says):
    assert percent.of(part, whole) == says


def test_for_every_part_of_472_the_words_keep_the_number_and_never_overstate():
    for whole in (3, 172, 472):
        for part in range(whole + 1):
            says = percent.of(part, whole)
            assert (says == '100%') == (part == whole) and (says == '0%') == (part == 0), (part, whole, says)
            if says[:-1].isdecimal():
                assert int(says[:-1]) == round(100 * part / whole)


def test_an_average_is_100_only_when_every_score_is_the_highest():
    assert percent.average(100, [4] * 300 + [3], 4) == '99.9%' and percent.average(100, [4, 4], 4) == '100%'
    assert percent.average(0, [-1, 0], 5) == '0%' and percent.average(0, [-1] * 300 + [1], 5) == '0.1%'
    assert percent.average(None, [], 4) == 'nothing to count' and percent.average(58, [2, 3], 4) == '58%'


def test_the_pages_of_a_map_show_no_false_100(client, monkeypatch):
    """471 of 472: on the table, on the page of the run and in both lists."""
    set_of(client)
    calculate(client)
    run = lightmap.find(common.S(), 'head-office').done['id']
    path = f'{common.S().data}/runs/{run}/output/coverage.json'
    import json

    with open(path) as f:
        res = json.load(f)
    res['totals'] |= {'visible_all': 471, 'techniques_all': 472, 'pct_all': 100}
    with open(path, 'w') as f:
        json.dump(res, f)
    for url in (f'/coverage/result/{run}', f'/runs/{run}'):
        assert shown(client.get(url).text, 'techniques_seen_pct') == '99.8%', url


def test_every_percentage_goes_through_one_place():
    """A template or a service that puts % behind a number itself can say 100% too early."""
    import pathlib

    root = pathlib.Path(common.PKG_DIR)
    for f in [*root.glob('templates/*.html'), *root.glob('services/*.py'), *root.glob('web/*.py')]:
        if f.name in ('percent.py', 'numbers.py', 'parts.html'):
            continue
        text = re.sub(r'style="width: \{\{.*?\}\}%"', '', f.read_text())  # the length of a bar is no text
        assert not re.search(r"\}\}%|~ ?'%'|[a-z\])]\}%", text), f.name


# ---------------------------------------------------------------- A3: one is one
def test_one_technique_is_not_in_the_plural():
    scale = [{'value': v, 'name': str(v)} for v in (4, 3, 2, 1, 0)]
    row = {'id': 'T1486', 'name': 'Data Encrypted for Impact', 'tactic': 'Impact', 'value': 4}
    assert '1 of 1 technique<' in matrix.svg('', '', [row], scale, 'v', 4, 'visibility')
    one = common.templates.env.from_string('{{ n }} technique{{ n|s }}').render
    assert [one(n=n) for n in (0, 1, 2)] == ['0 techniques', '1 technique', '2 techniques']


def test_no_page_puts_a_plural_behind_a_number_without_looking_at_it():
    import pathlib

    root = pathlib.Path(common.PKG_DIR) / 'templates'
    nouns = 'techniques|rules|groups|ways|logs|kinds|questions|assessments|entries|rows|squares|calculations'
    for f in root.glob('*.html'):
        hit = re.search(r'\}\}(?:</[a-z]+>)* (?:parent )?(?:' + nouns + r')\b(?![{-])', f.read_text())
        # "the 5 rows": only where more than one is certain
        assert not hit or f.name in MORE_THAN_ONE, (f.name, f.read_text()[max(hit.start() - 90, 0) : hit.end() + 20])


# one has its own sentence there, or cannot be: a long list, "1 of 3 groups", more than the first few
MORE_THAN_ONE = {
    'ds_detail.html',
    'home.html',
    'review.html',
    'rules_upload.html',
    'threat_view.html',
    'wz_detection.html',
    'wz_threat_view.html',
}


# ---------------------------------------------------------------- B6, B7: the page of one set of log sources
def test_a_product_has_one_name_on_the_pages_and_the_file_keeps_its_own(client):
    set_of(client, preset='WinEventLog:Security')
    before = common.store().read('head-office')
    page = client.get('/datasources/head-office').text
    assert 'WinEventLog:Security' in before and 'Windows Security log' not in before
    assert 'Windows Security log <span class="id mid">WinEventLog:Security</span>' in page
    assert '<option value="Windows Security Log">Windows Security log</option>' in page
    assert presets.product_name('m365:defender') == 'Microsoft Defender XDR'
    for _, items in presets.suggest.curated_products():
        for name in items:
            same = [v for v in presets.PLAIN.values() if v.casefold() == presets.product_name(name).casefold()]
            assert not same or presets.product_name(name) == same[0], name  # never two spellings of one name
    assert common.store().read('head-office') == before


def test_keeping_every_starting_score_asks_first(client):
    set_of(client)
    page = client.get('/datasources/head-office').text
    ask = page.split('id="keep-all"')[1].split('</details>')[0]
    assert 'Mark 2 logs as reviewed?' in words(ask)
    assert ask.index('</summary>') < ask.index('name="keep" value="all"')  # the button stands behind the question
    assert page.count('name="keep" value="all"') == 1


# ---------------------------------------------------------------- B11: published rules beside what no rule of mine names
def no_rule_page(client):
    set_of(client)
    calculate(client)
    done = lightmap.find(common.S(), 'head-office').done
    return done, f'/coverage/result/{done["id"]}?show=no_rule'


def test_seen_without_a_rule_shows_the_published_sigma_rules(client):
    _, url = no_rule_page(client)
    page = client.get(url).text
    heads = re.findall(r'<th[^>]* scope="col">([^<]*)</th>', page.split('id="techniques"')[1].split('</thead>')[0])
    assert heads == ['Technique', 'Visibility', 'Logs', 'Missing logs', 'Published rules', 'Groups']
    says = 'Published rules: not tested. Check the log each one needs.'
    assert says in words(page) and page.index('id="published-says"') < page.index('id="techniques"')
    index = rule_sources.index(CORE, rule_sources.get('sigma'))['by_tech']
    cells = dict(re.findall(r'data-k="published_rules" data-t="([^"]+)"[^>]*>([^<]*)<', page))
    assert len(cells) == int(shown(page, 'well')) + int(shown(page, 'little')) and '0' in cells.values()
    for tid, says in cells.items():
        n = len(index.get(tid, []))
        assert says == str(n), tid
    tid = next(t for t, x in cells.items() if x != '0')
    link = html.unescape(re.search(rf'href="([^"]+)" data-k="published_rules" data-t="{tid}"', page).group(1))
    assert shown(client.get(link).text, 'published_rules', tid) == cells[tid].split()[0]


def test_only_that_view_has_the_column(client):
    _, url = no_rule_page(client)
    for show in ('', 'you_see', 'dark', 'watch'):
        page = client.get(url.replace('no_rule', show)).text
        assert '>Published rules</th>' not in page and 'published-says' not in page, show


def test_a_published_rule_changes_no_number_and_no_state(client, monkeypatch):
    done, url = no_rule_page(client)
    counts = lambda: states.count(states.of_view(lightmap.view(common.S(), done, []), []).values())
    page, before = client.get(url).text, counts()
    assert before['watch'] == before['records'] == 0 and before['no_rule'] == before['you_see'] > 0
    options = lambda text: re.findall(r'<option value="[a-z_]+"[^>]*>[^<]*\((\d+)\)</option>', text)
    monkeypatch.setattr(rule_sources, 'index', lambda core, source: {'rules': [], 'by_tech': {}})
    without = client.get(url).text
    assert counts() == before and options(without) == options(page) and heading(without) == heading(page)
    # without the rules on this machine the page is as it was: its two columns and no word about published rules
    assert '>Published rules</th>' not in without and '<th scope="col">Rule</th>' in without


def test_a_second_page_waits_for_the_rules_and_does_not_read_them_again():
    import threading

    reads, started = [], threading.Event()

    def rules(core):
        reads.append(1)
        started.set()
        threading.Event().wait(0.2)
        return []

    source = rule_sources.plugins.RuleSource(
        id='slow', name='Slow', ref='Slow', licence='', commit='', url='', rules=rules
    )
    both = [threading.Thread(target=rule_sources.index, args=('nowhere', source)) for _ in range(3)]
    for t in both:
        t.start()
    for t in both:
        t.join()
    assert len(reads) == 1
