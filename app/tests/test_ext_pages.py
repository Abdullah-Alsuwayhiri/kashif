"""The pages of the other reports, as a walk with the plugin in examples/plugins/hello-report. Invented data."""

import csv
import io
import os
import re
import shutil

import pytest

from kashif.config import Settings
from kashif.services import rulesets
from kashif.services.ext import response, results, runner
from kashif.storage import items
from kashif.web import common
from tests.shown import said
from tests.test_ext_registry import plugin
from tests.test_no_internet import LOADS
from tests.test_numbers import SRV, SYSMON, WS, _wait, logs, rule  # noqa: F401 (_wait is a fixture)
from tests.test_techview import map_run

HERE = os.path.dirname(os.path.dirname(__file__))
HELLO = next(
    (
        p
        for r in (os.path.dirname(HERE), HERE)
        if os.path.isdir(p := os.path.join(r, 'examples', 'plugins', 'hello-report'))
    ),
    '',
)
TOYS = os.path.join(os.path.dirname(__file__), 'plugins')
FORM = {'logs': 'logs', 'rules': 'my-rules'}


@pytest.fixture
def own(client, tmp_path, monkeypatch):
    """hello-report and three toys, as plugins that come with Kashif, and a small environment."""
    if not HELLO:
        pytest.skip('examples/ is not part of the image')
    root = tmp_path / 'own'
    shutil.copytree(HELLO, root / 'hello-report')
    for toy in ('prints', 'says-no', 'not-json'):
        shutil.copytree(os.path.join(TOYS, toy), root / toy)
    monkeypatch.setattr(Settings, 'plugin_dirs', property(lambda s: {'builtin': str(root), 'external': ''}))
    logs([WS, SRV], {n: ['workstations', 'servers'] if n in SYSMON[:2] else ['workstations'] for n in SYSMON})
    set_rules(3)
    return root


def set_rules(score):
    rulesets.save(common.S(), [rule('PS', 'T1059.001', score), rule('Dump', 'T1003.001', 2, 'workstations')], 'x')


def make(client, name='hello-report', form=FORM):
    return client.post(f'/other-reports/{name}', data=form)


def test_the_walk(client, own, monkeypatch):
    # without a map the plugin says what is missing, and the page says how to get one
    start = client.get('/other-reports/hello-report').text
    assert 'id="no-scores"' in start and 'Data it reads' in start
    r = make(client)
    assert r.status_code == 422 and 'No map for these log sources' in r.text and not results.listing(common.S())
    map_run(client, 'logs')
    assert 'id="no-scores"' not in client.get('/other-reports/hello-report').text
    r = make(client)
    assert r.status_code == 200 and re.search(r'/other-reports/results/hello-report\.\d{8}-\d{6}-1$', str(r.url))
    at, name = str(r.url), str(r.url).rsplit('/', 1)[1]
    wrote = re.search(r'The plugin wrote this at [\d:.]+', r.text)[0]
    assert '3 Good' in said(r.text) and re.search(
        r'that a rule names\s*2\s*Technique', said(re.sub(r'(?=<)', ' ', r.text))
    )

    # opened again: nothing runs, the same words
    real = runner.run
    monkeypatch.setattr(runner, 'run', lambda *a: pytest.fail('it ran again'))
    assert wrote in client.get(at).text and 'id="changed-since"' not in client.get(at).text
    page = client.get('/reports').text
    assert f'/other-reports/results/{name}"' in page and 'Outdated' not in said(page.split('<main')[-1])

    # print, HTML and the PDF address (Lite: the page for printing) have the same content as the page
    def body(html):  # the words of the report, without the link to its file
        text = said(re.search(r'(?s)<section id="part-.*</section>', html)[0])
        return re.sub(r'\s', '', text.replace('Download table (CSV)', ''))

    export = client.get(f'{at}/export.html')
    assert 'attachment' in export.headers['content-disposition'] and not LOADS.search(export.text)
    for x in (export, client.get(f'{at}/print'), client.get(f'{at}/export.pdf')):
        assert body(x.text) == body(client.get(at).text) and re.search(
            r'Logs: logs · Rules: my-rules · .*\d{4}', said(x.text)
        )

    # the file has the values Kashif wrote
    rows = list(csv.reader(io.StringIO(client.get(f'{at}/files/named-techniques.csv').text.lstrip('\ufeff'))))
    assert rows[0] == ['ID', 'Technique', 'Visibility', 'Score of the rule'] and len(rows) == 3
    assert next(r for r in rows if r[0] == 'T1059.001')[3] == '3 Good'
    assert client.get(f'{at}/files/other.csv').status_code == 404

    # a rule changes: the page says so and still shows the old value
    set_rules(5)
    page = client.get(at).text
    assert (
        'id="changed-since"' in page
        and re.search('Outdated: .*rules changed', said(page))
        and '3 Good' in said(page)
        and '5 Excellent' not in said(page)
    )
    assert 'Outdated' in said(client.get('/reports').text.split('<main')[-1])
    monkeypatch.setattr(runner, 'run', real)
    form = dict(
        re.findall(
            r'<input type="hidden" name="(\w+)" value="([^"]*)">',
            page[page.index('id="changed-since"') :].split('</form>')[0],
        )
    )
    assert form == FORM and '5 Excellent' in said(make(client, form=form).text)
    assert len(results.listing(common.S())) == 2

    # the Trash and back
    ask = client.get(f'/items/results/{name}/delete')
    assert 'Hello from a plugin' in ask.text
    client.post(f'/items/results/{name}/delete')
    assert client.get(at).status_code == 404 and len(results.listing(common.S())) == 1
    trash = client.get('/trash').text
    assert 'Hello from a plugin' in trash
    (entry,) = items.trash_list(common.S())
    assert str(client.post('/trash/restore', data={'id': entry['id']}).url) == at and wrote in client.get(at).text
    client.post(f'/items/results/{name}/delete')
    (entry,) = items.trash_list(common.S())
    assert 'no old versions' in client.get('/trash', params={'purge': entry['id']}).text
    client.post('/trash/purge', data={'id': entry['id']})
    assert not items.trash_list(common.S()) and not os.listdir(os.path.join(common.S().data, 'trash', 'results'))
    # none of it is in the history of the data folder
    files = common.store()._git('ls-files')
    assert 'plugin-results' not in files and 'trash/results' not in files
    assert 'plugin-results' not in common.store()._git('status', '--porcelain')


def test_what_goes_wrong_is_on_the_page_of_the_plugin(client, own, caplog):
    r = make(client, 'prints', {})
    assert r.status_code == 422 and 'stopped with an error' in r.text and 'the-marker-it-printed' in r.text
    assert 'marker' not in caplog.text and 'marker' not in client.get('/other-reports/prints').text
    assert 'says: There are no rules yet.' in make(client, 'says-no', {}).text
    assert 'not valid JSON' in make(client, 'not-json', {}).text
    r = make(client, form={'logs': 'nothing', 'rules': 'my-rules'})
    assert r.status_code == 422 and 'Choose log sources and a rule set.' in r.text
    assert not results.listing(common.S())


def test_an_answer_that_cannot_be_used_says_why(client, own):
    main = 'import kashif_plugin as k\nk.run(lambda p, d: k.answer("x", [k.section("a", "A", k.table("t3", [("t", "T", "technique")], [{"t": "T9999"}]))]))\n'
    plugin(own, 'wrong', main=main, name='Wrong')
    page = make(client, 'wrong', {}).text
    assert (
        '“Wrong” gave an answer Kashif cannot use: table “t3”, row 1, column “t”: “T9999” is not a technique.' in page
    )


def test_the_parameters_are_kept_and_checked(client, own):
    main = 'import kashif_plugin as k\nk.run(lambda p, d: k.answer("x", [k.section("a", "A", k.text(str(p)))]))\n'
    params = [
        {
            'name': 'pick',
            'type': 'choice',
            'label': 'Pick',
            'choices': [['a', 'The first'], ['b', 'The second']],
            'default': 'a',
        },
        {'name': 'n', 'type': 'number', 'label': 'How many', 'min': 1, 'max': 9, 'default': 3},
        {'name': 'f', 'type': 'flag', 'label': 'Long', 'default': True},
        {'name': 't', 'type': 'text', 'label': 'Words', 'default': 'hello'},
    ]
    plugin(own, 'asks', main=main, params=params)
    start = client.get('/other-reports/asks').text
    for part in (
        '<option value="a" selected>The first',
        'value="3" min="1" max="9"',
        'name="f" checked',
        'value="hello"',
    ):
        assert part in start
    r = make(client, 'asks', {'pick': 'b', 'n': '4', 't': 'x'})
    assert 'Pick: The second · How many: 4 · Long: no · Words: x' in said(r.text) and "'f': False" in response.plain(
        '', 'text', results.answer(common.S(), str(r.url).rsplit('/', 1)[1])['sections'][0]['blocks'][0]['text']
    )
    r = make(client, 'asks', {'pick': 'b', 'n': '10', 't': 'x'})
    assert (
        r.status_code == 422 and 'type a whole number from 1 to 9' in r.text and '<option value="b" selected>' in r.text
    )


def test_a_result_that_cannot_be_read_does_not_stop_the_list(client, own):
    root = os.path.join(common.S().plugin_results, 'hello-report')
    os.makedirs(os.path.join(root, '20260101-000000-1'))
    assert client.get('/reports').status_code == 200 and not results.listing(common.S())
    assert client.get('/other-reports/results/hello-report.20260101-000000-1').status_code == 422
    for bad in ('../x', 'hello-report.x', '%2e%2e.20260101-000000-1'):
        assert client.get(f'/other-reports/results/{bad}').status_code == 404
