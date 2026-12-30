"""Rule sources and plugins: the interface, its isolation, Splunk as the second source, the platform filter."""

import csv
import html
import io
import os
import re

import pytest

from kashif.engine.attack import attack
from kashif.services import checklist as ckl
from kashif.services import plugins, rule_sources, splunk
from kashif.storage import prefs
from kashif.web import common
from tests.conftest import CORE
from tests.oracles import old_checklist as checklist

H = checklist.HEAD
SHARED = 'c0a7a8a0-0000-4000-8000-00000000000'
EXAMPLE = """
KASHIF_INTERFACE = 1
RULES = [{'id': 'ID01', 'title': 'Acme macro rule', 'techniques': ['T1566.001'], 'platforms': [], 'logs': 'Mail gateway',
          'level': 'high', 'description': '=1+1 is text'}]
def register(kashif):
    kashif.add(kashif.RuleSource(id='acme', name='Acme', ref='Acme', licence='Own rules', commit='2026-12',
                                 url='https://example.com', rules=lambda core: RULES, mark=' (Acme)'))
    kashif.add(kashif.Query(id='acme-quality', name='Data quality', product='Acme SIEM', text='search *',
                            columns={'hosts_seen': 'devices reporting', 'hosts_all': 'devices expected'}))
""".replace('ID0', SHARED)


@pytest.fixture(autouse=True)
def registry(monkeypatch):
    """Every test starts with Kashif's own sources and leaves them as they were."""
    plugins.rule_sources()  # loads them on first use
    monkeypatch.setattr(plugins, '_items', {k: dict(v) for k, v in plugins._items.items()})
    monkeypatch.setattr(plugins, '_problems', {})
    yield
    rule_sources._index.cache_clear()


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    """Install a plugin module the way an administrator does: a file on the machine, named in KASHIF_PLUGINS."""

    def install(name, code):
        (tmp_path / f'{name}.py').write_text(code)
        monkeypatch.syspath_prepend(str(tmp_path))
        return name

    return install


def table(client, source=None):
    """A checklist as earlier versions made it (they still upload)."""
    return checklist.table(source)


def upload(client, lines):
    buf = io.StringIO()
    csv.writer(buf).writerows(lines)
    r = client.post('/rules/upload', files={'file': ('register.csv', buf.getvalue().encode())})
    assert r.status_code == 200, re.sub(r'<[^>]+>', ' ', r.text)[-900:]
    token = re.search(r'/rules/upload/([A-Za-z0-9_-]+)', r.text).group(1)
    assert client.post(f'/rules/upload/{token}', follow_redirects=False).status_code == 303
    return common.my_rules('my-rules')


def mark(row, system='SIEM'):
    return ['yes', row[1], system, *row[3:]]


def col(name):
    return H.index(name)


# ------------------------------------------------------------------ Splunk
def test_splunk_rules_fit_attack_18_1():
    s = rule_sources.get('splunk')
    rules = rule_sources.index(CORE, s)['rules']
    att = attack(CORE)
    ids = {t for r in rules for t in r['techniques']}
    assert len(rules) == 1975 and len(ids) == 348 and not ids - set(att.techniques)
    assert not any('deprecated' in r['path'] for r in rules)
    assert {r['type'] for r in rules} == {'TTP', 'Anomaly', 'Hunting', 'Correlation'}
    assert not any(r['level'] for r in rules)  # not translated into Sigma levels
    assert {p for r in rules for p in r['platforms']} <= set(attack_platforms(att))
    assert plugins.problems() == []


def attack_platforms(att):
    return {p for t in att.techniques.values() for p in t.get('platforms') or []}


@pytest.mark.parametrize(
    'sources, want',
    [
        (['Sysmon EventID 1', 'Windows Event Log Security 4688', 'CrowdStrike ProcessRollup2'], ['Windows']),
        (['Sysmon for Linux EventID 1'], ['Linux']),
        (['Sysmon EventID 1 AND Sysmon EventID 11'], ['Windows']),
        (['AWS CloudTrail'], ['IaaS']),
        (['Azure Active Directory Update user'], ['Identity Provider', 'Office Suite']),
        ([], []),
        (['CrowdStrike ProcessRollup2'], []),  # an agent for several systems
        (['Sysmon EventID 3', 'Suricata'], []),  # one source does not tell: not stated, so never hidden
    ],
)
def test_splunk_platform_from_its_data_sources(sources, want):
    assert splunk.platforms(sources) == want


def test_rules_without_a_platform_are_shown_as_not_stated():
    att, s = attack(CORE), rule_sources.get('splunk')
    unknown = [r for r in rule_sources.index(CORE, s)['rules'] if not r['platforms']]
    no_source = [r for r in unknown if not r['logs']]
    assert len(no_source) > 100
    rows = checklist.rows(CORE, att, list(att.techniques), ['Linux'], sources=[s])  # an environment they do not match
    listed = {r['note']: r for r in rows}
    for r in unknown:
        assert listed[f'Splunk {r["id"]}']['platform'] == 'platform not stated', r['title']


# ------------------------------------------------------------------ choice of sources
def test_sigma_alone_until_the_user_chooses(client):
    page = html.unescape(client.get('/sigma?t=T1059.001').text)
    assert re.search(r'value="sigma" checked', page) and re.search(r'value="splunk" ?>', page)
    r = client.post('/sigma/sources', data={'t': 'T1059.001', 'source': ['sigma', 'splunk']}, follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'] == '/sigma?t=T1059.001'
    assert 'class="source-splunk"' in client.get(r.headers['location']).text
    assert prefs.load(common.S())['rule_sources'] == ['sigma', 'splunk']
    assert [s.id for s in rule_sources.chosen(common.S())] == ['sigma', 'splunk']


def test_same_title_and_same_id_in_two_sources_stay_two_rows(client):
    both = [rule_sources.index(CORE, rule_sources.get(x))['rules'] for x in ('sigma', 'splunk')]
    titles = {r['title'].lower() for r in both[0]} & {r['title'].lower() for r in both[1]}
    ids = {r['id'] for r in both[0]} & {r['id'] for r in both[1]}
    assert titles and ids
    t = table(client, source=['sigma', 'splunk'])
    same = [r for r in t[1:] if r[1].lower().removesuffix(' (splunk)') in titles or r[5].split()[-1] in ids]
    assert len(same) == 2 * len(titles | {r['title'].lower() for r in both[0] if r['id'] in ids})
    rules = upload(client, [H, *(mark(r[: len(H)]) for r in same)])  # all of them on the same system
    assert len(rules) == len(same) and {r['note'] for r in rules} == {r[5] for r in same}
    again = table(client, source=['sigma', 'splunk'])
    assert {r[5] for r in again if r[0] == 'yes'} == {r[5] for r in same}


def test_checklist_with_one_source_keeps_rules_marked_from_the_other(client):
    t = table(client, source=['sigma', 'splunk'])
    pick = [next(r for r in t if r[col('kind')] == k) for k in ('Sigma rule', 'Splunk rule')]
    before = upload(client, [H, *(mark(r[: len(H)]) for r in pick)])
    assert len(before) == 2
    only = table(client, source=['sigma'])
    row = next(r for r in only if r[5] == pick[1][5])
    assert row[0] == 'yes' and row[col('kind')] == checklist.OWN  # still there, as a rule of the user's
    assert upload(client, [r[: len(H)] for r in only]) == before
    # also when the row is not in the file at all
    assert upload(client, [r[: len(H)] for r in only if r[5] != pick[1][5]]) == before


def test_marked_rule_the_platform_filter_hides_stays_marked(client):
    """The platform filter never causes a removal."""
    cloud = [r for r in table(client, source=['sigma', 'splunk']) if r[col('platform')] == 'IaaS']
    pick = [next(r for r in cloud if r[col('kind')] == k) for k in (checklist.AN, 'Sigma rule', 'Splunk rule')]
    before = upload(client, [H, *(mark(r[: len(H)]) for r in pick)])
    assert len(before) == 3
    # from now on the environment has Windows machines only
    text = (
        'version: 1.1\nfile_type: data-source-administration\nname: x\nsystems:\n'
        '  - applicable_to: all\n    platform: [Windows]\ndata_sources: []\n'
    )
    common.store().create('windows-only', text, 'test')
    newer = table(client, source=['sigma', 'splunk'])
    shown = [r for r in newer[1:] if r[col('platform')] == 'IaaS']
    assert len(shown) == 3 and all(r[0] == 'yes' for r in shown)  # the marked ones, and no other cloud rule
    assert {r[col('kind')] for r in shown} == {r[col('kind')] for r in pick}
    assert upload(client, [r[: len(H)] for r in newer]) == before
    # a checklist made without those rows (an older Kashif, or rows the user deleted) removes nothing either
    assert upload(client, [H, mark(next(r for r in newer[1:] if r[0] != 'yes')[: len(H)])])[:3] == before


def test_a_note_that_only_starts_like_a_reference_is_the_users_own():
    rule = lambda note: {'name': 'x', 'system': 'SIEM', 'techniques': ['T1059.001'], 'score': 1, 'note': note}
    assert ckl.ref_of(rule('Splunk correlation search')) == ''
    assert ckl.ref_of(rule(f'Splunk {SHARED}1 tuned')) == f'Splunk {SHARED}1'
    assert ckl.ref_of(rule('SigmaHQ abc')) == 'SigmaHQ abc'
    two = [rule('Splunk saved search'), {**rule('Splunk saved search'), 'name': 'y'}]
    assert len(ckl.sync(two[:1], two[1:], [])[0]) == 2  # not taken for the same rule


# ------------------------------------------------------------------ plugins
def test_a_new_source_is_one_module(client, plugin):
    assert plugins.load(plugin('acme_rules', EXAMPLE)) and plugins.problems() == []
    assert 'value="acme"' in client.get('/sigma').text and 'Own rules' in client.get('/settings').text
    t = table(client, source=['acme'])
    row = next(r for r in t if r[col('kind')] == 'Acme rule')
    assert row[1] == 'Acme macro rule (Acme)' and row[col('level')] == 'high'
    assert row[col('what to look for')] == '=1+1 is text' and row[col('platform')] == 'platform not stated'
    assert upload(client, [H, mark(row[: len(H)])])[0]['note'] == f'Acme {SHARED}1'
    page = client.get('/sigma?t=T1566.001&source=acme&source=sigma').text
    assert 'Acme macro rule' in page and 'class="source-acme"' in page and 'class="source-sigma"' in page
    # the kind "query": a text and a column mapping, kept for later
    q = plugins.queries()[0]
    assert q.text == 'search *' and q.columns['hosts_all'] == 'devices expected'


def test_removed_plugin_leaves_its_rules_as_the_users_own(client, plugin):
    plugins.load(plugin('acme_rules', EXAMPLE))
    row = next(r for r in table(client, source=['acme']) if r[col('kind')] == 'Acme rule')
    before = upload(client, [H, mark(row[: len(H)])])
    client.post('/sigma/sources', data={'source': ['sigma', 'acme']})
    del plugins._items[plugins.RuleSource]['acme']
    t = table(client, source=['sigma'])
    assert next(r for r in t if r[0] == 'yes')[col('kind')] == checklist.OWN
    assert upload(client, [r[: len(H)] for r in t]) == before
    client.post('/sigma/sources', data={'source': ['sigma']})
    assert prefs.load(common.S())['rule_sources'] == ['sigma', 'acme']  # chosen again when the plugin is back


BROKEN = {
    'does not import': 'import no_such_module_anywhere',
    'stops the program': 'KASHIF_INTERFACE = 1\nimport sys\nsys.exit(3)',
    'fails half way': EXAMPLE + '    raise RuntimeError("half way")\n',
    'takes a used name': EXAMPLE.replace("'Acme'", "'Splunk'"),
    'has no register': 'KASHIF_INTERFACE = 1',
    'syntax error': 'def (',
}


@pytest.mark.parametrize('why', BROKEN)
def test_broken_plugin_is_left_out_and_named(client, plugin, monkeypatch, why):
    name = plugin('broken_' + re.sub(r'\W', '_', why), BROKEN[why])
    monkeypatch.setenv('KASHIF_PLUGINS', f'{name}, {plugin("acme_good_" + re.sub(r"\W", "_", why), EXAMPLE)}')
    monkeypatch.setattr(plugins, '_items', {k: {} for k in plugins.KINDS})
    plugins.load_all()
    assert [s.id for s in plugins.rule_sources()] == ['sigma', 'splunk', 'acme']  # the ones after it still load
    assert [n for n, _ in plugins.problems()] == [name] and 'could not be loaded' in plugins.problems()[0][1]
    for url in ('/settings', '/sigma?t=T1566.001'):
        r = client.get(url)
        assert r.status_code == 200 and 'id="plugin-problems"' in r.text and name in r.text, url


@pytest.mark.parametrize('version, says', [('KASHIF_INTERFACE = 2', 'version 2'), ('', 'does not say')])
def test_plugin_for_another_interface_version_is_refused(client, plugin, version, says):
    name = plugin(f'other_version_{len(version)}', EXAMPLE.replace('KASHIF_INTERFACE = 1', version))
    assert not plugins.load(name)
    text = dict(plugins.problems())[name]
    assert says in text and 'this Kashif has version 1' in text and 'not loaded' in text
    assert rule_sources.get('acme') is None and text in html.unescape(client.get('/settings').text)


def test_source_that_fails_later_or_gives_bad_rules(client, plugin):
    fails = EXAMPLE.replace('lambda core: RULES', 'lambda core: 1 / 0')
    assert plugins.load(plugin('acme_fails', fails))
    t = table(client, source=['sigma', 'acme'])
    assert {r[col('kind')] for r in t[1:]} == {checklist.AN, 'Sigma rule'}
    assert 'Its rules could not be read' in dict(plugins.problems())['Acme']
    assert client.get('/sigma?t=T1566.001&source=acme').status_code == 200
    for kind in plugins._items.values():
        for x in [x for x in kind if x.startswith('acme')]:
            del kind[x]
    bad = f"[*RULES, None, {{'id': 'x'}}, {{**RULES[0], 'id': '{SHARED}2', 'techniques': 'T1059'}}]"
    plugins.load(plugin('acme_bad_rows', EXAMPLE.replace('lambda core: RULES', f'lambda core: {bad}')))
    assert len([r for r in table(client, source=['acme'])[1:] if r[col('kind')] == 'Acme rule']) == 1
    assert '3 of its rules' in dict(plugins.problems())['Acme']


def test_missing_splunk_data_does_not_stop_kashif(tmp_path):
    s = rule_sources.get('splunk')
    assert rule_sources.index(str(tmp_path), s) == {'rules': [], 'by_tech': {}}
    assert 'collect_core.py' in dict(plugins.problems())['Splunk']


def test_no_page_takes_plugin_code(client):
    from kashif.main import app

    paths = {r.path for r in app.routes if hasattr(r, 'path')}
    assert not [p for p in paths if 'plugin' in p]
    assert 'cannot be uploaded here' in client.get('/settings').text


def test_rule_view_stays_inside_its_source(client):
    s = rule_sources.get('splunk')
    r = rule_sources.index(CORE, s)['rules'][0]
    page = client.get('/sigma/rule', params={'source': 'splunk', 'path': r['path']})
    assert page.status_code == 200 and 'mitre_attack_id' in page.text and 'Splunk 8c50bca' in page.text
    raw = client.get('/sigma/rule/raw', params={'source': 'splunk', 'path': r['path']})
    assert raw.content == open(os.path.join(CORE, 'splunk', r['path']), 'rb').read()
    for source, path in (('splunk', '../manifest.yaml'), ('splunk', '../sigma/' + 'x.yml'), ('nope', r['path'])):
        assert client.get('/sigma/rule', params={'source': source, 'path': path}).status_code == 404
