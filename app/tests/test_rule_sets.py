"""Rule sets: one per assessment, scores kept per rule set, nothing lost when a set is changed, copied or renamed."""

import json
import os
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from kashif.engine import runs as runsmod
from kashif.main import app
from kashif.services import rulesets
from kashif.services import samples as smp
from kashif.services import techfiles as tf
from kashif.services import ways as wy
from kashif.services import wizard as wz
from kashif.storage import items as itm
from kashif.web import common
from tests.conftest import DETTECT, SAMPLES
from tests.formparse import form_fields
from tests.shown import said

IDS = ['T1059.001', 'T1204.002', 'T1566.001']
NOTE = 'A score that is set by hand stays with its rule set'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


@pytest.fixture
def c(data_dir):
    return TestClient(app)


def rule(name, tid, score, system='SIEM'):
    return {'name': name, 'system': system, 'techniques': [tid], 'score': score, 'note': '', 'applies_to': ['all']}


def logs(c, name='logs'):
    text = open(os.path.join(SAMPLES, 'sample-datasources-email.yaml')).read()
    common.store().create(name, text, 'test')
    return name


def assess(c, title, logs_name='logs'):
    r = c.post('/assess/new/build', data={'group_name': title, 'technique': IDS}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    assert c.post(f'/assess/{aid}/logs', data={'file': logs_name}, follow_redirects=False).status_code == 303
    return aid


def scores(aid):
    """{technique: (score, based on)} as step 3 shows them."""
    s = common.S()
    rows = wz.detection_rows(s, wz.get(s, aid), common.attack(s.core))
    return {r['id']: (r['parts'][0]['score'], list(r['parts'][0]['location'])) for r in rows}


def save(c, aid, by_hand=None):
    """Press Save on step 3; by_hand = {technique: score} changes the shown detection score first."""
    page = c.get(f'/assess/{aid}/detection')
    assert page.status_code == 200
    data = {}
    for k, v in form_fields(page.text, 'tech-form'):
        data.setdefault(k, []).append(v)
    for tid, score in (by_hand or {}).items():
        i = next(k for k, v in data.items() if k.endswith('-id') and v == [tid])[:-3]
        data[f'{i}-d-0-score'], data[f'{i}-d-0-note'] = [str(score)], ['checked by hand']
    assert c.post(f'/assess/{aid}/detection', data=data, follow_redirects=False).status_code == 303
    return wz.get(common.S(), aid)


def test_step_3_suggests_a_rule_set_and_shows_its_ways(client):
    """The set used last with these log sources, else the only one with rules; and only a suggestion."""
    logs(client)
    for name in ('customer-a', 'customer-b'):
        common.save_rules([], 'x', name)
    marked = lambda aid: re.findall(
        r'name="set" value="([^"]+)" required checked', client.get(f'/assess/{aid}/rules').text
    )
    one = assess(client, 'one')
    assert marked(one) == []  # nothing used yet, and no set has rules
    common.save_rules([rule('PS', 'T1059.001', 3)], 'x', 'customer-b')
    page = client.get(f'/assess/{one}/rules').text
    assert marked(one) == ['customer-b'] and 'the only one with rules' in page and 'not reviewed' in page
    assert not wz.get(common.S(), one).get('rules')  # only suggested
    ns = [w['way'] for w in wy.catalogue(common.S().core)['T1059.001']]
    rules = common.my_rules('customer-b')
    posted = {'T1059.001': [{'way': ns[0], 'choice': 'rule', 'rules': ['SIEM: PS']}]}
    out = wy.apply(common.S().core, common.attack(common.S().core), rules, {}, posted)
    common.save_rules(out.rules, 'x', 'customer-b', ways=out.ways)
    says = f'Ways: 1 of {len(ns)}'
    assert says in said(client.get(f'/assess/{one}/rules'))
    pick(client, one, 'customer-a')
    two = assess(client, 'two')
    assert (
        marked(two) == ['customer-a'] and 'used last with these log sources' in client.get(f'/assess/{two}/rules').text
    )


def pick(c, aid, name):
    r = c.post(f'/assess/{aid}/rules', data={'set': name})
    assert r.status_code == 200 and '/detection' in str(r.url)
    return r


def two_sets():
    common.save_rules([rule('A1', 'T1566.001', 3), rule('A2', 'T1204.002', 2)], 'A', 'set-a')
    common.save_rules([rule('B1', 'T1566.001', 1), rule('B2', 'T1059.001', 2)], 'B', 'set-b')


def test_scores_of_one_set_never_show_under_another(c):
    """The measured fault: with set B on the same log sources, two scores of set A were still used."""
    logs(c)
    two_sets()
    one = assess(c, 'one')
    # several sets: the user is asked, and told what happens to scores set by hand
    r = c.get(f'/assess/{one}/detection')
    assert str(r.url).endswith(f'/assess/{one}/rules') and NOTE in r.text and 'its scores are back' in r.text
    pick(c, one, 'set-a')
    save(c, one)
    two = assess(c, 'two')
    pick(c, two, 'set-b')
    assert scores(two) == {
        'T1059.001': (2, ['SIEM: B2']),
        'T1204.002': (-1, []),
        'T1566.001': (1, ['SIEM: B1']),
    }
    save(c, two)
    assert scores(one) == {'T1059.001': (-1, []), 'T1204.002': (2, ['SIEM: A2']), 'T1566.001': (3, ['SIEM: A1'])}
    assert common.tfstore().list() == ['logs', 'logs.set-a', 'logs.set-b'] or common.tfstore().list() == [
        'logs.set-a',
        'logs.set-b',
    ]


def test_changing_the_set_and_back_brings_the_scores_set_by_hand_back(c):
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-a')
    save(c, aid, {'T1059.001': 4})
    page = pick(c, aid, 'set-b')
    assert scores(aid)['T1059.001'] == (2, ['SIEM: B2'])
    assert '<b>set-b</b>' in page.text
    # the results on file were made with the other set: the page says so
    assert 'id="stale"' in c.get(f'/assess/{aid}/results').text
    r = c.get(f'/assess/{aid}/rules')
    assert NOTE in r.text and re.search(r'set-a.*?Saved scores for logs: 3', r.text, re.S)
    pick(c, aid, 'set-a')
    assert scores(aid)['T1059.001'][0] == 4
    save(c, aid)
    assert 'id="stale"' not in c.get(f'/assess/{aid}/results').text


def test_duplicate_copies_rules_and_scores_set_by_hand(c):
    logs(c)
    common.save_rules([rule('A1', 'T1566.001', 3)], 'A')
    aid = assess(c, 'one')
    save(c, aid, {'T1059.001': 4})
    r = c.post('/items/rules/my-rules/duplicate', follow_redirects=False)
    assert r.headers['location'] == '/rules?set=my-rules-copy'
    assert common.my_rules('my-rules-copy') == common.my_rules()
    two = assess(c, 'two')
    pick(c, two, 'my-rules-copy')
    assert scores(two)['T1059.001'][0] == 4 and scores(two)['T1566.001'] == (3, ['SIEM: A1'])
    fs = common.tfstore()
    assert fs.read('logs.my-rules-copy') == fs.read('logs')  # with notes and score history, byte for byte
    # from now on they are separate
    save(c, two, {'T1059.001': 1})
    assert scores(aid)['T1059.001'][0] == 4 and scores(two)['T1059.001'][0] == 1


def test_rename_moves_the_scores_and_the_assessments(c):
    logs(c)
    common.save_rules([rule('A1', 'T1566.001', 3)], 'A')
    aid = assess(c, 'one')
    save(c, aid, {'T1059.001': 4})
    r = c.post('/items/rules/my-rules/rename', data={'new': 'Customer A'}, follow_redirects=False)
    assert r.headers['location'] == '/rules?set=customer-a&renamed=my-rules'
    doc = wz.get(common.S(), aid)
    assert (doc['rules'], doc['techniques']) == ('customer-a', 'logs.customer-a')
    assert scores(aid)['T1059.001'][0] == 4
    r = c.get('/techniques/logs')  # the old address still opens it
    assert (r.status_code, r.url.path) == (200, '/techniques/logs.customer-a')
    assert '<b id="set-title">customer-a</b>' in c.get('/rules?set=my-rules').text
    # the log sources renamed: every technique file made from them follows
    c.post('/items/rules/customer-a/duplicate')
    itm.rename(common.S(), 'datasources', 'logs', 'plant')
    assert common.tfstore().list() == ['plant.customer-a', 'plant.customer-a-copy']
    assert wz.get(common.S(), aid)['techniques'] == 'plant.customer-a' and scores(aid)['T1059.001'][0] == 4


def test_deleted_set_takes_its_scores_to_the_trash_and_back(c):
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-a')
    run = save(c, aid, {'T1059.001': 4})['run']
    kept = common.tfstore().read('logs.set-a')
    page = c.get('/items/rules/set-a/delete').text
    assert '/assess/' in page and 'saved scores' in page and 'Restore' in page
    page = c.get('/items/rules/set-b/delete').text
    assert 'set-b' in page and '2 rules' in page
    c.post('/items/rules/set-a/delete')
    assert not common.tfstore().exists('logs.set-a') and 'with saved scores: logs' in c.get('/trash').text
    # never another set's rules without asking, although only one is left
    for step in ('detection', 'logs'):
        r = c.get(f'/assess/{aid}/{step}')
        assert str(r.url).endswith('/rules') and 'id="rules-gone"' in r.text, step
    assert c.get(f'/assess/{aid}/results').status_code == 200 and wz.get(common.S(), aid)['run'] == run
    assert c.post(f'/assess/{aid}/results').status_code == 200  # "run again" asks too
    # a new set of that name starts without the old scores
    assert c.post('/rules/new', data={'name': 'set-a'}, follow_redirects=False).status_code == 303
    pick(c, aid, 'set-a')
    assert scores(aid)['T1059.001'] == (-1, [])
    # the old one comes back beside it, with every score and its history
    c.post('/trash/restore', data={'id': itm.trash_list(common.S())[0]['id']})
    assert common.tfstore().read('logs.set-a-restored') == kept
    pick(c, aid, 'set-a-restored')
    assert scores(aid)['T1059.001'][0] == 4 and scores(aid)['T1566.001'] == (3, ['SIEM: A1'])


def test_deleted_my_rules_do_not_bring_old_scores_back(c):
    """The first set has no name in its score file, so it needs the same care."""
    logs(c)
    common.save_rules([rule('A1', 'T1566.001', 3)], 'A')
    aid = assess(c, 'one')
    save(c, aid, {'T1059.001': 4})
    kept = common.tfstore().read('logs')
    assert 'logs' in c.get('/items/rules/my-rules/delete').text
    c.post('/items/rules/my-rules/delete')
    assert not common.tfstore().exists('logs')
    common.save_rules([rule('N1', 'T1204.002', 2)], 'made again')
    assert 'Not calculated' in c.get(f'/assess/{aid}/detection').text  # opening it makes none
    page = c.post(f'/assess/{aid}/calculate', data={'then': 'detection'})
    assert scores(aid) == {'T1059.001': (-1, []), 'T1204.002': (2, ['SIEM: N1']), 'T1566.001': (-1, [])}
    assert page.status_code == 200
    # restored beside the new one; scores of both are apart
    c.post('/trash/restore', data={'id': itm.trash_list(common.S())[0]['id']})
    assert [x['name'] for x in rulesets.listing(common.S())] == ['my-rules', 'my-rules-restored']
    assert common.tfstore().read('logs.my-rules-restored') == kept


def test_only_set_deleted_and_restored(c):
    """No set is left: step 3 opens with empty scores and says where the old ones are. Restoring puts them back."""
    logs(c)
    common.save_rules([rule('A1', 'T1566.001', 3)], 'A')
    aid = assess(c, 'one')
    save(c, aid, {'T1059.001': 4})
    kept = common.tfstore().read('logs')
    c.post('/items/rules/my-rules/delete')
    page = c.get(f'/assess/{aid}/detection')
    assert 'id="rules-gone"' in page.text and common.tfstore().list() == []
    c.post(f'/assess/{aid}/calculate', data={'then': 'detection'})
    assert scores(aid)['T1059.001'] == (-1, [])
    c.post('/trash/restore', data={'id': itm.trash_list(common.S())[0]['id']})
    assert common.tfstore().list() == ['logs'] and common.tfstore().read('logs') == kept
    assert scores(aid)['T1059.001'][0] == 4
    # deleted for good: the scores go too
    c.post('/items/rules/my-rules/delete')
    tid = itm.trash_list(common.S())[0]['id']
    assert 'with its saved scores' in c.get(f'/trash?purge={tid}').text
    c.post('/trash/purge', data={'id': tid})
    left = [f for _, _, files in os.walk(os.path.join(common.S().data, 'trash')) for f in files]
    assert left == ['index.yaml'] and itm.trash_list(common.S()) == []


def last_deleted(kind):
    return next(x['id'] for x in itm.trash_list(common.S()) if x['kind'] == kind)


def test_deleted_log_sources_take_their_scores_along(c):
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-a')
    run = save(c, aid, {'T1059.001': 4})['run']
    kept = common.tfstore().read('logs.set-a')
    page = c.get('/items/datasources/logs/delete').text
    assert 'saved scores' in page and 'set-a' in page and 'Restore' in page
    c.post('/items/datasources/logs/delete')
    assert common.tfstore().list() == [] and 'with saved scores: set-a' in c.get('/trash').text
    # the finished result stays; the assessment says what happened and asks for log sources
    assert c.get(f'/assess/{aid}/results').status_code == 200 and wz.get(common.S(), aid)['run'] == run
    for step in ('detection', 'logs'):
        page = c.get(f'/assess/{aid}/{step}')
        assert str(page.url).endswith('logs?change=1') and 'id="logs-gone"' in page.text
    # new log sources of the same name start without the old scores
    logs(c)
    assert c.post(f'/assess/{aid}/logs', data={'file': 'logs'}).status_code == 200
    c.get(f'/assess/{aid}/detection')
    assert scores(aid)['T1059.001'] == (-1, [])
    # restored beside them: every score and its history
    c.post('/trash/restore', data={'id': last_deleted('datasources')})
    assert common.tfstore().read('logs-restored.set-a') == kept
    # deleted for good: the scores go too
    c.post('/items/datasources/logs-restored/delete')
    c.post('/trash/purge', data={'id': last_deleted('datasources')})
    left = [f for _, _, files in os.walk(os.path.join(common.S().data, 'trash')) for f in files]
    assert left == ['index.yaml']


@pytest.mark.parametrize('first', ['rules', 'datasources'])
@pytest.mark.parametrize('second_purged', [False, True])
def test_scores_whose_other_half_is_deleted_stay_in_the_trash(c, first, second_purged):
    """Both halves of a pair deleted, then only one restored: the scores must not lie around for a new item."""
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-a')
    save(c, aid, {'T1059.001': 4})
    kept = common.tfstore().read('logs.set-a')
    names = {'rules': 'set-a', 'datasources': 'logs'}
    second = next(k for k in names if k != first)
    for kind in (first, second):  # the scores go with the first one
        c.post(f'/items/{kind}/{names[kind]}/delete')
    if second_purged:
        c.post('/trash/purge', data={'id': last_deleted(second)})
    c.post('/trash/restore', data={'id': last_deleted(first)})
    assert common.tfstore().list() == []
    if second_purged:  # kept on their own; the user can still restore them
        assert itm.trash_list(common.S())[0]['kind'] == 'techniques'
        c.post('/trash/restore', data={'id': last_deleted('techniques')})
    else:
        c.post('/trash/restore', data={'id': last_deleted(second)})
    assert common.tfstore().read('logs.set-a') == kept and itm.trash_list(common.S()) == []


def test_assessment_from_before_rule_sets_keeps_its_scores(c):
    """A data folder of 1.0.0: one list, the technique file has the name of the log sources, no choice stored."""
    logs(c)
    common.save_rules([rule('A1', 'T1566.001', 3)], 'A')
    aid = assess(c, 'old')
    doc = save(c, aid, {'T1059.001': 4})
    del doc['rules']
    wz.save(common.S(), aid, doc, 'as 1.0.0 stored it')
    before = common.tfstore().read('logs')
    common.save_rules([rule('B1', 'T1566.001', 1)], 'B', 'set-b')  # a second set arrives later
    assert '<b>my-rules</b>' in c.get(f'/assess/{aid}/detection').text  # not asked again
    assert scores(aid)['T1059.001'][0] == 4 and common.tfstore().read('logs') == before


def test_upload_goes_into_the_open_set_and_combines_two(c):
    two_sets()
    data = c.get('/rules/download?set=set-a').content
    r = c.post('/rules/upload?set=set-b', files={'file': ('set-a.yaml', data)})
    assert 'Rule set: <b>set-b</b>' in r.text
    action = re.search(r'action="(/rules/upload/[0-9a-f]{16}\?set=set-b)"', r.text).group(1)
    assert c.post(action, follow_redirects=False).headers['location'].startswith('/rules?set=set-b')
    assert sorted(x['name'] for x in common.my_rules('set-b')) == ['A1', 'A2', 'B1', 'B2']
    assert sorted(x['name'] for x in common.my_rules('set-a')) == ['A1', 'A2']


def test_pages_of_an_unknown_set_and_bad_names(c):
    for url in ('/rules?set=nope', '/rules/add?set=../x', '/rules/download?set=nope', '/rules/upload?set=nope'):
        assert c.get(url).status_code == 404, url
    assert c.get('/rules').status_code == 200
    assert c.post('/rules/new', data={'name': '!'}).status_code == 422
    assert c.post('/rules/new', data={'name': 'Customer B.v2'}, follow_redirects=False).headers['location'] == (
        '/rules?set=customer-b-v2'  # never a dot: it separates log sources and rule set in file names
    )
    assert 'already exists' in c.post('/rules/new', data={'name': 'customer-b-v2'}).text


def test_sample_rules_are_a_set_of_their_own(c):
    common.save_rules([rule('Mine', 'T1566.001', 4)], 'mine')
    c.post('/sample/load')
    s = common.S()
    aid = smp.status(s)['assessments'][0]
    assert [x['name'] for x in rulesets.listing(s)] == ['my-rules', 'sample-rules']
    assert [r['name'] for r in common.my_rules()] == ['Mine'] and len(common.my_rules('sample-rules')) == 12
    assert wz.get(s, aid)['rules'] == 'sample-rules' and rulesets.own(s) == ['my-rules']
    assert not any('Mine' in x for _, based in scores(aid).values() for x in based)
    logs(c)
    mine = assess(c, 'mine')  # one set of my own: not asked, and nothing from the sample
    assert scores(mine)['T1566.001'] == (4, ['SIEM: Mine'])
    c.post('/items/rules/sample-rules/duplicate')
    assert not any(r.get('sample') for r in common.my_rules('sample-rules-copy'))
    c.post('/sample/remove')
    assert [x['name'] for x in rulesets.listing(s)] == ['my-rules', 'sample-rules-copy']
    assert not [f for f in common.tfstore().list() if f.startswith(smp.DS)]


def test_sample_loaded_before_rule_sets_is_kept_apart_and_removed(c):
    """1.0.0 put the sample rules inside "my-rules" and listed them in sample.yaml."""
    s = common.S()
    logs(c)
    old = [dict(rule('Sample rule', 'T1204.002', 5), sample=True)]
    common.save_rules([rule('Mine', 'T1566.001', 4), *old], 'as 1.0.0')
    logs(c, smp.DS)
    smp._write(s, {'datasource': smp.DS, 'threat': smp.THREAT, 'rules': ['SIEM\x1fSample rule'], 'assessments': []})
    assert scores(assess(c, 'mine'))['T1204.002'] == (-1, [])
    on_sample = scores(assess(c, 'sample', smp.DS))
    assert on_sample['T1204.002'] == (5, ['SIEM: Sample rule']) and on_sample['T1566.001'] == (-1, [])
    smp.remove(s)
    assert [r['name'] for r in common.my_rules()] == ['Mine']


def test_numbers_with_a_named_set_equal_the_command_line(c, tmp_path):
    """The technique file of a pair is a normal DeTT&CT file: healthy, and the official commands give Kashif's layers."""
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-b')
    doc = save(c, aid, {'T1204.002': 3})
    text = common.tfstore().read('logs.set-b')
    assert tf.health(common.S(), text).ok
    assert 'version: 1.2' in text and 'file_type: technique-administration' in text
    run = os.path.join(runsmod.runs_root(common.S()), doc['run'], 'output')
    (tmp_path / 'output').mkdir()
    ft = tmp_path / 'logs.set-b.yaml'
    ft.write_text(text)
    for cmd, name in (('d', 'detection-layer'), ('v', 'visibility-layer')):
        subprocess.run(
            [sys.executable, os.path.join(DETTECT, 'dettect.py'), cmd, '-ft', str(ft), '-l', '-of', name]
            + ['--local-stix-path', common.S().stix_path],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            env={**os.environ, **runsmod.ENV_FIXED},
        )
        assert json.load(open(tmp_path / 'output' / f'{name}.json')) == json.load(open(f'{run}/{name}.json'))
    detected = {
        t['techniqueID']: t['score']
        for t in json.load(open(f'{run}/detection-layer.json'))['techniques']
        if t.get('score')
    }
    assert {t: detected[t] for t in IDS} == {'T1059.001': 2, 'T1204.002': 3, 'T1566.001': 1}


def test_every_page_of_a_pair_file_opens(c):
    """The dot in "<log sources>.<rule set>" is allowed for technique files and nowhere else."""
    logs(c)
    two_sets()
    aid = assess(c, 'one')
    pick(c, aid, 'set-a')
    run = save(c, aid)['run']
    f = 'logs.set-a'
    for url in (
        f'/techniques/{f}',
        f'/techniques/{f}/download',
        f'/files/techniques/{f}',
        f'/items/techniques/{f}/rename',
        f'/items/techniques/{f}/delete',
        f'/runs/{run}',
    ):
        assert c.get(url).status_code == 200, url
    assert tf.load(c.get(f'/techniques/{f}/download').text)['name'] == tf.load(common.tfstore().read(f))['name']
    page = c.get(f'/techniques/{f}').text
    assert c.post(f'/techniques/{f}', data=dict(form_fields(page, 'tech-form'))).status_code == 200
    for url in ('/techniques/a.b.c', '/techniques/logs.', '/datasources/logs.set-a', '/files/datasources/logs.set-a'):
        assert c.get(url).status_code == 404, url
