"""Which plugins may run, and what each may read (services/ext/permission.py, the card in Settings). Invented plugins."""

import dataclasses

import pytest

from kashif.config import Settings, load_settings
from kashif.services.ext import data, permission, results, runner
from kashif.storage import prefs
from kashif.web import common
from tests.shown import said
from tests.test_ext_registry import plugin

OWN = {'origin': 'http://testserver'}
MAIN = (
    'import kashif_plugin as k\n'
    'k.run(lambda params, data: k.answer("Parts", [k.section("a", "Parts", k.text(", ".join(data) or "none"))]))\n'
)
READS = ['rules', 'ways']


@pytest.fixture
def folder(client, tmp_path, monkeypatch):
    """A plugin of somebody else in ext/, and one that comes with Kashif in own/."""
    dirs = {'builtin': str(tmp_path / 'own'), 'external': str(tmp_path / 'ext')}
    monkeypatch.setattr(Settings, 'plugin_dirs', property(lambda s: dirs))
    plugin(tmp_path / 'own', 'mine', main=MAIN, name='Mine')
    return plugin(tmp_path / 'ext', main=MAIN, reads=READS, name='A toy')


state = lambda name='toy': getattr(permission.overview(common.S()).entries.get(name), 'state', None)
post = lambda client, url, headers=OWN, **form: client.post(url, data=form, headers=headers, follow_redirects=False)
shown = lambda name='toy': permission.overview(common.S()).entries[name].plugin.hash


def others_on(client):
    assert post(client, '/settings/programs/others', on='on').status_code == 303


def approve(client, reads=READS, **more):
    return post(
        client, '/settings/programs/approve', name='toy', shown=more.pop('shown', None) or shown(), reads=reads, **more
    )


def test_after_a_fresh_start_only_kashifs_own_are_on(client, folder):
    assert state('mine') == 'on' and state('toy') is None
    page = client.get('/reports/new').text
    assert '/other-reports/mine' in page and 'toy' not in page and 'A toy' not in client.get('/settings').text
    assert client.post('/other-reports/toy').status_code == 409 and client.get('/other-reports/toy').status_code == 404
    assert client.post('/other-reports/mine').status_code == 200


def test_one_that_is_not_approved_is_not_run(client, folder, monkeypatch):
    others_on(client)
    monkeypatch.setattr(runner, 'run', lambda *a: pytest.fail('it ran'))
    page = client.get('/settings').text
    assert 'A toy' in page and 'rules, without their search text' in page and 'name="reads" value="ways"' in page
    assert 'checked' not in page[page.index('id="program-toy"') : page.index('Approve plugin')]
    with pytest.raises(runner.Stopped) as e:
        results.make(common.S(), 'toy', {})
    assert e.value.kind == 'not_approved' and str(e.value) == '“A toy” is not approved yet. Approve it in Settings.'
    assert '/other-reports/toy' not in client.get('/reports/new').text


def test_it_gets_exactly_the_approved_parts(client, folder):
    others_on(client)
    assert approve(client, ['ways']).status_code == 303 and state() == 'on'
    name = results.make(common.S(), 'toy', {})
    assert results.answer(common.S(), name)['sections'][0]['blocks'][0]['text'] == 'ways'
    page = said(client.get('/settings').text)
    assert 'Asked for, not approved:rules, without their search text' in page
    # a part it does not ask for cannot be approved
    approve(client, ['ways', data.SEARCH_TEXT])
    assert permission.overview(common.S()).entries['toy'].reads == ('ways',)
    assert b'Tick what' in approve(client, []).content


def test_one_changed_byte_ends_the_approval(client, folder):
    others_on(client)
    approve(client)
    (folder / 'main.py').write_text(MAIN + ' ')
    assert state() == 'changed' and 'It reads the same data as before.' in client.get('/settings').text
    with pytest.raises(runner.Stopped, match='changed after the approval') as e:
        results.make(common.S(), 'toy', {})
    assert e.value.kind == 'changed'
    text = (folder / 'manifest.json').read_text().replace('"rules", "ways"', f'"rules", "{data.SEARCH_TEXT}"')
    (folder / 'manifest.json').write_text(text)
    page = said(client.get('/settings').text)
    assert 'New:the search text of the rules (detection logic)' in page
    assert 'No longer read:which ways of a technique the rules cover' in page


def test_a_form_with_an_older_hash_approves_nothing(client, folder):
    others_on(client)
    old = shown()
    (folder / 'main.py').write_text(MAIN + ' ')
    r = approve(client, shown=old)
    assert (
        r.status_code == 409
        and 'changed after this page was opened. Nothing was approved.' in r.text
        and state() == 'not_approved'
    )


REFUSED = {
    'no origin': {},
    'another site': {'origin': 'https://evil.example'},
    'null': {'origin': 'null'},
    'a wrong host': {'origin': 'http://evil.example', 'host': 'evil.example'},
}


@pytest.mark.parametrize('how', REFUSED)
def test_the_switch_and_the_approval_need_kashifs_own_page(client, folder, how):
    headers = REFUSED[how]
    assert post(client, '/settings/programs/others', headers, on='on').status_code in (400, 403)
    assert prefs.load(common.S())['plugins_external'] is False
    others_on(client)
    r = post(client, '/settings/programs/approve', headers, name='toy', shown=shown(), reads=READS)
    assert r.status_code in (400, 403) and state() == 'not_approved'


def test_without_an_origin_every_other_address_works_as_before(client, folder):
    """The strict check is in two routes only: a command-line tool sends no Origin."""
    assert client.post('/settings/reports', data={'author_credit': 'on'}, follow_redirects=False).status_code == 303
    assert client.post('/settings/programs/use', data={'name': 'mine'}, follow_redirects=False).status_code == 303
    assert state('mine') == 'off'
    assert client.post('/other-reports/mine').status_code == 409
    client.post('/settings/programs/use', data={'name': 'mine', 'on': 'on'})
    assert state('mine') == 'on'
    client.post('/settings/programs/use', data={'name': 'nobody'})
    assert prefs.load(common.S())['plugins'] == {}


def test_turning_off_and_removing_need_no_restart(client, folder, tmp_path):
    others_on(client)
    approve(client)
    name = results.make(common.S(), 'toy', {})
    client.post('/settings/programs/use', data={'name': 'toy'})
    assert state() == 'not_approved'
    approve(client)
    folder.rename(tmp_path / 'away')
    assert state() is None and '/other-reports/toy' not in client.get('/reports/new').text
    page = client.get(f'/other-reports/results/{name}')
    assert page.status_code == 200 and 'Plugin off: ' in page.text


def test_preferences_go_both_ways(client, folder):
    """What 1.1.0 wrote loads here. 1.1.0 keeps the keys it knows, with their type, and passes over the rest."""
    old = {'report_author_credit': True, 'home_logs': 'x', 'home_rules': '', 'rule_sources': ['sigma']}
    path = prefs._path(common.S())
    prefs.write_side(path, old)
    now = prefs.load(common.S())
    assert {k: now[k] for k in old} == old and now['plugins'] == {} and now['plugins_external'] is False
    others_on(client)
    approve(client)
    saved = prefs.read_side(path, dict)
    known = prefs.DEFAULTS.keys() - {'plugins', 'plugins_external'}
    assert known == old.keys() and {k: v for k, v in saved.items() if k in known} == old
    prefs.write_side(path, now | {'plugins': 'nonsense'})
    assert state('mine') == 'on'


def test_the_folder_of_the_administrator_has_a_default(monkeypatch):
    monkeypatch.delenv('KASHIF_PLUGIN_DIR', raising=False)
    assert load_settings().plugin_dir == '/srv/plugins'
    assert dataclasses.replace(load_settings(), plugin_dir='').plugin_dirs['external'] == ''
