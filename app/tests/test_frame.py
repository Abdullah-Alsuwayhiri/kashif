"""The frame around every page: its explanation, the navigation, the bands, and Undo that brings back every byte."""

import ast
import glob
import hashlib
import html
import os
import re

import pytest
from jinja2 import meta, nodes

from kashif.services import explain
from kashif.services import samples as smp
from kashif.storage import items as itm
from kashif.web import common, pages
from tests.formparse import form_fields
from tests.test_product_identity import crawl
from tests.test_rule_sets import rule

# files that are no page of their own, or have a page of their own around them
NO_PAGE = {'base.html', 'parts.html', 'report_doc.html'}


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def notes_of(page):
    """The lines behind "? Explain this page"."""
    found = re.findall(r'<dl class="notes">(.*?)</dl>', page.text, re.S)
    assert len(found) == 1, page.url
    return html.unescape(found[0]).strip()


def test_every_template_has_its_explanation():
    names = {n for n in os.listdir(os.path.join(common.PKG_DIR, 'templates')) if not n.startswith('_')} - NO_PAGE
    assert {k.split(':')[0] for k in explain.PAGES} == names and set(pages.HELP) <= names
    for key, lines in explain.PAGES.items():
        assert lines, key
        for word, text in map(explain.parts, lines):
            assert len(word) <= 32 and text and text.endswith(('.', '?', ')')), (key, word, text)


def test_every_page_shows_its_explanation_and_the_navigation(client):
    _, found = crawl(client)
    common.save_rules([rule('One', 'T1059.001', 2)], 'x')
    more = [
        '/more',
        '/settings',
        '/trash',
        '/runs',
        '/techniques',
        '/expert/export',
        '/reports',
        '/reports/new',
        '/nothing-here',
        '/rules/review',
        '/rules/ways',
        '/rules/0/delete',
        '/items/rules/my-rules/delete',
        '/items/rules/my-rules/rename',
    ]
    lines = {}
    for url in dict.fromkeys([*found, *more]):
        page = client.get(url, headers={'accept': 'text/html'})
        if '? Explain this page' not in page.text:
            assert url.endswith(('/print', '/preview', '.html', '.yaml')), url  # a report or a file on its own
            continue
        lines[url] = notes_of(page)
        assert page.text.count('? Explain this page') == 1 and 'This page' not in page.text, url
        assert not re.search(r'<(dialog|details)[^>]*class="(gd|explain)"[^>]*\sopen', page.text), url
        assert re.findall(r'<link rel="stylesheet" href="([^?]+)', page.text) == ['/static/kashif.css'], url
        nav = page.text.split('<nav class="k-nav"')[1].split('</nav>')[0]
        assert nav.count('<a ') == 7 and nav.count('aria-current') == 1 and 'Approvals' not in nav, url
        foot = re.sub(r'<[^>]+>', ' ', page.text.split('<footer')[1].split('>', 1)[1].split('</footer>')[0])
        assert re.fullmatch(r'\s*Kashif [\d.]+ ·\s+About\s+Dark theme\s+Light theme\s*', foot), url
    assert all(lines.values()) and len(set(lines.values())) > 20


def tree(root):
    """Every file of the data folder with its bytes, without git's own, the Trash, the list of moves (it only grows), and uploads that wait."""
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if not (d == str(root) and x in ('.git', 'trash', 'cache', '.pending'))]
        for f in files:
            p = os.path.join(d, f)
            if os.path.relpath(p, root) not in ('.gitignore', '.lock', 'moves.yaml'):
                with open(p, 'rb') as fh:
                    out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def with_sample(client):
    common.save_rules([rule('Mine', 'T1566.001', 4)], 'x')
    aid = client.post('/sample/load', follow_redirects=False).headers['location'].split('/')[2]
    page = client.get(f'/assess/{aid}/detection')
    client.post(f'/assess/{aid}/detection', data=dict(form_fields(page.text, 'tech-form')))
    client.post(f'/assess/{aid}/report')
    return aid


def band(page, which):
    return re.search(rf'<div class="band"[^>]*id="{which}".*?</div>', page.text, re.S)


def test_removed_sample_data_comes_back_byte_for_byte(client, data_dir):
    aid = with_sample(client)
    before = tree(data_dir)
    assert {x.split('/')[0] for x in before} >= {
        'runs',
        'reports',
        'assessments',
        'rules',
        'threats',
        'datasources',
        'sample.yaml',
    }
    page = client.post('/sample/remove')
    left = tree(data_dir)
    assert smp.status(common.S()) is None and not any('sample' in x or aid in x for x in left)
    assert {x.split('/')[0] for x in left} == {'rules'}
    assert 'action="/sample/undo"' in band(page, 'sample-gone')[0]
    assert client.post('/sample/undo').status_code == 200
    assert tree(data_dir) == before and itm.trash_list(common.S()) == []
    assert client.post('/sample/undo').status_code == 409  # the button in an old window
    client.post('/sample/remove')  # and it can be removed again, and put back again
    client.post('/sample/undo')
    assert tree(data_dir) == before


def test_the_sample_is_not_put_back_over_something_new(client, data_dir):
    with_sample(client)
    client.post('/sample/remove')
    client.post('/sample/load')
    now = tree(data_dir)
    r = client.post('/sample/undo', headers={'accept': 'text/html'})
    assert r.status_code == 409 and tree(data_dir) == now
    client.post('/sample/remove')
    gone = smp.removed(common.S())['items']
    itm.purge(common.S(), gone[0])
    now = tree(data_dir)
    r = client.post('/sample/undo', headers={'accept': 'text/html'})
    assert r.status_code == 409 and 'no longer in Deleted items' in r.text and tree(data_dir) == now


def test_a_sample_inside_the_user_s_rules_comes_back_too(client, data_dir):
    """1.0.0 put the sample rules into "my-rules"."""
    s = common.S()
    common.save_rules([rule('Mine', 'T1566.001', 4), dict(rule('Sample rule', 'T1204.002', 5), sample=True)], 'x')
    smp._write(s, {'datasource': smp.DS, 'threat': smp.THREAT, 'rules': ['SIEM\x1fSample rule'], 'assessments': []})
    before = tree(data_dir)
    client.post('/sample/remove')
    assert [r['name'] for r in common.my_rules()] == ['Mine']
    client.post('/sample/undo')
    assert tree(data_dir) == before
    client.post('/sample/remove')
    common.save_rules([*common.my_rules(), rule('Later', 'T1059.001', 1)], 'x')
    now = tree(data_dir)
    r = client.post('/sample/undo', headers={'accept': 'text/html'})
    assert r.status_code == 409 and 'The rules changed' in r.text and tree(data_dir) == now


def test_a_deleted_rule_comes_back_byte_for_byte(client, data_dir):
    common.save_rules([rule('One', 'T1059.001', 2), rule('<b>Two', 'T1003.001', 3)], 'x')
    before = tree(data_dir)
    page = client.post('/rules/1/delete?set=my-rules', data={'base': common.base_of('my-rules')})
    said = band(page, 'rule-gone')[0]
    assert 'SIEM: &lt;b&gt;Two' in said and len(common.my_rules()) == 1
    fields = {k: html.unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', said)}
    client.post('/rules/undelete?set=my-rules', data=fields)
    assert tree(data_dir) == before
    # something was saved after the delete: that stays, and the page says so
    page = client.post('/rules/0/delete?set=my-rules', data={'base': common.base_of('my-rules')})
    fields = {k: html.unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', band(page, 'rule-gone')[0])}
    common.save_rules([*common.my_rules(), rule('Later', 'T1059.001', 1)], 'x')
    now = tree(data_dir)
    r = client.post('/rules/undelete?set=my-rules', data=fields, headers={'accept': 'text/html'})
    assert r.status_code == 409 and 'changed after the rule' in r.text and tree(data_dir) == now
    assert (
        band(client.get('/rules', params={'deleted': 'One', 'was': fields['was'], 'now': fields['now']}), 'rule-gone')
        is None
    )


def test_the_trash_asks_before_anything_goes_for_good(client):
    common.save_rules([rule('One', 'T1059.001', 2)], 'x')
    page = client.post('/items/rules/my-rules/delete')
    assert 'Deleted' in page.text and 'action="/trash/restore"' in band(page, 'trashed-bar')[0]
    tid = itm.trash_list(common.S())[0]['id']
    page = client.get('/trash')
    assert '/trash/purge"' not in page.text and 'Empty the Trash' not in page.text  # only a link to the question
    asks = client.get('/trash', params={'purge': tid}).text
    assert 'permanently?' in asks and 'my-rules' in asks and itm.trash_list(common.S())


def test_a_name_of_the_frame_is_never_a_name_of_a_page():
    """The names base.html sets win over those a page gets. One name for two things once hid what a person had typed."""
    env, folder = common.templates.env, os.path.join(common.PKG_DIR, 'templates')
    trees = {n: env.parse(open(os.path.join(folder, n), encoding='utf-8').read()) for n in os.listdir(folder)}
    frame = {x.name for x in trees['base.html'].find_all(nodes.Name) if x.ctx == 'store'}
    frame |= set(pages.frame('home.html', '/', {}))
    assert {'asked', 'page_notes', 'place'} <= frame
    given = set()
    for f in glob.glob(os.path.join(common.PKG_DIR, 'web', '*.py')):
        for call in ast.walk(ast.parse(open(f, encoding='utf-8').read())):
            if isinstance(call, ast.Call) and getattr(call.func, 'id', '') == 'render':
                given |= {k.arg for k in call.keywords if k.arg}
    assert 'q' in given and frame & given == set()
    for name, tree in trees.items():
        if tree.find(nodes.Extends):
            assert frame & meta.find_undeclared_variables(tree) == set(), name
