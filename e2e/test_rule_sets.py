"""Rule sets in the browser: two sets on the same log sources, the note about scores, change and back, duplicate."""

import os
import re
import time

import pytest
from playwright.sync_api import expect, sync_playwright
from ruamel.yaml import YAML

KASHIF = os.environ['KASHIF_URL']
SAMPLES = os.environ.get('SAMPLES', os.path.join(os.path.dirname(__file__), '..', 'samples'))
OUT = os.environ.get('E2E_OUT', '/tmp/out')
TAG = time.strftime('%H%M%S')
A, B, LOGS = f'site-a-{TAG}', f'site-b-{TAG}', f'rs-logs-{TAG}'


@pytest.fixture(scope='module')
def page():
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_context(viewport={'width': 1400, 'height': 950}, accept_downloads=True).new_page()
        pg.set_default_timeout(60000)
        pg.broken = []
        pg.on('pageerror', lambda e: pg.broken.append(str(e)))
        yield pg
        assert pg.broken == []
        b.close()


def shot(page, name):
    page.screenshot(path=os.path.join(OUT, f'rs-{name}.png'), full_page=True)


def add_rule(page, name, technique, score):
    page.click('#rules-add')
    page.fill('input[name=name]', name)
    page.fill('input[name=techniques]', technique)
    page.check(f'#score-field input[value="{score}"]')
    page.click('#rule-form button[type=submit]')
    expect(page.locator('#rules-table')).to_contain_text(name)


def row(page, technique):
    page.click(f'#det li[data-for="{technique}"] a')
    return page.locator(f'#det section[data-tid="{technique}"]')


def score(page, technique):
    return row(page, technique).locator('.scale input:checked')


def test_1_make_two_rule_sets(page):
    for name, rule in ((A, ('Rule of A', 'T1566.001', 3)), (B, ('Rule of B', 'T1059.001', 2))):
        page.goto(KASHIF + '/rules?sets=1')
        page.fill('#rules-new input[name=name]', name)
        page.click('#rules-new button')
        expect(page.locator('#set-title')).to_contain_text(name)
        add_rule(page, *rule)
    page.click('#rule-sets > summary')
    expect(page.locator('#sets-table')).to_contain_text(A)
    shot(page, '1-sets')


def test_2_pick_a_set_and_set_a_score_by_hand(page):
    page.goto(KASHIF + '/datasources')
    with open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb') as f:
        data = f.read()
    page.request.post(
        KASHIF + '/datasources/upload',
        multipart={'file': {'name': f'{LOGS}.yaml', 'mimeType': 'text/yaml', 'buffer': data}, 'name': LOGS},
        headers={'Origin': KASHIF},
    )
    r = page.request.post(
        KASHIF + '/assess/new/build',
        form={'group_name': f'Rule sets {TAG}', 'technique': 'T1566.001'},
        headers={'Origin': KASHIF},
    )
    page.aid = re.search(r'/assess/(a-[\d-]+)', r.url).group(1)
    page.goto(f'{KASHIF}/assess/{page.aid}/logs')
    page.check(f'input[name=file][value="{LOGS}"]')
    page.click('#wz-logs button[type=submit]')
    expect(page.locator('#vis-table')).to_be_visible(timeout=120000)
    page.goto(f'{KASHIF}/assess/{page.aid}/detection')
    expect(page).to_have_url(re.compile('/rules$'))  # several sets: Kashif asks
    shot(page, '2-pick')
    page.check(f'#rules-picker input[value="{A}"]')
    page.click('#wz-rules button[type=submit]')
    expect(page.locator('#rule-set-line')).to_contain_text(A, timeout=120000)
    expect(score(page, 'T1566.001')).to_have_value('3')
    one = row(page, 'T1566.001')
    one.locator('.scale input[value="4"]').check(force=True)
    note = one.locator('textarea[name$="-note"]')
    if not note.is_visible():
        one.locator('details.basis summary').click()
    note.fill('tested by hand')
    page.click('#save-detection')
    expect(page.locator('#plain-summary')).to_be_visible(timeout=180000)


def test_3_another_set_and_back(page):
    page.goto(f'{KASHIF}/assess/{page.aid}/detection')
    shot(page, '3-detection')
    page.click('#rule-set-line > summary')
    expect(page.locator('#rules-picker label', has_text=A)).to_contain_text(f'Saved scores for {LOGS}: 1')
    page.check(f'#rules-picker input[value="{B}"]')
    page.click('#wz-rules button[type=submit]')
    expect(page.locator('#rule-set-line')).to_contain_text(B, timeout=120000)
    expect(score(page, 'T1566.001')).to_have_value('-1')  # nothing of set A
    page.goto(f'{KASHIF}/assess/{page.aid}/results')
    expect(page.locator('#stale')).to_be_visible()
    page.goto(f'{KASHIF}/assess/{page.aid}/rules')
    page.check(f'#rules-picker input[value="{A}"]')
    page.click('#wz-rules button[type=submit]')
    expect(page.locator('#rule-set-line')).to_contain_text(A, timeout=120000)
    expect(score(page, 'T1566.001')).to_have_value('4')  # the score set by hand is back


def test_4_duplicate_takes_the_scores_along_and_rename(page):
    page.goto(f'{KASHIF}/rules?set={A}&sets=1')
    line = page.locator('#sets-table tr', has_text=A)
    line.locator('.row-menu summary').click()
    line.get_by_role('button', name='Duplicate').click()
    expect(page.locator('#set-title')).to_contain_text(f'{A}-copy')
    page.goto(f'{KASHIF}/items/rules/{A}-copy/rename')
    shot(page, '4-rename')
    page.fill('input[name=new]', f'{A}-new')
    page.click('#rename-form button[type=submit]')
    expect(page.locator('main, .k').filter(has_text='Renamed from').first).to_be_visible()
    page.goto(f'{KASHIF}/assess/{page.aid}/rules')
    page.check(f'#rules-picker input[value="{A}-new"]')
    page.click('#wz-rules button[type=submit]')
    expect(page.locator('#rule-set-line')).to_contain_text(f'{A}-new', timeout=120000)
    expect(score(page, 'T1566.001')).to_have_value('4')
    page.goto(f'{KASHIF}/items/rules/{A}/delete')
    shot(page, '5-delete')


def as_the_editor_saves(doc):
    """What DeTT&CT's Editor changes in any technique file (vendor/DeTTECT/editor/src/pages/TechniquesPage.vue): empty
    locations are dropped (:259-263), dates lose their time (:289-294), and the empty entry of a technique that has
    other scores is dropped (:472-508)."""
    for t in doc['techniques']:
        for o in t['detection']:
            o['location'] = [x for x in o['location'] if x != '']
        for o in t['detection'] + t['visibility']:
            log = o['score_logbook']
            for e in log:
                e['date'] = e['date'] and str(e['date'])[:10]
            if len(log) > 1:
                o['score_logbook'] = [e for e in log if e['date']]
    return doc


@pytest.mark.skipif('EDITOR_URL' not in os.environ, reason='needs the DeTT&CT Editor (Full)')
def test_5_scores_of_a_rule_set_open_in_the_dettect_editor_unchanged(page):
    """The file "<log sources>.<rule set>.yaml" is a normal technique file: open it, save it, and only the three things
    differ that the Editor does to every technique file (see as_the_editor_saves)."""
    name = f'{LOGS}.{A}'
    text = page.request.get(f'{KASHIF}/techniques/{name}/download').text()
    src = os.path.join(OUT, f'{name}.yaml')
    with open(src, 'w') as f:
        f.write(text)
    page.goto(os.environ['EDITOR_URL'] + '/#/techniques')
    page.wait_for_selector('#techniqueFileReader', state='attached')
    page.set_input_files('#techniqueFileReader', src)
    expect(page.locator('table tbody tr', has_text='T1566.001').first).to_be_visible()
    shot(page, '6-editor')
    with page.expect_download() as dl:
        page.get_by_role('button', name=re.compile('Save YAML file')).first.click()
    assert dl.value.suggested_filename == f'{name}.yaml'
    dl.value.save_as(src + '.saved')
    with open(src + '.saved') as f:
        saved = f.read()
    y = YAML(typ='safe')
    before, after = as_the_editor_saves(y.load(text)), y.load(saved)
    for t in after['techniques']:
        for e in (e for o in t['detection'] + t['visibility'] for e in o['score_logbook']):
            e['date'] = e['date'] and str(e['date'])[:10]
    assert after == before


def _editor(page, src, change=None):
    """Open a file in the DeTT&CT Editor, open the score logbook of T1566.001, and save. Returns the saved file."""
    page.goto(os.environ['EDITOR_URL'] + '/#/techniques')
    page.reload()
    page.wait_for_selector('#techniqueFileReader', state='attached')
    page.set_input_files('#techniqueFileReader', src)
    page.locator('table tbody tr', has_text='T1566.001').first.click()
    page.locator('[aria-controls="collapse-detection-0"], [href="#collapse-detection-0"]').first.click()
    box = page.locator('#collapse-detection-0')
    box.get_by_role('button', name='Score logbook').first.click()  # sorts the entries again
    page.wait_for_timeout(1000)
    page.mouse.click(5, 600)
    page.wait_for_timeout(700)
    if change:
        box.locator('.vue-slider-mark-label', has_text=re.compile(f'^{change}$')).first.click()
        page.wait_for_timeout(300)
        shot(page, '7-editor-changed')
    with page.expect_download() as dl:
        page.get_by_role('button', name=re.compile('Save YAML file')).first.click()
    out = f'{src}.{"changed" if change else "same"}.yaml'
    dl.value.save_as(out)
    return out


@pytest.mark.skipif('EDITOR_URL' not in os.environ, reason='needs the DeTT&CT Editor (Full)')
def test_6_out_to_the_editor_and_back_without_losing_history(page):
    """Two scores on one day. Before, opening the logbook in the Editor and saving brought the older one back."""
    name = f'{LOGS}.{A}'
    page.goto(f'{KASHIF}/techniques/{name}?q=T1566.001')
    page.locator('#tech-form tr[data-tid="T1566.001"] select[aria-label^="Detection"]').select_option('2')
    page.click('#tech-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved')
    expect(page.locator('#download-note')).to_contain_text('the last score of each day')
    expect(page.locator('#download-note')).to_contain_text('full history')
    shot(page, '7-steps')
    with page.expect_download() as dl:
        page.click('#tech-download')
    src = os.path.join(OUT, f'{name}.out.yaml')
    dl.value.save_as(src)
    same = _editor(page, src)
    page.goto(f'{KASHIF}/techniques/{name}')
    page.set_input_files('#return-upload input[type=file]', same)
    page.click('#return-upload button')
    expect(page.locator('body')).to_contain_text('Nothing to save')  # still 2, not 4
    changed = _editor(page, src, change=5)
    page.goto(f'{KASHIF}/techniques/{name}')
    page.set_input_files('#return-upload input[type=file]', changed)
    page.click('#return-upload button')
    expect(page.locator('#return-changes tbody tr')).to_have_count(1)
    expect(page.locator('#return-changes')).to_contain_text('5 – Excellent')
    shot(page, '8-check')
    page.click('#return-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved')
    page.goto(f'{KASHIF}/files/techniques/{name}')
    doc = YAML(typ='safe').load(page.locator('#file-code').inner_text())
    log = next(t for t in doc['techniques'] if t['technique_id'] == 'T1566.001')['detection'][0]['score_logbook']
    assert [e['score'] for e in log][:3] == [5, 2, 4]  # 4 set by hand first, then 2, then 5 in the Editor


def test_7_delete_says_where_the_scores_go(page):
    page.goto(f'{KASHIF}/items/rules/{A}/delete')
    expect(page.locator('#scores-go-too')).to_contain_text('saved scores')
    shot(page, '9-delete')
    page.click('#delete-form button')
    page.goto(KASHIF + '/trash')
    expect(page.locator('#trash tr', has_text=A).first).to_contain_text(f'with saved scores: {LOGS}')
    shot(page, '10-trash')
    page.locator('#trash tr', has_text=A).first.get_by_role('button', name='Restore').click()
    page.goto(f'{KASHIF}/techniques/{LOGS}.{A}')
    expect(page.locator('h1')).to_contain_text(A)
