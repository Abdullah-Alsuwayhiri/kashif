"""Browser tests of product presets, scoring by product, threat from reports and the use-case checklist, on a
running Kashif. Every test makes its own items (names carry the time), so it can run on any instance.
"""

import os
import re
import time

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ['KASHIF_URL']
OUT = os.environ.get('E2E_OUT', '/tmp/out')
FIXTURES = os.environ.get('FIXTURES', os.path.join(os.path.dirname(__file__), '..', 'app', 'tests', 'fixtures'))
NAME = 'e2e-new-' + time.strftime('%Y%m%d-%H%M%S')


@pytest.fixture(scope='module')
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={'width': 1400, 'height': 1000}, accept_downloads=True)
    pg = ctx.new_page()
    broken = []
    pg.on('pageerror', lambda e: broken.append(str(e)))
    yield pg
    ctx.close()
    assert not broken, broken  # a script error on any page fails the test


def shot(pg, name):
    pg.screenshot(path=os.path.join(OUT, name + '.png'), full_page=True)


def preset(page, product):
    return page.locator(f'input[name=preset][value="{product}"]')


def test_presets_follow_the_platform_and_score_by_product(page):
    page.goto(KASHIF + '/datasources/new')
    page.fill('input[name=name]', NAME)
    page.click('#add-system')
    page.fill('input[name="sys-0-name"]', 'workstations')
    page.check('input[name="sys-0-platform"][value=Windows]')
    expect(preset(page, 'WinEventLog:Sysmon')).to_be_visible()
    for other in ('AWS:CloudTrail', 'esxi:hostd', 'macos:unifiedlog'):
        expect(preset(page, other)).to_be_hidden()
    ticked = lambda: page.locator('input[name=ds]:checked').count()
    preset(page, 'WinEventLog:Sysmon').check()
    sysmon = ticked()
    assert sysmon >= 15
    preset(page, 'WinEventLog:Security').check()
    assert ticked() > sysmon
    preset(page, 'WinEventLog:Security').uncheck()
    assert ticked() == sysmon  # what both products give stays ticked
    shot(page, 'n1-presets')
    page.get_by_role('button', name='Save', exact=True).click()
    expect(page.locator('#fill-product')).to_contain_text(f'not reviewed {sysmon}')
    page.click('#fill-product summary')
    for s in page.locator('#fill-product select[name^=dq_]').all():
        s.select_option('3')
    page.click('#fill-product button[type=submit]')
    expect(page.locator('#saved-box summary')).to_contain_text('Changes: ')
    assert page.locator('#saved-box').bounding_box()['height'] < 120
    shot(page, 'n2-scored-by-product')


def test_one_report_is_reviewed_before_it_is_used(page):
    page.goto(KASHIF + '/assess/new/report')
    page.set_input_files('#wz-report input[type=file]', os.path.join(FIXTURES, 'cti', 'report-table.pdf'))
    page.click('#wz-report button[type=submit]')
    expect(page.locator('#cti-found')).to_contain_text('File: report-table.pdf · Techniques: ')
    expect(page.locator('#cti-review input:checked').first).to_be_visible()
    shot(page, 'n3-report-review')


def test_several_reports_become_one_threat(page):
    page.goto(KASHIF + '/assess/new/report')
    files = [os.path.join(FIXTURES, 'cti', f) for f in ('report-table.pdf', 'layer.json', 'report-v10.txt')]
    page.set_input_files('#wz-report input[type=file]', files)
    page.click('#wz-report button[type=submit]')
    expect(page.locator('#wz-many')).to_contain_text('techniques in 3 reports')
    shot(page, 'n4-several-reports')
    page.fill('#wz-many input[name=name]', NAME)
    page.click('#wz-many button[type=submit]')
    expect(page).to_have_url(re.compile(r'/assess/a-[\d-]+/logs'))


def test_ways_by_rule_by_page_and_by_excel(page):
    """A rule states the ways it detects; the ways page adds a second rule and a reason; the workbook says the same."""
    name = f'ways-{int(time.time())}'  # not the process number: it is always the same in a container
    page.goto(KASHIF + '/rules?sets=1')
    page.fill('#rules-new input[name=name]', name)
    page.click('#rules-new button')
    page.goto(f'{KASHIF}/rules/add?set={name}')
    page.fill('#rule-form input[name=name]', 'E2E PowerShell rule')
    page.fill('#rule-form input[name=system]', 'SIEM')
    page.fill('#rule-form input[name=techniques]', 'T1059.001')
    ways = page.locator('[id="rw-T1059.001"]')
    ways.locator('input[type=checkbox]').nth(1).check()
    ways.locator('input[type=checkbox]').nth(2).check()
    page.check('#score-field input[value="3"]')
    shot(page, 'n5-rule-with-ways')
    page.click('#rule-form button[type=submit]')
    expect(page.locator('td.ways-col').first).to_contain_text(re.compile(r'2\s*/\s*4'))
    page.goto(f'{KASHIF}/rules/ways?set={name}')  # opens on the techniques I have rules for
    page.wait_for_load_state()  # its script too
    card = page.locator('[id="w-T1059.001"]')
    expect(page.locator('.way-card')).to_have_count(1)
    expect(card.locator('.way-count')).to_have_text('2 of 4 ways')
    row = card.locator('table.ways').first.locator('tr.way')

    def repeat():  # compare the first way with the second one, and count the two as one
        row.nth(0).locator('[data-leave=other]').click()
        page.locator('#way-compare-pick').select_option(index=1)
        page.click('#way-compare [data-cmp-yes]')

    repeat()
    expect(card.locator('.way-after')).to_have_text('after saving: 2 of 3 ways; 1 duplicate')
    row.nth(0).locator('[data-count]').click()
    expect(page.locator('#ways-state')).to_have_text('No changes')
    repeat()
    row.nth(2).locator('.way-more').click()
    box = row.nth(2).locator('input[name^="add/"]')
    box.fill('EDR: E2E second rule')
    row.nth(2).locator('.rule-list li[role=option]').last.click()
    row.nth(3).locator('input[name^="add/"]').click()
    expect(row.nth(3).locator('.rule-list')).to_contain_text('E2E second rule (new, not saved yet)')
    page.keyboard.press('Escape')
    card.locator(
        '.way-add > summary'
    ).click()  # the row in it has a line of its own when there are several machine groups
    card.locator('.way-add input[name^="way/"]').fill('E2E own way')
    shot(page, 'n5-ways')
    page.click('#ways-save')
    expect(page.locator('#ways-saved')).to_contain_text('1 technique')
    expect(card.locator('.way-count')).to_have_text('2 of 4 ways; 1 duplicate')
    expect(row.nth(2).locator('.rule-tag')).to_have_count(2)
    expect(card.locator('tr.way.own .tag').first).to_have_text('own way')
    with page.expect_download(timeout=90000) as d:
        page.click('#ways-xlsx')
    book = '/tmp/ways-e2e.xlsx'
    d.value.save_as(book)
    page.click('#ways-upload')
    page.set_input_files('#rules-upload-form input[type=file]', book)
    page.click('#rules-upload-form button[type=submit]')
    expect(page.locator('#ways-same')).to_be_visible()
    # a new set can take over what cannot happen in the environment
    page.goto(f'{KASHIF}/rules/ways?set={name}&q=T1059.001')
    row.nth(0).locator('[data-count]').click()
    row.nth(0).locator('[data-leave=na]').click()
    page.click('#ways-save')
    page.goto(KASHIF + '/rules?sets=1')
    page.fill('#rules-new input[name=name]', name + '-b')
    page.select_option('#copy-na', name)
    page.click('#rules-new button')
    page.goto(f'{KASHIF}/rules/ways?set={name}-b&show=all&q=T1059.001')
    expect(row.nth(0).locator('select.way-reason')).to_have_value('na')
    expect(card.locator('.way-count')).to_have_text('Not reviewed')
    for n in (name, name + '-b'):
        page.goto(f'{KASHIF}/items/rules/{n}/delete')
        page.click('#delete-form button[type=submit]')


def test_save_the_correct_rows_and_put_a_rule_on_a_way_with_one_press(page):
    """A file with a wrong row, an old ID and a rule twice; then the rule that was saved is placed on the Ways page. Deleted at the end."""
    name = f'e2e-partly-{int(time.time())}'
    page.goto(KASHIF + '/rules?sets=1')
    page.fill('#rules-new input[name=name]', name)
    page.click('#rules-new button')
    table = 'name,system,techniques,score\nFine,EDR,T1547.001,2\nOld,EDR,T1086,2\nTwice,,T1566,1\nTwice,,T1566,1\nWrong,,T9999,1\n'
    page.goto(f'{KASHIF}/rules/upload?set={name}')
    page.set_input_files(
        '#rules-upload-form input[type=file]', {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': table.encode()}
    )
    page.click('#rules-upload-form button[type=submit]')
    expect(page.locator('#upload-problems')).to_have_count(1)
    expect(page.locator('#rules-partly')).to_have_text('Save without 4 rows')
    page.click('#new-ids button')
    expect(page.locator('#preview')).to_contain_text('T1059.001 instead of T1086')
    expect(page.locator('#rules-partly')).to_have_text('Save without 3 rows')
    shot(page, 'n5-upload-partly')
    page.click('#rules-partly')
    with page.expect_download() as d:
        page.click('#left-out a')
    assert d.value.suggested_filename == 'rules-left-out.xlsx'
    page.locator('a.no-way').first.click()  # a question about this technique; the link under it has all the choices
    expect(page.locator('#rv-form')).to_be_visible()
    page.click('.rv-more-ways summary')
    page.locator('.rv-more-ways a').first.click()
    card = page.locator('.way-card')
    expect(card).to_have_count(1)
    card.locator('.way-place').first.click()
    expect(card.locator('.no-way')).to_be_hidden()
    page.click('#ways-save')
    expect(page.locator('#ways-saved')).to_contain_text('1 technique')
    page.goto(f'{KASHIF}/items/rules/{name}/delete')
    page.click('#delete-form button[type=submit]')


def test_the_guided_review_with_the_keyboard(page):
    """From an uploaded list to the last answer: into a new set, how to work, yes and no, repeats alone, three rules on one technique,
    undo. Deleted at the end."""
    name = f'e2e-review-{int(time.time())}'
    table = (
        'name,tool,techniques,score,looks for\nDump of LSASS,EDR,T1003.001,3,\nTask made with schtasks,SIEM,T1053.005,2,\n'
        'Hidden task,EDR,T1053.005,3,\nUse case 17,SIEM,T1053.005,2,process = powershell.exe AND command = *Register-ScheduledTask*\n'
    )
    page.goto(KASHIF + '/rules')
    page.click('#rules-upload')
    page.select_option('select[name=into]', '+new')
    page.fill('input[name=new_name]', name)
    page.set_input_files(
        '#rules-upload-form input[type=file]', {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': table.encode()}
    )
    page.click('#rules-upload-form button[type=submit]')
    page.click('#rules-confirm')
    page.click('#next-go')
    expect(page.locator('#start-threat')).to_contain_text('Rules for one threat')
    page.click('#start-all-go')
    count, will = page.locator('#rv-count b .unseen'), page.locator('#rv-will')
    expect(page.locator('.rv-quick')).to_have_count(1)
    expect(page.locator('.rv-quick input:checked')).to_have_count(0)  # nothing is chosen in advance
    expect(will).to_have_text('Answered: 0/1')  # the script of the page is there
    page.keyboard.press('y')
    expect(will).to_contain_text('Answered: 1/1')
    expect(count).to_have_text('0 of 0')  # only what is saved is counted
    page.keyboard.press('Enter')
    # the possible repeats come first and alone
    expect(page.locator('#rv-q')).to_have_text('Compare ways')
    expect(count).to_have_text('1 of 1')
    expect(page.locator('#rv-same input:checked')).to_have_count(0)
    page.locator('.rv-twin').first.get_by_label('Same', exact=True).check()
    shot(page, 'n5-same')
    page.click('#rv-save')
    # one rule at a time; its name is the title
    expect(page.locator('.rv-turns li')).to_have_count(3)
    title = page.locator('#rv-rule')
    expect(title).to_contain_text('Task made with schtasks')
    ways = page.locator('.rv-way').count()
    assert ways == 7, ways  # 8, and two of them count as one
    expect(page.locator('#rv-form .rv-yn input:checked')).to_have_count(0)
    expect(page.locator('.rv-fit').first).to_contain_text('schtasks')
    expect(will).to_contain_text(f'Answered: 0/{ways}')
    expect(page.locator('#rv-save')).to_be_disabled()
    page.keyboard.press('y')
    expect(will).to_contain_text(f'Answered: 1/{ways}')
    page.click('#rv-rest')
    expect(will).to_contain_text(f'After saving: 1/{ways} ways')
    expect(count).to_have_text('1 of 1')
    page.click('[data-open-all]')
    expect(page.locator('.rv-way .rv-more[open]')).to_have_count(ways)
    shot(page, 'n5-review')
    page.click('#rv-save')
    expect(title).to_contain_text('Hidden task')
    expect(page.locator('.rv-way').first).to_contain_text('Task made with schtasks')
    page.keyboard.press('1')
    page.keyboard.press('y')
    page.click('#rv-rest')
    page.click('#rv-save')
    expect(title).to_contain_text('Use case 17')
    expect(page.locator('.rv-text pre')).to_contain_text('Register-ScheduledTask')
    page.click('#rv-rest')
    page.click('#rv-save')
    expect(page.locator('#rv-result')).to_contain_text(re.compile(rf'2\s*/\s*{ways + 1}'))
    page.click('#rv-undo button')
    expect(title).to_contain_text('Use case 17')
    page.goto(f'{KASHIF}/items/rules/{name}/delete')
    page.click('#delete-form button[type=submit]')


def test_choose_rule_sources(page):
    """Splunk ticked on the rule ideas page and kept. Set back at the end."""
    page.goto(KASHIF + '/sigma?t=T1059.001')
    expect(page.locator('input[name=source][value=sigma]')).to_be_checked()
    expect(page.locator('input[name=source][value=splunk]')).not_to_be_checked()
    page.click('#sigma-choose > summary')
    page.check('input[name=source][value=splunk]')
    shot(page, 'n5-rule-sources')
    page.click('#keep-sources')
    page.goto(KASHIF + '/sigma?t=T1059.001')
    expect(page.locator('.source-splunk')).to_contain_text('Splunk')
    expect(page.locator('.source-sigma')).to_be_visible()
    shot(page, 'n6-rules-of-two-sources')
    page.locator('a[href*="source=splunk"]').first.click()
    expect(page.locator('#file-code')).to_contain_text('mitre_attack_id')
    page.goto(KASHIF + '/settings#plugins-card')
    expect(page.locator('#plugins-card')).to_contain_text('Splunk – Apache License 2.0')
    shot(page, 'n7-settings-plugins')
    page.goto(KASHIF + '/sigma?t=T1059.001')
    page.click('#sigma-choose > summary')
    page.uncheck('input[name=source][value=splunk]')
    page.click('#keep-sources')
    page.goto(KASHIF + '/sigma?t=T1059.001')
    expect(page.locator('input[name=source][value=splunk]')).not_to_be_checked()


def test_delete_page_of_log_sources_says_where_the_scores_go(page):
    page.goto(KASHIF + '/datasources')
    page.goto(KASHIF + page.locator('a[href^="/items/datasources/"][href$="/delete"]').first.get_attribute('href'))
    expect(page.locator('#scores-go-too')).to_contain_text('aved scores')
    shot(page, 'n8-delete-log-sources')


# ------------------------------------------------------------- the page stays in its place while a person types
STILL = NAME + '-still'


def test_nothing_moves_while_a_person_types(page):
    """Names, hints, results and shorter lists: what stands around the field stays where it is."""
    form = {'name': STILL, 'quality': '3', 'sys-0-name': 'pcs', 'sys-0-platform': 'Windows', 'ds': 'Process Creation'}
    assert page.request.post(f'{KASHIF}/datasources/new', form=form).ok
    at = """s => { const e = document.querySelector(s); return Math.round(e.getBoundingClientRect().top + scrollY); }"""
    for path, field, text, below in (
        ('/datasources/' + STILL, '#add-ds-q', 'web', '#entries-form table'),
        ('/rules/add?set=my-rules', '#techniques', 'T1059.001 T1105', '#score-field'),
        ('/rules/add?set=my-rules', '#techniques', 'powershell', '#score-field'),
        ('/assess/new/attack', '#actor-q', 'oilrig', '#wz-attack button.go'),
        ('/threats/new?from=attack', '#actor-q', 'oilrig', '.actor-box'),
        ('/datasources/new', '#q', 'web', '#long-list ~ p'),
    ):
        page.goto(KASHIF + path)
        page.evaluate("document.querySelectorAll('main details').forEach(d => d.open = true)")
        page.locator(field).scroll_into_view_if_needed()
        before = page.evaluate(at, below)
        page.locator(field).press_sequentially(text)
        page.wait_for_timeout(300)
        assert abs(page.evaluate(at, below) - before) <= 1, (path, field, text)


def test_add_a_log_says_where_it_comes_from(page):
    page.goto(KASHIF + '/datasources/' + STILL)
    page.click('#add-log summary')
    expect(page.locator('#add-ds-from')).to_be_hidden()
    page.select_option('#add-ds', 'File Creation')
    expect(page.locator('#add-ds-from')).to_have_text('Usual source: Sysmon 11, Linux auditd (creat)')
    page.fill('#add-ds-q', 'internal')
    expect(page.locator('#add-ds-from')).to_have_text('Usual source: your DNS server')
    page.click('#add-ds-btn')
    expect(page.locator('tr.here [data-dsname]')).to_have_text('Internal DNS')
    expect(page.locator('tr.here [data-from]')).to_have_text('Usual source: your DNS server')
