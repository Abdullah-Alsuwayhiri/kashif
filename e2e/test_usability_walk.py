"""Usability walk: every guided flow as a first-time user, on a FRESH Kashif instance with an empty data
folder (e2e/usability.sh starts it on port 8001; the user's data is never touched).

Each screen is saved as a numbered screenshot in $E2E_OUT/walk/ to look at.
The main test is the threat-assessment wizard end to end with the fictional-company sample, including a rules CSV
upload that prefills detection.
"""

import os
import re

import pytest
from playwright.sync_api import expect, sync_playwright

if not os.environ.get('KASHIF_WALK'):
    pytest.skip('only on the fresh instance of e2e/usability.sh (never on the live data)', allow_module_level=True)
KASHIF = os.environ['KASHIF_URL']
OUT = os.path.join(os.environ.get('E2E_OUT', '/tmp/out'), os.environ.get('WALK_DIR', 'walk'))
SAMPLES = os.environ.get('SAMPLES', '/samples')
EDITION = os.environ.get('KASHIF_EDITION', 'Lite')
os.makedirs(OUT, exist_ok=True)


@pytest.fixture(scope='module')
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={'width': 1400, 'height': 950}, accept_downloads=True, timezone_id='Asia/Riyadh')
    pg = ctx.new_page()
    yield pg
    ctx.close()


def shot(pg, name):
    pg.screenshot(path=os.path.join(OUT, name + '.png'), full_page=True)


def question_marks(pg, least):
    """Every short "?" of the page shows its text with a click and with the keyboard."""
    marks, text = pg.locator('[data-tip]:visible'), pg.locator('.tip-text')
    assert marks.count() >= least
    for one in marks.all():
        one.click()
        expect(text).to_have_text(one.get_attribute('title'))
        one.click()
        expect(text).to_be_hidden()
        one.press('Enter')
        expect(text).to_be_visible()
        pg.keyboard.press('Escape')
        expect(text).to_be_hidden()


def does(pg):
    """Every guided screen says in one line what it does."""
    expect(pg.locator('[data-does]').first).to_be_visible()


def test_1_first_visit_home(page):
    page.goto(KASHIF + '/')
    expect(page.locator('h1')).to_have_text('What do you want to do?')
    does(page)
    expect(page.locator('#setup')).to_be_visible()  # setup checklist on a fresh Kashif
    expect(page.locator('#goals.dimmed a.choice')).to_have_count(2)
    expect(page.locator('#goals')).to_contain_text('Needs log sources first')
    expect(page.locator('#recent, .empty').first).to_be_visible()
    expect(page.get_by_role('button', name=re.compile('Try it with sample data'))).to_be_visible()
    shot(page, '01-home-first-visit')
    page.click('#nav-env summary')
    expect(page.locator('#nav-env .nav-menu a', has_text='Detection rules')).to_be_visible()
    shot(page, '02-home-menu-my-environment')
    page.goto(KASHIF + '/settings')
    expect(page.locator('#data-card')).to_contain_text('18.1')
    expect(page.locator('#edition-card')).to_contain_text(EDITION)
    expect(page.locator('#about')).to_contain_text('Built by Abdullah Alsuwayhiri')
    shot(page, '03-settings')
    page.goto(KASHIF + '/')
    page.click('#nav-advanced summary')
    expect(page.locator('#nav-advanced')).to_contain_text('Export layer (JSON)')
    expect(page.locator('#nav-open-navigator')).to_have_count(1 if EDITION == 'Full' else 0)
    shot(page, '04-expert-tools-menu')


def test_2_wizard_email_sample_with_rules_csv(page):
    # log sources: "Upload a ready file"
    page.goto(KASHIF + '/datasources')
    does(page)
    expect(page.locator('#ds-empty')).to_be_visible()
    shot(page, '10-logsources-list-empty')
    page.click('#ds-upload')
    shot(page, '11-logsources-upload')
    page.set_input_files('#ds-upload-form input[type=file]', os.path.join(SAMPLES, 'sample-datasources-email.yaml'))
    page.fill('#ds-upload-form input[name=name]', 'email-logs')
    page.click('#ds-upload-form button[type=submit]')
    expect(page.locator('h1')).to_have_text(re.compile(r'^email-logs\b'))
    shot(page, '12-logsources-editor')
    # My rules: empty state, then CSV upload with preview
    page.goto(KASHIF + '/rules')
    expect(page.locator('#rules-empty')).to_be_visible()
    shot(page, '20-rules-empty')
    page.click('#rules-upload')
    does(page)
    shot(page, '21-rules-upload')
    page.set_input_files('#rules-upload-form input[type=file]', os.path.join(SAMPLES, 'sample-rules-email.csv'))
    page.click('#rules-upload-form button[type=submit]')
    expect(page.locator('#preview tbody tr')).to_have_count(12)
    shot(page, '22-rules-preview')
    page.click('#rules-confirm')
    expect(page.locator('#rules-table tbody tr')).to_have_count(12)
    shot(page, '23-rules-list')
    question_marks(page, 4)
    # wizard step 1: threat choice cards -> upload the email threat
    page.click('#nav-analyze summary')
    page.click('#nav-analyze a:has-text("Threat assessment")')
    expect(page.locator('a.choice')).to_have_count(4)  # and one that says that nothing is saved yet
    expect(page.locator('#how-saved.off')).to_be_visible()
    expect(page.locator('.wizard-bar li.now')).to_contain_text('Threat')
    shot(page, '30-assess-step1-cards')
    page.click('#how-upload')
    shot(page, '31-assess-step1-upload')
    page.set_input_files('#wz-upload input[type=file]', os.path.join(SAMPLES, 'sample-groups-email.yaml'))
    page.click('#wz-upload button[type=submit]')
    # step 2: pick the log sources
    expect(page.locator('.wizard-bar li.now')).to_contain_text('My logs')
    shot(page, '32-assess-step2-pick')
    page.check('input[name=file][value=email-logs]')
    page.click('#wz-logs button[type=submit]')
    expect(page.locator('.progress-box, #vis-table').first).to_be_visible(timeout=30000)
    if page.locator('.progress-box').count():
        shot(page, '32b-assess-step2-waiting')
    expect(page.locator('#vis-table')).to_be_visible(timeout=180000)
    expect(page.locator('#vis-table tbody tr')).to_have_count(10)
    shot(page, '33-assess-step2-visibility')
    question_marks(page, 1)
    # step 3: the threat's 10 techniques at once, prefilled from the rules CSV
    page.click('#to-detection')
    expect(page.locator('#det-table tbody tr')).to_have_count(10)
    assert page.locator('#det-table .badge.from-rules').count() >= 8
    row = page.locator('#det-table tr[data-tid="T1566.001"]')
    expect(row.locator('select.det')).to_have_value('2')
    expect(row.locator('textarea[name$="-location"]')).to_have_value(
        re.compile('^Email gateway: Macro attachment from external sender')
    )
    shot(page, '34-assess-step3-detection')
    page.click('[data-score-help=detection]')
    page.click('#score-detection .gd-more summary')
    expect(page.locator('#score-detection .gd-more dt').first).to_contain_text('-1')
    shot(page, '35-assess-step3-guide')
    page.keyboard.press('Escape')
    question_marks(page, 2)
    # a visibility override needs a reason (same screen, says what to do)
    row.locator('select[name$="-v-0-score"]').select_option('1')
    expect(row.locator('input[name$="-v-0-reason"]')).to_have_attribute('required', '')
    row.locator('input[name$="-v-0-reason"]').fill('gateway logs kept 7 days only')
    row.locator('.note-d summary').click()
    row.locator('textarea[name$="-note"]').fill('rules reviewed, not tested')
    page.click('#save-detection')
    if page.locator('.progress-box').count():
        shot(page, '35b-assess-step4-waiting')
    # step 4: results with plain summary, next steps, report
    expect(page.locator('#plain-summary')).to_be_visible(timeout=300000)
    expect(page.locator('#next-panel')).to_be_visible()
    expect(page.locator('#m-detection svg')).to_be_visible()
    expect(page.locator('#tech-table')).to_contain_text('gateway logs kept 7 days only')
    shot(page, '36-assess-step4-results')
    question_marks(page, 2)
    page.click('#theme-toggle')
    shot(page, '36d-assess-step4-results-dark')
    page.click('#theme-toggle')
    sig = page.locator('#next-sigma')
    if sig.count():
        href = sig.get_attribute('href')
        page.goto(KASHIF + href)
        expect(page.locator('#back-results')).to_be_visible()
        shot(page, '37-sigma-for-gaps')
        page.click('#back-results')
    page.click('#create-report')
    expect(page.locator('#live-preview')).to_be_visible()
    shot(page, '38-report-editor')
    page.fill('textarea[name=text-purpose]', 'Our purpose, typed in the editor.')
    expect(page.frame_locator('#live-preview').locator('#r-purpose')).to_contain_text(
        'Our purpose, typed in the editor.', timeout=15000
    )
    expect(page.locator('#save-state')).to_have_text('Not saved yet')
    shot(page, '39-report-live-preview')
    page.click('#report-form button[type=submit]:has-text("Save report")')
    expect(page.locator('#saved-box')).to_be_visible()
    if EDITION == 'Full':
        with page.expect_download() as d:
            page.click('#pdf-link')
        path = d.value.path()
        assert open(path, 'rb').read(5) == b'%PDF-'
    else:
        expect(page.locator('#pdf-link')).to_have_attribute('href', re.compile('/print$'))
        pr = page.context.new_page()
        pr.add_init_script('window.print = () => {}')
        pr.goto(KASHIF + page.locator('#pdf-link').get_attribute('href'))
        expect(pr.locator('#printbar')).to_be_visible()
        shot(pr, '39b-report-print-page')
        pr.close()
    # report matrices are readable on A4: never wider than the page, smallest text 13 px (about 10 pt)
    pv = page.context.new_page()
    pv.set_viewport_size({'width': 794, 'height': 1123})
    pv.goto(KASHIF + page.url.split(KASHIF)[1].split('?')[0] + '/preview')
    sizes = pv.evaluate(
        "[...document.querySelectorAll('#report svg.matrix-svg')].map(s => ["
        "s.viewBox.baseVal.width, Math.min(...[...s.querySelectorAll('text')].map(t => +t.getAttribute('font-size') || 13))])"
    )
    assert sizes and all(w <= 703 and f >= 13 for w, f in sizes), sizes
    assert (
        pv.locator('#r-visibility h2').count() == 1
        and pv.locator('#r-visibility svg text:text-is("Visibility")').count() == 0
    )
    pv.locator('#r-visibility').screenshot(path=os.path.join(OUT, '39c-report-visibility-a4.png'))
    pv.close()
    page.goto(KASHIF + '/reports')
    shot(page, '41-reports-list')
    page.goto(KASHIF + '/expert/export')
    expect(page.locator('#export-layers')).to_be_visible()
    shot(page, '42-export-layer')
    page.goto(KASHIF + '/threats')
    shot(page, '43-scenarios-list')
    page.goto(KASHIF + '/datasources')
    expect(page.locator('#ds-files')).to_contain_text('email-logs')
    shot(page, '44-logsources-list')
    # reopen from home in one click
    page.goto(KASHIF + '/')
    expect(page.locator('#recent li').first).to_be_visible()
    shot(page, '40-home-recent-work')


def test_3_other_threat_options(page):
    page.goto(KASHIF + '/assess/new/attack')
    page.fill('#actor-q', 'oilrig')
    shot(page, '50-step1-attack-search')
    page.check('input[name=actor][value=G0049]')
    expect(page.locator('#actor-chips li')).to_have_count(1)
    page.goto(KASHIF + '/assess/new/saved')
    expect(page.locator('label.pick, .empty').first).to_be_visible()
    shot(page, '51-step1-saved')
    page.goto(KASHIF + '/assess/new/build')
    page.fill('#tq', 'phishing')
    page.locator('#techs input[value="T1566.001"]').check()
    shot(page, '52-step1-build')
    page.click('#wz-build button[type=submit]')  # no name -> error on the same screen
    expect(page.locator('#wz-build input[name=group_name]')).to_be_focused()


def test_4_coverage_flow(page):
    # a set without quality scores is shown with a warning and cannot be run
    dims = ('device_completeness', 'data_field_completeness', 'timeliness', 'consistency', 'retention')
    empty = (
        'version: 1.1\nfile_type: data-source-administration\nname: no-scores\ndomain: enterprise-attack\nsystems:\n'
        '  - {applicable_to: workstations, platform: [Windows]}\ndata_sources:\n  - data_source_name: Process Creation\n'
        '    data_source:\n      - {applicable_to: [all], date_registered: 2026-01-01, date_connected: null, products: [], '
        "available_for_data_analytics: false, comment: '', data_quality: {"
        + ', '.join(f'{d}: 0' for d in dims)
        + '}}\n'
    )
    page.goto(KASHIF + '/datasources/upload')
    file = {'name': 'no-scores.yaml', 'mimeType': 'application/x-yaml', 'buffer': empty.encode()}
    page.set_input_files('#ds-upload-form input[type=file]', file)
    page.click('#ds-upload-form button[type=submit]')
    page.goto(KASHIF + '/coverage')
    does(page)
    expect(page.locator('.pick.empty-set[data-name="no-scores"]')).to_contain_text('no quality scores yet')
    expect(page.locator('input[name=file][value=email-logs]')).to_be_checked()
    shot(page, '60-coverage-pick')
    page.click('#coverage-form button[type=submit]')
    expect(page.locator('.summary-line')).to_contain_text('Your logs let you see', timeout=240000)
    expect(page.locator('#cov-scope')).to_contain_text('apply to')
    shot(page, '61-coverage-result')
    # the matrix uses the full page width: every tactic visible at 1440 px, no hidden scroll, no hint
    page.set_viewport_size({'width': 1440, 'height': 950})
    assert page.evaluate("(m => m.scrollWidth <= m.clientWidth + 1)(document.getElementById('cov-matrix'))")
    expect(page.locator('#mx-hint')).to_be_hidden()
    shot(page, '61b-coverage-result-1440')
    # small screen: the matrix scrolls sideways and says so
    page.set_viewport_size({'width': 820, 'height': 950})
    page.evaluate("window.dispatchEvent(new Event('resize'))")
    expect(page.locator('#mx-hint')).to_be_visible()
    shot(page, '61c-coverage-result-narrow')
    page.set_viewport_size({'width': 1400, 'height': 950})
    # the log-source editor: compact rows, no horizontal scroll at 1400 px
    page.goto(KASHIF + '/datasources/email-logs')
    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1')
    page.locator('[data-more]').first.click()
    expect(page.locator('tr.open td.more').first).to_be_visible()
    shot(page, '62-logsources-editor-compact')
    # Edit quality opens, a score changes, Save makes a new version
    row = page.locator('tr[data-entry][data-ds="Process Creation"]').first
    expect(row.locator('[data-qbadge]')).to_have_text(re.compile(r'^Quality \d\.\d/5$'))
    versions_before = page.locator('#versions tbody tr').count()
    if 'open' not in (row.get_attribute('class') or ''):
        row.locator('[data-more]').click()
    sel = row.locator('select[name$="-dq_retention"]')
    expect(sel).to_be_visible()
    new = '1' if sel.input_value() != '1' else '2'
    sel.select_option(new)
    expect(row.locator('[data-qbadge]')).to_have_text(re.compile(r'^Quality \d\.\d/5$'))
    shot(page, '64-edit-quality-open')
    page.click('#entries-form .sticky-save button')
    expect(page.locator('#saved-box')).to_contain_text('Saved as new version')
    expect(page.locator('#versions tbody tr')).to_have_count(versions_before + 1)
    expect(page.locator('#saved-box')).to_contain_text('retention')


def test_4b_edit_quality_works_without_the_script(page):
    """Regression: a browser with a stale cached copy of entries.js ran the old script, so the button did nothing. The panel must open
    even when the script is missing (CSS :has + a real checkbox), and the badge is rendered by the server."""
    page.route('**/static/entries.js*', lambda route: route.abort())
    page.goto(KASHIF + '/datasources/email-logs')
    row = page.locator('tr[data-entry]').first
    expect(row.locator('[data-qbadge]')).to_have_text(re.compile(r'^Quality'))
    row.locator('[data-more]').click()
    expect(row.locator('select[name$="-dq_retention"]')).to_be_visible()
    shot(page, '65-edit-quality-without-script')
    page.goto(KASHIF + '/')
    expect(page.locator('#env-bar')).to_be_visible()
    shot(page, '63-home-after-setup')


def test_5_sample_data_and_dark_theme(page):
    page.goto(KASHIF + '/')
    page.get_by_role('button', name=re.compile('Try it with sample data')).click()
    expect(page.locator('.sample-banner').first).to_be_visible()
    expect(page.locator('#vis-table, .box.ok').first).to_be_visible(timeout=180000)
    shot(page, '70-sample-step2')
    page.goto(KASHIF + '/')
    expect(page.locator('#sample-remove')).to_be_visible()
    expect(page.locator('#env-sample')).to_contain_text(
        'Sample: 1 log-source set, 12 sample rules'
    )  # a rule set of its own, also when the user has uploaded the same rules (test 2)
    shot(page, '71-home-with-sample')
    page.click('#theme-toggle')
    shot(page, '72-home-dark')
    page.goto(KASHIF + '/rules')
    shot(page, '73-rules-dark')
    page.goto(KASHIF + '/')
    page.click('#sample-remove button')
    expect(page.locator('.box.ok')).to_contain_text('Sample data removed')
    shot(page, '74-sample-removed')
