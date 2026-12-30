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


def explained(pg):
    """ "Explain this page" shows its text with a click and with the keyboard, and never by itself."""
    ask = pg.locator('.explain > summary')
    expect(ask).to_have_text('? Explain this page')
    text = pg.locator('.explain .panel')
    expect(text).to_be_hidden()
    ask.click()
    expect(text).to_be_visible()
    ask.click()
    expect(text).to_be_hidden()
    ask.press('Enter')
    expect(text).to_be_visible()
    ask.press('Enter')
    expect(text).to_be_hidden()


def does(pg):
    """Every page says what it is for: the first line behind "Explain this page"."""
    expect(pg.locator('.explain > summary')).to_be_visible()
    expect(pg.locator('.explain dd').first).not_to_be_empty()


def test_1_first_visit_home(page):
    page.goto(KASHIF + '/')
    expect(page.locator('h1')).to_have_text('Map')
    expect(page.locator('#say-logs')).to_be_visible()  # what to do first on a fresh Kashif
    assert page.locator('#map .v0').count() > 691
    expect(page.locator('#do-next')).to_contain_text('Log sources')
    expect(page.locator('#assessments')).to_have_count(0)  # they have their own page
    expect(page.locator('#sample-load button')).to_be_visible()
    shot(page, '01-home-first-visit')
    expect(page.locator('.k-nav a')).to_have_text(
        ['Map', 'Log sources', 'Rules', 'Threats', 'Assessments', 'Reports', 'More']
    )
    page.goto(KASHIF + '/settings')
    expect(page.locator('#data-card')).to_contain_text('18.1')
    expect(page.locator('#edition-card')).to_contain_text(EDITION)
    expect(page.locator('#about')).to_contain_text('Built by Abdullah Alsuwayhiri')
    shot(page, '03-settings')
    page.click('.k-nav a:has-text("More")')
    expect(page.locator('main a[href="/expert/export"]')).to_be_visible()
    expect(page.locator('main a', has_text='Open in Navigator')).to_have_count(1 if EDITION == 'Full' else 0)
    shot(page, '04-more')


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
    expect(page.locator('.crumbs')).to_contain_text('email-logs')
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
    # wizard step 1: threat choice cards -> upload the email threat
    page.click('.k-nav a:has-text("Assessments")')
    page.click('#new-assessment')
    expect(page.locator('.choices a')).to_have_count(1)  # and one that says that nothing is saved yet
    expect(page.locator('#how-saved.off')).to_be_visible()
    expect(page.locator('.rail [aria-current=step]')).to_have_text('Threat')
    shot(page, '30-assess-step1-cards')
    page.click('#how-new')
    expect(page.locator('.choices a')).to_have_count(4)
    page.click('#from-file')
    shot(page, '31-assess-step1-upload')
    page.set_input_files('#wz-upload input[type=file]', os.path.join(SAMPLES, 'sample-groups-email.yaml'))
    page.click('#wz-upload button[type=submit]')
    # step 2: pick the log sources
    expect(page.locator('.rail [aria-current=step]')).to_have_text('Logs')
    shot(page, '32-assess-step2-pick')
    page.check('input[name=file][value=email-logs]')
    page.click('#wz-logs button[type=submit]')
    expect(page.locator('.progress-box, #vis-table').first).to_be_visible(timeout=30000)
    if page.locator('.progress-box').count():
        shot(page, '32b-assess-step2-waiting')
    expect(page.locator('#vis-table')).to_be_visible(timeout=180000)
    expect(page.locator('#vis-table tbody tr')).to_have_count(10)
    shot(page, '33-assess-step2-visibility')
    explained(page)
    # step 3: the threat's 10 techniques at once, prefilled from the rules CSV
    page.click('#to-detection')
    expect(page.locator('#det li[data-for]')).to_have_count(10)
    assert int(page.locator('#headline [data-k=from_rules]').inner_text()) >= 8
    page.click('#det li[data-for="T1566.001"] a')
    row = page.locator('#det section[data-tid="T1566.001"]')
    expect(row.locator('.scale input:checked')).to_have_value('2')
    expect(row.locator('textarea[name$="-location"]')).to_have_value(
        re.compile('^Email gateway: Macro attachment from external sender')
    )
    shot(page, '34-assess-step3-detection')
    row.locator('[data-score-help=detection]').click()
    page.click('#score-detection .gd-more summary')
    expect(page.locator('#score-detection .gd-more dt').first).to_contain_text('-1')
    shot(page, '35-assess-step3-guide')
    page.keyboard.press('Escape')
    explained(page)
    # a visibility override needs a reason (same screen, says what to do)
    row.locator('details.vis-hand > summary').click()
    row.locator('select[name$="-v-0-score"]').select_option('1')
    expect(row.locator('input[name$="-v-0-reason"]')).to_have_attribute('required', '')
    row.locator('input[name$="-v-0-reason"]').fill('gateway logs kept 7 days only')
    if not row.locator('textarea[name$="-note"]').is_visible():
        row.locator('details.basis summary').click()
    row.locator('textarea[name$="-note"]').fill('rules reviewed, not tested')
    page.click('#save-detection')
    if page.locator('.progress-box').count():
        shot(page, '35b-assess-step4-waiting')
    # step 4: results with plain summary, next steps, report
    expect(page.locator('#plain-summary')).to_be_visible(timeout=300000)
    expect(page.locator('#next-panel')).to_be_visible()
    expect(page.locator('#tech-table')).to_contain_text('gateway logs kept 7 days only')
    shot(page, '36-assess-step4-results')
    explained(page)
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
    page.click('#report-form .sticky-save button')
    expect(page.locator('#saved-box')).to_be_visible()
    if EDITION == 'Full':
        with page.expect_download() as d:
            page.click('#pdf-link')
        path = d.value.path()
        assert open(path, 'rb').read(5) == b'%PDF-'
    else:
        expect(page.locator('#pdf-link')).to_have_attribute('href', re.compile('/print$'))
        pr = page.context.new_page()
        pr.add_init_script("window.print = () => {}; localStorage.setItem('kashif-theme', 'dark')")
        pr.goto(KASHIF + page.locator('#pdf-link').get_attribute('href'))
        expect(pr.locator('#printbar')).to_be_visible()
        pr.emulate_media(media='print')
        ground = pr.evaluate("getComputedStyle(document.querySelector('#report')).backgroundColor")
        assert min(int(x) for x in re.findall(r'\d+', ground)[:3]) > 240, ground  # white paper, also in the dark theme
        pr.emulate_media(media='screen')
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
    page.goto(KASHIF + '/assessments')
    expect(page.locator('#assessments tbody a').first).to_be_visible()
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
    expect(page.locator('.pick.empty-set[data-name="no-scores"]')).to_contain_text('no quality scores')
    expect(page.locator('input[name=file][value=email-logs]')).to_be_checked()
    shot(page, '60-coverage-pick')
    page.click('#coverage-form button[type=submit]')
    expect(page.locator('#techniques')).to_be_visible(timeout=240000)
    shot(page, '61-coverage-result')
    page.click('#cov-files > summary')
    page.click('a:has-text("Matrix and commands")')
    # every tactic is in sight at every width: no part of the matrix is hidden behind a sideways scroll
    for width in (1440, 820, 360):
        page.set_viewport_size({'width': width, 'height': 950})
        assert page.evaluate(
            "(m => m.scrollWidth <= m.clientWidth + 1)(document.getElementById('cov-matrix'))"
            ' && document.documentElement.scrollWidth <= innerWidth'
        ), width
        shot(page, f'61b-coverage-result-{width}')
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
    expect(page.locator('#saved-box')).to_contain_text('✓ Saved')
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
    expect(page.locator('#map .hit, #map a').first).to_be_visible()
    shot(page, '63-home-after-setup')


def test_5_sample_data_and_dark_theme(page):
    page.goto(KASHIF + '/')
    page.goto(KASHIF + '/more')
    page.click('#sample-load button')
    expect(page.locator('main')).to_contain_text('Sample data')
    expect(page.locator('#vis-table, .box.ok').first).to_be_visible(timeout=180000)
    shot(page, '70-sample-step2')
    page.goto(KASHIF + '/')
    expect(page.locator('#sample-remove')).to_be_visible()
    expect(page.locator('#sample-here')).to_contain_text('Sample data')
    shot(page, '71-home-with-sample')
    page.click('#theme-toggle')
    shot(page, '72-home-dark')
    page.goto(KASHIF + '/rules')
    shot(page, '73-rules-dark')
    page.goto(KASHIF + '/')
    page.click('#sample-remove button')
    expect(page.locator('#sample-gone')).to_contain_text('Sample data deleted')
    shot(page, '74-sample-removed')
    page.click('#sample-gone button')  # Undo
    expect(page.locator('#sample-remove')).to_be_visible()
