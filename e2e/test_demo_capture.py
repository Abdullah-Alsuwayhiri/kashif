"""README images: the main flow with the fictional sample on a FRESH instance (e2e/demo.sh), as a user would do it:
load the sample, check the log sources, assess one known ATT&CK group (TA505), read the results, create the report.
Writes the GIF frames and the screenshots (light and dark) to $E2E_OUT/demo/; e2e/demo.sh makes docs/images/ from them.
It also checks every step the README's "Usage in 5 minutes" describes.
"""

import os
import re

import pytest
from playwright.sync_api import expect, sync_playwright

if not os.environ.get('KASHIF_WALK'):
    pytest.skip('only on the fresh instance of e2e/demo.sh (never on the live data)', allow_module_level=True)

KASHIF = os.environ['KASHIF_URL']
OUT = os.path.join(os.environ.get('E2E_OUT', '/tmp/out'), 'demo')
os.makedirs(OUT, exist_ok=True)
GROUP, GROUP_ID = 'TA505', 'G0092'


@pytest.fixture(scope='module')
def page():
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={'width': 1280, 'height': 760}, device_scale_factor=1, timezone_id='UTC')
        pg = ctx.new_page()
        yield pg
        ctx.close()
        b.close()


n = [0]


def frame(pg, name, hold=1):
    """One GIF frame (what the screen shows now); `hold` = how many frame slots it stays."""
    n[0] += 1
    pg.wait_for_timeout(250)
    pg.screenshot(path=os.path.join(OUT, f'frame-{n[0]:02d}-{hold}-{name}.png'))


def shot(pg, name, full=False):
    pg.wait_for_timeout(250)
    pg.screenshot(path=os.path.join(OUT, f'{name}.png'), full_page=full)


def test_main_flow(page):
    page.set_viewport_size({'width': 1280, 'height': 760})
    # 1. load the sample data
    page.goto(KASHIF + '/')
    expect(page.get_by_role('button', name=re.compile('Try it with sample data'))).to_be_visible()
    frame(page, 'home', 2)
    page.click('#sample-load button')
    page.goto(KASHIF + '/')
    expect(page.locator('#sample-remove')).to_be_visible()

    # which ways of an attack do the rules catch: two attacks answered, one of them for the picture
    for tid, name in (('T1566.001', ''), ('T1059.001', 'question')):
        for turn in range(2):  # each has two rules
            page.goto(KASHIF + f'/rules/review?set=sample-rules&t={tid}')
            boxes = page.locator('.rv-pick input')
            if not boxes.count():
                break
            boxes.nth(min(1, boxes.count() - 1)).check()
            page.evaluate('window.scrollTo(0, 0)')
            if name and not turn:
                shot(page, name)
            page.click('#rv-save')
            page.wait_for_load_state()

    # 2. check the log sources
    page.goto(KASHIF + '/datasources')
    expect(page.locator('#ds-files')).to_contain_text('sample-company-logs')
    page.goto(KASHIF + '/datasources/sample-company-logs')
    expect(page.locator('h1')).to_contain_text('sample-company-logs')
    frame(page, 'logsources', 2)

    # 3. threat assessment for one known group
    page.goto(KASHIF + '/assess')
    frame(page, 'assess-how', 1)
    page.goto(KASHIF + '/assess/new/attack')
    page.fill('#actor-q', GROUP)
    page.check(f'input[name=actor][value={GROUP_ID}]')
    expect(page.locator('#actor-chips li')).to_have_count(1)
    frame(page, 'pick-group', 2)
    page.click('button:has-text("Next")')
    expect(page.locator('.wizard-bar li.now')).to_contain_text('My logs')
    page.check('input[name=file][value=sample-company-logs]')
    frame(page, 'pick-logs', 1)
    page.click('#wz-logs button[type=submit]')
    expect(page.locator('#vis-table')).to_be_visible(timeout=300000)
    summary = re.sub(r'\s+', ' ', page.locator('main, body').first.inner_text())
    assert re.search(r'let you see \d+ of \d+ attack techniques of this threat', summary), summary[:400]
    frame(page, 'visibility', 2)
    page.click('#to-detection')
    expect(page.locator('#det-table tbody tr').first).to_be_visible()
    # the sample rules prefill an assessment on the sample log sources
    assert page.locator('#det-table .badge.from-rules').count() >= 3
    row = page.locator('#det-table tr[data-tid="T1566.001"]')
    row.scroll_into_view_if_needed()
    page.evaluate('window.scrollBy(0, -200)')
    frame(page, 'detection', 2)
    shot(page, 'detection-step')
    page.click('#save-detection')

    # 4. results
    expect(page.locator('#plain-summary')).to_be_visible(timeout=300000)
    expect(page.locator('#next-panel')).to_be_visible()
    expect(page.locator('#m-detection svg')).to_be_visible()
    page.evaluate('window.scrollTo(0, 0)')
    frame(page, 'results', 2)
    shot(page, 'results-light')
    page.locator('#m-detection').scroll_into_view_if_needed()
    page.evaluate('window.scrollBy(0, -60)')
    frame(page, 'results-matrix', 2)
    page.evaluate('window.scrollTo(0, 0)')
    page.click('#theme-toggle')
    shot(page, 'results-dark')
    page.locator('#m-detection').scroll_into_view_if_needed()
    page.evaluate('window.scrollBy(0, -60)')
    shot(page, 'results-matrix-dark')
    page.click('#theme-toggle')

    # 5. the report
    page.evaluate('window.scrollTo(0, 0)')
    page.click('#create-report')
    expect(page.locator('#live-preview')).to_be_visible()
    page.wait_for_timeout(1500)
    frame(page, 'report', 1)
    purpose = (
        'How well can we see and detect TA505, a financially motivated group that phishes with malicious attachments?'
    )
    page.fill('textarea[name=text-purpose]', purpose)
    expect(page.frame_locator('#live-preview').locator('#r-purpose')).to_contain_text(purpose, timeout=15000)
    page.wait_for_timeout(800)
    frame(page, 'report-edited', 2)
    shot(page, 'report')
    page.click('#report-form button[type=submit]:has-text("Save report")')
    expect(page.locator('#saved-box')).to_be_visible()
    page.evaluate('window.scrollTo(0, 0)')
    page.wait_for_timeout(1000)
    frame(page, 'report-saved', 3)


def test_the_short_table_of_the_report(page):
    """The report of the flow above, as it is printed."""
    page.goto(KASHIF + '/reports/report-ta505/preview')
    expect(page.locator('#r-detection')).to_contain_text(re.compile(r'\d of \d'))
    page.evaluate("window.scrollBy(0, document.querySelector('#r-ways-line').getBoundingClientRect().top - 20)")
    shot(page, 'report-table')
