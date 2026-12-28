"""Browser tests on the running stack: the real user path for log sources and the DeTT&CT Editor round trip.

1. Kashif "create log sources" screen: tick platform + data sources, Finish.
2. Download the file from Kashif, load it in the official DeTT&CT Editor 2.2.0, save it unchanged
   -> import back into Kashif: no change in content (round trip loses nothing).
3. Same, but fill values in the Editor UI -> import shows exactly those changes, saved as new version.
4. Navigator opens with ATT&CK v18.1 from the local file.
Saved Editor files are written to the test fixtures so the unit tests can replay them.
"""

import os
import re
import shutil
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright
from ruamel.yaml import YAML

KASHIF = os.environ['KASHIF_URL']
EDITOR = os.environ['EDITOR_URL']
NAVIGATOR = os.environ['NAVIGATOR_URL']
OUT = os.environ.get('E2E_OUT', '/tmp/out')
FIXTURES = os.environ.get('FIXTURES')
NAME = 'e2e-' + time.strftime('%Y%m%d-%H%M%S')
PICK = ['Email [DeTT&CT data source]', 'Process Creation', 'File Creation']


@pytest.fixture(scope='module')
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(
        viewport={'width': 1400, 'height': 1000},
        accept_downloads=True,
        timezone_id=os.environ.get('E2E_TZ', 'Asia/Riyadh'),
    )  # user's browser zone
    pg = ctx.new_page()
    yield pg
    ctx.close()


def shot(pg, name):
    pg.screenshot(path=os.path.join(OUT, name + '.png'), full_page=True)


def test_services_up():
    for u in (KASHIF + '/healthz', EDITOR + '/', NAVIGATOR + '/'):
        assert httpx.get(u, timeout=30).status_code == 200, u


def test_create_log_sources_in_browser(page):
    page.goto(KASHIF + '/datasources/new')
    page.fill('input[name=name]', NAME)
    # system 1: workstations on Windows; system 2 added with the button: mail servers on Linux
    page.fill('input[name="sys-0-name"]', 'workstations')
    page.check('input[name="sys-0-platform"][value=Windows]')
    # a PRE-only name is hidden while the only system is Windows
    expect(page.locator('input[name=ds][value="Active DNS"]')).to_be_hidden()
    expect(page.locator('input[name=ds][value="Process Creation"]')).to_be_visible()
    page.click('#add-system')
    page.fill('input[name="sys-1-name"]', 'mail-servers')
    page.check('input[name="sys-1-platform"][value=Linux]')
    for n in PICK + ['Active Directory Credential Request']:
        page.check(f'input[name=ds][value="{n}"]')
    expect(page.locator('#count')).to_contain_text('4 switched on')
    shot(page, 'm1-form')
    page.click('button[type=submit]')
    expect(page.locator('.box.ok')).to_contain_text('Created and checked')
    shot(page, 'm1-created')
    doc = YAML(typ='safe').load(httpx.get(f'{KASHIF}/datasources/{NAME}/download').text)
    assert doc['systems'] == [
        {'applicable_to': 'workstations', 'platform': ['Windows']},
        {'applicable_to': 'mail-servers', 'platform': ['Linux']},
    ]


def _editor_round_trip(page, src_path, fill=None):
    page.goto(EDITOR + '/#/datasources')
    page.wait_for_selector('#dsFileReader', state='attached')
    page.set_input_files('#dsFileReader', src_path)
    page.wait_for_timeout(1000)
    for n in PICK:
        expect(page.locator('table tbody tr', has_text=n.split(' [')[0]).first).to_be_visible()
    if fill:
        fill(page)
    shot(page, 'm2-editor' + ('-filled' if fill else ''))
    with page.expect_download() as dl:
        page.get_by_role('button', name=re.compile('Save YAML file')).first.click()
    target = os.path.join(OUT, f'{NAME}-editor{"-filled" if fill else ""}.yaml')
    dl.value.save_as(target)
    return target


def _import(page, path):
    page.goto(f'{KASHIF}/datasources/{NAME}/fill')
    page.set_input_files('input[name=file]', path)
    page.click('form.inline button[type=submit]')
    return page


def test_editor_round_trip_unchanged(page):
    src = os.path.join(OUT, f'{NAME}.yaml')
    open(src, 'wb').write(httpx.get(f'{KASHIF}/datasources/{NAME}/download').content)
    saved = _editor_round_trip(page, src)
    _import(page, saved)
    expect(page.locator('body')).to_contain_text('checks passed')
    expect(page.locator('body')).to_contain_text('No change in content')
    shot(page, 'm2-import-unchanged')
    page.click('button:has-text("Save as new version")')
    expect(page.locator('.box.ok')).to_contain_text('Imported and saved as version')
    if FIXTURES:
        shutil.copy(src, os.path.join(FIXTURES, 'ds_created.yaml'))
        shutil.copy(saved, os.path.join(FIXTURES, 'editor_saved.yaml'))


def test_navigator_loads_attack_18_1(page):
    page.goto(NAVIGATOR + '/')
    page.get_by_text('Create New Layer').first.click()
    page.wait_for_timeout(500)
    shot(page, 'navigator-new-layer')
    page.get_by_role('button', name=re.compile('Enterprise', re.I)).first.click()
    expect(page.get_by_text('Phishing', exact=True).first).to_be_visible(timeout=120000)
    shot(page, 'navigator-matrix')


def _fill_first_data_source(page):
    """In the Editor UI: the Email row, enabled with its starting quality (all DQ = 1),
    analytics on, add a product, data field completeness slider to 3."""
    page.locator('table tbody tr', has_text='Email').first.click()
    page.locator('#collapseHeader .cursor-pointer').first.click()
    page.wait_for_timeout(600)
    switches = page.locator('label.vue-js-switch')
    switches.nth(1).click()  # Available for data analytics
    prod = page.get_by_placeholder('Products')
    prod.fill('E2E Mail Gateway')
    prod.press('Enter')
    rail = page.locator('.vue-slider-rail').nth(1)  # data_field_completeness
    rail.scroll_into_view_if_needed()
    box = rail.bounding_box()
    page.mouse.click(box['x'] + box['width'] * 3 / 5, box['y'] + box['height'] / 2)
    page.wait_for_timeout(400)


def test_editor_round_trip_filled(page):
    src = os.path.join(OUT, f'{NAME}.yaml')
    saved = _editor_round_trip(page, src, fill=_fill_first_data_source)
    _import(page, saved)
    body = page.locator('body')
    expect(body).to_contain_text('checks passed')
    for txt in [
        'Email [DeTT&CT data source]: products',
        'E2E Mail Gateway',
        'Email [DeTT&CT data source]: available_for_data_analytics',
        'Email [DeTT&CT data source]: data_field_completeness',
    ]:
        expect(body).to_contain_text(txt)
    shot(page, 'm2-import-filled')
    page.click('button:has-text("Save as new version")')
    expect(page.locator('.box.ok')).to_contain_text('Imported and saved as version')
    shot(page, 'm2-saved-detail')
    # what Kashif stored is exactly the Editor's file, and holds the values typed in the Editor
    stored = httpx.get(f'{KASHIF}/datasources/{NAME}/download').text
    assert stored == open(saved).read()
    doc = YAML(typ='safe').load(stored)
    email = next(d for d in doc['data_sources'] if d['data_source_name'] == 'Email [DeTT&CT data source]')
    det = email['data_source'][0]
    assert det['products'] == ['E2E Mail Gateway']
    assert det['available_for_data_analytics'] is True
    assert det['data_quality'] == {
        'device_completeness': 1,
        'data_field_completeness': 3,
        'timeliness': 1,
        'consistency': 1,
        'retention': 1,
    }
    assert str(det['date_registered'])[:10] == datetime.now(ZoneInfo('Asia/Riyadh')).strftime(
        '%Y-%m-%d'
    )  # no date shift (Riyadh browser)
    others = [d for d in doc['data_sources'] if d['data_source_name'] != 'Email [DeTT&CT data source]']
    assert all(d['data_source'][0]['data_quality']['timeliness'] == 1 for d in others)
    if FIXTURES:
        shutil.copy(saved, os.path.join(FIXTURES, 'editor_filled.yaml'))


# ---------------------------------------------------------------- in-app editing (no Editor round trip)
def _row(page, ds, n=0):
    """The entry row, opened (quality, dates, analytics and comment are inside the row's panel)."""
    r = page.locator(f'#entries-form tr[data-entry][data-ds="{ds}"]').nth(n)
    if r.count() and 'open' not in (r.get_attribute('class') or ''):
        r.locator('[data-more]').click()
    return r


def test_inapp_edit_entries_scores_and_platform_warning(page):
    page.goto(f'{KASHIF}/datasources/{NAME}')
    # platform warning: AD Credential Request is not a Linux data source
    expect(page.locator('#warnings')).to_contain_text(
        "'Active Directory Credential Request' is not a data source of the platform(s) of machine group 'mail-servers'"
    )
    # Process Creation: entry 1 -> workstations, scores via 'enabled' + typing; add entry 2 -> mail-servers
    r = _row(page, 'Process Creation')
    r.locator('input[value=workstations]').check()
    expect(r.locator('input[data-all]')).not_to_be_checked()  # 'all' is exclusive
    toggle = r.locator('label.switch:has(input[data-enabled])')  # on from the start; Editor behaviour: off -> all 0
    toggle.click()
    expect(r.locator('select[name$="-dq_timeliness"]')).to_have_value('0')
    toggle.click()
    expect(r.locator('label.switch:has(input[data-enabled]) .yes')).to_be_visible()
    expect(r.locator('select[name$="-dq_timeliness"]')).to_have_value('1')
    r.locator('select[name$="-dq_device_completeness"]').select_option('4')
    # closed: short text; the chosen score keeps its full official text as tooltip
    expect(r.locator('select[name$="-dq_device_completeness"] option:checked')).to_have_text('4 - Very good')
    expect(r.locator('select[name$="-dq_device_completeness"]')).to_have_attribute(
        'title', '4 - Very good: Data source is available from 76-99% of the devices.'
    )
    r.locator('select[data-product-pick]').select_option('CrowdStrike Falcon')
    expect(r.locator('ul.pchips li span')).to_have_text(['CrowdStrike Falcon'])
    page.click('button[data-add-entry="Process Creation"]')
    r2 = _row(page, 'Process Creation', 1)
    r2.locator('input[value="mail-servers"]').check()
    r2.locator('label.switch:has(input[data-enabled])').click()
    r2.locator('select[name$="-dq_retention"]').select_option('3')
    r2.locator('label.switch:has(input[name$="-analytics"])').click()
    shot(page, 'edit-before-save')
    page.click('#entries-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved as new version')
    expect(page.locator('#saved-box')).to_contain_text('Checks passed')
    shot(page, 'edit-saved')
    doc = YAML(typ='safe').load(httpx.get(f'{KASHIF}/datasources/{NAME}/download').text)
    pc = next(d for d in doc['data_sources'] if d['data_source_name'] == 'Process Creation')['data_source']
    assert [e['applicable_to'] for e in pc] == [['workstations'], ['mail-servers']]
    assert pc[0]['data_quality'] == {
        'device_completeness': 4,
        'data_field_completeness': 1,
        'timeliness': 1,
        'consistency': 1,
        'retention': 1,
    }
    assert pc[0]['products'] == ['CrowdStrike Falcon']
    assert pc[1]['data_quality']['retention'] == 3 and pc[1]['available_for_data_analytics'] is True
    assert str(pc[1]['date_registered'])[:10] == datetime.now(ZoneInfo('Asia/Riyadh')).strftime('%Y-%m-%d')
    # versions table: Riyadh time of the newest version
    expect(page.locator('#versions thead')).to_contain_text('Date (Asia/Riyadh)')


def test_inapp_systems_and_restore(page):
    page.goto(f'{KASHIF}/datasources/{NAME}')
    n_before = page.locator('#versions tbody tr').count()
    # removing a system still in use is blocked
    page.locator('#systems-form [data-sys]').nth(1).locator('input[name$="-remove"]').check()
    page.click('#systems-form button[type=submit]')
    expect(page.locator('#systems-form .box.error')).to_contain_text(
        "Machine group 'mail-servers' is still used by: Process Creation"
    )
    # restore the version made by the create form (last row)
    page.goto(f'{KASHIF}/datasources/{NAME}')
    page.once('dialog', lambda d: d.accept())
    page.locator('#versions tbody tr').last.locator('button:has-text("Restore")').click()
    expect(page.locator('#saved-box')).to_contain_text('restored as a new version')
    assert page.locator('#versions tbody tr').count() == n_before + 1
    first = httpx.get(
        f'{KASHIF}/datasources/{NAME}/download?rev='
        + page.locator('#versions tbody tr')
        .last.locator('a', has_text='download')
        .get_attribute('href')
        .split('rev=')[1]
    ).text
    assert httpx.get(f'{KASHIF}/datasources/{NAME}/download').text == first
    shot(page, 'restored')


def test_theme_toggle_persists_after_reload(browser):
    ctx = browser.new_context(viewport={'width': 1400, 'height': 1000})
    page = ctx.new_page()
    page.goto(KASHIF + '/')
    assert page.evaluate('document.documentElement.dataset.theme') == 'light'  # default
    page.click('#theme-toggle')
    assert page.evaluate('document.documentElement.dataset.theme') == 'dark'
    bg = page.evaluate('getComputedStyle(document.body).backgroundColor')
    assert bg == 'rgb(13, 18, 22)'
    page.reload()
    assert page.evaluate('document.documentElement.dataset.theme') == 'dark'  # remembered
    for url, name in [
        ('/', 'home'),
        ('/datasources/new', 'new'),
        (f'/datasources/{NAME}', 'file'),
        (f'/datasources/{NAME}/fill', 'fill'),
    ]:
        page.goto(KASHIF + url)
        assert page.evaluate('document.documentElement.dataset.theme') == 'dark', url
        page.screenshot(path=os.path.join(OUT, f'dark-{name}.png'), full_page=True)
    page.click('#theme-toggle')
    page.reload()
    assert page.evaluate('document.documentElement.dataset.theme') == 'light'
    page.goto(f'{KASHIF}/datasources/{NAME}')
    page.screenshot(path=os.path.join(OUT, 'light-file.png'), full_page=True)
    ctx.close()


def _rgb(css):
    return [int(x) for x in re.findall(r'\d+', css)[:3]]


def _contrast(a, b):
    def lum(c):
        c = [v / 255 for v in c]
        c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_score_dropdowns_readable_in_both_themes(browser, theme):
    ctx = browser.new_context(viewport={'width': 1600, 'height': 1000})
    page = ctx.new_page()
    page.goto(KASHIF + '/')
    page.evaluate(f"localStorage.setItem('kashif-theme', '{theme}')")
    page.goto(f'{KASHIF}/datasources/{NAME}')
    assert page.evaluate('document.documentElement.dataset.theme') == theme
    page.locator('[data-more]').first.click()  # open the row
    sel = page.locator('select[data-dq]').first
    expect(sel.locator('option').nth(3)).to_have_text('3 - Good')  # closed: short
    sel.focus()
    expect(sel.locator('option').nth(3)).to_have_text(
        '3 - Good: Data source is available from 51-75% of the devices.'
    )  # open: official text
    expect(sel.locator('option').nth(0)).to_have_text('0 - None: Do not know / not documented / not applicable')
    sel.blur()
    fg = _rgb(sel.evaluate('e => getComputedStyle(e).color'))
    bg = _rgb(sel.evaluate('e => getComputedStyle(e).backgroundColor'))
    assert _contrast(fg, bg) >= 4.5, (theme, fg, bg)
    opt = sel.locator('option').nth(3)
    ofg = _rgb(opt.evaluate('e => getComputedStyle(e).color'))
    obg = (
        _rgb(opt.evaluate('e => getComputedStyle(e).backgroundColor'))
        if opt.evaluate('e => getComputedStyle(e).backgroundColor') not in ('rgba(0, 0, 0, 0)', 'transparent')
        else bg
    )
    assert _contrast(ofg, obg) >= 4.5, (theme, ofg, obg)
    th = page.locator('label.dqf').first  # field label
    assert th.get_attribute('title').startswith('Device completeness: Indicates if the required data')
    tfg = _rgb(th.evaluate('e => getComputedStyle(e).color'))
    tbg = _rgb(
        th.evaluate("""e => { for (let n = e; n; n = n.parentElement) {           // the background really shown
        const c = getComputedStyle(n).backgroundColor; if (c !== 'rgba(0, 0, 0, 0)' && c !== 'transparent') return c; }
        return 'rgb(255, 255, 255)'; }""")
    )
    assert _contrast(tfg, tbg) >= 4.5
    page.locator('#entries-form').screenshot(path=os.path.join(OUT, f'scores-{theme}.png'))
    ctx.close()


# ---------------------------------------------------------------- home
@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_home_pipeline(browser, theme):
    """Home: goal cards with when / you need / you get; a card opens its guided screen."""
    ctx = browser.new_context(viewport={'width': 1500, 'height': 1000})
    page = ctx.new_page()
    page.goto(KASHIF + '/')
    page.evaluate(f"localStorage.setItem('kashif-theme', '{theme}')")
    page.reload()
    cards = page.locator('#goals a.choice')
    expect(cards).to_have_count(2)
    assert cards.locator('.c-title').all_inner_texts() == ['Am I ready for a specific threat?', 'What can my logs see?']
    for i in range(2):
        expect(cards.nth(i).locator('dt').first).to_have_text('When')
    expect(page.locator('#goal-reports')).to_be_visible()
    page.screenshot(path=os.path.join(OUT, f'home-{theme}.png'), full_page=True)
    # no scored log sources yet: the setup cards; otherwise the environment bar. Never both.
    expect(page.locator('#setup, #env-bar')).to_have_count(1)
    page.locator('#setup a[href^="/datasources"], #env-bar a[href="/datasources"]').first.click()
    expect(page).to_have_url(re.compile(r'/datasources(/[^/?]+\?then=/)?$'))
    expect(page.locator('h1')).to_be_visible()
    ctx.close()


# ---------------------------------------------------------------- log-source page
def test_b_products_toggles_all_rule_and_search(page):
    page.goto(f'{KASHIF}/datasources/{NAME}')
    r = _row(page, 'File Creation')
    # Yes/No toggle
    sw = r.locator('label.switch:has(input[name$="-analytics"])')
    expect(sw.locator('.no')).to_be_visible()
    sw.click()
    expect(sw.locator('.yes')).to_be_visible()
    # Other product with wrong capitals -> the known spelling is used
    r.locator('select[data-product-pick]').select_option('__other__')
    r.locator('[data-other-input]').fill('trellix edr')
    r.locator('[data-other-input]').press('Enter')
    r.locator('select[data-product-pick]').select_option('Sysmon')
    r.locator('select[data-product-pick]').select_option('Sysmon')  # no duplicate
    expect(r.locator('ul.pchips li span')).to_have_text(['Trellix EDR', 'Sysmon'])
    r.locator('ul.pchips li', has_text='Sysmon').locator('[data-chip-remove]').click()
    expect(r.locator('ul.pchips li span')).to_have_text(['Trellix EDR'])
    # 'all' + another entry -> message at once, server refuses
    page.click('button[data-add-entry="File Creation"]')
    expect(page.locator('tr[data-group="File Creation"] [data-group-msg]')).to_contain_text("One entry is 'all'")
    page.click('#entries-form button[type=submit]')
    expect(page.locator('#entries-form .box.error')).to_contain_text("'File Creation': one entry is for 'all'")
    # remove the extra entry again and save
    _row(page, 'File Creation', 1).locator('[data-remove]').check()
    expect(page.locator('tr[data-group="File Creation"] [data-group-msg]')).to_have_text('')
    page.click('#entries-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved as new version')
    doc = YAML(typ='safe').load(httpx.get(f'{KASHIF}/datasources/{NAME}/download').text)
    fc = next(d for d in doc['data_sources'] if d['data_source_name'] == 'File Creation')['data_source']
    assert len(fc) == 1 and fc[0]['products'] == ['Trellix EDR'] and fc[0]['available_for_data_analytics'] is True
    # search in the grouped "Add data source" list
    page.fill('#add-ds-q', 'registry key cre')
    assert page.locator('#add-ds').input_value() == 'Windows Registry Key Creation'
    shot(page, 'b-datasource-page')


def test_b_suggested_system_chips(page):
    page.goto(KASHIF + '/datasources/new')
    page.click('[data-suggest-name="servers"]')
    assert page.input_value('input[name="sys-0-name"]') == 'servers'
    expect(page.locator('input[name="sys-0-platform"][value=Windows]')).to_be_checked()
    expect(page.locator('input[name="sys-0-platform"][value=Linux]')).to_be_checked()
    page.click('[data-suggest-name="m365"]')
    assert page.input_value('input[name="sys-1-name"]') == 'm365'
    expect(page.locator('input[name="sys-1-platform"][value="Office Suite"]')).to_be_checked()


# ---------------------------------------------------------------- coverage
def test_coverage_run_and_open_in_navigator(browser):
    ctx = browser.new_context(viewport={'width': 1600, 'height': 1000})
    page = ctx.new_page()
    # change a score first (the restore test put the starting quality back)
    page.goto(f'{KASHIF}/datasources/{NAME}')
    _row(page, 'Process Creation').locator('select[name$="-dq_retention"]').select_option('3')
    page.click('#entries-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved as new version')
    page.goto(KASHIF + '/coverage')
    page.check(f'input[name=file][value="{NAME}"]')
    page.click('#cov-options summary')
    page.select_option('#cov-system', 'workstations')
    page.click('#coverage-form button[type=submit]')
    expect(page.locator('.summary-line')).to_contain_text('Your logs let you see', timeout=240000)  # background run
    page.click('details.tech:has(#commands) > summary')
    expect(page.locator('.kpi').first).to_contain_text('of techniques have some visibility')
    expect(page.locator('.mx-col')).to_have_count(12)  # PRE tactics hidden
    expect(page.locator('#hidden-tactics')).to_contain_text('Reconnaissance')
    expect(page.locator('.mx-legend .lg-row')).to_have_count(6)
    assert page.locator('.mx-cell.v1, .mx-cell.v2, .mx-cell.v3, .mx-cell.v4').count() > 0
    page.locator('#commands').click()
    expect(page.locator('#commands pre.cmd').nth(2)).to_contain_text('-a workstations -y -ya --local-stix-path')
    page.screenshot(path=os.path.join(OUT, 'c-coverage.png'), full_page=True)
    href = page.get_attribute('#open-nav-vis', 'href')
    assert '#layerURL=' in href
    nav = ctx.new_page()
    nav.goto(href)
    expect(nav.locator('body')).to_contain_text('Visibility ' + NAME, timeout=120000)  # layer tab name
    expect(nav.get_by_text('Phishing', exact=True).first).to_be_visible(timeout=60000)
    nav.screenshot(path=os.path.join(OUT, 'c-navigator-layer.png'))
    # file viewer
    page.goto(page.url.split('#')[0])
    page.click('details.tech:has(#files) > summary')
    page.locator('#files').click()
    page.locator('#files a', has_text='view').first.click()
    expect(page.locator('#file-code')).to_be_visible()
    ctx.close()


# ---------------------------------------------------------------- threat -> detection -> assessment -> report
def test_d_full_flow(browser):
    ctx = browser.new_context(
        viewport={'width': 1600, 'height': 1000}, accept_downloads=True, timezone_id='Asia/Riyadh'
    )
    page = ctx.new_page()
    T = NAME + '-threat'
    # ATT&CK search, then the builder
    page.goto(KASHIF + '/threats')
    page.fill('#actor-q', 'apt34')
    expect(page.locator('#actors tbody tr:not([hidden])')).to_have_count(1)
    expect(page.locator('#actors tbody tr:not([hidden])')).to_contain_text('OilRig')
    page.goto(KASHIF + '/threats/new')
    page.fill('input[name=name]', T)
    page.fill('input[name=group_name]', 'E2E phishing scenario')
    for tid in ('T1566.001', 'T1204.002', 'T1059.001'):
        page.fill('#tq', tid)
        page.locator(f'#techs input[value="{tid}"]').check()
    expect(page.locator('#sel-chips li')).to_have_count(3)
    page.click('#builder-form button[type=submit]')
    expect(page.locator('h1')).to_have_text(f'Scenario: {T}')
    # Generate a technique file and score it
    page.goto(KASHIF + '/techniques')
    page.select_option('#gen-form select[name=file]', NAME)
    page.fill('#gen-form input[name=name]', NAME + '-tech')
    page.click('#gen-form button[type=submit]')
    expect(page.locator('.box.ok')).to_contain_text('created', timeout=180000)
    page.goto(f'{KASHIF}/techniques/{NAME}-tech?threat={T}')
    row = page.locator('tr[data-tid="T1059.001"]').first
    row.locator('select[name$="-d-0-score"]').select_option('2')
    row.locator('textarea[name$="-d-0-location"]').fill('EDR rule: encoded PowerShell')
    vis = row.locator('select[name$="-v-0-score"]')
    old = vis.input_value()
    vis.select_option('3' if old != '3' else '2')
    expect(row.locator('input[name$="-v-0-reason"]')).to_have_class(re.compile('need'))
    row.locator('input[name$="-v-0-reason"]').fill('EDR data only in the console')
    page.screenshot(path=os.path.join(OUT, 'd-tech-editor.png'), full_page=True)
    page.click('#tech-form button[type=submit]')
    expect(page.locator('#saved-box')).to_contain_text('Saved as new version')
    expect(page.locator('tr[data-tid="T1059.001"] .reason-now').first).to_contain_text('EDR data only in the console')
    # Assessment
    page.goto(f'{KASHIF}/assess/manual?threat={T}')  # Advanced path (the guided wizard is in test_usability_walk.py)
    page.select_option('#assess-form select[name=ds]', NAME)
    page.select_option('#assess-form select[name=tech]', NAME + '-tech')
    page.click('#assess-form button[type=submit]')
    expect(page.locator('h1')).to_contain_text('Assessment:', timeout=300000)
    expect(page.locator('.paper svg')).to_have_count(3)
    expect(page.locator('#tech-table')).to_contain_text('EDR rule: encoded PowerShell')
    expect(page.locator('#tech-table')).to_contain_text('EDR data only in the console')
    page.screenshot(path=os.path.join(OUT, 'd-assessment.png'), full_page=True)
    # Report
    page.click('#make-report')
    page.fill('#report-new input[name=name]', NAME + '-report')
    page.fill('#report-new input[name=title]', 'E2E coverage report')
    page.click('#report-new button[type=submit]')
    expect(page.locator('h1')).to_have_text('E2E coverage report')
    page.fill('textarea[name="text-purpose"]', 'Purpose written in the browser.')
    page.click('#report-form .sticky-save button')
    expect(page.locator('#saved-box')).to_contain_text('Saved')
    with ctx.expect_page() as pv:
        page.click('#preview-link')
    prev = pv.value
    expect(prev.locator('#r-purpose')).to_contain_text('Purpose written in the browser.')
    expect(prev.locator('svg.matrix-svg')).to_have_count(3)
    expect(prev.locator('#r-visibility')).to_contain_text('set by hand')
    prev.screenshot(path=os.path.join(OUT, 'd-report-preview.png'), full_page=True)
    r = httpx.get(f'{KASHIF}/reports/{NAME}-report/export.pdf', timeout=120)
    assert r.content[:5] == b'%PDF-'
    open(os.path.join(OUT, 'd-report.pdf'), 'wb').write(r.content)
    ctx.close()


# ---------------------------------------------------------------- runs, compare, viewer
def test_runs_compare_and_viewer(browser):
    ctx = browser.new_context(viewport={'width': 1500, 'height': 1000})
    page = ctx.new_page()
    page.goto(KASHIF + '/')
    page.evaluate("localStorage.setItem('kashif-theme', 'dark')")
    # a second coverage run of the same file (all systems) to compare with the one from test C
    page.goto(KASHIF + '/coverage')
    page.check(f'input[name=file][value="{NAME}"]')
    page.click('#coverage-form button[type=submit]')
    page.wait_for_load_state()
    if not page.locator('.summary-line').count():
        page.screenshot(path=os.path.join(OUT, 'e-debug.png'), full_page=True)
    expect(page.locator('.summary-line')).to_contain_text('Your logs let you see', timeout=240000)
    page.goto(KASHIF + '/runs')
    cov = page.locator('#runs tbody tr:has(input[data-kind="coverage"])', has_text=NAME)
    assert cov.count() >= 2
    other = page.locator('#runs tbody tr:has(input[data-kind="techgen"])', has_text=NAME).first
    cov.nth(0).locator('input[type=checkbox]').check()
    other.locator('input[type=checkbox]').check()
    expect(page.locator('#compare-btn')).to_be_disabled()
    expect(page.locator('#cmp-msg')).to_have_text('These runs are of different kinds.')
    other.locator('input[type=checkbox]').uncheck()
    cov.nth(1).locator('input[type=checkbox]').check()
    expect(page.locator('#compare-btn')).to_be_enabled()
    page.click('#compare-btn')
    expect(page.locator('h1')).to_have_text('Compare two coverage runs')
    expect(page.locator('#cmp-totals')).to_be_visible()
    page.screenshot(path=os.path.join(OUT, 'e-compare-dark.png'), full_page=True)
    page.goto(f'{KASHIF}/datasources/{NAME}')
    page.click('details.tech summary:has-text("Details for power users")')
    page.click('text=View the YAML')
    expect(page.locator('#file-code')).to_contain_text('data-source-administration')
    page.screenshot(path=os.path.join(OUT, 'e-viewer-dark.png'), full_page=True)
    ctx.close()


# ---------------------------------------------------------------- Sigma suggestions
def test_sigma_suggestions(page):
    page.goto(KASHIF + '/runs?kind=assessment')
    page.locator('#runs tbody tr', has_text=NAME).first.locator('a').first.click()
    page.click('#sigma-link')
    expect(page.locator('.box.warn').first).to_contain_text('A Sigma tag is a hint, not the truth')
    sec = page.locator('#sig-T1566\\.001')
    expect(sec).to_be_visible()
    sec.locator('table a').first.click()
    expect(page.locator('#file-code')).to_contain_text('logsource')
    shot(page, 'f-sigma-rule')
