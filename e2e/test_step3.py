"""Step 3 of an assessment with the keyboard: one technique at a time, every key does what a button does, an answer about ways keeps the scores
that were typed, and everything is saved together. It needs a data folder of its own."""

import os
import re
import uuid

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ.get('KASHIF_URL', 'http://127.0.0.1:8000')
RULES = 'name,tool,techniques,score\nOne,SIEM,T1059.001,3\nTwo,EDR,T1204.002,2\nThree,EDR,T1543.003,0\n'


@pytest.fixture()
def page():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg, broken = browser.new_page(viewport={'width': 1280, 'height': 900}), []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        pg.on('dialog', lambda d: d.accept())
        yield pg
        browser.close()
    assert not broken, broken


@pytest.fixture()
def step3(page):
    """An assessment of four techniques (three have a rule) at step 3."""
    name = 'step3-' + uuid.uuid4().hex[:6]
    api, headers = page.request, {'Origin': KASHIF}
    page.goto(KASHIF + '/rules/upload')
    page.select_option('select[name=into]', '+new')
    page.fill('input[name=new_name]', name)
    page.set_input_files(
        '#rules-upload-form input[type=file]', {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': RULES.encode()}
    )
    page.click('#rules-upload-form button[type=submit]')
    page.click('#rules-confirm')
    made = api.post(
        KASHIF + '/datasources/new',
        headers=headers,
        form={
            'name': name,
            'quality': '2',
            'sys-0-name': 'workstations',
            'sys-0-platform': 'Windows',
            'ds': 'Process Creation',
        },
    )
    assert made.ok, made.text()[-400:]
    page.goto(KASHIF + '/assess/new/build')
    page.evaluate(
        """([name, ids]) => { const f = document.createElement('form'); f.method = 'post'; f.action = '/assess/new/build';
        const add = (k, v) => { const i = document.createElement('input'); i.name = k; i.value = v; f.append(i); };
        add('group_name', name); ids.forEach(t => add('technique', t)); document.body.append(f); f.submit(); }""",
        [name, ['T1059.001', 'T1204.002', 'T1543.003', 'T1110.003']],
    )
    page.wait_for_url(re.compile(r'/assess/a-[^/]+/logs'))
    aid = page.url.split('/assess/')[1].split('/')[0]
    page.check(f'input[name=file][value="{name}"]', force=True)
    page.click('#wz-logs button[type=submit]')
    expect(page.locator('#vis-table')).to_be_visible(timeout=180000)
    if page.request.get(f'{KASHIF}/assess/{aid}/detection').url.endswith('/rules'):
        page.goto(f'{KASHIF}/assess/{aid}/rules')
        page.check(f'input[name=set][value="{name}"]', force=True)
        page.click('#wz-rules button[type=submit]')
        expect(page.locator('#det')).to_be_visible(timeout=180000)
    page.goto(f'{KASHIF}/assess/{aid}/detection')
    return f'{KASHIF}/assess/{aid}'


def score(page):
    return page.locator('.dt.now .scale input:checked').first.get_attribute('value')


def test_a_late_reply_does_not_take_the_answers_away(page, step3):
    """Forward and back quickly asks for the same question more than once. The person answers; a reply that comes late changes nothing."""
    late = []

    def hold(route):
        """The first question comes at once; the others wait until the test lets them go."""
        late.append(route) if first['came'] else route.continue_()

    first = {'came': False}
    page.route(re.compile(r'/rules/review\?'), hold)
    page.goto(step3 + '/detection')
    ways, save = page.locator('#ask .rv-way'), page.locator('#ask #rv-save')
    expect(page.locator('#ask #rv-same, #ask #rv-form').first).to_be_visible()
    if page.locator('#ask #rv-same').count():
        page.click('#ask #rv-save')
    expect(ways.first).to_be_visible()
    first['came'] = True
    page.keyboard.press('j')
    page.keyboard.press('k')
    page.keyboard.press('j')
    page.keyboard.press('k')
    expect(page.locator('.dt.now h2')).to_have_text('PowerShell')
    page.wait_for_timeout(300)
    assert len(late) >= 3
    newest = late.pop()  # the reply to the last press, and only then the older ones
    newest.continue_()
    if page.locator('#ask #rv-same').count():
        page.click('#ask #rv-save')
    expect(ways.first).to_be_visible()
    n = ways.count()
    page.keyboard.press('y')
    for _ in range(n - 1):
        page.keyboard.press('n')
    expect(save).to_be_enabled()
    for route in late:
        route.continue_()
    page.wait_for_timeout(1500)
    expect(save).to_be_enabled()
    expect(ways.first.locator('[data-all]')).to_be_checked()


def test_one_technique_at_a_time_with_keys_and_buttons(page, step3):
    now, sign = (
        page.locator('.dt.now h2'),
        lambda t: page.locator(f'#det li[data-for="{t}"]').get_attribute('data-sign'),
    )
    expect(page.locator('.dt:visible')).to_have_count(1)
    expect(page.locator('#headline')).to_contain_text(re.compile(r'With a score\s*3 of 4.*Not reviewed\s*3', re.S))
    expect(now).to_have_text('PowerShell')
    # J and K, and their buttons
    for key, button, to in (('j', '#go-next', 'Malicious File'), ('k', '#go-prev', 'PowerShell')):
        expect(page.locator(f'{button} kbd')).to_have_text(key.upper())
        page.keyboard.press(key)
        expect(now).to_have_text(to)
    page.click('#go-next')
    expect(now).to_have_text('Malicious File')
    page.click('#go-prev')
    # a number, and the button with that number
    assert score(page) == '3'
    page.keyboard.press('4')
    assert score(page) == '4'
    expect(page.locator('.dt.now [data-origin]')).to_contain_text(
        'Score 4 Very good · score of the rule: 3 · not saved yet'
    )
    expect(page.locator('#det li[data-for="T1059.001"] [data-short]')).to_have_text('4 Very good')
    page.locator('.dt.now .scale label').nth(3).click()
    assert score(page) == '2'
    page.locator('.dt.now .scale label').nth(1).click()
    expect(page.locator('.dt.now .scale label').nth(1)).to_contain_text('records only')
    page.keyboard.press('5')
    page.locator('.dt.now .use-rules').click()
    assert score(page) == '3' and page.locator('.dt.now .use-rules').is_hidden()
    page.keyboard.press('4')
    # the question of this technique is on the page: Y and N, and nothing is saved before every way has an answer
    ways, save = page.locator('#ask .rv-way'), page.locator('#ask #rv-save')
    if page.locator('#ask #rv-same').count():
        page.click('#ask #rv-save')
    expect(ways.first).to_be_visible()
    n = ways.count()
    assert n > 1 and score(page) == '4'
    expect(save).to_be_disabled()
    for key in 'YN':
        expect(ways.first.locator(f'kbd:text-is("{key}")')).to_be_visible()
    page.keyboard.press('y')
    for _ in range(n - 1):
        page.keyboard.press('n')
    expect(save).to_be_enabled()
    save.click()
    expect(page.locator('#headline')).to_contain_text(re.compile(r'Not reviewed\s*2'))
    expect(page.locator('#ways-T1059\\.001 [data-k=ways]')).to_have_text(f'1 of {n}')
    assert score(page) == '4' and sign('T1059.001') != 'open'  # the typed score is still there
    # Undo brings the question back
    page.locator('.dt.now .rv-flash button').click()
    expect(page.locator('#headline')).to_contain_text(re.compile(r'Not reviewed\s*3'))
    # not my rule
    expect(page.locator('#ask #rv-owner, #ask #rv-same').first).to_be_visible()
    if page.locator('#ask #rv-same').count():
        page.click('#ask #rv-save')
    expect(page.locator('#ask #rv-owner kbd')).to_have_text('U')
    page.keyboard.press('u')
    expect(page.locator('#ways-T1059\\.001')).to_contain_text('Waiting for the owner')
    assert sign('T1059.001') == 'owner' and score(page) == '4'
    # all of it is saved together
    page.click('#save-detection')
    page.wait_for_url(re.compile('/results'))
    page.goto(step3 + '/detection')
    expect(page.locator('#d-T1059\\.001 .scale input:checked')).to_have_value('4')
    expect(page.locator('#d-T1543\\.003 .scale input:checked')).to_have_value('0')


def test_keep_leaves_the_rest_and_a_missing_reason_is_shown(page, step3):
    page.locator('#det li[data-for="T1204.002"] a').click()
    expect(page.locator('#ask #rv-form, #ask #rv-same').first).to_be_visible()
    if page.locator('#ask #rv-same').count():
        page.click('#ask #rv-save')
    for _ in range(page.locator('#ask .rv-way').count()):
        page.keyboard.press('n')
    page.click('#ask #rv-save')
    expect(page.locator('#det li[data-for="T1204.002"]')).to_have_attribute('data-sign', 'done')
    page.reload()
    keep = page.locator('#keep-go')
    expect(keep).to_have_text('Hide')
    keep.click()
    expect(page.locator('#det li:visible')).to_have_count(3)
    expect(page.locator('#det li[data-for="T1204.002"]')).to_be_hidden()
    keep.click()
    expect(page.locator('#det li:visible')).to_have_count(4)
    # a visibility changed by hand needs its reason, also when another technique is on the screen
    page.locator('#det li[data-for="T1110.003"] a').click()
    box = page.locator('.dt.now .vis-hand')
    if not box.count():
        page.locator('#det li[data-for="T1204.002"] a').click()
    changed = page.locator('.dt.now h2').inner_text()
    box.locator('summary').click()
    was = box.locator('select').first.get_attribute('data-current')
    box.locator('select').first.select_option('1' if was != '1' else '2')
    page.locator('#det li[data-for="T1059.001"] a').click()
    page.click('#save-detection')
    expect(page.locator('.dt.now h2')).to_have_text(changed)
    assert '/detection' in page.url
    page.locator('.dt.now .reason').first.fill('only the main office')
    page.click('#save-detection')
    page.wait_for_url(re.compile('/results'))
