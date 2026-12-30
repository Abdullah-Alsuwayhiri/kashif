"""Log sources by Excel and CSV: the template, the way out and back, what a file changes, and every kind of wrong row."""

import html
import io
import re
import zipfile

import pytest
import xlsxwriter

from kashif.engine.core import quality_table
from kashif.services import datasources as dsf
from kashif.services import editing, logs_excel, myrules, usual_sources
from kashif.web import common
from tests.conftest import CORE
from tests.test_true_numbers import words

HEAD = logs_excel.HEAD
DIMS = dsf.DQ_DIMENSIONS


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def make(client, name='head-office', logs=('Process Creation', 'File Creation'), quality='3', **more):
    form = {'name': name, 'quality': quality, 'sys-0-name': 'workstations', 'sys-0-platform': 'Windows'}
    form |= {'sys-1-name': 'servers', 'sys-1-platform': 'Windows'} | more
    r = client.post('/datasources/new', data={**form, 'ds': list(logs)}, follow_redirects=False)
    assert r.status_code == 303, r.text[-500:]


def read(name='head-office'):
    return common.store().read(name)


def entries(name='head-office'):
    return editing.model_from_doc(dsf.load(read(name)))['entries']


def log(kind, name='head-office'):
    """The first entry of this kind of log."""
    return next(e for e in entries(name) if e['ds'] == kind)


def csv_of(*rows, head=HEAD):
    line = lambda cells: ','.join('"' + str(x).replace('"', '""') + '"' for x in cells)
    return '\n'.join(line(r) for r in [head, *rows]).encode()


def send(client, data, filename='logs.csv', into='head-office', name=''):
    return client.post('/datasources/upload', data={'into': into, 'name': name}, files={'file': (filename, data)})


def save(client, page):
    token = re.search(r'action="/datasources/upload/([0-9a-f]{16})"', page.text)
    assert token, words(page.text)[-900:]
    r = client.post(f'/datasources/upload/{token.group(1)}', follow_redirects=False)
    assert r.status_code == 303, words(r.text)[-500:]
    return r


def table(data, sheet=''):
    """A sheet of the workbook; without a name the logs, as Kashif reads them: without the grey column and the rows that only it fills."""
    if sheet:
        return myrules.xlsx_table(data, sheet)
    rows = logs_excel.table_of('x.xlsx', data)[0]
    assert rows[0] == logs_excel.COLUMNS
    return [r[:1] + r[2:] for r in rows if any(r[:1] + r[2:])]


def by_page(client, scores, name='head-office'):
    """The same scores typed on the page: {log: the five}."""
    form = {'base': common.store().head(name), 'keep': ''}
    for kind, five in scores.items():
        form |= {f'r-{log(kind, name)["src"]}-{d}': str(v) for d, v in zip(DIMS, five, strict=True)}
    r = client.post(f'/datasources/{name}/review', data=form, follow_redirects=False)
    assert r.status_code == 303, r.text[-500:]


# ---------------------------------------------------------------- the workbook
def test_the_template_has_lists_the_groups_and_the_words_of_dettect(client):
    r = client.get('/datasources/template.xlsx')
    rows = table(r.content)
    assert rows == [HEAD]  # no example among the rows a person fills
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        sheet = z.read('xl/worksheets/sheet2.xml').decode()
        start = html.unescape(z.read('xl/sharedStrings.xml').decode())
        assert sheet.count('<dataValidation ') == 3 and '"0,1,2,3,4,5"' in html.unescape(sheet)
        for says in (
            'Pick a log from the list. Alt + arrow down opens it.',
            'Pick a group, or add yours on the sheet Machine groups first.',
            '0 to 5. Empty means not reviewed.',
        ):
            assert f'prompt="{says}"' in sheet
        # the only formulas are those of the grey column, with functions that every Excel and LibreOffice has
        others = [n for n in z.namelist() if n.startswith('xl/worksheets/sheet') and not n.endswith('sheet2.xml')]
        assert not any('<f>' in z.read(n).decode() for n in others)
        found = re.findall(r'<c r="([A-Z]+)\d+"[^>]*><f>(.*?)</f>', sheet)
        assert {c for c, _ in found} == {'B'} and {x for _, f in found for x in re.findall(r'([A-Z]+)\(', f)} == {
            'IF',
            'COUNTIF',
            'VLOOKUP',
        }
    assert all(f'{i}. ' in start for i in (1, 2, 3, 4)) and usual_sources.of('Process Creation') in start
    lines = table(r.content, logs_excel.NAMES_SHEET)[1:]
    assert all(len(x) == 2 and x[1] == usual_sources.of(x[0]) for x in lines) and len(lines) == 110
    assert [x[0] for x in lines[:15]] == list(usual_sources.FIRST)
    names = [x[0] for x in table(r.content, logs_excel.NAMES_SHEET)[1:]]
    assert sorted(names) == sorted({dsf.clean_name(n) for n in common.cat().names})
    meaning = {x for row in table(r.content, logs_excel.MEANING_SHEET) for x in row}
    for q in quality_table(CORE).values():  # every text of the scoring table, and none of our own beside it
        for text in [q['description'], q['questions'], q['example'], *(s['text'] for s in q['scores'])]:
            assert not text or any(' '.join(text.split()) == ' '.join(m.split()) for m in meaning), text


def book(sheets):
    """A workbook with these sheets, in this order: {name: rows}."""
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False})
    for name, lines in sheets.items():
        ws = wb.add_worksheet(name)
        for i, line in enumerate(lines):
            for c, v in enumerate(line):
                ws.write(i, c, v)
    wb.close()
    return buf.getvalue()


def older(rows, groups=(('all', ''), ('Example: workstations', 'Windows'))):
    """The layout of before: the logs first, no column "Usually comes from", an example among the rows."""
    return book({logs_excel.LOGS_SHEET: [HEAD, *rows], logs_excel.GROUPS_SHEET: [logs_excel.GROUPS_HEAD, *groups]})


OLD_EXAMPLE = ['Example: Process Creation', 'Example: workstations', 'Sysmon', 3, 3, 3, 4, 3, 'This row is an example.']


def test_nothing_but_the_logs_is_read_from_an_empty_template(client):
    for data in (client.get('/datasources/template.xlsx').content, older([OLD_EXAMPLE])):
        page = send(client, data, 'template.xlsx', '+new', 'fresh')
        assert page.status_code == 422 and 'The file has no log in it.' in page.text and common.store().list() == []


def test_a_file_made_with_the_older_template_says_the_same(client):
    """The same log in both layouts makes the same set."""
    groups = [('all', ''), ('pcs', 'Windows')]
    old = older([OLD_EXAMPLE, ['Process Creation', 'pcs', 'Sysmon', 3, 3, 2, 4, 3, 'Ask Ben']], groups)
    template = client.get('/datasources/template.xlsx').content
    with zipfile.ZipFile(io.BytesIO(template)) as z:
        names = re.findall(r'<sheet name="([^"]+)"', z.read('xl/workbook.xml').decode())
    assert names[:3] == [logs_excel.START_SHEET, logs_excel.LOGS_SHEET, logs_excel.GROUPS_SHEET]
    new = {name: myrules.xlsx_table(template, name) for name in names}  # the template of today, with one row filled in
    new[logs_excel.LOGS_SHEET] = [
        logs_excel.COLUMNS,
        ['Process Creation', 'Windows 4688, Sysmon 1', 'pcs', 'Sysmon', 3, 3, 2, 4, 3, 'Ask Ben'],
    ]
    new[logs_excel.GROUPS_SHEET] = [logs_excel.GROUPS_HEAD, *groups]
    for name, data in (('from-old', old), ('from-new', book(new))):
        save(client, send(client, data, 'logs.xlsx', '+new', name))
    assert read('from-old').replace('from-old', 'from-new') == read('from-new')
    e = log('Process Creation', 'from-new')
    assert (
        e['applicable_to'] == ['pcs'] and e['dq']['timeliness'] == 2 and not e['start'] and e['products'] == ['Sysmon']
    )


def test_a_log_nobody_reviewed_has_empty_scores_and_its_number_in_the_note(client):
    make(client)
    by_page(client, {'Process Creation': (3, 3, 4, 3, 3)})
    rows = table(client.get('/datasources/head-office/logs.xlsx').content)
    assert rows[2][:8] == ['Process Creation', 'all', '', '3', '3', '4', '3', '3']
    assert rows[1] == ['File Creation', 'all', '', '', '', '', '', '', 'Kashif has 3, not reviewed']


# ---------------------------------------------------------------- out and back
NASTY = '=1+1; +cmd|x\n@SUM(A1) _x000D_ "quoted"; ; tail'


def many_things(client):
    """Entries of every shape: all groups, one group, two groups, several products, a note, not reviewed with a note, all zero."""
    make(client, logs=['Process Creation', 'File Creation', 'Logon Session Creation', 'Module Load', 'File Access'])
    doc = dsf.load(read())
    first = lambda i: doc['data_sources'][i]['data_source'][0]
    first(0).update(products=['Sysmon', 'odd; name', '-dash'], comment=NASTY, available_for_data_analytics=True)
    first(0)['data_quality'].update(device_completeness=5)
    first(1).update(comment='Starting quality 3, not reviewed yet. Ask the server team.', products=['Trellix EDR'])
    second = {
        **dsf.load(dsf.dump(doc))['data_sources'][2]['data_source'][0],
        'applicable_to': ['servers'],
        'comment': '',
    }
    first(2)['applicable_to'] = ['workstations']
    doc['data_sources'][2]['data_source'].append(second)
    first(3).update(applicable_to=['workstations', 'servers'], comment='x' * 40_000)
    first(3)['data_quality'].update(retention=1)
    first(4).update(comment='', data_quality=dict.fromkeys(DIMS, 0))
    common.store().save_version('head-office', dsf.dump(doc), 'many shapes')


def test_a_file_that_goes_out_and_comes_back_changes_nothing(client):
    many_things(client)
    before, versions = read(), len(common.store().history('head-office'))
    page = send(client, client.get('/datasources/head-office/logs.xlsx').content, 'logs.xlsx')
    assert page.status_code == 200 and 'No changes' in words(page.text), words(page.text)[-1500:]
    assert 'id="excel-save"' not in page.text and 'id="wrong"' not in page.text and 'id="missing"' not in page.text
    assert read() == before and len(common.store().history('head-office')) == versions
    # also when a spreadsheet program saved the same cells as CSV
    rows, _ = logs_excel.table_of('logs.xlsx', client.get('/datasources/head-office/logs.xlsx').content)
    page = send(client, csv_of(*(r + [''] * (9 - len(r)) for r in rows[1:]), head=rows[0]))
    assert 'No changes' in words(page.text), words(page.text)[-1500:]


def test_an_unreviewed_set_stays_unreviewed_when_one_log_is_filled_in(client):
    make(client, logs=['Process Creation', 'File Creation', 'Module Load'])
    rows = table(client.get('/datasources/head-office/logs.xlsx').content)
    rows[1][3:8] = '33333'  # the same numbers, and now somebody says them
    save(client, send(client, csv_of(*rows[1:])))
    mine = rows[1][0]
    assert [e['ds'] for e in entries() if not e['start']] == [mine] and len(entries()) == 3
    assert log(mine)['comment'] == ''
    assert {e['comment'] for e in entries() if e['ds'] != mine} == {'Starting quality 3, not reviewed yet.'}


def test_the_same_scores_on_the_page_and_in_a_file_give_the_same_file_and_visibility(client):
    logs = ['Process Creation', 'File Creation', 'Module Load']
    make(client, 'by-page', logs)
    make(client, 'by-file', logs)
    by_page(client, {'Process Creation': (5, 4, 3, 2, 1), 'Module Load': (1, 0, 0, 0, 0)}, 'by-page')
    row = lambda log, five: [log, 'all', '', *five, '']
    save(client, send(client, csv_of(row('Process Creation', '54321'), row('Module Load', '10000')), into='by-file'))
    assert read('by-page').replace('by-page', 'by-file') == read('by-file')
    for name in ('by-page', 'by-file'):
        client.post('/map/calculate', data={'logs': name}, follow_redirects=False)
    from kashif.services import lightmap

    seen = [
        [
            [t['id'], t['visibility'], [(g['group'], g['visibility']) for g in t['groups']]]
            for t in lightmap.view(common.S(), lightmap.find(common.S(), name).done, [])['techniques']
        ]
        for name in ('by-page', 'by-file')
    ]
    assert seen[0] == seen[1] and any(t[1] for t in seen[0])


def test_a_new_set_from_a_file_is_the_set_the_page_makes(client):
    make(client, 'by-page', ['File Creation', 'Process Creation'], quality='1')
    data = client.get('/datasources/by-page/logs.xlsx').content
    page = send(client, data, 'logs.xlsx', '+new', 'by-file')
    assert (
        re.search(r'Added [1-9]', words(page.text))
        and 'Not saved yet' in words(page.text)
        and not common.store().exists('by-file')
    )
    save(client, page)
    made = lambda n: dsf.load(read(n).replace('by-page', 'by-file'))
    assert made('by-page') == made('by-file')


# ---------------------------------------------------------------- what a file changes
def test_the_preview_names_old_and_new_and_what_is_not_in_the_file(client):
    make(client)
    by_page(client, {'Process Creation': (3, 3, 3, 3, 4)})
    page = send(client, csv_of(['process creation', 'ALL', 'sysmon', '5', '', '', '', '3.0', 'A note']))
    said = words(page.text)
    assert 'Changed 1 Unchanged 0 Not saved yet' in said
    for x in ('Device completeness: 3 → 5', 'Retention: 4 → 3', 'Product: none → Sysmon', 'Note: none → A note'):
        assert x in said, x
    assert 'Not in the file, unchanged: 1' in said and 'File Creation on all' in said
    before = read()
    save(client, page)
    e = log('Process Creation')
    assert [e['dq'][d] for d in DIMS] == [5, 3, 3, 3, 3] and not e['start'] and e['comment'] == 'A note'
    assert log('File Creation')['start'] and len(entries()) == 2  # the log that was not in the file is as it was
    # history and undo, as for every other save
    history = common.store().history('head-office')
    assert history[0]['message'].startswith('Upload logs.csv')
    undo = client.get(f'/datasources/head-office?saved={history[0]["rev"]}').text.split('id="ds-undo"')[1]
    rev = re.search(r'name="rev" value="([^"]+)"', undo).group(1)
    client.post('/datasources/head-office/restore', data={'rev': rev})
    assert read() == before


def test_some_empty_scores_are_saved_and_the_log_stays_not_reviewed(client):
    make(client)
    page = send(client, csv_of(['Process Creation', 'all', '', '5', '', '4', '', '', '']))
    assert 'Some scores empty, stay not reviewed: 1' in words(page.text)
    save(client, page)
    e = log('Process Creation')
    assert [e['dq'][d] for d in DIMS] == [5, 3, 4, 3, 3] and e['start']
    assert dsf.review_state(read()) == (2, 2, 2)
    # it goes out as not reviewed, and comes back as it was
    data = client.get('/datasources/head-office/logs.xlsx').content
    assert table(data)[2][3:] == ['', '', '', '', '', 'Kashif has 5, 3, 4, 3, 3, not reviewed']
    assert 'No changes' in words(send(client, data, 'logs.xlsx').text)
    # a score changed on the page: a person looked at it
    by_page(client, {'Process Creation': (5, 3, 4, 3, 2)})
    assert not log('Process Creation')['start'] and log('Process Creation')['comment'] == ''


def test_a_partly_filled_log_can_be_kept_on_the_page(client):
    make(client)
    save(client, send(client, csv_of(['Process Creation', 'all', '', '5', '', '', '', '', 'Ask Ben'])))
    e = log('Process Creation')
    assert e['comment'].endswith('not reviewed yet. Ask Ben') and e['start']
    page = client.get('/datasources/head-office').text
    assert '>Mark as reviewed</button>' in page and 'Mark all as reviewed' in page
    client.post('/datasources/head-office/review', data={'base': common.store().head('head-office'), 'keep': e['src']})
    assert not log('Process Creation')['start'] and log('Process Creation')['comment'] == 'Ask Ben'


def test_a_new_log_with_empty_scores_starts_like_on_the_page(client):
    make(client)
    page = send(
        client, csv_of(['Module Load', 'all', 'Sysmon', *[''] * 5, ''], ['File Access', 'servers', '', *'22222', ''])
    )
    assert 'Added 2' in words(page.text)
    save(client, page)
    new = {e['ds']: e for e in entries()}
    assert new['Module Load']['start'] and set(new['Module Load']['dq'].values()) == {1}
    assert new['Module Load']['products'] == ['Sysmon'] and new['Module Load']['applicable_to'] == ['all']
    assert not new['File Access']['start'] and new['File Access']['applicable_to'] == ['servers']


def test_one_machine_group_of_an_entry_for_all_gets_its_own_entry(client):
    make(client)
    page = send(client, csv_of(['Process Creation', 'servers', '', *'11111', '']))
    said = words(page.text)
    assert 'Changed 1' in said and 'Device completeness: 3 → 1' in said
    save(client, page)
    mine = [e for e in entries() if e['ds'] == 'Process Creation']
    assert [(e['applicable_to'], e['dq']['retention'], e['start']) for e in mine] == [
        (['workstations'], 3, True),
        (['servers'], 1, False),
    ]


def test_groups_and_platforms_come_from_their_sheet(client):
    make(client)
    model = editing.model_from_doc(dsf.load(read()))
    model['systems'][1]['platforms'] = ['Windows', 'Linux']
    model['systems'].append({'name': 'kiosks', 'platforms': ['macOS']})
    model['entries'][0]['applicable_to'] = ['kiosks']
    data = logs_excel.workbook(common.cat(), quality_table(CORE), model)
    page = send(client, data, 'logs.xlsx')
    said = words(page.text)
    assert 'New machine group “kiosks”: macOS.' in said
    assert 'Machine group “servers”: Windows becomes Windows, Linux.' in said
    save(client, page)
    systems = {s['name']: s['platforms'] for s in editing.model_from_doc(dsf.load(read()))['systems']}
    assert systems == {'workstations': ['Windows'], 'servers': ['Windows', 'Linux'], 'kiosks': ['macOS']}


def test_a_csv_for_a_new_set_says_that_it_knows_no_platforms(client):
    page = send(client, csv_of(['Process Creation', 'laptops', '', *'33333', '']), into='+new', name='fresh')
    assert 'The file does not say which platforms “laptops” has' in words(page.text)
    save(client, page)
    assert dsf.load(read('fresh'))['systems'][0]['platform'] == ['all']


# ---------------------------------------------------------------- wrong rows and wrong files
ROW = ['Process Creation', 'servers', '', *'33333', '']


def row(**change):
    return [change.get(h.split()[0], v) for h, v in zip(HEAD, ROW, strict=True)]


@pytest.mark.parametrize(
    ('rows', 'says'),
    [
        ([row(Log='')], 'The log is missing.'),
        (
            [row(Log='Proces Creation')],
            '“Proces Creation” is no log that ATT&CK or DeTT&CT knows. Did you mean “Process Creation”?',
        ),
        ([row(Log='zzz')], '“zzz” is no log that ATT&CK or DeTT&CT knows.'),
        ([row(Machine='')], 'The machine group is missing. Write its name, or “all”.'),
        ([row(Machine='kiosks')], 'This set has no machine group “kiosks”.'),
        (
            [row(Device='6')],
            'Device completeness: “6” is no score. Write a whole number from 0 to 5, or leave it empty.',
        ),
        ([row(Timeliness='2.5')], 'Timeliness: “2.5” is no score.'),
        ([row(Retention='good')], 'Retention: “good” is no score.'),
        (
            [row(), row(Device='1')],
            'The same log and machine group stand in row 3 too. Keep one: Kashif does not guess which.',
        ),
        ([row(Machine='all'), row()], '“all” already holds every machine group, and row 3 names one.'),
        (
            [row(Machine='all'), row()],
            'Row 2 is for “all”, which already holds this machine group. Keep one of the two.',
        ),
    ],
)
def test_every_kind_of_wrong_row_has_its_sentence_and_is_left_out(client, rows, says):
    make(client)
    before = read()
    page = send(client, csv_of(*rows, ['File Creation', 'all', '', *'44444', '']))
    assert says in words(page.text), words(page.text)
    left = re.search(r'/datasources/upload/left-out/[0-9a-f]{16}\.xlsx', page.text).group(0)
    file = myrules.xlsx_table(client.get(left).content)
    assert file[0] == [*HEAD, logs_excel.WHY, logs_excel.ROW] and len(file) == len(rows) + 1
    assert any(says in r[len(HEAD)] for r in file[1:]) and file[1][:3] == rows[0][:3]
    assert read() == before
    save(client, page)  # the correct row alone
    assert [log(x)['dq']['retention'] for x in ('Process Creation', 'File Creation')] == [3, 4]
    assert len(entries()) == 2


@pytest.mark.parametrize(
    ('data', 'filename', 'says'),
    [
        (b'a,b\n1,2\n', 'logs.csv', 'The first row must name the columns'),
        (b'', 'logs.csv', 'The first row must name the columns'),
        (csv_of(head=HEAD), 'logs.csv', 'The file has no log in it.'),
        (csv_of(ROW + ['x'], head=[*HEAD, 'Note']), 'logs.csv', 'The column “Note” is there twice.'),
        (b'PK broken', 'logs.xlsx', 'The Excel file could not be read'),
        (b'x', 'logs.xls', 'Old Excel files (.xls) are not supported.'),
        (b'x' * (5 * 1024 * 1024 + 1), 'logs.csv', 'The file is larger than 5 MB.'),
        (b'\xff\xfe', 'logs.yaml', 'not a text'),
    ],
    ids=['columns', 'empty', 'no-log', 'twice', 'damaged', 'xls', 'large', 'yaml'],
)
def test_a_file_that_cannot_be_used_says_why(client, data, filename, says):
    make(client)
    before = read()
    page = send(client, data, filename)
    assert page.status_code == 422 and says in words(page.text), words(page.text)[-600:]
    assert read() == before


def test_a_wrong_platform_stops_the_file(client):
    make(client)
    model = editing.model_from_doc(dsf.load(read()))
    model['systems'][0]['platforms'] = ['Windos']
    page = send(client, logs_excel.workbook(common.cat(), quality_table(CORE), model), 'logs.xlsx')
    assert '“Windos” is no platform of ATT&CK. Did you mean “Windows”?' in words(page.text)


def test_a_set_that_changed_meanwhile_is_not_overwritten(client):
    make(client)
    page = send(client, csv_of(row(Machine='all')))
    by_page(client, {'File Creation': (5, 5, 5, 5, 5)})
    before = read()
    token = re.search(r'action="(/datasources/upload/[0-9a-f]{16})"', page.text).group(1)
    r = client.post(token)
    assert r.status_code == 409 and 'changed after the upload' in words(r.text) and read() == before


def test_cells_are_text_and_no_formula_goes_out(client):
    make(client)
    for bad in ('=HYPERLINK("http://x")', '+1', '-1', '@SUM(A1)', '<script>alert(1)</script>'):
        page = send(client, csv_of(['Process Creation', 'all', bad, *'33333', bad]))
        assert '<script>alert(1)</script>' not in page.text
        save(client, page)
        assert log('Process Creation')['products'] == [bad] and log('Process Creation')['comment'] == bad
        data = client.get('/datasources/head-office/logs.xlsx').content
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            found = re.findall(r'<c r="([A-Z]+)\d+"[^>]*><f>(.*?)</f>', z.read('xl/worksheets/sheet2.xml').decode())
            assert {c for c, _ in found} == {'B'} and not any(html.escape(bad, quote=False) in f for _, f in found)
        assert table(data)[2][2] == bad and 'No changes' in words(send(client, data, 'x.xlsx').text)


def test_the_upload_page_says_which_files_it_takes(client):
    make(client)
    page = client.get('/datasources/upload?into=head-office').text
    assert 'File (Excel, CSV or YAML)' in page and 'accept=".xlsx,.csv,.yaml,.yml"' in page
    assert '<option value="head-office" selected>' in page and '/datasources/template.xlsx' in page
    detail = client.get('/datasources/head-office').text
    assert '/datasources/head-office/logs.xlsx' in detail and '/datasources/upload?into=head-office' in detail
    # DeTT&CT's own file goes into a set that is there with the preview it always had
    page = send(
        client, read().replace('comment: Starting quality 3, not reviewed yet.', 'comment: mine').encode(), 'x.yaml'
    )
    assert '>Save</button>' in page.text
