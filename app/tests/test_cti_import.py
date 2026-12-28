"""Threat-intel import: technique IDs are read from a report or export and offered for review, never saved unseen."""

import os

from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import cti
from tests.conftest import CORE, FIXTURES
from tests.formparse import as_dict, form_fields

CTI = os.path.join(FIXTURES, 'cti')


def _read(name):
    with open(os.path.join(CTI, name), 'rb') as f:
        return f.read()


def _known():
    return cti.known_ids(attack(CORE))


def test_layer_skips_parent_cells_and_disabled():
    res = cti.extract(_read('layer.json'))
    assert res['kind'] == 'ATT&CK Navigator layer'
    assert sorted(res['found']) == ['T1059.001', 'T1076', 'T1566.001']  # no bare parent T1566, no disabled T1105
    assert any('ATT&CK 14' in n for n in res['notes']) and any('T1105' in n for n in res['notes'])


def test_stix_bundle_and_attack_flow():
    assert sorted(cti.extract(_read('bundle.json'))['found']) == ['T1059.001', 'T1513', 'T1566.001']
    assert sorted(cti.extract(_read('flow.afb'))['found']) == ['T1071.001', 'T1547.001']


def test_text_report_ids_links_and_misprint():
    res = cti.extract(_read('report-v10.txt'), _known())
    assert res['kind'] == 'text' and len(res['found']) == 59
    assert 'TA0003' not in res['found'] and 'T1059.003' not in res['found']  # tactic IDs are not techniques
    assert any('1059.003' in n for n in res['notes'])  # printed without the T: shown, not guessed
    html = b'<a href="https://attack.mitre.org/techniques/T1566/001/">Spearphishing</a> and <b>T1105</b>'
    assert sorted(cti.extract(html)['found']) == ['T1105', 'T1566.001']  # sub-technique from the link, not its parent


def test_pdf_table_with_glued_and_broken_ids():
    res = cti.extract(_read('report-table.pdf'), _known())
    assert res['kind'] == 'PDF report'
    # "PersistenceT1543.003Create", "DiscoveryT1087 .001Account": cells glued or broken by the PDF
    assert sorted(res['found']) == ['T1070.004', 'T1076', 'T1087.001', 'T1543.003', 'T1566.001']
    assert any('T15931.002' in n for n in res['notes'])  # the report's own misprint is shown, not guessed
    att = attack(CORE)
    assert [g['name'] for g in cti.groups_named(res['text'], att)] == ['MuddyWater']


def test_loose_reading_never_invents_an_id():
    known = _known()
    assert sorted(cti.extract(b'We saw T1105. 123 hosts were hit.', known)['found']) == ['T1105']
    assert cti.extract(b'serial XT1234 and base64 aGVsbG8T9999x', known)['found'] == {}
    assert sorted(cti.extract(b'glued: EvasionT1027File', known)['found']) == ['T1027']
    assert sorted(cti.extract(b'clean but unknown: T9999 here', known)['found']) == ['T9999']  # listed as not used


def test_unreadable_pdfs_say_what_to_do():
    for data in (b'%PDF-1.7 not really a pdf', b'%PDF-1.4\n%%EOF'):
        try:
            cti.extract(data)
        except cti.Unreadable as e:
            assert 'paste' in str(e) or 'by hand' in str(e)
        else:
            raise AssertionError('expected Unreadable')


def test_group_names_need_more_than_a_passing_mention():
    att = attack(CORE)
    text = 'Downloaded from Google Play. Play store. APT28 once. TA505 sent mail; TA505 again.'
    assert [g['name'] for g in cti.groups_named(text, att)] == ['TA505']  # not "Play", not a single mention


def test_review_uses_attack_own_replacements():
    att = attack(CORE)
    rev = cti.review({'T1566.001': 'a', 'T1076': 'b', 'T1513': 'c', 'T9999': 'd'}, att)
    assert [t[0] for t in rev['use']] == ['T1566.001']
    assert [(o, n) for o, n, *_ in rev['replaced']] == [('T1076', 'T1021.001')]  # ATT&CK's revoked-by link
    assert [t[0] for t in rev['outside']] == ['T1513', 'T9999']
    assert sorted(cti.selected(cti.rows(rev, att))) == ['T1021.001', 'T1566.001']


def test_report_upload_shows_review_then_saves_with_existing_form(client, data_dir):
    assert 'how-report' in client.get('/assess').text
    r = client.post('/assess/new/report', files={'file': ('Muddy report.afb', _read('flow.afb'))}, data={'text': ''})
    assert r.status_code == 200 and 'id="cti-review"' in r.text and '2 techniques found' in r.text
    assert 'Check the techniques found in your report' in r.text and 'Build from techniques' not in r.text
    assert not (data_dir / 'threats').exists() or not list((data_dir / 'threats').glob('*.yaml'))  # nothing saved yet
    fields = form_fields(r.text, 'wz-check')
    ticked = sorted(v for k, v in fields if k == 'technique')
    data = as_dict(fields)
    assert data['name'] == 'Muddy report' and ticked == ['T1071.001', 'T1547.001']
    # something missing: the page comes back with the same review
    again = client.post('/assess/new/report', data={**data, 'technique': []})
    assert again.status_code == 422 and 'Tick at least one technique' in again.text and 'id="cti-review"' in again.text
    broken = client.post('/assess/new/report', data={**data, 'technique': [], 'review': '{"use": 1}'})
    assert broken.status_code == 422 and 'Upload the report again' in broken.text
    data |= {
        'name': 'Mud',
        'technique': ['T1071.001', 'T1105', 'T0000'],
    }  # one taken off, one added, one that does not exist
    r = client.post('/assess/new/report', data=data, follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'].startswith('/assess/a-')
    aid = r.headers['location'].split('/')[2]
    page = client.get(f'/assess/{aid}/threat').text  # the name of the review page, not the file of the saved copy
    assert 'Threat assessment: Mud' in page and 'attack techniques used by <b>Mud</b>' in page
    assert 'name="name"' not in client.get('/assess/new/report').text  # one box, on the review page
    doc = YAML(typ='safe').load(next((data_dir / 'threats').glob('*.yaml')).read_text())
    assert [(g['group_name'], g['technique_id']) for g in doc['groups']] == [('Mud', ['T1071.001', 'T1105'])]


def test_the_whole_sentence_is_shown_beside_a_technique():
    """The words before the ID decide what the sentence means, so they are shown too."""
    found = lambda text: cti.extract(text.encode(), _known())['found']
    got = found(
        'First they sent mail (T1566.001) with a macro. Then T1059.001: encoded PowerShell ran as a child of Word.'
    )
    assert got['T1566.001'] == 'First they sent mail (T1566.001) with a macro.'
    assert got['T1059.001'] == 'Then T1059.001: encoded PowerShell ran as a child of Word.'
    long = found('At first ' + 'they looked around ' * 60 + 'and T1105 ' + 'downloaded a second stage ' * 40)['T1105']
    assert 'and T1105 downloaded' in long and len(long) <= cti.MAX_EVIDENCE + 4
    # a list at the top says nothing: the mention with a text is shown, wherever it is
    got = found('IDs: T1105, T1047, T1021.002.\nLater T1047 was used to start a process on the file server.')
    assert got['T1047'] == 'Later T1047 was used to start a process on the file server.'
    page = '<li>They sent <a href="https://attack.mitre.org/techniques/T1566/001/">Spearphishing</a> with a fake invoice &amp; a macro</li>'
    got = found(page)['T1566.001']
    assert 'They sent' in got and 'with a fake invoice & a macro' in got and 'T1566.001' in got


DOUBTFUL = """Intrusion at an invented company

The attackers sent mail with a macro (T1566.001). We did NOT observe encryption and no use of T1486.
The dump of LSASS, T1003.001, was ruled out. They moved with remote desktop [T1021.001].

Detections
Look for new services, T1543.003, on servers.

Appendix A
T1047
"""


def test_an_id_with_a_not_or_under_an_appendix_is_shown_but_not_ticked(client):
    res = cti.extract(DOUBTFUL.encode(), _known())
    assert sorted(res['check']) == ['T1003.001', 'T1047', 'T1486', 'T1543.003']
    assert res['found']['T1486'] == 'We did NOT observe encryption and no use of T1486.'
    r = client.post('/assess/new/report', data={'text': DOUBTFUL})
    assert r.status_code == 200
    ticked = sorted(v for k, v in form_fields(r.text, 'wz-check') if k == 'technique')
    assert ticked == ['T1021.001', 'T1566.001']
    table = r.text[r.text.index('id="cti-review"') :]
    assert table.count('Check this one') == 4 and 'value="T1486"' in table  # shown, and the user can tick it
    assert 'no use of <mark>T1486</mark>.' in table


def test_an_id_that_one_of_several_reports_denies_is_not_ticked(client):
    files = [
        ('file', ('a.txt', b'They ran scripts, T1059.001.')),
        ('file', ('b.txt', b'They sent mail, T1566.001. No sign of T1105.')),
    ]
    r = client.post('/assess/new/report', files=files, data={'text': ''})
    ticked = [v for k, v in form_fields(r.text, 'wz-many') if k == 'technique']
    assert sorted(ticked) == ['T1059.001', 'T1566.001'] and 'value="T1105"' in r.text and 'Check this one' in r.text


def test_every_id_of_the_report_is_listed_with_a_reason(client):
    text = 'Used T1059.001 to run a script. Then T9999 nobody knows. T1076 for the remote desktop. T1513 screens. T15931.002 typo.'
    page = client.post('/assess/new/report', data={'text': text}).text
    left = page[page.index('id="cti-not-used"') :]
    left = left[: left.index('</table>')]
    assert 'T9999' in left and 'does not know this ID' in left and 'T1513' in left and 'ATT&amp;CK for Mobile' in left
    assert 'T15931.002' in left and 'too many digits' in left
    table = page[page.index('id="cti-review"') : page.index('id="cti-not-used"')]
    assert 'an old ID that ATT&amp;CK replaced' in table and '<code>T1076</code>' in table and 'T1021.001' in table
    assert 'Used <mark>T1059.001</mark> to run a script.</td>' in table


def test_several_reports_become_one_threat_with_a_group_each(client, data_dir):
    files = [
        ('file', ('vendor-a.pdf', _read('report-table.pdf'))),
        ('file', ('vendor-b.afb', _read('flow.afb'))),
        ('file', ('vendor-c.txt', b'Phishing with attachments (T1566.001) and web C2 T1071.001.')),
    ]
    r = client.post('/assess/new/report', files=files, data={'text': ''})
    assert r.status_code == 200 and 'id="wz-many"' in r.text and 'found in 3 reports' in r.text
    fields = form_fields(r.text, 'wz-many')
    ticked = [v for k, v in fields if k == 'technique']
    assert ticked[:2] == ['T1071.001', 'T1566.001']  # named by two reports: first
    data = {k: v for k, v in fields if k != 'technique'} | {'name': 'Sector threats', 'technique': ticked}
    r = client.post('/assess/new/report', data=data, follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'].startswith('/assess/a-')
    doc = YAML(typ='safe').load(next((data_dir / 'threats').glob('*.yaml')).read_text())
    assert doc['file_type'] == 'group-administration'
    by = {g['group_name']: g['technique_id'] for g in doc['groups']}
    assert sorted(by) == ['vendor-a', 'vendor-b', 'vendor-c'] and 'T1021.001' in by['vendor-a']  # T1076 replaced
    assert sum('T1566.001' in v for v in by.values()) == 2


def test_report_without_ids_points_at_the_groups_it_names(client):
    assert 'Choose a file or paste' in client.post('/assess/new/report', data={'text': ''}).text
    r = client.post('/assess/new/report', data={'text': 'MuddyWater sent lures. MuddyWater then ran scripts.'})
    assert r.status_code == 422 and 'technique IDs (like T1566.001) were found' in r.text
    assert 'id="cti-named"' in r.text and '/assess/new/attack?actor=G0069' in r.text
    assert 'value="G0069" aria-label="Pick MuddyWater" checked' in client.get('/assess/new/attack?actor=G0069').text
    r = client.post('/assess/new/report', data={'text': 'Lateral movement over RDP [T1076].'})
    assert r.status_code == 200 and 'T1021.001' in r.text and 'an old ID that ATT' in r.text
    r = client.post('/assess/new/report', data={'text': 'Android spyware: T1418 and T1417.001 and T1406.'})
    assert r.status_code == 422 and 'Mobile or ICS' in r.text


def test_a_line_that_starts_like_an_aside_is_one_even_with_its_ids_on_the_line():
    """A line "Appendix B - techniques of another group: T1055, T1027" on one line was ticked."""
    check = lambda text: sorted(cti.extract(text.encode(), _known())['check'])
    story = 'They ran scripts, T1059.001.\n'
    assert check(story + 'Appendix B - techniques of another group: T1055, T1027') == ['T1027', 'T1055']
    assert check(story + '\nAnnex 1: T1055\nT1027 and T1105 too') == ['T1027', 'T1055', 'T1105']  # to the end
    assert check(story + 'Mitigations: block macros (T1566.001)\nand scripts of T1047.') == ['T1047', 'T1566.001']
    assert check(story + '* Detection ideas: look for T1055.\n\n## What they did\nThey used T1047.') == ['T1055']
    assert check(story + 'Appendix A\nDetections: T1055\n\n## Other tools\nT1027') == [
        'T1027',
        'T1055',
    ]  # still the appendix
    # a sentence: only its own paragraph, the story goes on after it
    assert check('Appendix B lists T1055 of another group.\n\nThen they used T1047.') == ['T1055']
    # words in the middle of a sentence that a PDF broke, and what attackers do against detection
    assert check('For the hashes see\nAppendix B. Then they used T1047 again.') == []
    assert check(story + 'Detection evasion: T1027 was used.') == []
    assert check(story + 'Detection evasion\nThey packed the file, T1027.') == []
