"""The generated texts of a report and what the user may change in it, on small made-up results (no run needed)."""

import re

from kashif.services import assessment as asm
from kashif.services import report as rpt
from tests.conftest import CORE
from tests.results import result, technique


def report(res, threat='paper-report'):
    return rpt.new_report('run-1', res, rpt.title_for(threat), '', '2026-12-01')


def shown(res, doc):
    """(results, report) as the pages show them."""
    res = rpt.named(res, doc)
    return res, rpt.current(doc, res)


def posted(doc, **changes):
    """The editor's form as the browser sends it back, with some fields changed."""
    form = {'title': doc['title'], 'author': '', 'date': doc['date'], 'threat_name_was': doc['groups'][0]['name']}
    form |= {f'text-{k}': v['text'] for k, v in doc['texts'].items()}
    for i, r in enumerate(doc['gaps']):
        form |= {f'r-{i}-{k}': r[k] for k in ('gap', 'recommendation', 'techniques')}
    return {**form, **changes}


def test_the_name_of_the_threat_is_used_everywhere_and_never_over_the_users_text():
    """One name; a text the user wrote stays."""
    res = result([technique('T1059.001')])
    res_, doc = shown(res, report(res))
    assert (
        asm.one_group(res)['name'] == 'paper-report'
        and 'Threat profile: paper-report' in asm.matrices(res, CORE)['threat']
    )
    doc = rpt.apply_form(doc, posted(doc, threat_name='Invoice phishing'))
    res_, doc = shown(res, rpt.load(rpt.dump(doc)))
    assert doc['title'] == rpt.title_for('Invoice phishing') and doc['groups'][0]['name'] == 'Invoice phishing'
    assert 'of Invoice phishing.' in doc['texts']['purpose']['text']
    assert 'Threat profile: Invoice phishing' in asm.matrices(res_, CORE, 'print')['threat']
    assert 'paper-report' not in rpt.dump(doc) and res['groups'][0]['name'] == 'paper-report'  # the run is not changed
    # texts of the user's own
    doc = rpt.apply_form(doc, posted(doc, title='Mine', **{'text-purpose': 'About paper-report.'}))
    doc = rpt.apply_form(doc, posted(doc, threat_name='Third name'))
    _, doc = shown(res, doc)
    assert doc['title'] == 'Mine' and doc['texts']['purpose'] == {'text': 'About paper-report.', 'source': 'edited'}
    assert doc['groups'][0]['name'] == 'Third name'
    # several groups have names of their own
    many = result([technique('T1059.001')], groups=('A', 'B'))
    assert asm.one_group(many) is None and rpt.named(many, {'threat_name': 'x'}) is many


def test_a_threat_of_one_group_has_nothing_to_count():
    """No "combines 1 group", no counts and no legend in the threat matrix; several groups as before."""
    techs = [technique('T1059.001'), technique('T1053.005')]
    one, two = result(techs), result(techs, groups=('A', 'B'))
    assert rpt.generated(one)['threat_intro'] == 'One group: paper-report.'
    assert rpt.generated(two)['threat_intro'].startswith('2 groups.')
    for layout in ('screen', 'print'):
        a, b = asm.matrices(one, CORE, layout)['threat'], asm.matrices(two, CORE, layout)['threat']
        assert (
            'T1053.005' in a and 'Name of T1053.005' in a and '1 group' not in a and 'legend' not in a and '%' not in a
        )
        assert '2 groups' in b and 'legend' in b and '2 of 2' in b
        assert 'data-id="T1053.005"' in a and a.count('<rect') == 2


def test_the_detection_matrix_shows_the_ways_and_next_steps_name_the_open_ones():
    """ "2 · Fair · 2 of 6" in the cell; a result without ways looks as before."""
    techs = [
        technique('T1053.005', ways=['A', 'B', '', '', '', '', 'na']),
        technique('T1486', det=-1, ways=['', '']),
        technique('T1003.001', det=4, ways=['A']),
        technique('T1105', vis=0, det=0, ways=['']),
        technique('T1047'),
    ]
    res = result(techs)
    m = asm.matrices(res, CORE)
    assert '>2 · Fair · 2 of 6</text>' in m['detection'] and '>None · 0 of 2</text>' in m['detection']
    assert '>2 · Fair</text>' in m['detection'] and 'of 6' not in m['visibility']
    assert 'T1053.005 Name of T1053.005: detection 2 (Fair, 40%) – 2 of 6 ways have a rule' in m['detection']
    for svg in (m['detection'], asm.matrices(res, CORE, 'print')['detection']):
        assert '>4 · Very good · 1 of 1</text>' in svg
        assert '>0 · Forensics / context</text>' in svg and '>0 of 1</text>' in svg  # too long: at the top right
    # A technique without a rule is named under "data but no rule" only
    nxt = asm.next_steps(res)
    assert [(t['id'], t['open']) for t in nxt['open_ways']] == [('T1053.005', 4)]
    assert [t['id'] for t in nxt['no_rule']] == ['T1486']
    old = result([technique('T1047')])
    assert '>2 · Fair · 40%</text>' in asm.matrices(old, CORE)['detection'] and not asm.next_steps(old)['open_ways']


def test_gap_rows_name_the_open_ways_one_row_per_technique():
    """Also for a reviewed technique without any rule; techniques without reviewed ways keep today's row."""
    res = result(
        [
            technique('T1105', vis=0, det=-1),
            technique('T1566.001', det=-1),
            technique('T1486', det=-1, ways=['', '', 'na']),
            technique('T1053.005', ways=['A', '', ('other', 'way 1')]),
            technique('T1003.001', ways=['A']),
        ]
    )
    rows = [(r['techniques'], r['gap'], r['recommendation']) for r in rpt.suggested_gaps(res)]
    assert rows == [
        ('T1105', 'Not visible.', 'Add logs: Command Execution.'),
        (
            'T1566.001',
            'Visible, no rule.',
            'Review its ways first. Write and test a rule.',
        ),
        (
            'T1486',
            'Visible, no rule: ways 0 of 2.',
            'Write rules for: way 1; way 2.',
        ),
        (
            'T1053.005',
            'With a rule, ways open: ways 1 of 2.',
            'Write a rule for: way 2.',
        ),
    ]
    # a report from before: rows still as generated then are generated again, a changed row and a removed one are not
    then = [
        {
            'gap': 'Data is collected but no detection rule exists.',
            'recommendation': 'Build and test detection use cases for these techniques.',
            'techniques': 'T1566.001, T1486',
        },
        {
            'gap': 'Partly covered: detected, but not in every known way.',
            'recommendation': 'Build and test detection use cases for the ways listed as “Not covered” in the detection table.',
            'techniques': 'T1053.005',
        },
    ]
    _, doc = shown(res, {**report(res), 'gaps': then})
    assert [r['techniques'] for r in doc['gaps']] == ['T1566.001', 'T1486', 'T1053.005']
    # and a report of the version that had one row per technique with open ways, but still said "these techniques"
    rows = [{**then[0], 'techniques': 'T1566.001'}, *rpt.suggested_gaps(res, rpt.THEN)[2:]]
    _, doc = shown(res, {**report(res), 'gaps': rows})
    assert doc['gaps'] == rpt.suggested_gaps(res)[1:]
    mine = {**then[0], 'recommendation': 'Ask the SOC.'}
    _, doc = shown(res, {**report(res), 'gaps': [mine]})
    assert doc['gaps'] == [mine]
    _, again = shown(res, rpt.apply_form(doc, posted(doc)))
    assert again['gaps'] == [mine]


def test_the_row_of_techniques_without_a_rule_counts_them():
    """ "a rule" for one; the ways are asked for only where a run has reviewed ways, and MITRE has some."""
    text = lambda *techs: [(r['techniques'], r['recommendation']) for r in rpt.suggested_gaps(result(list(techs)))]
    a, b, seen = technique('T1486', det=-1), technique('T1047', det=0), technique('T1105', ways=['A'])
    build = 'Build and test detection use cases for '
    assert text(a) == [('T1486', 'Write and test a rule.')]
    assert text(a, b) == [('T1486, T1047', 'Write and test rules.')]
    assert text(a, b, seen) == [('T1486, T1047', 'Review their ways first. Write and test rules.')]
    none = technique('T1070.001', det=-1, no_ways=True)
    assert [r for _, r in text(a, none, seen)] == [
        'Review its ways first. Write and test a rule.',
        'Write and test a rule.',
    ]
    old = [
        {
            'gap': 'Data is collected but no detection rule exists.',
            'recommendation': build + 'these techniques.',
            'techniques': 'T1486',
        }
    ]
    res = result([a])
    assert shown(res, {**report(res), 'gaps': old})[1]['gaps'] == old  # a run without reviewed ways: as it was


def test_techniques_have_their_names_in_the_summary_and_the_gaps():
    """The name with the ID; what the user typed otherwise stays."""
    res = result([technique('T1486', det=-1), technique('T1047', ways=['A', ''])])
    assert rpt.with_names('T1486, T9999,Mine (T1047), ', res) == ['Name of T1486 (T1486)', 'T9999', 'Mine (T1047)']
    texts = rpt.generated(res)
    assert (
        'With a rule, ways open: 1 (Name of T1047 (T1047)).' in texts['gaps_intro']
        and '1. Name of T1486 (T1486): ' in texts['summary']
    )
    assert rpt.suggested_gaps(res)[0]['techniques'] == 'T1486'  # the report keeps the IDs


def test_the_summary_says_how_many_gaps_it_leaves_out():
    """The last line, only when there are more gaps than it lists."""
    techs = [technique(f'T10{i}', ways=['A', '']) for i in range(10, 15)]
    last = lambda n: rpt.generated(result(techs[:n]))['summary'].split('\n')[-1]
    assert last(3).startswith('3. ') and last(4) == 'and 1 more, see Gaps and recommendations'
    assert last(5) == 'and 2 more, see Gaps and recommendations'


def test_the_data_quality_says_what_is_a_starting_value():
    """One line above the table while something is unreviewed; a log source with two entries counts once."""
    row = lambda name, start, v=3: {'name': name, 'systems': '', 'scores': [v] * 5, 'start': start}
    line = rpt.quality_start
    end = ' 3 is a starting value, not a measurement.'
    assert line([row('A', True), row('B', True), row('B', True)]) == 'Logs not reviewed: 2 of 2.' + end
    assert line([row('A', True), row('B', False)]) == 'Logs not reviewed: 1 of 2.' + end
    assert line([row('A', True)]) == 'Logs not reviewed: 1 of 1.' + end
    assert line([row(x, True, v) for x, v in (('A', 3), ('B', 2))]).endswith(
        'Their scores are starting values, not a measurement.'
    )
    assert line([row('A', False)]) == line([]) == ''


def test_the_introduction_of_the_gaps_leaves_out_a_count_of_zero():
    text = lambda *techs: rpt.generated(result(list(techs)))['gaps_intro']
    blind, no_rule, good = technique('T1105', vis=0, det=-1), technique('T1486', det=0), technique('T1047')
    assert text(blind, no_rule) == 'Not visible: 1. Visible, no rule: 1.'
    assert text(no_rule, good) == 'Visible, no rule: 1.'
    assert text(blind, good) == 'Not visible: 1.'
    assert text(good) == 'Every technique is visible and has a score.'


def test_a_report_has_a_summary_that_follows_the_gaps_table():
    """Generated and editable; a report from before gets one; empty = left out."""
    res = result([technique('T1486', det=-1, ways=['', '']), technique('T1047', ways=['A', ''])])
    doc = report(res)
    lines = doc['texts']['summary']['text'].split('\n')
    assert lines == [
        'Average visibility: 50% of the maximum score.',
        'Average score: 20% of the maximum.',
        'Ways: 1 of 4 with a rule (reviewed for 2 of 2 techniques).',
        'Top gaps:',
        '1. Name of T1486 (T1486): Visible, no rule: ways 0 of 2.',
        '2. Name of T1047 (T1047): With a rule, ways open: ways 1 of 2.',
    ]
    del doc['texts']['summary']
    _, doc = shown(res, doc)
    assert doc['texts']['summary'] == {'text': '\n'.join(lines), 'source': 'generated'}
    _, doc = shown(res, rpt.apply_form(doc, posted(doc, **{'r-0-gap': 'My words'})))
    assert '1. Name of T1486 (T1486): My words' in doc['texts']['summary']['text']
    _, doc = shown(res, rpt.apply_form(doc, posted(doc, **{'text-summary': ''})))
    assert doc['texts']['summary'] == {'text': '', 'source': 'edited'}


def test_print_figures_do_not_repeat_the_text_and_never_outgrow_a_page():
    small = asm.matrices(result([technique('T1047')]), CORE, 'print')
    assert all('Average' not in small[k] and small[k].count('<svg ') == 1 for k in small)
    many = [technique(f'T{1000 + i}', tactic=f'Tactic {i % 6}') for i in range(80)]
    fig = asm.matrices(result(many), CORE, 'print')['visibility']
    heights = [float(h) for h in re.findall(r'viewBox="0 0 [\d.]+ ([\d.]+)"', fig)]
    assert (
        len(heights) > 1
        and max(heights) < 700
        and fig.count('class="mx-c"') == 80
        and fig.count('</svg>') == len(heights)
    )
    assert fig.count('Visibility (0–4)') == 1 and '80 of 80' in fig  # one legend, over all parts
    assert asm.matrices(result(many), CORE)['visibility'].count('<svg ') == 1  # the pages of the app: one figure


def test_the_title_is_safe_in_the_page_margin():
    assert rpt.css_string('A "b" </style>\\') == '"A \\22 b\\22  \\3c \\2f style\\3e \\5c "'


def test_a_report_of_1_1_gets_the_words_of_today_and_an_own_text_stays():
    """1.1.0 wrote "not checked yet" and "catches" into the file. Rows that are still as it wrote them speak like the pages now."""
    asked = {**technique('T1486', det=-1, ways=['', '']), 'unanswered': ['EDR: New rule']}
    res = result([technique('T1566.001', det=-1), asked, technique('T1105', ways=['A'])])
    now = rpt.suggested_gaps(res)
    old = [{**r, 'recommendation': rpt._words_before(r, rpt.WORDS_1_1)[1]} for r in rpt.suggested_gaps(res, rpt.THEN)]
    assert 'Its ways are not checked yet: check them first.' in old[0]['recommendation'] and old != now
    assert any('the rule EDR: New rule catches.' in r['recommendation'] for r in old)
    _, doc = shown(res, {**report(res), 'gaps': old})
    assert doc['gaps'] == now
    mine = {**old[0], 'recommendation': 'Its ways are not checked yet: ask the team.'}
    _, doc = shown(res, {**report(res), 'gaps': [mine]})
    assert doc['gaps'] == [mine]
