"""The ways as an Excel workbook: for filling in many at once, or for sharing. One row per way, with the choices of the page:
one or more rules separated by ";", or a reason why the way is not counted.

Reading it back gives the same list of choices as the page's form, and ways.apply() does the rest: both save the same thing.
"""

import io
from collections.abc import Iterable, Mapping

from ..engine.attack import Attack
from . import myrules
from . import ways as wy

HEAD = [
    *(
        'technique',
        'technique name',
        'tactic',
        'way',
        'whose way',
        'my rules',
        'not counted',
        'repeats this way',
        'what happens',
        'where it leaves traces',
    ),
    'platforms of the technique',
]
WIDTHS = [11, 34, 20, 50, 10, 50, 38, 44, 90, 40, 30]
MITRE, OWN = 'MITRE', 'my own'
LOOKS_HEAD = 'What the rule looks for: its search, or a short note (optional; never in a report)'
NO_WAYS = (
    'MITRE lists no ways for this technique, so there is nothing to fill in. '
    'For an own way, write it in the column “way”, and “my own” in “whose way”.'
)
RULES_SHEET = 'My rules'
RULES, REASON, REPEATS = (HEAD.index(h) for h in ('my rules', 'not counted', 'repeats this way'))
OLD_NA = 'Not applicable'  # the word for wy.NA in the column "my rule" of the first version of this workbook
# the words of earlier versions for the reasons: workbooks from then are still read
OLD_REASONS = {
    'Cannot happen in my environment': wy.NA,
    'Covered by another way of this technique': wy.OTHER,
    'Repeats another way of this technique': wy.OTHER,
}


def steps_text(steps: list[list[str]]) -> str:
    """The steps of a way as one text; a way that MITRE describes twice has both, "or" between them."""
    return '\nor: '.join('; '.join(f'{i}. {x}' for i, x in enumerate(xs, 1)) for xs in steps)


def workbook(core: str, att: Attack, technique_ids: list[str], rules: list[dict], ways: dict, title: str) -> bytes:
    """The workbook for these techniques, with the saved choices. The first sheet is the one Kashif reads back."""
    import xlsxwriter  # shipped with DeTT&CT's requirements

    buf = io.BytesIO()
    # names are text: one that starts with "=" or "http" must not become a formula or a link
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    ws, ns, rs, hs = (wb.add_worksheet(n) for n in ('Ways', 'By technique', RULES_SHEET, 'How to use'))
    bold = wb.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'text_wrap': True, 'valign': 'top'})
    cell = wb.add_format({'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    fill = wb.add_format({'bg_color': '#FFF8DC', 'valign': 'top', 'text_wrap': True})
    ws.write_row(0, 0, HEAD, bold)
    n, listed = 0, []
    for tid in technique_ids:
        tech = att.techniques[tid]
        ways_rows = wy.rows(core, ways, tid)
        listed.append((tid, tech['name'], [w['choice'] for w in ways_rows]))
        if not ways_rows:  # its row says why it has no way: a technique is never left out without a word
            n += 1
            for c, v in (
                (0, tid),
                (1, tech['name']),
                (2, ', '.join(att.tactic_name(t) for t in tech.get('tactics') or [])),
            ):
                ws.write_string(n, c, v, wrap if c == 1 else cell)
            for c in (RULES, REASON, REPEATS):
                ws.write_blank(n, c, None, fill)
            ws.write_string(n, HEAD.index('what happens'), NO_WAYS, wrap)
            ws.write_string(n, len(HEAD) - 1, ', '.join(tech.get('platforms') or []), wrap)
        for w in ways_rows:
            n += 1
            row = [
                tid,
                tech['name'],
                ', '.join(att.tactic_name(t) for t in tech.get('tactics') or []),
                w['way'],
                OWN if w['own'] else MITRE,
                '; '.join(w['rules']) if w['rules'] else wy.NO_RULE if w['choice'] == wy.NONE else '',
                wy.REASONS.get(w['choice'], ''),
                w['repeats'],
                steps_text(w['steps']),
                ', '.join(w['logs']),
                ', '.join(tech.get('platforms') or []),
            ]
            for c, v in enumerate(row):
                ws.write_string(n, c, v, fill if c in (RULES, REASON, REPEATS) else cell if c in (0, 2, 4) else wrap)
    last = max(n, 1)
    room = last + 200  # for ways added below
    looks = {myrules.label(r): r.get(myrules.LOOKS) or '' for r in rules}
    labels = [wy.NO_RULE, *sorted(looks, key=str.casefold)]
    rs.write_row(0, 0, ['What you can put in “my rules” (several: separate them with ;)', LOOKS_HEAD], bold)
    for i, x in enumerate(labels, 1):
        rs.write_string(i, 0, x, cell)
        if i > 1:
            rs.write_string(i, 1, looks[x], fill)
    rs.set_column(0, 0, 80)
    rs.set_column(1, 1, 90)
    rs.freeze_panes(1, 1)
    note = 'Several rules, or a new one: type them, separated by ";". Kashif shows new rules before it saves anything.'
    pick = {'validate': 'list', 'error_type': 'warning', 'error_title': 'Not in the list', 'error_message': note}
    ws.data_validation(1, RULES, room, RULES, {**pick, 'source': f"='My rules'!$A$2:$A${len(labels) + 1}"})
    ws.data_validation(1, REASON, room, REASON, {'validate': 'list', 'source': list(wy.REASONS.values())})
    for col, width in enumerate(WIDTHS):
        ws.set_column(col, col, width)
    ws.freeze_panes(1, 4)
    ws.autofilter(0, 0, last, len(HEAD) - 1)

    ns.write_row(
        0, 0, ['technique', 'name', 'ways', 'with a rule', 'no rule', 'not counted', 'nothing chosen yet'], bold
    )
    a, d, f, g = (f'Ways!${c}$2:${c}${room + 1}' for c in 'ADFG')  # d: only rows that name a way
    # each formula has its result with it: LibreOffice and Excel's Protected View show that, without calculating
    for i, (tid, name, choices) in enumerate(listed, 1):
        r, k = i + 1, f'$A{i + 1}'
        n_of = lambda *c, choices=choices: sum(x in c for x in choices)
        ns.write_string(i, 0, tid)
        ns.write_string(i, 1, name)
        ns.write_formula(i, 2, f'=COUNTIFS({a},{k},{d},"?*")', None, len(choices))
        ns.write_formula(i, 3, f'=C{r}-E{r}-F{r}-G{r}', None, n_of(wy.RULE))
        ns.write_formula(i, 4, f'=COUNTIFS({a},{k},{d},"?*",{f},"{wy.NO_RULE}",{g},"")', None, n_of(wy.NONE))
        ns.write_formula(i, 5, f'=COUNTIFS({a},{k},{d},"?*",{g},"?*")', None, n_of(*wy.REASONS))
        ns.write_formula(i, 6, f'=COUNTIFS({a},{k},{d},"?*",{f},"",{g},"")', None, n_of(''))
    ns.set_column(0, 0, 11)
    ns.set_column(1, 1, 44)
    ns.set_column(2, 6, 14)
    ns.freeze_panes(1, 0)

    hs.set_column(0, 0, 118, wrap)
    lines = [
        f'Ways to carry out a technique, and your rules for them: {title}',
        '',
        'One row per way. Fill in the yellow columns.',
        '“my rules”: the rules that detect this way. Pick one from the list, or type several with “;” between them. '
        'No rule: leave it empty, or write “No rule”.',
        '“not counted”: a reason to leave the way out of the count. “Not applicable”: it cannot happen in this environment, for example a cloud way '
        'without a cloud. “Duplicate”: MITRE’s list describes some ways twice; use it for the second one, '
        'so that one way does not count as two. A way has rules or a reason, not both.',
        '“repeats this way”: for a duplicate, the name of the other way, copied from the column “way”. Compare the steps of both under '
        '“what happens” first: could a rule detect one and miss the other? Yes, or not sure: count both. '
        'No: count the one that covers more. The other way must be counted itself.',
        'A rule that is not in the list can be typed as “tool: name” (“SIEM: Encoded PowerShell”) or only “name”. Kashif shows the new rules '
        'before it saves anything. A new rule is tagged with the technique and starts with score 1 (Basic).',
        'The sheet “My rules” has a column for the search of each rule, or a short note. It helps to answer the questions. '
        'An empty cell changes nothing.',
        'Own way: an empty row at the bottom with the technique, the way, “my own” in “whose way”, and the choice.',
        '',
        'Upload the workbook in Kashif: Rules > Upload rules.',
        'As soon as one way of a technique has a choice, the technique counts as reviewed, and its empty rows are “No rule”. '
        'A technique without any choice stays “not reviewed”; one that MITRE lists no ways for has one row that says so. '
        'Deleted rows change nothing. An own way is removed on the page.',
        '',
        wy.NOTE,
    ]
    for i, line in enumerate(lines):
        hs.write_string(i, 0, line, bold if i == 0 else wrap)
    wb.close()
    return buf.getvalue()


def read_looks(table: list[list], rules: list[dict]) -> tuple[list[list[str]], list[str]]:
    """([[system, name, text]] of the rules whose text on the sheet of rules is another one, problems)."""
    by, out, problems = {myrules.label(r).casefold(): r for r in rules}, [], []
    for i, line in enumerate(table[1:], 2):
        rule = by.get(str(line[0] if line else '').strip().casefold())
        text = myrules.clean_text(line[1] if len(line) > 1 else '')
        if not rule or not text or text == rule.get(myrules.LOOKS):
            continue
        if len(text) > myrules.MAX_LOOKS:
            problems.append(
                f'Sheet “{RULES_SHEET}”, row {i}: the text is longer than {myrules.MAX_LOOKS:,} characters.'
            )
        out.append([rule.get('system') or '', rule['name'], text])
    return out, problems


def is_ways(table: list[list]) -> bool:
    """Is this uploaded table a ways workbook (and not a list of rules)?"""
    head = {str(h).strip().lower() for h in table[0]} if table else set()
    return {'technique', 'way'} <= head and bool({'my rules', 'my rule'} & head)


def read(table: list[list], rules: list[dict], ways: dict) -> tuple[dict[str, list[dict]], list[str]]:
    """({technique: choices as the page posts them}, problems) of an uploaded table."""
    head = [str(h).strip().lower() for h in table[0]]
    at = {
        h: head.index(h)
        for h in ('technique', 'way', 'my rules', 'my rule', 'whose way', 'not counted', 'repeats this way')
        if h in head
    }
    at.setdefault('my rules', at.get('my rule'))
    cell = lambda line, h: ' '.join(str(line[at[h]] if h in at and at[h] < len(line) else '').split())
    reasons = {v.casefold(): k for k, v in wy.REASONS.items()} | {v.casefold(): k for v, k in OLD_REASONS.items()}
    posted: dict[str, list[dict]] = {}
    seen: dict[tuple, int] = {}
    problems = []
    for i, line in enumerate(table[1:], 2):
        tid, way, value = cell(line, 'technique').upper(), cell(line, 'way'), cell(line, 'my rules')
        why = cell(line, 'not counted')
        if not (way or value or why):
            continue  # an empty row, or a technique without ways
        if not tid or not way:
            problems.append(f'Row {i}: the {"technique" if not tid else "way"} is missing.')
            continue
        k = (tid, wy.norm(way))
        if k in seen:
            problems.append(f'Row {i}: {tid}, “{way}” is in row {seen[k]} already. Keep one row per way.')
            continue
        seen[k] = i
        if value.casefold() == OLD_NA.casefold():
            value, why = '', why or value
        if why and why.casefold() not in reasons:
            problems.append(
                f'Row {i}: “{why}” is not a reason. Use {" or ".join(f"“{r}”" for r in wy.REASONS.values())}.'
            )
            continue
        none = value.casefold() == wy.NO_RULE.casefold()
        labels = [] if none else myrules.split_labels(value, rules)
        repeats = cell(line, 'repeats this way')
        if repeats and not why:
            why = wy.REASONS[wy.OTHER]
        choice = reasons[why.casefold()] if why else wy.RULE if labels else wy.NONE if none else ''
        if not choice and 'not counted' in at and any(wy.norm(e['way']) == k[1] for e in ways.get(tid) or []):
            choice = wy.NONE  # it had a choice, and both cells are empty now
        c = {
            'way': way,
            'own': cell(line, 'whose way').casefold() == OWN,
            'choice': choice,
            'rules': labels,
            'new': labels,
            'repeats': repeats,
            'unnamed': 'repeats this way' not in at,  # a workbook from before that column
        }
        posted.setdefault(tid, []).append(c)
    return posted, problems


# ------------------------------------------------------------------ the questions that wait for the owner of a rule
ASK = [
    'rule',
    'technique',
    'technique name',
    'way',
    'does this rule cover it? (yes or no)',
    'what happens',
    'where it leaves traces',
]
SAID = ASK[4]


def questions(att: Attack, waiting: Iterable[Mapping]) -> bytes:
    """A workbook to send to the people who own the rules: one row per rule and way. waiting = [{'rule', 'technique', 'ways'}]. It names only
    the rules that are asked about, and holds the search of none."""
    import xlsxwriter

    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    ws, hs = wb.add_worksheet('Questions'), wb.add_worksheet('How to answer')
    bold = wb.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'text_wrap': True, 'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    fill = wb.add_format({'bg_color': '#FFF8DC', 'valign': 'top', 'border': 1})
    ws.write_row(0, 0, ASK, bold)
    n = 0
    for x in waiting:
        for w in x['ways']:
            n += 1
            row = [
                x['rule'],
                x['technique'],
                att.name(x['technique']),
                w['way'],
                '',
                steps_text(w['steps']),
                ', '.join(w['logs']),
            ]
            for c, v in enumerate(row):
                ws.write_string(n, c, v, fill if ASK[c] == SAID else wrap)
    ws.data_validation(1, 4, max(n, 1), 4, {'validate': 'list', 'source': ['yes', 'no']})
    for col, width in enumerate([42, 11, 30, 46, 18, 90, 40]):
        ws.set_column(col, col, width)
    ws.freeze_panes(1, 0)
    hs.set_column(0, 0, 118, wrap)
    lines = [
        'Questions about your detection rules',
        '',
        'An attack technique can be done in several ways. For each way, say whether the rule named in the first column finds it.',
        'Write “yes” or “no” in the yellow column. Say yes when the rule finds one of the steps under “what happens”.',
        'If you are not sure, write “no”: the way then shows as a gap, and never as covered by mistake.',
        'Answer every way of a rule and technique. A question with an empty row stays open.',
        'Do not change the other columns. Send the file back to the person who sent it.',
    ]
    for i, line in enumerate(lines):
        hs.write_string(i, 0, line, bold if i == 0 else wrap)
    wb.close()
    return buf.getvalue()


def is_questions(table: list[list]) -> bool:
    """Is this uploaded table the answers to questions()?"""
    head = {str(h).strip().lower() for h in table[0]} if table else set()
    return {'rule', 'technique', 'way', SAID} <= head


def read_questions(table: list[list]) -> tuple[dict[tuple[str, str], dict[str, str]], list[str]]:
    """({(label of the rule in small letters, technique): {way (ways.norm): 'yes', 'no' or ''}}, problems)"""
    head = [str(h).strip().lower() for h in table[0]]
    cell = lambda line, h: ' '.join(
        str(line[i] if (i := head.index(h)) < len(line) and line[i] is not None else '').split()
    )
    out: dict[tuple[str, str], dict[str, str]] = {}
    problems = []
    for i, line in enumerate(table[1:], 2):
        rule, tid, way, said = (
            cell(line, 'rule'),
            cell(line, 'technique').upper(),
            cell(line, 'way'),
            cell(line, SAID).casefold(),
        )
        if not (rule or tid or way or said):
            continue
        said = {'y': 'yes', 'n': 'no'}.get(said, said)
        if said not in ('', 'yes', 'no'):
            problems.append(f'Row {i}: “{said}” is no answer. Write yes or no.')
        out.setdefault((rule.casefold(), tid), {})[wy.norm(way)] = said
    return out, problems
