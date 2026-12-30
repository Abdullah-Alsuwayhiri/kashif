"""A set of log sources as an Excel workbook: a template to fill in, a set to download, and the way back from a file (.xlsx or .csv).

One row is one log on one machine group. The grey column “Usually comes from” is a help to pick the right log: Excel fills it from the sheet
with the names, and Kashif does not read it. A cell that is empty, or that is as Kashif wrote it, changes nothing. A log that nobody reviewed
is written with empty score cells and its number in the note, so that a file which goes out and comes back does not say that somebody
looked at it. The scores go into DeTT&CT's file as they are; nothing is calculated here.
"""

import difflib
import io
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import datasources as dsf
from . import editing, myrules, presets, usual_sources
from .datasources import DQ_DIMENSIONS

if TYPE_CHECKING:
    from ..engine.core import Catalogue

SCORES = ['Device completeness', 'Data field completeness', 'Timeliness', 'Consistency', 'Retention']
HEAD = ['Log', 'Machine group', 'Product', *SCORES, 'Note']
WIDTHS = [42, 24, 40, 17, 17, 14, 14, 13, 60]
COLUMNS = [HEAD[0], usual_sources.TITLE, *HEAD[1:]]  # as they stand in the workbook
START_SHEET = 'Start here'
LOGS_SHEET, GROUPS_SHEET, MEANING_SHEET, NAMES_SHEET = 'Logs', 'Machine groups', 'What the scores mean', 'Names of logs'
GROUPS_HEAD = ['Machine group', 'Platforms (several: separate them with ;)']
WHY, ROW = 'Why it was left out', 'Row in your file'
ALL = 'all'  # DeTT&CT's word for every machine group
EXAMPLE = 'Example: '  # a row whose log starts with this is never read
MARK = 'Kashif has {}, not reviewed'
MARK_RE = re.compile(r'Kashif has [0-5](?:, [0-5]){0,4}, not reviewed\.?\s*')
START = dsf.NEW_QUALITY
LONGEST = 32000  # a cell of Excel takes 32,767 characters


# ------------------------------------------------------------------ writing
def _said(text: str) -> str:
    """A text as a cell shows it. Two texts that look the same there are the same."""
    return ' '.join(myrules.clean_text(text)[:LONGEST].split())


def cells_of(entry: Mapping, group: str) -> list[str]:
    """The nine cells of one entry of a set (editing.model_from_doc) for one machine group."""
    dq = [entry['dq'].get(k) for k in DQ_DIMENSIONS]
    note = myrules.clean_text(entry['comment'])
    if entry['start']:
        mark = MARK.format(dq[0] if len(set(dq)) == 1 else ', '.join(map(str, dq)))
        own = dsf.without_start(note)
        note = f'{mark}. {own}' if own else mark
    scores = [''] * len(dq) if entry['start'] else [str(x) for x in dq]
    products = '; '.join(map(myrules.clean_text, entry['products']))
    return [dsf.clean_name(entry['ds']), group, products[:LONGEST], *scores, note[:LONGEST]]


def workbook(cat: 'Catalogue', quality: Mapping[str, dict], model: Mapping | None = None) -> bytes:
    """The template (model None), or the template filled with a set. The sheets “Logs” and “Machine groups” are read back."""
    import xlsxwriter  # shipped with DeTT&CT's requirements

    buf = io.BytesIO()
    # names are text: one that starts with "=" or "http" must not become a formula or a link
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    sheets = (START_SHEET, LOGS_SHEET, GROUPS_SHEET, MEANING_SHEET, NAMES_SHEET)
    ss, ws, gs, ms, ns = (wb.add_worksheet(n) for n in sheets)
    bold = wb.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'text_wrap': True, 'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    grey = wb.add_format({'text_wrap': True, 'valign': 'top', 'italic': True, 'font_color': '#666666'})
    names = usual_sources.in_order({dsf.clean_name(n) for n in cat.names})
    rows = [cells_of(e, g) for e in model['entries'] for g in e['applicable_to']] if model else []
    systems = model['systems'] if model else []

    _start_here(ss, bold, wrap, grey)
    ws.write_row(0, 0, COLUMNS, bold)
    ws.set_row(0, 32)  # room for the two lines of a long heading
    for i, row in enumerate(rows, 1):
        for c, v in enumerate(row):
            at = c + (c > 0)  # the second column is not one of a set
            if v.isdecimal() and HEAD[c] in SCORES:
                ws.write_number(i, at, int(v), wrap)
            else:
                ws.write_string(i, at, v, wrap)
    room = len(rows) + 1000  # for rows written below
    known = f"'{NAMES_SHEET}'!$A$2:$A${len(names) + 1}"
    for i in range(1, room + 1):
        ask = f'$A{i + 1}'
        found = f"VLOOKUP({ask},'{NAMES_SHEET}'!$A$2:$B${len(names) + 1},2,FALSE)"
        shown = (
            usual_sources.of(rows[i - 1][0]) if i <= len(rows) else ''
        )  # what a program shows that does not calculate
        ws.write_formula(i, 1, f'=IF({ask}="","",IF(COUNTIF({known},{ask})=0,"not in the list",{found}))', grey, shown)
    pick = {'validate': 'list', 'error_title': 'Not in the list'}
    ws.data_validation(
        1,
        0,
        room,
        0,
        {
            **pick,
            'source': f'={known}',
            'input_message': 'Pick a log from the list. Alt + arrow down opens it.',
            'error_message': 'Pick a log from the list.',
        },
    )
    ws.data_validation(
        1,
        2,
        room,
        2,
        {
            **pick,
            'input_message': 'Pick a group, or add yours on the sheet Machine groups first.',
            'source': f"='{GROUPS_SHEET}'!$A$2:$A${len(systems) + 100}",
            'error_type': 'warning',
            'error_message': f'Write a new machine group on the sheet “{GROUPS_SHEET}” first, with its platforms.',
        },
    )
    ws.data_validation(
        1,
        4,
        room,
        8,
        {
            **pick,
            'source': ['0', '1', '2', '3', '4', '5'],
            'input_message': '0 to 5. Empty means not reviewed.',
            'error_message': 'A whole number from 0 to 5, or empty.',
        },
    )
    for c, width in enumerate([WIDTHS[0], 56, *WIDTHS[1:]]):
        ws.set_column(c, c, width)
    ws.freeze_panes(1, 1)
    ws.autofilter(0, 0, max(len(rows), 1), len(COLUMNS) - 1)
    if model:  # a set opens on its logs, the empty template on how to fill it
        ws.activate()

    gs.write_row(0, 0, GROUPS_HEAD, bold)
    gs.write_row(1, 0, [ALL, 'every machine group (leave this row as it is)'], grey)
    for i, s in enumerate(systems, 2):
        gs.write_string(i, 0, s['name'], wrap)
        gs.write_string(i, 1, '; '.join(s['platforms']) or ALL, wrap)
    gs.set_column(0, 0, 40)
    gs.set_column(1, 1, 60)
    gs.freeze_panes(1, 0)
    gs.write_string(0, 3, 'The platforms you can write', bold)
    for i, x in enumerate([ALL, *cat.platforms], 1):
        gs.write_string(i, 3, x, wrap)
    gs.set_column(3, 3, 34)

    _meaning(ms, quality, bold, wrap)
    ns.write_row(0, 0, ['The names of logs that ATT&CK and DeTT&CT know', usual_sources.TITLE], bold)
    for i, x in enumerate(names, 1):
        ns.write_string(i, 0, x)
        ns.write_string(i, 1, usual_sources.of(x))
    ns.set_column(0, 1, 60)
    ns.freeze_panes(1, 0)
    wb.close()
    return buf.getvalue()


STEPS = [
    f'Go to the sheet “{LOGS_SHEET}”. Pick a log from the list. “{usual_sources.TITLE}” then shows where it often comes from.',
    f'Pick a machine group. Write your own groups first, on the sheet “{GROUPS_SHEET}”.',
    'Write the product that gives you this log.',
    'Give five scores from 0 to 5. Not sure? Leave them empty: the log then counts as not reviewed.',
]
SHOWN = ['Process Creation', 'workstations', 'Sysmon', 3, 3, 3, 4, 3, '']


def _start_here(ss: object, bold: object, wrap: object, grey: object) -> None:
    """The first sheet: four lines and one example. Kashif does not read it."""
    ss.set_column(0, 0, 24)
    ss.set_column(1, 1, 56)
    ss.set_column(2, 9, 16)
    for i, line in enumerate(STEPS):
        ss.merge_range(i, 0, i, 9, f'{i + 1}. {line}', wrap)
    ss.write_string(5, 0, 'Example', bold)
    ss.write_row(6, 0, COLUMNS, bold)
    ss.set_row(6, 32)
    ss.write_row(7, 0, [SHOWN[0], usual_sources.of(SHOWN[0]), *SHOWN[1:]], grey)


HOW = [
    'One row is one log on one machine group. “all” stands for every machine group.',
    'Several products: separate them with “;”.',
    'An empty cell changes nothing. For a new log, an empty score becomes the starting quality '
    f'{START}, and the log counts as not reviewed.',
    'A log counts as reviewed only when all five scores of its row are filled in.',
    f'“{MARK.format(3)}” in the note means: nobody looked at this log yet, and 3 is the score it started with.',
    'Kashif shows what changes before it saves anything. A log that is not in the file is not deleted.',
]


def _meaning(ms: object, quality: Mapping[str, dict], bold: object, wrap: object) -> None:
    """The sheet with DeTT&CT's own words for the five questions and for 0 to 5."""
    ms.set_column(0, 0, 28, wrap)
    ms.set_column(1, 1, 110, wrap)
    at = 0
    for line in HOW:
        ms.merge_range(at, 0, at, 1, line, wrap)
        at += 1
    ms.merge_range(at + 1, 0, at + 1, 1, 'The five questions, in the words of DeTT&CT’s scoring table', bold)
    at += 2
    for title, key in zip(SCORES, DQ_DIMENSIONS, strict=True):
        q = quality[key]
        ms.write_row(at, 0, [title, q['description']], bold)
        at += 1
        for label, text in (('Question', q['questions']), ('Example', q['example'])):
            if text:
                ms.write_row(at, 0, [label, text], wrap)
                at += 1
        for s in q['scores']:
            ms.write_row(
                at, 0, [f'{s["value"]} {s["name"]}', s['text'] or 'DeTT&CT’s table has no text for this score.'], wrap
            )
            at += 1
        at += 1


def left_out(rows: Iterable[Mapping]) -> bytes:
    """The wrong rows as they were written, with the reason. Corrected, this file can be uploaded as it is."""
    import xlsxwriter

    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    ws = wb.add_worksheet(LOGS_SHEET)
    bold = wb.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    ws.write_row(0, 0, [*HEAD, WHY, ROW], bold)
    for i, r in enumerate(rows, 1):
        for c, v in enumerate([*r['cells'], r['why'], str(r['row'])]):
            ws.write_string(i, c, v, wrap)
    for c, width in enumerate([*WIDTHS, 80, 12]):
        ws.set_column(c, c, width)
    ws.freeze_panes(1, 0)
    wb.close()
    return buf.getvalue()


# ------------------------------------------------------------------ reading
class NotRead(ValueError):
    """The file cannot be used at all; the text says why."""


def table_of(filename: str, data: bytes) -> tuple[list[list[str]], list[list[str]]]:
    """(the rows with the logs, the rows of the sheet of machine groups; a CSV file has none). The logs stand on the first sheet that names
    the columns: the first one (an own file, or a template of before 1.2.0), else the sheet “Logs”."""
    try:
        if filename.lower().endswith('.xlsx'):
            read = lambda s: [[_plain(x) for x in line] for line in myrules.xlsx_table(data, s)]
            first = read('')
            return first if _is_head(first) else read(LOGS_SHEET) or first, read(GROUPS_SHEET)
        try:
            text = data.decode('utf-8-sig')
        except UnicodeDecodeError:
            text = data.decode('cp1256')
        return myrules._csv_table(text), []
    except myrules.TableError as e:
        raise NotRead(str(e).replace('the rules', 'the logs').replace('of rules', 'of logs')) from e
    except UnicodeDecodeError as e:
        raise NotRead('The file is not a text file. Upload an Excel .xlsx file or a CSV.') from e


def _is_head(table: list[list[str]]) -> bool:
    return bool(table) and {'log', 'machine group'} <= {' '.join(h.split()).casefold() for h in table[0]}


def _plain(text: str) -> str:
    """Excel writes a sign that XML cannot hold as _x000D_, and a text that looks like that as _x005F_x000D_."""
    return re.sub(r'_x([0-9A-Fa-f]{4})_', lambda m: chr(int(m.group(1), 16)), str(text))


@dataclass
class Plan:
    """What a file would do. Nothing is saved."""

    text: str = ''  # the new file of the set
    changes: list[str] = field(default_factory=list)  # for the history
    new: list[dict] = field(default_factory=list)
    changed: list[dict] = field(default_factory=list)
    same: int = 0
    wrong: list[dict] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # in Kashif, not in the file
    groups: list[str] = field(default_factory=list)  # what happens to the machine groups
    examples: int = 0
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # the file cannot be used

    @property
    def reviewed(self) -> int:
        """How many logs count as reviewed after this, and did not before."""
        return sum(r['state'] == REVIEWED for r in [*self.new, *self.changed])

    @property
    def partly(self) -> list[dict]:
        """The logs that got some scores and stay not reviewed."""
        return [r for r in [*self.new, *self.changed] if r['state'] == PARTLY]


REVIEWED = 'Reviewed'
PARTLY = 'Not reviewed: some scores empty'
OPEN = 'Not reviewed'


def plan(
    table: list[list[str]],
    groups: list[list[str]],
    cat: 'Catalogue',
    known: Iterable[str],
    today: str,
    name: str,
    old_text: str | None = None,
) -> Plan:
    """What the rows of a file change in a set. old_text None = they make a new set with this name."""
    out = Plan()
    model = editing.model_from_doc(dsf.load(old_text)) if old_text is not None else {'systems': [], 'entries': []}
    rows = _rows(table, out)
    if out.errors:
        return out
    systems = _systems(groups, model['systems'], rows, cat, out, new_set=old_text is None)
    if out.errors:
        return out
    good = _check(rows, systems, model['entries'], cat, out)
    entries = _apply(good, systems, model['entries'], cat, {k.casefold(): k for k in known}, today, out)
    named = {(r['ds'].casefold(), r['group'].casefold()) for r in rows if r.get('ds')}
    out.missing = [
        f'{dsf.clean_name(e["ds"])} on {g}'
        for e in model['entries']
        for g in e['applicable_to']
        if not {(e['ds'].casefold(), g.casefold()), (e['ds'].casefold(), ALL)} & named
        and not (g.casefold() == ALL and any(ds == e['ds'].casefold() for ds, _ in named))
    ]
    if not (out.new or out.changed or out.groups):
        return out
    if old_text is None:
        order = {n: i for i, n in enumerate(cat.names)}
        entries.sort(key=lambda e: order.get(e['ds'], len(order)))
        old_text = dsf.dump(dsf.build(name, [], systems))
    out.errors, warnings = editing.check_entries(entries, systems, cat)
    before = editing.check_entries(model['entries'], model['systems'], cat)[1]
    out.notes += [w for w in warnings if w not in before]
    out.text, out.changes = editing.edit(old_text, systems=systems, entries=entries)
    return out


def _rows(table: list[list[str]], out: Plan) -> list[dict]:
    """[{'row', 'cells' (as in HEAD)}] of the logs, without the empty rows and the example that older templates have."""
    head = [' '.join(str(h).split()).casefold() for h in table[0]] if table else []
    want = [h.casefold() for h in HEAD]
    if not {'log', 'machine group'} <= set(head):
        out.errors.append(
            'The first row must name the columns, and “Log” and “Machine group” must be two of them. '
            'Start from the template: it has every column.'
        )
        return []
    if twice := [HEAD[want.index(h)] for h in want if head.count(h) > 1]:
        out.errors.append(f'The column “{twice[0]}” is there twice. Keep one.')
        return []
    if gone := [h for h in HEAD[2:] if h.casefold() not in head]:
        out.notes.append(f'The file has no column {_listed(gone)}. Nothing changes there.')
    at = [head.index(h) if h in head else None for h in want]
    rows = []
    for i, line in enumerate(table[1:], 2):
        cells = [myrules.clean_text(line[c]) if c is not None and c < len(line) else '' for c in at]
        if not any(cells):
            continue
        if cells[0].casefold().startswith(EXAMPLE.strip().casefold()):
            out.examples += 1
            continue
        rows.append({'row': i, 'cells': cells})
    if not rows:
        out.errors.append('The file has no log in it.')
    return rows


def _listed(names: list[str]) -> str:
    return ', '.join(f'“{x}”' for x in names)


def _systems(
    sheet: list[list[str]], old: list[dict], rows: list[dict], cat: 'Catalogue', out: Plan, new_set: bool
) -> list[dict]:
    """The machine groups after the upload: those of the set, with what the sheet of machine groups adds or changes. A group that the
    sheet does not name stays."""
    systems = [dict(s) for s in old]
    by = {s['name'].casefold(): s for s in systems}
    official = {p.casefold(): p for p in cat.platforms}
    seen = {}
    for i, line in enumerate(sheet[1:], 2):
        name = ' '.join(myrules.clean_text(line[0]).split()) if line else ''
        cell = myrules.clean_text(line[1]) if len(line) > 1 else ''
        if not name or name.casefold() == ALL or name.casefold().startswith(EXAMPLE.strip().casefold()):
            continue
        where = f'Sheet “{GROUPS_SHEET}”, row {i}'
        if name.casefold() in seen:
            out.errors.append(f'{where}: “{name}” is in row {seen[name.casefold()]} already. Keep one row per group.')
            continue
        seen[name.casefold()] = i
        platforms = []
        for x in filter(None, (' '.join(x.split()) for x in cell.split(';'))):
            if x.casefold() != ALL and x.casefold() not in official:
                close = difflib.get_close_matches(x.casefold(), list(official), n=1, cutoff=0.6)
                out.errors.append(
                    f'{where}: “{x}” is no platform of ATT&CK.'
                    + (f' Did you mean “{official[close[0]]}”?' if close else '')
                )
            platforms.append(ALL if x.casefold() == ALL else official.get(x.casefold(), x))
        if ALL in platforms:
            platforms = [ALL]
        s = by.get(name.casefold())
        if s is None:
            by[name.casefold()] = s = {'name': name, 'orig': '', 'platforms': platforms or [ALL], 'remove': False}
            systems.append(s)
            out.groups.append(f'New machine group “{name}”: {", ".join(s["platforms"])}.')
        elif platforms and {p.casefold() for p in platforms} != {p.casefold() for p in s['platforms'] or [ALL]}:
            out.groups.append(
                f'Machine group “{s["name"]}”: {", ".join(s["platforms"]) or ALL} becomes {", ".join(platforms)}.'
            )
            s['platforms'] = platforms
    if new_set:  # a CSV file, or a group that is on the first sheet only: DeTT&CT takes a group without platforms as every platform
        for r in rows:
            name = ' '.join(r['cells'][1].split())
            if name and name.casefold() != ALL and name.casefold() not in by:
                by[name.casefold()] = s = {'name': name, 'orig': '', 'platforms': [ALL], 'remove': False}
                systems.append(s)
                out.groups.append(f'New machine group “{name}”: every platform.')
                out.notes.append(
                    f'The file does not say which platforms “{name}” has, so it gets every platform, and more techniques '
                    f'can happen there than in truth. Write them on the sheet “{GROUPS_SHEET}”, or on the page after saving.'
                )
        if not systems:
            out.errors.append('The file names no machine group. Write at least one, with its platforms.')
    out.errors += editing.check_systems(systems, cat) if not out.errors else []
    return systems


def _check(rows: list[dict], systems: list[dict], entries: list[dict], cat: 'Catalogue', out: Plan) -> list[dict]:
    """The rows that can be used, with 'ds', 'group' and 'dq'; the others go to out.wrong with their reasons."""
    logs = {dsf.clean_name(n).casefold(): n for n in cat.names} | {n.casefold(): n for n in cat.names}
    logs |= {k: e['ds'] for e in entries for k in (dsf.clean_name(e['ds']).casefold(), e['ds'].casefold())}
    groups = {s['name'].casefold(): s['name'] for s in systems} | {ALL: ALL}
    seen: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        log, group, why = ' '.join(r['cells'][0].split()), ' '.join(r['cells'][1].split()), []
        if not log:
            why.append('The log is missing.')
        elif log.casefold() not in logs:
            close = difflib.get_close_matches(log.casefold(), list(logs), n=1, cutoff=0.6)
            hint = f' Did you mean “{dsf.clean_name(logs[close[0]])}”?' if close else ''
            why.append(f'“{log}” is no log that ATT&CK or DeTT&CT knows.{hint}')
        if not group:
            why.append(f'The machine group is missing. Write its name, or “{ALL}”.')
        elif group.casefold() not in groups:
            why.append(
                f'This set has no machine group “{group}”. Write it on the sheet “{GROUPS_SHEET}” with its platforms, '
                'or add it on the page first.'
            )
        r['dq'] = {}
        for title, key, cell in zip(SCORES, DQ_DIMENSIONS, r['cells'][3:8], strict=True):
            if re.fullmatch(r'[0-5](\.0+)?', cell):
                r['dq'][key] = int(cell[0])
            elif cell:
                why.append(f'{title}: “{cell[:40]}” is no score. Write a whole number from 0 to 5, or leave it empty.')
        r |= {'ds': logs.get(log.casefold(), ''), 'group': groups.get(group.casefold(), group), 'why': why}
        if r['ds'] and group.casefold() in groups:
            seen.setdefault((r['ds'], group.casefold()), []).append(r)
    for (ds, group), same in seen.items():
        for r in same:
            others = [str(x['row']) for x in same if x is not r]
            if others:
                r['why'].append(
                    f'The same log and machine group stand in row {", ".join(others)} too. Keep one: Kashif does not guess which.'
                )
            elif group == ALL and (
                more := [str(x['row']) for (d, g), xs in seen.items() if d == ds and g != ALL for x in xs]
            ):
                r['why'].append(
                    f'“{ALL}” already holds every machine group, and row {", ".join(more)} names one. Keep “{ALL}”, or one row per group.'
                )
            elif group != ALL and (ds, ALL) in seen:
                r['why'].append(
                    f'Row {seen[(ds, ALL)][0]["row"]} is for “{ALL}”, which already holds this machine group. Keep one of the two.'
                )
    out.wrong = [{'row': r['row'], 'cells': r['cells'], 'why': ' '.join(r['why'])} for r in rows if r['why']]
    return [r for r in rows if not r['why']]


def _products(cell: str, now: list[str], known: Mapping[str, str]) -> list[str]:
    """The products of a cell. A name that the log has already, or that Kashif knows, keeps the way it is written there."""
    mine = {**{presets.product_name(p).casefold(): p for p in now}, **{p.casefold(): p for p in now}}
    names = [' '.join(x.split()) for x in cell.split(';')]
    names = [mine.get(x.casefold()) or known.get(x.casefold(), x) for x in names if x]
    return list({x.casefold(): x for x in names}.values())


def _with(row: Mapping, now: Mapping | None, group: str, known: Mapping[str, str], today: str) -> dict:
    """The entry of a log after a row. now = the entry it has (None: a new log)."""
    entry = dict(now) if now else _new(row['ds'], today)
    was = cells_of(entry, row['cells'][1]) if now else [''] * len(HEAD)
    typed = lambda c: bool(row['cells'][c]) and _said(row['cells'][c]) != _said(was[c])
    if typed(2):
        entry['products'] = _products(row['cells'][2], entry['products'], known)
    own = dsf.without_start(entry['comment'])
    note = dsf.without_start(MARK_RE.sub('', row['cells'][-1])).strip() if typed(len(HEAD) - 1) else ''
    dq = {**entry['dq'], **row['dq']}
    full = len(row['dq']) == len(DQ_DIMENSIONS)
    if full or (now and not now['start']):
        if note or (full and entry['start']):
            entry['comment'] = note or own
    elif dq != entry['dq'] or note or not now:
        sentence = (
            dsf.PART_NOTE.format(*(dq[k] for k in DQ_DIMENSIONS))
            if row['dq'] and dq != entry['dq']
            else _sentence(entry)
        )
        entry['comment'] = f'{sentence} {note or own}'.strip()
    entry |= {'dq': dq, 'enabled': any(v > 0 for v in dq.values()), 'start': dsf.is_start(entry['comment'], dq)}
    entry['applicable_to'] = [group]
    return entry


def _sentence(entry: Mapping) -> str:
    m = dsf.PART_RE.search(entry['comment']) or dsf.START_RE.search(entry['comment'])
    return m.group(0) if m else ''


def _new(ds: str, today: str) -> dict:
    """A new log starts as on the page to add logs."""
    return {
        'ds': ds,
        'src': '',
        'applicable_to': [],
        'date_registered': today,
        'date_connected': '',
        'analytics': False,
        'products': [],
        'comment': dsf.START_NOTE.format(START),
        'dq': dict.fromkeys(DQ_DIMENSIONS, START),
        'enabled': True,
        'start': True,
        'remove': False,
    }


def _same(e: Mapping) -> tuple:
    return e['products'], e['comment'], [e['dq'][k] for k in DQ_DIMENSIONS]


def _apply(
    rows: list[dict],
    systems: list[dict],
    entries: list[dict],
    cat: 'Catalogue',
    known: Mapping[str, str],
    today: str,
    out: Plan,
) -> list[dict]:
    """The entries after the upload. An entry for several machine groups stays one while its groups agree; where the file gives one group
    something else, that group gets an entry of its own, which is how DeTT&CT's file says it."""
    every = [s['name'] for s in systems]
    of: dict[str, dict[str, dict]] = {}
    for r in rows:
        of.setdefault(r['ds'], {})[r['group'].casefold()] = r
    result, covered = [], {}
    for e in entries:
        mine = of.get(e['ds'], {})
        is_all = ALL in [g.casefold() for g in e['applicable_to']]
        groups = every if is_all else e['applicable_to']
        covered.setdefault(e['ds'], set()).update(g.casefold() for g in groups)
        parts: list[dict] = [{**e, 'applicable_to': []}]  # the first part is the entry as it is
        for g in groups:
            row = mine.get(g.casefold()) or mine.get(ALL)
            after = _with(row, e, g, known, today) if row else e
            part = next((p for p in parts if _same(p) == _same(after)), None)
            if part is None:
                parts.append(part := {**after, 'applicable_to': [], 'src': ''})
            part['applicable_to'].append(g)
        parts = [p for p in parts if p['applicable_to']]
        for p in parts:
            told = [ALL] if is_all and ALL in mine else p['applicable_to']
            asked = [g for g in told if g.casefold() in mine or ALL in mine]
            if _same(p) == _same(e):
                out.same += len(asked)
            else:
                out.changed += [_difference(e, p, g) for g in asked]
        parts[0]['src'] = e['src']
        if len(parts) == 1:
            parts[0]['applicable_to'] = list(e['applicable_to'])
        result += parts
    for ds, mine in of.items():
        open_ = [
            g
            for g in (every if ALL in mine else [mine[g]['group'] for g in mine])
            if g.casefold() not in covered.get(ds, ())
        ]
        if not open_:
            continue
        if ALL in mine and ds not in covered:
            open_ = [ALL]
        parts = []
        for g in open_:
            after = _with(mine.get(g.casefold()) or mine[ALL], None, g, known, today)
            part = next((p for p in parts if _same(p) == _same(after)), None)
            if part is None:
                parts.append(part := {**after, 'applicable_to': []})
            part['applicable_to'].append(g)
            row = mine.get(g.casefold()) or mine[ALL]
            out.new.append(
                {
                    'log': dsf.clean_name(ds),
                    'group': g,
                    'products': after['products'],
                    'scores': [after['dq'][k] for k in DQ_DIMENSIONS],
                    'state': REVIEWED if not after['start'] else PARTLY if row['dq'] else OPEN,
                }
            )
        result += parts
    return result


def _difference(old: Mapping, new: Mapping, group: str) -> dict:
    """One changed row for the page: what was, what comes."""
    what = [
        {'what': title, 'old': old['dq'][k], 'new': new['dq'][k]}
        for title, k in zip(SCORES, DQ_DIMENSIONS, strict=True)
        if old['dq'][k] != new['dq'][k]
    ]
    if old['products'] != new['products']:
        what.append(
            {
                'what': 'Product',
                'old': '; '.join(old['products']) or 'none',
                'new': '; '.join(new['products']) or 'none',
            }
        )
    a, b = dsf.without_start(old['comment']), dsf.without_start(new['comment'])
    if a != b:
        what.append({'what': 'Note', 'old': a or 'none', 'new': b or 'none'})
    if old['start'] and not new['start']:
        what.append({'what': 'Review', 'old': OPEN, 'new': 'reviewed'})
    state = REVIEWED if old['start'] and not new['start'] else PARTLY if new['start'] and old['dq'] != new['dq'] else ''
    return {'log': dsf.clean_name(old['ds']), 'group': group, 'what': what, 'state': state}
