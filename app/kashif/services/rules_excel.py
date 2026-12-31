"""The template for rules: an Excel workbook to fill in, or the same columns as a CSV file.

A person picks the machine groups here, as in the rule form: every group of the log sources has a column of its own, and the cell says “yes”.
The first sheet is the one that Kashif reads (services/myrules.py); the second one explains it.
"""

import csv
import io
import zipfile
from collections.abc import Mapping, Sequence

from . import myrules

RULES_SHEET, HELP_SHEET = 'Rules', 'Help'
OPTIONAL = ' (optional)'
YES = 'yes'
NEEDED = ['Name', 'Techniques', 'Score']
EXTRA = ['Tool', 'Note', 'Search']
WIDTHS = {'Name': 44, 'Techniques': 26, 'Score': 9, 'Tool': 22, 'Note': 40, 'Search': 60}
GROUP_WIDTH = 17
EXAMPLES = [
    ['Many failed logins, then one that works', 'T1110', 2, 'SIEM', 'More than 10 failed logins in 5 minutes',
     'event = failed login | count by user | where count > 10'],
    ['Phishing URL clicked', 'T1566.002, T1204.001', 1, 'SIEM', 'Proxy log matched with a threat-intel list',
     'A user opens a link from a mail, and the proxy knows the address as phishing'],
]  # fmt: skip


def runs_on(groups: Sequence[str]) -> list[str]:
    """The headings of the machine columns."""
    return [myrules.RUNS_ON + g for g in ['all', *groups]]


def heads(groups: Sequence[str]) -> list[str]:
    """The first row of the template."""
    return [*NEEDED, *runs_on(groups), *(x + OPTIONAL for x in EXTRA)]


def template_csv(groups: Sequence[str]) -> str:
    """The first row alone. With the sign at the start, Excel reads names in every script."""
    buf = io.StringIO()
    csv.writer(buf, lineterminator='\n').writerow(heads(groups))
    return '\ufeff' + buf.getvalue()


def template(groups: Sequence[str], levels: Mapping[int, str]) -> bytes:
    """The workbook. levels = DeTT&CT's names of the detection scores."""
    import xlsxwriter  # shipped with DeTT&CT's requirements

    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    rules, help_ = wb.add_worksheet(RULES_SHEET), wb.add_worksheet(HELP_SHEET)
    top = {'bold': True, 'border': 1, 'text_wrap': True, 'valign': 'vcenter'}
    needed = wb.add_format({**top, 'bg_color': '#1F3A4D', 'font_color': '#FFFFFF'})
    extra = wb.add_format({**top, 'bold': False, 'bg_color': '#E8EEF4', 'font_color': '#444444'})
    text = wb.add_format({'text_wrap': True, 'valign': 'top', 'num_format': '@'})  # “=” in a search is no formula
    number = wb.add_format({'valign': 'top', 'align': 'center', 'num_format': '0'})
    middle = wb.add_format({'valign': 'top', 'align': 'center'})

    last = myrules.MAX_ROWS
    columns = heads(groups)
    for c, head in enumerate(columns):
        name = head.removesuffix(OPTIONAL)
        machine = head.startswith(myrules.RUNS_ON)
        rules.write_string(0, c, head, extra if head.endswith(OPTIONAL) else needed)
        look = middle if machine else number if name == 'Score' else text
        rules.set_column(c, c, WIDTHS.get(name, GROUP_WIDTH), look)
    lines = max(-(-len(h) // (GROUP_WIDTH - 3)) for h in runs_on(groups))
    rules.set_row(0, 15 * min(max(lines, 2), 8) + 4)
    rules.freeze_panes(1, 1)
    rules.data_validation(1, 1, last, 1, {
        'validate': 'any', 'input_message': 'ATT&CK IDs, for example T1566.001. Several: separate them with a comma.',
    })  # fmt: skip
    rules.data_validation(1, 2, last, 2, {
        'validate': 'list', 'source': [str(s) for s in reversed(myrules.SCORES)],
        'input_title': 'Score', 'input_message': ', '.join(f'{s} {levels[s]}' for s in reversed(myrules.SCORES)),
        'error_title': 'Score', 'error_message': 'Pick a score from the list.',
    })  # fmt: skip
    rules.data_validation(1, 3, last, 3 + len(groups), {
        'validate': 'list', 'source': [YES],
        'error_title': 'Runs on', 'error_message': 'Pick “yes”, or leave the cell empty.',
    })  # fmt: skip

    _help(wb, help_, groups, levels)
    wb.close()
    return _left_to_right(buf.getvalue())


def _help(wb: object, ws: object, groups: Sequence[str], levels: Mapping[int, str]) -> None:
    title = wb.add_format({'bold': True, 'font_size': 13, 'valign': 'vcenter'})
    bold = wb.add_format({'bold': True, 'text_wrap': True, 'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    grey = wb.add_format({'text_wrap': True, 'valign': 'top', 'align': 'left', 'italic': True,
                          'font_color': '#666666', 'bg_color': '#F2F2F2'})  # fmt: skip
    ws.set_column(0, 0, 32)
    ws.set_column(1, 2, 52)
    lines = [
        ('Fill in the sheet “Rules”', 'One row is one rule. Dark columns are needed, light columns are optional.'),
        ('Techniques', 'ATT&CK IDs. Several: separate them with a comma.'),
        ('Score', ' · '.join(f'{s} {levels[s]}' for s in myrules.SCORES)),
        ('Runs on', 'Pick “yes” under every machine group on which the rule runs, or only under “all”.'),
        ('Search', 'The search of the rule, or what it looks for.'),
    ]
    for i, (what, says) in enumerate(lines):
        ws.write_string(i, 0, what, bold)
        ws.merge_range(i, 1, i, 2, says, wrap)
    at = len(lines) + 1
    ws.set_row(at, 24)
    ws.write_string(at, 0, 'Two examples', title)
    ws.write_row(at + 1, 0, ['', 'Example 1', 'Example 2'], bold)
    own = groups[0] if groups else ''
    rows = [*NEEDED, myrules.RUNS_ON + 'all', *([myrules.RUNS_ON + own] if own else []), *EXTRA]
    for i, name in enumerate(rows, at + 2):
        ws.set_row(i, 32 if name == 'Search' else 16)
        ws.write_string(i, 0, name, bold)
        for c, example in enumerate(EXAMPLES, 1):
            if name.startswith(myrules.RUNS_ON):
                value = YES if (name == rows[3]) == (c == 2) or not own else ''
            else:
                value = example[[*NEEDED, *EXTRA].index(name)]
            ws.write(i, c, value, grey)
    ws.protect('', {'select_locked_cells': True})


def _left_to_right(data: bytes) -> bytes:
    """The workbook with the direction written out: a program in Arabic opens the sheets from left to right too."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as old, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as new:
        for item in old.infolist():
            body = old.read(item)
            if item.filename.startswith('xl/worksheets/sheet'):
                body = body.replace(b'<sheetView ', b'<sheetView rightToLeft="0" ', 1)
            new.writestr(item, body)
    return out.getvalue()
