"""My rules: the organisation's own detection rules (use cases), one versioned YAML file in <data>/rules/.

The manual step of an assessment, automated (oracle: app/tests/oracles/fill_detection.py): each rule names the ATT&CK techniques it
detects and a DeTT&CT detection score (-1..5, official meanings in scoring_table.xlsx). In the assessment wizard
the detection score of a technique is prefilled with the HIGHEST score of the rules mapped to it, and
"Based on" (DeTT&CT `location`) with those rules ("<system>: <name>"). Prefills are suggestions: they are only
written to the technique file when the user saves step 3.

A rule maps to the exact technique IDs it lists (a rule on T1204 does not count for T1204.001).
"applies_to" (optional, default all) = the system groups (DeTT&CT applicable_to names) the rule runs on.
A rule for some groups only does not raise the score of a detection entry that covers all systems; it is shown
as a hint instead. When such rules reach every group together, each group gets a detection entry of its own (by_group).
"""

import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Mapping
from typing import IO

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..engine.attack import Attack
from . import yamltext

FILE = 'my-rules'
COLUMNS = ['name', 'system', 'techniques', 'score', 'note', 'applies_to']
LOOKS = 'looks_for'  # optional: the search or query of the rule, or a note on what it looks for. It stays on this machine (in_run)
MAX_LOOKS = 32_000  # characters; a cell of Excel holds 32,767
OLD_IDS = '_old_ids'  # IDs of a row that ATT&CK replaced, and the user took the new ones
ROW = '_row'  # the number of a row in its file, beside its cells
SYSTEMS = ('EDR', 'Microsoft Sentinel', 'QRadar', 'SIEM', 'Splunk')  # known before the user has any rule
REQUIRED_COLUMNS = ['name', 'techniques', 'score']
TID = re.compile(r'^T\d{4}(\.\d{3})?$')
SCORES = (-1, 0, 1, 2, 3, 4, 5)
XLSX_ROWS = 1_048_576  # Excel has no more; a row number above it is a damaged file
MAX_ROWS = 50_000  # rows of an uploaded table; a rule set has hundreds, the workbook of all ways about 1,500
MAX_COLS = 256
MAX_PARTS = 200_000  # XML elements of one row; a full row of Excel has 16,384 cells
MAX_UNPACKED = 64 * 1024 * 1024  # an .xlsx is a zip file: what the parts Kashif reads may unpack to
TOO_MANY = f'The file has more than {MAX_ROWS:,} rows, the limit. Upload it in parts.'
HAVE_YES = ('yes', 'y', 'true', '1', 'x', 'نعم')  # a checklist's "have it" column

TOOL, GROUPS = (
    'tool',
    'machine groups',
)  # the columns for `system` and `applies_to` in Excel and CSV files; the older names still upload
LOOKS_HEAD = 'looks for'
EXAMPLE_COLUMNS = [*COLUMNS, 'ways', LOOKS]
LEFT_WHY, LEFT_ROW = 'why it was left out', 'row in your file'  # columns of left_out_xlsx()
EXAMPLE_HEAD = [{'system': TOOL, 'applies_to': GROUPS, LOOKS: LOOKS_HEAD}.get(c, c) for c in EXAMPLE_COLUMNS]
EXAMPLE_ROWS = [
    {
        'name': 'Office app spawning a command shell',
        'system': 'EDR',
        'techniques': 'T1204.002',
        'score': '2',
        'note': 'Parent process is an Office application',
        'applies_to': 'workstations',
        'ways': 'Open malicious file/attachment',
        LOOKS: 'parent.name IN (winword.exe, excel.exe) AND process.name IN (cmd.exe, powershell.exe)',
    },
    {
        'name': 'Phishing URL clicked',
        'system': 'SIEM',
        'techniques': 'T1566.002 T1204.001',
        'score': '1',
        'note': 'Proxy log matched with a threat-intel list',
        'applies_to': 'all',
        'ways': 'T1204.001: Open malicious link and download payload',
        LOOKS: 'A user opens a link from a mail, and the proxy knows the address as phishing',
    },
]


def empty_doc() -> dict:
    """An empty rules document."""
    return {'version': 1, 'file_type': 'kashif-rules', 'rules': []}


def load(text: str | None) -> dict:
    """The rules document from YAML text (empty document when missing or invalid)."""
    doc = YAML(typ='safe').load(text) if text else None
    if not isinstance(doc, dict):
        return empty_doc()
    doc.setdefault('rules', [])
    return doc


def dump(doc: dict) -> str:
    """The rules document as YAML text (with its `ways`, services/ways.py, and `asked`, services/asked.py, when it has any)."""
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(
        {
            'version': 1,
            'file_type': 'kashif-rules',
            'rules': [
                {
                    **{k: r.get(k) for k in COLUMNS if k != 'applies_to'},
                    'applies_to': list(r.get('applies_to') or ['all']),
                    **({LOOKS: r[LOOKS]} if r.get(LOOKS) else {}),
                    **({'sample': True} if r.get('sample') else {}),
                }
                for r in doc.get('rules') or []
            ],
            **{k: dict(sorted(doc[k].items())) for k in ('ways', 'asked') if doc.get(k)},
        },
        buf,
    )
    return buf.getvalue()


def in_run(text: str) -> str:
    """The rule-set file as a run keeps it: without what the rules look for. A run is handed on more easily than the rules are."""
    doc = load(text)
    if not any(r.get(LOOKS) for r in doc['rules']):
        return text
    for entries in (doc.get('asked') or {}).values():
        for e in entries:
            e.pop('search', None)
    return dump({**doc, 'rules': [{k: v for k, v in r.items() if k != LOOKS} for r in doc['rules']]})


def clean_text(raw: object) -> str:
    """A search as the user wrote it, without the characters that no search has and no file can hold."""
    text = str(raw or '').replace('\r\n', '\n').replace('\r', '\n')
    return ''.join(c for c in text if c in '\n\t' or (c > '\x1f' and (c.isprintable() or c.isspace()))).strip()


def split_ids(raw: object) -> list[str]:
    """Technique IDs from a string or list, upper-case."""
    if isinstance(raw, list | tuple):
        raw = ' '.join(str(x) for x in raw)
    return [x.strip().upper() for x in re.split(r'[\s,;|]+', str(raw or '')) if x.strip()]


def check(row: Mapping, att: Attack, where: str = '') -> tuple[dict, list[str]]:
    """Clean one rule; returns (rule, errors). Errors say exactly what to fix."""
    p = f'{where}: ' if where else ''
    errors = []
    name = str(row.get('name') or '').strip()
    system = str(row.get('system') or '').strip()
    note = str(row.get('note') or '').strip()
    ids = list(dict.fromkeys(split_ids(row.get('techniques'))))
    if not name:
        errors.append(f'{p}the rule has no name.')
    if not ids:
        errors.append(f'{p}add at least one ATT&CK technique ID (for example T1566.001).')
    for t in ids:
        if not TID.match(t):
            errors.append(f"{p}'{t}' is not a technique ID. Use the format T1234 or T1234.001.")
        elif t not in att.techniques:
            errors.append(p + att.why_not(t))
    raw_to = row.get('applies_to')  # a list has whole names ("Windows servers"); a cell of a table is split
    names = raw_to if isinstance(raw_to, list | tuple) else re.split(r'[\s,;|]+', str(raw_to or ''))
    applies = [n for x in names if (n := ' '.join(str(x).split()))]
    applies = ['all'] if not applies or 'all' in [a.lower() for a in applies] else list(dict.fromkeys(applies))
    raw = str(row.get('score') if row.get('score') is not None else '').strip()
    try:
        score = int(float(raw)) if raw not in ('',) else None
        if raw and float(raw) != score:
            score = None
    except ValueError:
        score = None
    if score not in SCORES:
        errors.append(f"{p}detection score must be a whole number from -1 to 5 (got '{raw}').")
    looks = clean_text(row.get(LOOKS))
    if len(looks) > MAX_LOOKS:
        errors.append(f'{p}“{LOOKS_HEAD}” is longer than {MAX_LOOKS:,} characters. Shorten it, or leave it empty.')
        looks = ''
    return {
        'name': name,
        'system': system,
        'techniques': ids,
        'score': score,
        'note': note,
        'applies_to': applies,
        **({LOOKS: looks} if looks else {}),
    }, errors


def tools(rules: Iterable[dict]) -> list[str]:
    """Where the rules of a set run: each name once, in its first spelling ("siem" after "SIEM" is the same tool)."""
    first: dict[str, str] = {}
    for r in rules:
        if name := ' '.join(str(r.get('system') or '').split()):
            first.setdefault(name.casefold(), name)
    return list(first.values())


def same_spelling(rule: dict, rules: Iterable[dict]) -> dict:
    """The rule, with its tool written as the other rules of the set write it."""
    known = {s.casefold(): s for s in tools(rules)}
    name = ' '.join(str(rule.get('system') or '').split())
    return {**rule, 'system': known.get(name.casefold(), name)}


def label(rule: dict) -> str:
    """Text for DeTT&CT's detection `location` ("Based on"), like fill_detection.py: '<system>: <name>'."""
    return f"{rule['system']}: {rule['name']}" if rule.get('system') else rule['name']


def split_label(text: str, rules: Iterable[dict] = ()) -> tuple[str, str]:
    """(name, system) of a new rule typed as "system: name". Only a system that is known counts as one: names have colons too."""
    system, _, name = text.partition(':')
    known = {s.casefold(): s for s in [*SYSTEMS, *tools(rules)]}  # the set's own spelling wins
    if name.strip() and system.strip().casefold() in known:
        return name.strip(), known[system.strip().casefold()]
    return text, ''


def split_labels(text: str, rules: Iterable[dict]) -> list[str]:
    """Rule labels separated by ";". A rule whose own name has a ";" is still found."""
    known = {label(r).casefold() for r in rules}
    parts, out = [' '.join(x.split()) for x in text.split(';')], []
    while parts:
        n = next((n for n in range(len(parts), 1, -1) if '; '.join(parts[:n]).casefold() in known), 1)
        out.append('; '.join(parts[:n]))
        parts = parts[n:]
    return list(dict.fromkeys(x for x in out if x))


def key(rule: dict) -> tuple[str, str]:
    """Identity of a rule: (system, name), lower-case."""
    return (rule.get('system') or '').strip().lower(), (rule.get('name') or '').strip().lower()


def use_new_ids(rows: list[dict], att: Attack) -> list[dict]:
    """The rows of a file with every ID that ATT&CK replaced written as the new one. Only when the user asks for it."""
    out = []
    for r in rows:
        ids = split_ids(r.get('techniques'))
        old = [t for t in ids if t in att.replaced]
        new = list(dict.fromkeys(att.replaced.get(t, t) for t in ids))
        out.append({**r, 'techniques': ' '.join(new), OLD_IDS: old} if old else r)
    return out


def mark_duplicates(checked: list[tuple[dict, list[str]]], rows: list[dict]) -> int:
    """A rule (system + name) that is in a file more than once: every row of it gets a problem that names the others.
    Returns how many rows that are. (Kashif cannot know which one is meant.)"""
    at: dict[tuple, list[int]] = {}
    for i, (rule, _) in enumerate(checked):
        if rule['name']:
            at.setdefault(key(rule), []).append(i)
    number = [r.get(ROW, i) for i, r in enumerate(rows, 2)]
    twice = [ii for ii in at.values() if len(ii) > 1]
    for ii in twice:
        for i in ii:
            others = [str(number[j]) for j in ii if j != i]
            text = f'row{"" if len(others) == 1 else "s"} {", ".join(others[:-1])}{" and " if others[1:] else ""}{others[-1]}'
            checked[i][1].append(f'Row {number[i]}: the same rule as {text}. Keep one row per rule.')
    return sum(map(len, twice))


def covers(rule: dict, applicable_to: list | None, here: Iterable[str] = ()) -> bool:
    """Does the rule count for a detection entry with this applicable_to? Only when it misses none of the entry's machines.
    here = the machine groups of the log sources that the technique can happen on: they are what "all" means for it. When they are
    not known, only a rule for all machines counts for "all"."""
    ra = {str(a).casefold() for a in (rule.get('applies_to') or ['all'])}
    if 'all' in ra:
        return True
    need = {str(a).casefold() for a in (applicable_to or ['all'])}
    if 'all' in need:
        need = {str(a).casefold() for a in here}
    return bool(need) and need <= ra


def prefill(
    rules: list[dict], technique_ids: Iterable[str], applicable: dict | None = None, here: dict | None = None
) -> dict[str, dict]:
    """{technique: {'score': highest score, 'rules': [labels in file order], 'other': [labels not counted]}}.
    applicable = {technique: applicable_to of its detection entry} (default all machines); here = {technique: the machine groups it
    can happen on} (covers)."""
    out = {}
    want = set(technique_ids)
    applicable, here = applicable or {}, here or {}
    for r in rules:
        for t in r.get('techniques') or []:
            if t in want:
                e = out.setdefault(t, {'score': -1, 'rules': [], 'other': []})
                if covers(r, applicable.get(t, ['all']), here.get(t, ())):
                    e['score'] = max(e['score'], int(r['score']))
                    if label(r) not in e['rules']:
                        e['rules'].append(label(r))
                else:
                    e['other'].append(f"{label(r)} (only {', '.join(r['applies_to'])})")
    return {t: e for t, e in out.items() if e['rules'] or e['other']}


def by_group(rules: list[dict], tid: str, here: Iterable[str]) -> list[dict]:
    """A score per machine group, for a technique that no single rule covers on every group it can happen on (here) but the rules together
    do: [{'group', 'score' (the highest of that group's rules), 'rules': [labels]}]. [] when one rule covers it everywhere, and when a group
    has no rule: DeTT&CT leaves a -1 out of its average, so a score per group would hide that gap."""
    here = list(here)
    mine = [r for r in rules if tid in (r.get('techniques') or []) and int(r['score']) >= 0]
    if len(here) < 2 or any(covers(r, ['all'], here) for r in mine):
        return []
    out = []
    for g in here:
        on = [r for r in mine if covers(r, [g])]
        if not on:
            return []
        out.append(
            {'group': g, 'score': max(int(r['score']) for r in on), 'rules': list(dict.fromkeys(map(label, on)))}
        )
    return out


def limited(rules: list[dict], tid: str, entries: Iterable[list | None], here: Iterable[str] = ()) -> dict | None:
    """The rules of a technique that its scores (entries = the applicable_to of each) leave out because they miss some of its machines
    (covers), and that give an alert: {'rules': [labels], 'groups': [names]}; None when there is none."""
    entries, here = list(entries), list(here)
    left = [
        r
        for r in rules
        if tid in (r.get('techniques') or []) and int(r['score']) > 0 and not any(covers(r, a, here) for a in entries)
    ]
    groups = {str(g).casefold(): str(g) for r in left for g in r.get('applies_to') or []}
    return {'rules': [label(r) for r in left], 'groups': sorted(groups.values(), key=str.casefold)} if left else None


def is_sample(rule: dict, sample_keys: Iterable[tuple[str, str]] = ()) -> bool:
    """A rule added by "Try it with sample data" (flag, or listed in <data>/sample.yaml for older loads)."""
    return bool(rule.get('sample')) or key(rule) in set(sample_keys)


# ------------------------------------------------------------------ upload: CSV / Excel / YAML
LOOKS_WORDS = (
    *(
        'looks for',
        'what it looks for',
        'what the rule looks for',
        'search',
        'search or query',
        'query',
        'rule query',
        'condition',
    ),
    *('detection logic', 'rule logic', 'logic', 'rule text', 'kql', 'spl', 'eql', 'aql'),
)


def _norm_head(h: object) -> str:
    h = str(h or '').strip().lower().replace('_', ' ')
    aliases = {
        'applies to': 'applies_to',
        GROUPS: 'applies_to',
        'machine group': 'applies_to',
        'system group': 'applies_to',
        'system groups': 'applies_to',
        'rule': 'name',
        'rule name': 'name',
        'use case': 'name',
        'title': 'name',
        'technique': 'techniques',
        'technique id': 'techniques',
        'technique ids': 'techniques',
        'attack': 'techniques',
        'detection score': 'score',
        'comment': 'note',
        'notes': 'note',
        'have it': 'have',
        'have it?': 'have',
        'exists': 'have',
        'siem': 'system',
        'tool': 'system',
        'product': 'system',
        'where the rule runs': 'system',
        'where it runs': 'system',
        **dict.fromkeys(LOOKS_WORDS, LOOKS),
    }
    return aliases.get(h, h)


def _seen(head: list) -> str:
    """The first row for a message. A file without column names has a rule there, and its search is not repeated."""
    names = [x for h in head if (x := str(h).strip())]
    return ', '.join(x if len(x) <= 30 else '…' for x in names[:20]) or 'nothing'


def _rows_from_table(table: list[list]) -> tuple[list[dict], list[str]]:
    """table = list of lists (first row = headers)."""
    # the number a row has in the file goes with it: empty rows are left out here
    numbers = [i for i, r in enumerate(table, 1) if any(str(c or '').strip() for c in r)]
    table = [table[i - 1] for i in numbers]
    if not table:
        return [], ['The file has no rows.']
    head = [_norm_head(h) for h in table[0]]
    if 'name' not in head or 'techniques' not in head or 'score' not in head:
        return [], [
            'The first row must be the column names: name, tool, techniques, score, note (and optionally machine groups, ways, looks for) '
            f'(found: {_seen(table[0])}). '
            'Download the example file and copy its first row.'
        ]
    rows = []
    have = head.index('have') if 'have' in head else None  # a use-case checklist: only the ticked rows are rules
    for number, line in zip(numbers[1:], table[1:], strict=True):
        if have is not None and str(line[have] if have < len(line) else '').strip().lower() not in HAVE_YES:
            continue
        cells = {h: (line[i] if i < len(line) else '') for i, h in enumerate(head) if h in (*COLUMNS, 'ways')}
        texts = [str(line[i] or '') for i, h in enumerate(head) if h == LOOKS and i < len(line)]
        looks = (
            {LOOKS: '\n'.join(x for x in texts if x.strip())} if texts else {}
        )  # a file can have a search and a query
        rows.append({**cells, **looks, ROW: number})
    if have is not None and not rows:
        return [], ['No row has "yes" in the "have it" column, so there is nothing to add.']
    return rows, []


class TableError(ValueError):
    """The uploaded table is not read; the message says why, in plain words."""


NOT_READ = 'The Excel file could not be read: it is damaged. Open it in Excel, save it again as .xlsx (or as CSV) and upload that.'
_NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
_RNS = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'


def xlsx_table(data: bytes, sheet: str = '') -> list[list]:
    """The rows of the first sheet of an .xlsx file, as text (or of the sheet with this name; [] when there is none). An empty row
    between two others is an empty list, so that the place in the list is the row number in Excel.
    TableError when the file is damaged or larger than the limits."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return _sheet(z, sheet)
    except TableError:
        raise
    except (zipfile.BadZipFile, zlib.error, ET.ParseError, LookupError, ValueError, TypeError, AttributeError) as e:
        raise TableError(NOT_READ) from e
    except (
        NotImplementedError,
        RuntimeError,
        EOFError,
        OSError,
        RecursionError,
    ) as e:  # a password, an unknown compression
        raise TableError(NOT_READ) from e


def _sheet(z: zipfile.ZipFile, wanted: str) -> list[list]:
    names, room = set(z.namelist()), [MAX_UNPACKED]

    def part(name: str) -> IO[bytes]:
        """One file of the workbook, after a look at its unpacked size (zipfile never unpacks more than that size)."""
        room[0] -= z.getinfo(name).file_size
        if room[0] < 0:
            raise TableError(
                f'The Excel file unpacks to more than {MAX_UNPACKED // 1024 // 1024} MB, the limit. Keep only the sheet with the rules, or save it as CSV.'
            )
        return z.open(name)

    shared = []
    if 'xl/sharedStrings.xml' in names:
        for si in _each(part('xl/sharedStrings.xml'), 'si'):
            shared.append(''.join(t.text or '' for t in si.iter(_NS + 't')))
    with part('xl/workbook.xml') as f:
        sheets = ET.parse(f).getroot().find(_NS + 'sheets')
    first = next((s for s in sheets if s.get('name') == wanted), None) if wanted else sheets[0]
    if first is None:
        return []
    target = 'xl/worksheets/sheet1.xml'
    rid = first.get(_RNS + 'id')
    if 'xl/_rels/workbook.xml.rels' in names and rid:
        with part('xl/_rels/workbook.xml.rels') as f:
            for rel in ET.parse(f).getroot():
                if rel.get('Id') == rid:
                    t = rel.get('Target').lstrip('/')
                    target = t if t.startswith('xl/') else 'xl/' + t
    table = []
    for seen, row in enumerate(_each(part(target), 'row'), 1):
        if seen > XLSX_ROWS:
            raise TableError(NOT_READ)
        cells, at = {}, -1
        for c in row.findall(_NS + 'c'):
            # a cell without its place (some programs leave it out) stands after the one before it
            place = re.fullmatch(r'([A-Z]{1,3})\d+', c.get('r')) if c.get('r') else None
            if c.get('r') and not place:
                raise TableError(
                    f'The Excel file is damaged: a cell has the place "{c.get("r")[:20]}". Save it again in Excel.'
                )
            at = _col_index(place.group(1)) if place else at + 1
            if c.get('t') == 'inlineStr':
                val = ''.join(t.text or '' for t in c.iter(_NS + 't'))
            else:
                v = c.find(_NS + 'v')
                if v is None:
                    continue
                val = shared[int(v.text)] if c.get('t') == 's' else v.text or ''  # a formula can show nothing
            if at < MAX_COLS:
                cells[at] = val
        if cells:
            if (gap := min(int(row.get('r') or 0), XLSX_ROWS) - 1 - len(table)) > 0 and table:
                table.extend([] for _ in range(gap))
            table.append([cells.get(i, '') for i in range(max(cells) + 1)])
        if len(table) > MAX_ROWS:
            raise TableError(TOO_MANY)
    return table


def _each(f: IO[bytes], tag: str) -> Iterator[ET.Element]:
    """The elements with this tag, one at a time: what was read is let go, so a large sheet does not fill the memory."""
    with f:
        open_, parts = [], 0
        for event, el in ET.iterparse(f, events=('start', 'end')):
            if event == 'start':
                open_.append(el)
                parts += 1
                if parts > MAX_PARTS:
                    raise TableError(
                        'The Excel file has a row or a cell with far too many parts to be a table of rules.'
                    )
                continue
            open_.pop()
            if el.tag == _NS + tag:
                yield el
                del open_[-1][:]
                parts = 0


def _col_index(col: str) -> int:
    n = 0
    for ch in col:
        n = n * 26 + ord(ch) - 64
    return n - 1


def _col_name(i: int) -> str:
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def raw_table(filename: str | None, data: bytes) -> list[list]:
    """The uploaded sheet as rows of cells ([] when it is not a readable CSV or .xlsx)."""
    fn = (filename or '').lower()
    try:
        if fn.endswith('.xlsx'):
            return xlsx_table(data)
        return [] if fn.endswith(('.yaml', '.yml', '.xls')) else _csv_table(data.decode('utf-8-sig'))
    except (TableError, UnicodeDecodeError):
        return []


def _csv_table(text: str) -> list[list]:
    """The rows of a CSV file with commas or semicolons. TableError when it is no table or longer than the limit."""
    sample = text[:2000]
    table: list[list] = []
    try:
        for row in csv.reader(io.StringIO(text), delimiter=';' if sample.count(';') > sample.count(',') else ','):
            table.append(row)
            if len(table) > MAX_ROWS:
                raise TableError(TOO_MANY)
    except csv.Error as e:
        raise TableError(
            f'The file could not be read as a CSV table (row {len(table) + 1}: {e}). Check the quotes in it.'
        ) from e
    return table


def parse_upload(filename: str | None, data: bytes) -> tuple[list[dict], list[str]]:
    """(rows, errors). CSV (comma or semicolon), Excel .xlsx (first sheet) or a Kashif rules YAML."""
    fn = (filename or '').lower()
    if fn.endswith('.xlsx'):
        try:
            return _rows_from_table(xlsx_table(data))
        except TableError as e:
            return [], [str(e)]
    if fn.endswith('.xls'):
        return [], ['Old Excel files (.xls) are not supported. In Excel use Save As → .xlsx or CSV.']
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        try:
            text = data.decode('cp1256')
        except UnicodeDecodeError:
            return [], ['The file is not a text file. Upload a CSV or an Excel .xlsx file.']
    if fn.endswith(('.yaml', '.yml')):
        try:
            doc = yamltext.load(text)
        except YAMLError as e:
            return [], [yamltext.said(e)]
        if not isinstance(doc, dict) or doc.get('file_type') != 'kashif-rules':
            return [], ['This YAML file is not a Kashif rules file (file_type: kashif-rules).']
        listed = doc.get('rules') or []
        if not isinstance(listed, list) or not all(isinstance(r, dict) for r in listed):
            return [], [
                'This rules file is damaged: every entry under "rules" must have a name, techniques and a score.'
            ]
        if len(listed) > MAX_ROWS:
            return [], [TOO_MANY]
        return [dict(r) for r in listed], []
    try:
        return _rows_from_table(_csv_table(text))
    except TableError as e:
        return [], [str(e)]


def validate_rows(rows: list[dict], att: Attack) -> list[tuple[dict, list[str]]]:
    """[(rule, errors)] with row numbers as in the file (header = row 1)."""
    return [check(r, att, f'Row {r.get(ROW, i)}') for i, r in enumerate(rows, 2)]


def merge(existing: list[dict], new: list[dict]) -> tuple[list[dict], int, int]:
    """New rules replace existing ones with the same system + name; others are added. (rules, added, replaced)
    A new one that does not say what it looks for keeps the text of the old one: files from before that column have none."""
    rules = [dict(r) for r in existing]
    idx = {key(r): i for i, r in enumerate(rules)}
    added = replaced = 0
    for r in new:
        k = key(r)
        if k in idx:
            rules[idx[k]] = {**r, LOOKS: rules[idx[k]][LOOKS]} if rules[idx[k]].get(LOOKS) and not r.get(LOOKS) else r
            replaced += 1
        else:
            idx[k] = len(rules)
            rules.append(r)
            added += 1
    return rules, added, replaced


def left_out_xlsx(rows: list[dict]) -> bytes:
    """The rows of a file that were left out, as they were written, with the reason in a column of its own. Corrected, the workbook
    can be uploaded as it is: Kashif reads the columns it knows. rows = [{'row', 'why', column: value}]."""
    import xlsxwriter  # shipped with DeTT&CT's requirements

    buf = io.BytesIO()
    book = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    sheet = book.add_worksheet('Left out')
    bold = book.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'valign': 'top'})
    wrap = book.add_format({'text_wrap': True, 'valign': 'top'})
    sheet.write_row(0, 0, [*EXAMPLE_HEAD, LEFT_WHY, LEFT_ROW], bold)
    for i, r in enumerate(rows, 1):
        for c, k in enumerate([*EXAMPLE_COLUMNS, 'why', 'row']):
            v = r.get(k)
            text = ', '.join(map(str, v)) if isinstance(v, list | tuple) else '' if v is None else str(v)
            sheet.write_string(i, c, text, wrap)
    for c, width in enumerate((44, 20, 24, 7, 30, 18, 40, 60, 70, 12)):
        sheet.set_column(c, c, width)
    sheet.freeze_panes(1, 0)
    book.close()
    return buf.getvalue()


# ------------------------------------------------------------------ example files
def example_csv() -> str:
    """An example rules file as CSV text."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\n')
    w.writerows([EXAMPLE_HEAD, *([r[c] for c in EXAMPLE_COLUMNS] for r in EXAMPLE_ROWS)])
    return buf.getvalue()


def example_xlsx() -> bytes:
    """A minimal .xlsx with the same columns (inline strings; opens in Excel and LibreOffice)."""
    from xml.sax.saxutils import escape

    rows = [EXAMPLE_HEAD] + [[r[c] for c in EXAMPLE_COLUMNS] for r in EXAMPLE_ROWS]
    xml_rows = []
    for i, row in enumerate(rows, 1):
        cells = ''.join(
            f'<c r="{_col_name(j)}{i}" t="inlineStr"><is><t>{escape(str(v))}</t></is></c>' for j, v in enumerate(row)
        )
        xml_rows.append(f'<row r="{i}">{cells}</row>')
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(xml_rows)}</sheetData></worksheet>'
    )
    files = {
        '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>',
        '_rels/.rels': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>',
        'xl/workbook.xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="My rules" sheetId="1" r:id="rId1"/></sheets></workbook>',
        'xl/_rels/workbook.xml.rels': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '</Relationships>',
        'xl/worksheets/sheet1.xml': sheet,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, c in files.items():
            z.writestr(n, c)
    return buf.getvalue()
