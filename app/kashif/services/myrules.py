"""My rules: the organisation's own detection rules (use cases), one versioned YAML file in <data>/rules/.

The manual step of an assessment, automated (oracle: app/tests/oracles/fill_detection.py): each rule names the ATT&CK techniques it
detects and a DeTT&CT detection score (-1..5, official meanings in scoring_table.xlsx). In the assessment wizard
the detection score of a technique is prefilled with the HIGHEST score of the rules mapped to it, and
"Based on" (DeTT&CT `location`) with those rules ("<system>: <name>"). Prefills are suggestions: they are only
written to the technique file when the user saves step 3.

A rule maps to the exact technique IDs it lists (a rule on T1204 does not count for T1204.001).
"applies_to" (optional, default all) = the system groups (DeTT&CT applicable_to names) the rule runs on.
A rule for some groups only does not raise the score of a detection entry that covers all systems; it is shown
as a hint instead.
"""

import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable, Mapping

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..engine.attack import Attack

FILE = 'my-rules'
COLUMNS = ['name', 'system', 'techniques', 'score', 'note', 'applies_to']
REQUIRED_COLUMNS = ['name', 'techniques', 'score']
TID = re.compile(r'^T\d{4}(\.\d{3})?$')
SCORES = (-1, 0, 1, 2, 3, 4, 5)

EXAMPLE_ROWS = [
    {
        'name': 'Office app spawning a command shell',
        'system': 'EDR',
        'techniques': 'T1204.002',
        'score': '2',
        'note': 'Parent process is an Office application',
        'applies_to': 'workstations',
    },
    {
        'name': 'Phishing URL clicked',
        'system': 'SIEM',
        'techniques': 'T1566.002 T1204.001',
        'score': '1',
        'note': 'Proxy log matched with a threat-intel list',
        'applies_to': 'all',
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
    """The rules document as YAML text."""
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
                    **({'sample': True} if r.get('sample') else {}),
                }
                for r in doc.get('rules') or []
            ],
        },
        buf,
    )
    return buf.getvalue()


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
            errors.append(
                f'{p}{t} is not an active technique in ATT&CK 16.1 (unknown, revoked or deprecated). '
                'Check the ID on attack.mitre.org.'
            )
    applies = [
        x
        for x in re.split(
            r'[\s,;|]+',
            ' '.join(row.get('applies_to'))
            if isinstance(row.get('applies_to'), list | tuple)
            else str(row.get('applies_to') or ''),
        )
        if x.strip()
    ]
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
    return {
        'name': name,
        'system': system,
        'techniques': ids,
        'score': score,
        'note': note,
        'applies_to': applies,
    }, errors


def label(rule: dict) -> str:
    """Text for DeTT&CT's detection `location` ("Based on"), like fill_detection.py: '<system>: <name>'."""
    return f"{rule['system']}: {rule['name']}" if rule.get('system') else rule['name']


def key(rule: dict) -> tuple[str, str]:
    """Identity of a rule: (system, name), lower-case."""
    return (rule.get('system') or '').strip().lower(), (rule.get('name') or '').strip().lower()


def duplicates(rules: list[dict]) -> list[str]:
    """Labels of rules that repeat an earlier system + name."""
    seen, dup = set(), []
    for r in rules:
        k = key(r)
        if k in seen:
            dup.append(label(r))
        seen.add(k)
    return dup


def covers(rule: dict, applicable_to: list | None) -> bool:
    """Does the rule count for a detection entry with this applicable_to? A rule for all systems always does;
    a rule for some groups only when the entry is for those groups (not for an entry covering 'all')."""
    ra = [a.lower() for a in (rule.get('applies_to') or ['all'])]
    if 'all' in ra:
        return True
    ea = [str(a).lower() for a in (applicable_to or ['all'])]
    return 'all' not in ea and bool(set(ra) & set(ea))


def prefill(rules: list[dict], technique_ids: Iterable[str], applicable: dict | None = None) -> dict[str, dict]:
    """{technique: {'score': highest score, 'rules': [labels in file order], 'other': [labels not counted]}}.
    applicable = {technique: applicable_to of its detection entry} (default all systems)."""
    out = {}
    want = set(technique_ids)
    applicable = applicable or {}
    for r in rules:
        for t in r.get('techniques') or []:
            if t in want:
                e = out.setdefault(t, {'score': -1, 'rules': [], 'other': []})
                if covers(r, applicable.get(t, ['all'])):
                    e['score'] = max(e['score'], int(r['score']))
                    if label(r) not in e['rules']:
                        e['rules'].append(label(r))
                else:
                    e['other'].append(f"{label(r)} (only {', '.join(r['applies_to'])})")
    return {t: e for t, e in out.items() if e['rules'] or e['other']}


def is_sample(rule: dict, sample_keys: Iterable[tuple[str, str]] = ()) -> bool:
    """A rule added by "Try it with sample data" (flag, or listed in <data>/sample.yaml for older loads)."""
    return bool(rule.get('sample')) or key(rule) in set(sample_keys)


# ------------------------------------------------------------------ upload: CSV / Excel / YAML
def _norm_head(h: object) -> str:
    h = str(h or '').strip().lower().replace('_', ' ')
    aliases = {
        'applies to': 'applies_to',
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
        'siem': 'system',
        'tool': 'system',
        'product': 'system',
    }
    return aliases.get(h, h)


def _rows_from_table(table: list[list]) -> tuple[list[dict], list[str]]:
    """table = list of lists (first row = headers)."""
    table = [r for r in table if any(str(c or '').strip() for c in r)]
    if not table:
        return [], ['The file has no rows.']
    head = [_norm_head(h) for h in table[0]]
    if 'name' not in head or 'techniques' not in head or 'score' not in head:
        return [], [
            'The first row must be the column names: name, system, techniques, score, note (and optionally applies_to) '
            f'(found: {", ".join(str(h) for h in table[0] if str(h).strip()) or "nothing"}). '
            'Download the example file and copy its first row.'
        ]
    rows = []
    for line in table[1:]:
        rows.append({h: (line[i] if i < len(line) else '') for i, h in enumerate(head) if h in COLUMNS})
    return rows, []


def _xlsx_table(data: bytes) -> list[list]:
    ns = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
    rns = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        shared = []
        if 'xl/sharedStrings.xml' in names:
            shared = [
                ''.join(t.text or '' for t in si.iter(ns + 't'))
                for si in ET.fromstring(z.read('xl/sharedStrings.xml')).findall(ns + 'si')
            ]
        wb = ET.fromstring(z.read('xl/workbook.xml'))
        first = wb.find(ns + 'sheets')[0]
        target = 'xl/worksheets/sheet1.xml'
        rid = first.get(rns + 'id')
        if 'xl/_rels/workbook.xml.rels' in names and rid:
            for rel in ET.fromstring(z.read('xl/_rels/workbook.xml.rels')):
                if rel.get('Id') == rid:
                    t = rel.get('Target').lstrip('/')
                    target = t if t.startswith('xl/') else 'xl/' + t
        table = []
        for row in ET.fromstring(z.read(target)).iter(ns + 'row'):
            cells = {}
            for c in row.findall(ns + 'c'):
                col = re.match(r'[A-Z]+', c.get('r')).group(0)
                if c.get('t') == 'inlineStr':
                    val = ''.join(t.text or '' for t in c.iter(ns + 't'))
                else:
                    v = c.find(ns + 'v')
                    if v is None:
                        continue
                    val = shared[int(v.text)] if c.get('t') == 's' else v.text
                cells[col] = val
            if cells:
                width = max(_col_index(k) for k in cells) + 1
                table.append([cells.get(_col_name(i), '') for i in range(width)])
        return table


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


def parse_upload(filename: str | None, data: bytes) -> tuple[list[dict], list[str]]:
    """(rows, errors). CSV (comma or semicolon), Excel .xlsx (first sheet) or a Kashif rules YAML."""
    fn = (filename or '').lower()
    if fn.endswith('.xlsx'):
        try:
            return _rows_from_table(_xlsx_table(data))
        except (zipfile.BadZipFile, KeyError, ET.ParseError, IndexError):
            return [], ['The Excel file could not be read. Save it as .xlsx (or as CSV) and try again.']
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
            doc = YAML(typ='safe').load(text)
        except YAMLError as e:
            return [], [f'The YAML file is not valid ({str(e).splitlines()[0]}).']
        if not isinstance(doc, dict) or doc.get('file_type') != 'kashif-rules':
            return [], ['This YAML file is not a Kashif rules file (file_type: kashif-rules).']
        return [dict(r) for r in doc.get('rules') or []], []
    sample = text[:2000]
    delim = ';' if sample.count(';') > sample.count(',') else ','
    return _rows_from_table(list(csv.reader(io.StringIO(text), delimiter=delim)))


def validate_rows(rows: list[dict], att: Attack) -> list[tuple[dict, list[str]]]:
    """[(rule, errors)] with row numbers as in the file (header = row 1)."""
    out = []
    for i, r in enumerate(rows, 2):
        out.append(check(r, att, f'Row {i}'))
    return out


def merge(existing: list[dict], new: list[dict]) -> tuple[list[dict], int, int]:
    """New rules replace existing ones with the same system + name; others are added. (rules, added, replaced)"""
    rules = [dict(r) for r in existing]
    idx = {key(r): i for i, r in enumerate(rules)}
    added = replaced = 0
    for r in new:
        k = key(r)
        if k in idx:
            rules[idx[k]] = r
            replaced += 1
        else:
            idx[k] = len(rules)
            rules.append(r)
            added += 1
    return rules, added, replaced


# ------------------------------------------------------------------ example files
def example_csv() -> str:
    """An example rules file as CSV text."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, COLUMNS, lineterminator='\n')
    w.writeheader()
    for r in EXAMPLE_ROWS:
        w.writerow(r)
    return buf.getvalue()


def example_xlsx() -> bytes:
    """A minimal .xlsx with the same columns (inline strings; opens in Excel and LibreOffice)."""
    from xml.sax.saxutils import escape

    rows = [COLUMNS] + [[r[c] for c in COLUMNS] for r in EXAMPLE_ROWS]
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
