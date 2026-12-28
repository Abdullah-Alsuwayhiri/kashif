"""CORE data: manifest verification and the official data-source names.

Names come only from DeTT&CT v2.2.0 files copied into CORE:
  - dettect/editor_data_sources.json  key 'ATT&CK-Enterprise' (106 ATT&CK data components)
  - dettect/data_source_platforms.json keys 'ATT&CK-Enterprise' and 'DeTT&CT-Enterprise' (platform per name,
    and the 4 DeTT&CT data sources)
Help text (parent data source, description) comes from ATT&CK STIX 18.1 in CORE.
"""

import functools
import hashlib
import json
import os

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

DETTECT_SUFFIX = ' [DeTT&CT data source]'
# Official DeTT&CT descriptions are not in a data file; we only show the name and its platforms for these.


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


class DamagedError(ValueError):
    """The list of the reference data cannot be read."""


def load_manifest(core: str) -> dict:
    """The CORE manifest.yaml as a dict. DamagedError when it is not what Kashif wrote."""
    try:
        with open(os.path.join(core, 'manifest.yaml'), encoding='utf-8') as f:
            m = YAML(typ='safe').load(f)
        for src in m['sources']:
            for x in src['files']:
                if not isinstance(x['path'], str) or not isinstance(x['sha256'], str):
                    raise TypeError(x)
    except FileNotFoundError:
        raise
    except (OSError, YAMLError, ValueError, TypeError, KeyError, RecursionError) as e:
        raise DamagedError('damaged file: manifest.yaml (the list of the reference data) cannot be read') from e
    return m


def verify_core(core: str, deep: bool = False) -> list[str]:
    """Check every manifest file exists with the recorded sha256. Returns list of problems (empty = OK).
    deep = also every single file of the rule sources (their FILES.sha256 lists)."""
    problems = []
    try:
        m = load_manifest(core)
    except FileNotFoundError:
        return ['CORE manifest.yaml is missing: run scripts/collect_core.py']
    except DamagedError as e:
        return [str(e)]
    for src in m['sources']:
        for f in src['files']:
            p = os.path.join(core, f['path'])
            if not os.path.exists(p):
                problems.append(f"missing file: {f['path']}")
            elif _sha256(p) != f['sha256']:
                problems.append(f"changed file (sha256 differs): {f['path']}")
    lists = [f['path'] for src in m['sources'] for f in src['files'] if f['path'].endswith('/FILES.sha256')]
    for rel_list in lists if deep else []:
        root = os.path.join(core, os.path.dirname(rel_list))
        with open(os.path.join(core, rel_list)) as fh:
            for line in fh:
                digest, rel = line.rstrip('\n').split('  ', 1)
                p = os.path.join(root, rel)
                if not os.path.exists(p) or _sha256(p) != digest:
                    problems.append(f'{os.path.basename(root)} file missing or changed: {rel}')
    return problems


class Catalogue:
    """Official data-source names (CORE), with platforms and help text."""

    def __init__(self, core: str) -> None:
        self.core = core
        d = os.path.join(core, 'dettect')
        with open(os.path.join(d, 'editor_data_sources.json')) as f:
            attack_names = json.load(f)['ATT&CK-Enterprise']
        with open(os.path.join(d, 'data_source_platforms.json')) as f:
            plat = json.load(f)
        self.platforms = list(plat['ATT&CK-Enterprise'].keys())  # official platform values
        per_name = {}
        for key in ('ATT&CK-Enterprise', 'DeTT&CT-Enterprise'):
            for p, names in plat[key].items():
                for n in names:
                    per_name.setdefault(n, set()).add(p)
        dettect_names = sorted({n for names in plat['DeTT&CT-Enterprise'].values() for n in names})
        self.entries = {}
        help_ = self._stix_help()
        for n in attack_names:
            parent, desc = help_.get(n, ('', ''))
            self.entries[n] = {
                'name': n,
                'kind': 'ATT&CK data component',
                'parent': parent,
                'description': desc,
                'platforms': sorted(per_name.get(n, [])),
            }
        for n in dettect_names:
            self.entries[n] = {
                'name': n,
                'kind': 'DeTT&CT data source',
                'parent': 'Other log sources',
                'description': '',
                'platforms': sorted(per_name.get(n, [])),
            }

    def _stix_help(self) -> dict[str, tuple[str, str]]:
        """{data component: (group name, description)} from ATT&CK STIX.
        Up to ATT&CK 17 every component named its data source ("Process Creation" -> "Process"). ATT&CK 18
        deprecated the data sources and dropped that link, but still publishes their names; a component is
        grouped under the data source whose name its own name starts with. The few that start with none
        ("Active DNS", "OS API Execution", ...) get no group. This only orders the pick lists."""
        p = os.path.join(self.core, 'attack', 'stix-18.1', 'enterprise-attack', 'enterprise-attack.json')
        with open(p) as f:
            objs = json.load(f)['objects']
        live = [o for o in objs if not o.get('revoked') and not o.get('x_mitre_deprecated')]
        sources = {o['id']: o['name'] for o in objs if o['type'] == 'x-mitre-data-source'}
        by_length = sorted(set(sources.values()), key=len, reverse=True)
        out = {}
        for o in live:
            if o['type'] == 'x-mitre-data-component':
                name = o['name']
                parent = sources.get(o.get('x_mitre_data_source_ref'), '') or next(
                    (s for s in by_length if name == s or name.startswith(s + ' ')), ''
                )
                out[name] = (parent, o.get('description', ''))
        return out

    @property
    def names(self) -> list[str]:
        """All official data-source names."""
        return list(self.entries)

    def is_official(self, name: str) -> bool:
        """True if the name is an official data-source name."""
        return name in self.entries

    def names_for_platforms(self, platforms: list[str] | None) -> list[str]:
        """Names that apply to any of the platforms (all names when none are given)."""
        if not platforms:
            return self.names
        ps = set(platforms)
        return [n for n, e in self.entries.items() if ps & set(e['platforms'])]

    def grouped(self) -> list[tuple[str, list[dict]]]:
        """[(group title, [entries])] sorted for display."""
        groups = {}
        for e in self.entries.values():
            groups.setdefault(e['parent'] or e['kind'], []).append(e)
        order = sorted(k for k in groups if k != 'Other log sources') + (
            ['Other log sources'] if 'Other log sources' in groups else []
        )
        return [(k, sorted(groups[k], key=lambda e: e['name'])) for k in order]


@functools.lru_cache(maxsize=4)
def catalogue(core: str) -> Catalogue:
    """The data-source catalogue of a CORE folder (cached)."""
    return Catalogue(core)


# ------------------------------------------------------------------ data-quality scoring table
_XNS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
DQ_SHEET_COLUMNS = {
    'device_completeness': 'Device completeness',
    'data_field_completeness': 'Data field completeness',
    'timeliness': 'Timeliness',
    'consistency': 'Consistency',
    'retention': 'Retention',
}


def _clean(text: str | None) -> str:
    """Cell text with line breaks and repeated spaces collapsed; words unchanged."""
    return ' '.join((text or '').split())


def _xlsx_sheets(path: str) -> dict[str, list[dict[str, str]]]:
    """{sheet name: [[cell text, ...] per row]} using only the standard library."""
    import re
    import xml.etree.ElementTree as ET
    import zipfile

    with zipfile.ZipFile(path) as z:
        shared = [
            ''.join(t.text or '' for t in si.iter(_XNS + 't'))
            for si in ET.fromstring(z.read('xl/sharedStrings.xml')).findall(_XNS + 'si')
        ]
        names = [s.get('name') for s in ET.fromstring(z.read('xl/workbook.xml')).find(_XNS + 'sheets')]
        out = {}
        for i, name in enumerate(names, 1):
            rows = []
            for row in ET.fromstring(z.read(f'xl/worksheets/sheet{i}.xml')).iter(_XNS + 'row'):
                cells = {}
                for c in row.findall(_XNS + 'c'):
                    v = c.find(_XNS + 'v')
                    if v is None:
                        continue
                    col = re.match(r'[A-Z]+', c.get('r')).group(0)
                    cells[col] = shared[int(v.text)] if c.get('t') == 's' else v.text
                rows.append(cells)
            out[name] = rows
        return out


@functools.lru_cache(maxsize=4)
def quality_table(core: str) -> dict[str, dict]:
    """Official DeTT&CT 2.2.0 data-quality texts (scoring_table.xlsx in CORE).

    {dimension key: {'title', 'description', 'questions', 'example',
                     'scores': [{'value': 0..5, 'name': 'None', 'text': '...' or ''}]}}
    An empty official cell gives text ''.
    """
    sheets = _xlsx_sheets(os.path.join(core, 'dettect', 'scoring_table.xlsx'))
    dims = sheets['Data quality - dimensions']
    scores = sheets['Data quality - scores']
    head = scores[1]  # Score | Device completeness | ...
    col_of = {v: k for k, v in head.items()}
    out = {}
    for key, title in DQ_SHEET_COLUMNS.items():
        drow = next(r for r in dims if r.get('A') == title)
        entry = {
            'title': title,
            'description': _clean(drow.get('B')),
            'questions': _clean(drow.get('C')),
            'example': _clean(drow.get('D')),
            'scores': [],
        }
        for r in scores[2:]:
            label = r.get('A')
            if not label or ' - ' not in label:
                continue
            num, name = label.split(' - ', 1)
            entry['scores'].append({'value': int(num), 'name': name.strip(), 'text': _clean(r.get(col_of[title]))})
        out[key] = entry
    return out


@functools.lru_cache(maxsize=4)
def score_scale(core: str, kind: str) -> list[dict]:
    """Official DeTT&CT score names/descriptions (scoring_table.xlsx): kind 'visibility' (0..4) or 'detection' (-1..5).
    [{'value', 'name', 'text'}]"""
    sheets = _xlsx_sheets(os.path.join(core, 'dettect', 'scoring_table.xlsx'))
    sheet = sheets['Visibility - scores' if kind == 'visibility' else 'Detection scores - descriptions']
    out = []
    for r in sheet[2:]:
        if r.get('A') is None or r.get('B') is None:
            continue
        out.append({'value': int(r['A']), 'name': _clean(r['B']), 'text': _clean(r.get('C'))})
    return out
