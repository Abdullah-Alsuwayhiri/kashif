"""Data-source administration files (DeTT&CT format 1.1): create, validate and compare.

The default object for one data source is copied from the official DeTT&CT Editor v2.2.0
(editor/src/constants.js, YAML_OBJ_DATA_SOURCES), except date_registered = the day the file is created.
"""

import datetime as dt
import difflib
import io
import re
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..config import Settings
from ..storage.store import Store
from . import yamltext

if TYPE_CHECKING:
    from ..engine.core import Catalogue
    from ..engine.dettect import HealthResult

FILE_TYPE = 'data-source-administration'
FILE_VERSION = 1.1
DOMAIN = 'enterprise-attack'
DQ_DIMENSIONS = ['device_completeness', 'data_field_completeness', 'timeliness', 'consistency', 'retention']
DETAIL_KEYS = [
    'applicable_to',
    'date_registered',
    'date_connected',
    'products',
    'available_for_data_analytics',
    'comment',
    'data_quality',
]
STARTING = (1, 2, 3, 4, 5)  # qualities a new file can start with, on DeTT&CT's scale
NEW_QUALITY = 1  # what a new log starts with everywhere: it promises nothing until somebody reviewed it
START_NOTE = 'Starting quality {}, not reviewed yet.'
START_RE = re.compile(r'Starting quality ([1-5]), not reviewed yet\.')
# some of the five scores came from somebody, the others are still the starting ones: the note names all five, so it holds only for them
PART_NOTE = 'Quality {}/{}/{}/{}/{} is only partly filled in, not reviewed yet.'
PART_RE = re.compile(r'Quality ([0-5])/([0-5])/([0-5])/([0-5])/([0-5]) is only partly filled in, not reviewed yet\.')
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{1,62}$')


def _yaml_rt() -> YAML:
    y = YAML()  # round-trip: keeps comments and order
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    y.representer.ignore_aliases = lambda *args: True  # no &id001 anchors: plain DeTT&CT style
    return y


RESERVED_NAMES = {'new', 'edit', 'upload', 'manual', 'compare', 'example', 'add', 'download', 'save'}


def check_file_name(name: str) -> str | None:
    """Error message for an invalid file name, or None when it is valid."""
    if not NAME_RE.match(name or ''):
        return (
            'File name must be 2-63 characters: lower-case letters, digits, "-" or "_", '
            'starting with a letter or digit (example: email-coverage-current).'
        )
    if name in RESERVED_NAMES:
        return f"'{name}' is a reserved word in Kashif's web addresses; choose another name."
    return None


def build(
    name: str,
    selected: list[str],
    systems: list[dict],
    today: dt.date | None = None,
    quality: int = 0,
    products: dict[str, list[str]] | None = None,
    applies: dict[str, list[str]] | None = None,
) -> dict:
    """Return the data-source file (dict, insertion-ordered) for the selected official names.
    systems: [{'name': applicable_to, 'platforms': [...]}]; no platform = 'all'.
    quality = the starting score of every dimension; above 0 the comment says that nobody reviewed it yet.
    products / applies = per name the products that give it and the systems it starts on (default: none / 'all')."""
    today = today or dt.date.today()
    data_sources = []
    for n in selected:
        data_sources.append(
            {
                'data_source_name': n,
                'data_source': [
                    {
                        'applicable_to': list((applies or {}).get(n) or ['all']),
                        'date_registered': today,
                        'date_connected': None,
                        'products': list((products or {}).get(n) or []),
                        'available_for_data_analytics': False,
                        'comment': START_NOTE.format(quality) if quality else '',
                        'data_quality': {d: quality for d in DQ_DIMENSIONS},
                    }
                ],
            }
        )
    return {
        'version': FILE_VERSION,
        'file_type': FILE_TYPE,
        'name': name,
        'domain': DOMAIN,
        'systems': [{'applicable_to': s['name'], 'platform': list(s['platforms']) or ['all']} for s in systems],
        'data_sources': data_sources,
    }


def dump(doc: dict) -> str:
    """The data-source file as YAML text (DeTT&CT style)."""
    buf = io.StringIO()
    _yaml_rt().dump(doc, buf)
    return buf.getvalue()


def load(text: str) -> Any:
    """Parsed YAML of a data-source file."""
    return yamltext.load(text)


def allowed_names(systems: list[dict], catalogue: 'Catalogue') -> set[str]:
    """Names that exist on at least one system's platforms (a system without platforms = all)."""
    if not systems or any(not s['platforms'] or 'all' in [p.lower() for p in s['platforms']] for s in systems):
        return set(catalogue.names)
    return set(catalogue.names_for_platforms({p for s in systems for p in s['platforms']}))


def validate_create(
    name: str, selected: list[str], systems: list[dict], catalogue: 'Catalogue', existing: list[str]
) -> list[str]:
    """Errors of the "create log sources" form, in plain words."""
    from .editing import check_systems

    errors = []
    e = check_file_name(name)
    if e:
        errors.append(e)
    elif name in existing:
        errors.append(
            f"A data-source file named '{name}' already exists. Choose another name; "
            'the existing file is not changed.'
        )
    if not systems:
        errors.append(
            'Add at least one machine group (a name for machines with the same logs, e.g. office-workstations).'
        )
    else:
        errors += check_systems(systems, catalogue)
    if not selected:
        errors.append('No data source is switched on. Switch on at least one.')
    for n in selected:
        if not catalogue.is_official(n):
            errors.append(f"'{n}' is not an official data-source name and cannot be used.")
    if systems and not errors:
        allowed = allowed_names(systems, catalogue)
        off = [n for n in selected if catalogue.is_official(n) and n not in allowed]
        if off:
            errors.append('Not available on the platforms of any machine group: ' + ', '.join(off))
    if len(set(selected)) != len(selected):
        errors.append('The same data source was selected twice.')
    return errors


def _norm_date(v: object) -> object:
    if isinstance(v, dt.datetime):
        return v.date().isoformat()
    if isinstance(v, dt.date):
        return v.isoformat()
    return v


def normalise(doc: dict) -> dict[str, list[dict]]:
    """Plain comparable structure: {data source name: [details...]}, dates as YYYY-MM-DD."""
    out = {}
    for ds in doc.get('data_sources') or []:
        details = ds.get('data_source') or []
        if isinstance(details, dict):
            details = [details]
        norm = []
        for d in details:
            nd = {}
            for k, v in d.items():
                if k in ('date_registered', 'date_connected'):
                    v = _norm_date(v)
                if k == 'comment' and v is None:
                    v = ''
                if isinstance(v, str):
                    v = v.strip()
                nd[k] = v
            norm.append(nd)
        out[ds.get('data_source_name')] = norm
    return out


def is_start(comment: str, dq: Mapping[str, object]) -> bool:
    """Does this entry still have the quality it was created with, or a part of it? (Its comment says so, and all five scores agree.)"""
    if part := PART_RE.search(comment or ''):
        return [dq.get(k) for k in DQ_DIMENSIONS] == [int(x) for x in part.groups()]
    m = START_RE.search(comment or '')
    return bool(m) and all(dq.get(k) == int(m.group(1)) for k in DQ_DIMENSIONS)


def start_note(comment: str) -> str:
    """The note that nobody reviewed the quality ('' = there is none)."""
    m = PART_RE.search(comment or '') or START_RE.search(comment or '')
    return m.group(0) if m else ''


def without_start(comment: str) -> str:
    """The comment without the note that nobody reviewed the quality."""
    return PART_RE.sub('', START_RE.sub('', comment or '')).strip()


def clean_name(name: str) -> str:
    """A log-source name without DeTT&CT's suffix."""
    return name.replace(' (DeTT&CT)', '').replace(' [DeTT&CT data source]', '')


def review_state(text: str, used: Iterable[str] | None = None) -> tuple[int, int, int]:
    """(log sources a visibility rests on, how many of them nobody reviewed: they still have their starting quality in at least
    one entry, all log sources of the file that have a quality). used = the log sources that see the techniques in question;
    None = all of the file."""
    rows = [{**r, 'name': clean_name(str(r['name']))} for r in summary(load(text) or {})]
    every = {r['name'] for r in rows if not r['empty']}
    names = every if used is None else {clean_name(x) for x in used}
    return len(names), len({r['name'] for r in rows if r['start'] and r['name'] in names}), len(every | names)


def header(doc: dict) -> dict:
    """The header fields of a data-source file."""
    return {k: doc.get(k) for k in ('version', 'file_type', 'name', 'domain', 'systems')}


def validate_import(text: str, catalogue: 'Catalogue') -> tuple[dict | None, list[str], list[str]]:
    """Kashif's own checks before DeTT&CT health. Returns (doc or None, errors, warnings)."""
    errors, warnings = [], []
    if not text or not text.strip():
        return None, ['The file is empty.'], []
    try:
        doc = load(text)
    except YAMLError as e:
        return None, [yamltext.said(e)], []
    if not isinstance(doc, dict):
        return None, ['The file does not look like a DeTT&CT file (no key: value fields at the top).'], []
    ft = doc.get('file_type')
    if ft != FILE_TYPE:
        return (
            None,
            [
                f"This is not a data-source file (file_type is '{ft}'). "
                'Pick the data-source file, not a technique or group file.'
            ],
            [],
        )
    if doc.get('version') != FILE_VERSION:
        return (
            None,
            [
                f"File format version is {doc.get('version')!r}; Kashif needs 1.1 (DeTT&CT 2.2.0). "
                'Open and save the file in the DeTT&CT Editor 2.2.0 to upgrade it.'
            ],
            [],
        )
    if doc.get('domain', DOMAIN) != DOMAIN:
        errors.append(f"Domain is '{doc.get('domain')}'; Kashif works with enterprise-attack only.")
    systems = doc.get('systems')
    if not isinstance(systems, list) or not systems:
        errors.append('The file has no machine groups: the list “systems” is empty. Add at least one.')
    dss = doc.get('data_sources')
    if not isinstance(dss, list) or not dss:
        errors.append('The file has no data sources.')
        return doc, errors, warnings
    seen = set()
    for i, ds in enumerate(dss, 1):
        if not isinstance(ds, dict) or 'data_source_name' not in ds:
            errors.append(f'Data source #{i} has no name (data_source_name).')
            continue
        n = ds['data_source_name']
        if not catalogue.is_official(n):
            hint = difflib.get_close_matches(str(n), catalogue.names, n=1, cutoff=0.6)
            errors.append(
                f"'{n}' is not an official data-source name (DeTT&CT 2.2.0 / ATT&CK 18.1)."
                + (f" Did you mean '{hint[0]}'?" if hint else '')
            )
        if n in seen:
            errors.append(f"'{n}' appears twice. Keep one entry and put several machine groups inside it.")
        seen.add(n)
        details = ds.get('data_source')
        if isinstance(details, dict):
            details = [details]
        for d in details or []:
            dq = (d or {}).get('data_quality')
            if isinstance(dq, dict) and all(dq.get(k) == 0 for k in DQ_DIMENSIONS):
                warnings.append(f"'{n}': all data-quality scores are 0, so DeTT&CT treats it as NOT available.")
    return doc, errors, warnings


def diff(old_doc: dict, new_doc: dict) -> list[dict]:
    """Human-readable list of changes from old to new (empty list = identical content)."""
    changes = []
    oh, nh = header(old_doc), header(new_doc)
    for k in oh:
        if oh[k] != nh[k]:
            changes.append({'kind': 'changed', 'what': k, 'old': oh[k], 'new': nh[k]})
    o, n = normalise(old_doc), normalise(new_doc)
    for name in o:
        if name not in n:
            changes.append({'kind': 'removed', 'what': name})
    for name in n:
        if name not in o:
            changes.append({'kind': 'added', 'what': name})
    for name in o:
        if name in n and o[name] != n[name]:
            od, nd = o[name], n[name]
            if len(od) != len(nd):
                changes.append(
                    {'kind': 'changed', 'what': f'{name}: number of system entries', 'old': len(od), 'new': len(nd)}
                )
            for _i, (a, b) in enumerate(zip(od, nd, strict=False)):
                for k in sorted(set(a) | set(b), key=lambda k: (DETAIL_KEYS + [k]).index(k)):
                    if a.get(k) != b.get(k):
                        if k == 'data_quality' and isinstance(a.get(k), dict) and isinstance(b.get(k), dict):
                            for dim in DQ_DIMENSIONS:
                                if a[k].get(dim) != b[k].get(dim):
                                    changes.append(
                                        {
                                            'kind': 'changed',
                                            'what': f'{name}: {dim}',
                                            'old': a[k].get(dim),
                                            'new': b[k].get(dim),
                                        }
                                    )
                        else:
                            changes.append(
                                {'kind': 'changed', 'what': f'{name}: {k}', 'old': a.get(k), 'new': b.get(k)}
                            )
    return changes


def summary(doc: dict) -> list[dict]:
    """Rows for the detail page."""
    rows = []
    for name, details in normalise(doc).items():
        for d in details:
            dq = d.get('data_quality') or {}
            rows.append(
                {
                    'name': name,
                    'applicable_to': ', '.join(map(str, d.get('applicable_to') or [])),
                    'products': ', '.join(map(str, d.get('products') or [])),
                    'available': d.get('available_for_data_analytics'),
                    'date_connected': d.get('date_connected'),
                    'dq': [dq.get(k) for k in DQ_DIMENSIONS],
                    'empty': all(dq.get(k) == 0 for k in DQ_DIMENSIONS),
                    'start': is_start(d.get('comment') or '', dq),
                }
            )
    return rows


def health(settings: Settings, text: str) -> 'HealthResult':
    """DeTT&CT health check (`ds --health`) of log-source file content."""
    from ..engine import dettect

    return dettect.health_of_text(settings, text, 'datasources')


def file_rows(st: Store, sample_name: str | None = None, history: bool = True) -> list[dict]:
    """One row per log-source file: name, number of log sources and entries, how many entries have quality
    scores ('filled'), how many the user reviewed, how many kinds of logs have a quality ('kinds') and were not
    reviewed ('open'), systems, last change and whether it is the loaded sample."""
    out = []
    for n in st.list():
        doc = load(st.read(n))
        rows = summary(doc)
        kinds = lambda fits, rows=rows: len(
            {clean_name(str(r['name'])) for r in rows if fits(r)}
        )  # a log on two machine groups is one kind
        row = {
            'name': n,
            'count': kinds(lambda r: True),
            'kinds': kinds(lambda r: not r['empty']),  # as review_state() counts them
            'open': kinds(lambda r: r['start']),
            'entries': len(rows),
            'filled': sum(1 for r in rows if not r['empty']),
            'starting': sum(1 for r in rows if r['start']),  # filled, but with the quality the file was created with
            'reviewed': sum(1 for r in rows if not r['empty'] and not r['start']),
            'systems': [str(x.get('applicable_to')) for x in doc.get('systems') or []],
            'sample': n == sample_name,
        }
        if history:
            h = st.history(n)
            row['changed'] = h[0]['date'] if h else ''
        out.append(row)
    return out
