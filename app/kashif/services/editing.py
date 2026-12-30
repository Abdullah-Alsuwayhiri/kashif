"""In-app editing of data-source files (systems + data-source entries).

Rules follow DeTT&CT 2.2.0 (as checked in its health.py and data-source loading code):
  - systems[].applicable_to: not empty, not 'all', unique (case-insensitive)          health.py
  - systems[].platform: official platform values or 'all'                             health.py
  - entry applicable_to: not empty; 'all' cannot be combined with other values;
    every value must be a system of the file                                          health.py + Editor
  - a system may appear in only one entry per data source                             health.py + Editor
  - 'all' expands to every system; an 'all' entry next to a specific entry overlaps   generic.load_data_sources
  - a data source only counts for a system if it exists on the system's platform      generate_technique_administration_file
  - "enabled" is not stored: enabled == any data-quality score > 0; switching it off
    sets all scores to 0, switching it on sets them to 1 (or restores them)           Editor toggleEnabled
The file is edited in place with ruamel round-trip, so unknown keys, comments, quoting and
unchanged values are kept exactly; only changed fields are written.
"""

import datetime as dt
import io
import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarstring import LiteralScalarString
from starlette.datastructures import FormData

from ..config import Settings
from ..engine import dettect
from . import datasources as dsf
from . import yamltext
from .datasources import DQ_DIMENSIONS

if TYPE_CHECKING:
    from ..engine.core import Catalogue

DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


# ------------------------------------------------------------------ YAML round trip
def yaml_rt() -> YAML:
    """A round-trip YAML object in DeTT&CT file style."""
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    y.preserve_quotes = True
    y.representer.ignore_aliases = lambda *args: True
    return y


def load_rt(text: str) -> Any:
    """Round-trip load of YAML text (keeps comments and order)."""
    return yamltext.load(text, yaml_rt())


def dump_rt(doc: object) -> str:
    """Round-trip dump of a YAML document to text."""
    buf = io.StringIO()
    yaml_rt().dump(doc, buf)
    out = buf.getvalue()
    return out


def _strip_anchors(node: object, seen: set[int] | None = None) -> None:
    """Remove YAML anchors kept from the input so the output has no &anchor / *alias. Each part is visited once: with aliases, the
    same part stands in many places."""
    seen = set() if seen is None else seen
    if id(node) in seen:
        return
    if isinstance(node, dict | list):
        seen.add(id(node))
    if hasattr(node, 'yaml_set_anchor') and getattr(node, 'anchor', None) is not None and node.anchor.value:
        node.anchor.value = None
        node.anchor.always_dump = False
    if isinstance(node, dict):
        for v in node.values():
            _strip_anchors(v, seen)
    elif isinstance(node, list):
        for v in node:
            _strip_anchors(v, seen)


# ------------------------------------------------------------------ helpers
def _iso(v: object) -> str:
    if v is None or v == '':
        return ''
    if isinstance(v, dt.datetime):
        return v.date().isoformat()
    if isinstance(v, dt.date):
        return v.isoformat()
    return str(v)


def _text(v: object) -> str:
    if v is None:
        return ''
    return str(v).replace('\r\n', '\n').strip()


def _details(ds: Mapping) -> list:
    d = ds.get('data_source')
    if isinstance(d, dict):
        return [d]
    return list(d or [])


def _platforms_of(system: Mapping) -> list[str]:
    p = system.get('platform')
    if isinstance(p, str):
        p = [p]
    return [str(x) for x in (p or []) if x is not None]


def _is_all(values: list) -> bool:
    return any(str(v).lower() == 'all' for v in values)


# ------------------------------------------------------------------ model
def model_from_doc(doc: Mapping) -> dict:
    """Editable model of a data-source file: {'systems': [...], 'entries': [...]}."""
    systems = [
        {
            'name': str(s.get('applicable_to') or ''),
            'orig': str(s.get('applicable_to') or ''),
            'platforms': _platforms_of(s),
            'remove': False,
        }
        for s in (doc.get('systems') or [])
    ]
    entries = []
    for i, ds in enumerate(doc.get('data_sources') or []):
        for j, d in enumerate(_details(ds)):
            dq = d.get('data_quality') or {}
            entries.append(
                {
                    'ds': str(ds.get('data_source_name')),
                    'src': f'{i}.{j}',
                    'applicable_to': [str(a) for a in (d.get('applicable_to') or []) if a is not None],
                    'date_registered': _iso(d.get('date_registered')),
                    'date_connected': _iso(d.get('date_connected')),
                    'analytics': d.get('available_for_data_analytics') is True,
                    'products': [str(p) for p in (d.get('products') or []) if p is not None],
                    'comment': _text(d.get('comment')),
                    'dq': {k: dq.get(k, 0) for k in DQ_DIMENSIONS},
                    'enabled': any(isinstance(dq.get(k), int) and dq.get(k) > 0 for k in DQ_DIMENSIONS),
                    'start': dsf.is_start(_text(d.get('comment')), dq),
                    'remove': False,
                }
            )
    return {'systems': systems, 'entries': entries}


def new_entry(ds: str, today: str) -> dict:
    """A row for a log that is not in the set yet: collected, with the starting quality of a new set and of the Excel template, which nobody
    reviewed. The person says where it comes from."""
    return {
        'ds': ds,
        'src': '',
        'applicable_to': [],
        'date_registered': today,
        'date_connected': '',
        'analytics': False,
        'products': [],
        'comment': dsf.START_NOTE.format(NEW_QUALITY),
        'dq': dict.fromkeys(DQ_DIMENSIONS, NEW_QUALITY),
        'enabled': True,
        'start': True,
        'remove': False,
    }


NEW_QUALITY = dsf.NEW_QUALITY
SHARED = '(several products)'  # choice in "score all log sources of one product": the entries fed by more than one


def _scored(e: dict) -> bool:
    """Did the user score this entry? Not when it is empty or still has its starting quality."""
    return e['enabled'] and not dsf.is_start(e.get('comment', ''), e['dq'])


def _without_start(comment: str) -> str:
    return dsf.without_start(comment)


def drop_start_notes(entries: list[dict]) -> None:
    """An entry whose quality was changed no longer says that it has its starting quality."""
    for e in entries:
        if not dsf.is_start(e['comment'], e['dq']):
            e['comment'] = _without_start(e['comment'])


def products_to_fill(entries: list[dict]) -> list[dict]:
    """Choices for scoring many entries at once: [{'product', 'entries', 'unscored', 'empty', 'dq', 'analytics'}], one per
    product that is the only product of some entries, plus SHARED for the entries fed by several products (their quality is
    one score for the mix, so the user scores them as their own group). unscored = not reviewed yet, `empty` of them without
    any score; dq and analytics = what the entries have now, None where they differ."""
    out: dict[str, dict] = {}
    for e in entries:
        if e['products']:
            key = e['products'][0] if len(e['products']) == 1 else SHARED
            p = out.setdefault(
                key,
                {
                    'product': key,
                    'entries': 0,
                    'unscored': 0,
                    'empty': 0,
                    'dq': dict(e['dq']),
                    'analytics': e['analytics'],
                },
            )
            p['entries'] += 1
            p['unscored'] += not _scored(e)
            p['empty'] += not e['enabled']
            p['dq'] = {k: v if v == e['dq'].get(k) else None for k, v in p['dq'].items()}
            p['analytics'] = p['analytics'] if p['analytics'] == e['analytics'] else None
    return sorted(out.values(), key=lambda p: (p['product'] == SHARED, -p['entries'], p['product'].lower()))


def fill_product(entries: list[dict], product: str, dq: dict, analytics: bool | None, only_unscored: bool) -> int:
    """Give every entry of this choice the same five quality scores (the user's own scores, typed once).
    product = a product name (entries with only that product) or SHARED. A score that is left out of dq, and analytics None,
    stay as they are in each entry. Returns how many were filled."""
    filled = 0
    for e in entries:
        mine = len(e['products']) > 1 if product == SHARED else e['products'] == [product]
        if mine and not (only_unscored and _scored(e)):
            e['dq'] = {**e['dq'], **dq}
            e['comment'] = _without_start(e.get('comment', ''))  # the user gave these scores: reviewed
            e['enabled'] = any(v > 0 for v in e['dq'].values())
            e['analytics'] = e['analytics'] if analytics is None else analytics
            filled += 1
    return filled


def _indices(form: Mapping, prefix: str) -> list[int]:
    out = set()
    for key in form:
        m = re.match(rf'^{prefix}-(\d+)-', key)
        if m:
            out.add(int(m.group(1)))
    return sorted(out)


def systems_from_form(form: FormData) -> list[dict]:
    """The systems rows of the edit form."""
    systems = []
    for i in _indices(form, 'sys'):
        g = lambda f, i=i: (form.get(f'sys-{i}-{f}') or '')
        name = g('name').strip()
        if not name and not g('orig'):
            continue  # empty new row
        plats = form.getlist(f'sys-{i}-platform')
        systems.append({'name': name, 'orig': g('orig'), 'platforms': plats, 'remove': g('remove') == 'yes'})
    return systems


def _comment(typed: str, was: str) -> str:
    """The comment of an entry. The page shows it without the note that nobody reviewed the quality (a mark says that); the note stays."""
    own = dsf.without_start(was)
    if typed == own:
        return was
    note = dsf.start_note(was)
    return f'{note} {typed}'.strip() if note else typed


def entries_from_form(form: FormData) -> tuple[list[dict], list[str]]:
    """Returns (entries, errors). Bad numbers / dates are reported, never guessed."""
    entries, errors = [], []
    for k in _indices(form, 'e'):
        g = lambda f, k=k: (form.get(f'e-{k}-{f}') or '')
        ds = g('ds')
        if not ds:
            continue
        label = f"'{ds}'"
        e = {
            'ds': ds,
            'src': g('src'),
            'k': str(k),  # its number on the page
            'applicable_to': form.getlist(f'e-{k}-applicable_to'),
            'date_registered': g('date_registered').strip(),
            'date_connected': g('date_connected').strip(),
            'analytics': g('analytics') == 'yes',
            'enabled': g('enabled') == 'yes',
            'products': [p.strip() for p in g('products').replace('\r\n', '\n').split('\n') if p.strip()],
            'comment': _comment(_text(g('comment')), _text(g('comment-was'))),
            'remove': g('remove') == 'yes',
            'dq': {},
        }
        for dim in DQ_DIMENSIONS:
            raw = g(f'dq_{dim}').strip()
            if re.fullmatch(r'[0-5]', raw):
                e['dq'][dim] = int(raw)
            else:
                e['dq'][dim] = raw
                if not e['remove']:
                    errors.append(
                        f"{label}: {dim.replace('_', ' ')} is '{raw}'; it must be a whole number from 0 to 5."
                    )
        for f in ('date_registered', 'date_connected'):
            v = e[f]
            if v and not e['remove']:
                ok = bool(DATE_RE.match(v))
                if ok:
                    try:
                        dt.date.fromisoformat(v)
                    except ValueError:
                        ok = False
                if not ok:
                    errors.append(f"{label}: {f.replace('_', ' ')} is '{v}'; write a real date as YYYY-MM-DD.")
        entries.append(e)
    return entries, errors


# ------------------------------------------------------------------ rules
def check_systems(systems: list[dict], catalogue: 'Catalogue') -> list[str]:
    """Errors in the systems list (names, platforms)."""
    errors = []
    seen = set()
    for s in systems:
        if s.get('remove'):
            continue
        n = s['name']
        if not n:
            errors.append('A machine group has no name.')
        elif n.lower() == 'all':
            errors.append("A machine group cannot be called 'all' (reserved by DeTT&CT: it means every machine group).")
        elif '}' in n:
            errors.append(
                f'Machine group \'{n}\' has a "}}" in its name. DeTT&CT cannot write a layer with that sign in a name: leave it out.'
            )
        elif n.lower() in seen:
            errors.append(f"Machine group '{n}' is there twice (names are compared without case).")
        seen.add(n.lower())
        bad = [
            p
            for p in s['platforms']
            if p.lower() != 'all'
            and p not in catalogue.platforms
            and p.lower() not in {x.lower() for x in catalogue.platforms}
        ]
        if bad:
            errors.append(f"Machine group '{n}': unknown platform{'s' if len(bad) != 1 else ''} {', '.join(bad)}.")
        if _is_all(s['platforms']) and len(s['platforms']) > 1:
            errors.append(f"Machine group '{n}': choose 'all platforms' or specific platforms, not both.")
    if not [s for s in systems if not s.get('remove')]:
        errors.append('The file needs at least one machine group.')
    return errors


def check_entries(
    entries: list[dict], systems: list[dict], catalogue: 'Catalogue', known_products: list[str] | None = None
) -> tuple[list[str], list[str]]:
    """DeTT&CT rules on entries + Kashif warnings. Returns (errors, warnings)."""
    errors, warnings = [], []
    if like := dettect.alike(s['name'] for s in systems if s.get('name') and not s.get('remove')):
        warnings.append(dettect.alike_text(like))
    if known_products:
        from .suggest import spelling_warnings

        seen = set()
        for e in entries:
            if e.get('remove'):
                continue
            for typed, known in spelling_warnings(e['products'], known_products):
                if (typed, known) not in seen:
                    seen.add((typed, known))
                    warnings.append(
                        f"Product '{typed}' is also written '{known}' elsewhere. "
                        'Use one spelling so reports group them together.'
                    )
    live_sys = [s for s in systems if not s.get('remove')]
    sys_by_low = {s['name'].lower(): s for s in live_sys}
    per_ds = {}
    for e in entries:
        if e.get('remove'):
            continue
        per_ds.setdefault(e['ds'], []).append(e)
    for ds, es in per_ds.items():
        label = f"'{ds}'"
        used = {}
        has_all = False
        for e in es:
            at = e['applicable_to']
            if not at:
                errors.append(f'{label}: no machine group. Choose at least one.')
                continue
            if _is_all(at):
                has_all = True
                if len(at) > 1:
                    errors.append(
                        f"{label}: 'all' cannot be combined with other machine groups in one entry "
                        "(DeTT&CT rule). Untick 'all' or the others."
                    )
            for a in at:
                if a.lower() == 'all':
                    continue
                if a.lower() not in sys_by_low:
                    errors.append(f"{label}: machine group '{a}' is not in this file's list.")
                if a.lower() in used:
                    errors.append(
                        f"{label}: machine group '{a}' is in two entries. A group can be in only one "
                        'entry per data source (DeTT&CT rule).'
                    )
                used[a.lower()] = True
            dq = e['dq']
            ints = all(isinstance(dq.get(k), int) for k in DQ_DIMENSIONS)
            if ints:
                anyp = any(dq[k] > 0 for k in DQ_DIMENSIONS)
                if e['enabled'] and not anyp:
                    errors.append(
                        f"{label} ({', '.join(at)}): 'enabled' is on but every data-quality score is 0. "
                        'Give at least one score above 0, or switch enabled off.'
                    )
                if not e['enabled'] and anyp:
                    errors.append(
                        f"{label} ({', '.join(at)}): 'enabled' is off but some data-quality scores are "
                        'above 0. Set them to 0, or switch enabled on.'
                    )
                if not anyp:
                    warnings.append(
                        f"{label} ({', '.join(at)}): all data-quality scores are 0, so DeTT&CT "
                        'treats this entry as NOT available.'
                    )
        if has_all and len(es) > 1:
            # Kashif rule (stricter than DeTT&CT): health.py only forbids 'all' together with other systems
            # inside ONE entry; an 'all' entry next to other entries is accepted there but makes the scores
            # ambiguous ('all' already includes every system), so Kashif blocks it.
            errors.append(
                f"{label}: one entry is for 'all', so this data source can have only that one entry. "
                "Remove the other entries, or change 'all' into machine groups."
            )
        # platform check (warning only, nothing is dropped)
        if catalogue.is_official(ds):
            ds_plats = set(catalogue.entries[ds]['platforms'])
            covered = set()
            for e in es:
                if _is_all(e['applicable_to']):
                    covered |= set(sys_by_low)
                else:
                    covered |= {a.lower() for a in e['applicable_to'] if a.lower() in sys_by_low}
            for low in sorted(covered):
                s = sys_by_low[low]
                plats = s['platforms']
                if not plats or _is_all(plats):
                    continue
                norm = {catalogue_platform(p, catalogue) for p in plats}
                if not (norm & ds_plats):
                    warnings.append(
                        f"{label} is not a data source of the platforms of machine group '{s['name']}' "
                        f"({', '.join(plats)}). It is kept, but DeTT&CT will not count it for that group."
                    )
    return errors, warnings


def catalogue_platform(p: str, catalogue: 'Catalogue') -> str:
    """The official spelling of a platform name (as given when unknown)."""
    for x in catalogue.platforms:
        if x.lower() == str(p).lower():
            return x
    return p


def systems_in_use(entries: list[dict], orig_low: str) -> list[str]:
    """Data sources with an entry that applies to the given system (lower-case name)."""
    return sorted(
        {e['ds'] for e in entries if not e.get('remove') and orig_low in {a.lower() for a in e['applicable_to']}}
    )


# ------------------------------------------------------------------ apply to the YAML document
def apply_systems(doc: Any, systems: list[dict]) -> list[str]:
    """Update doc['systems'] in place; rename propagates to entries. Returns list of change strings."""
    changes = []
    old = {str(s.get('applicable_to')): s for s in (doc.get('systems') or [])}
    new_seq = CommentedSeq()
    renames = {}
    for s in systems:
        if s.get('remove'):
            changes.append(f"machine group '{s['orig']}' removed")
            continue
        o = old.get(s['orig']) if s['orig'] else None
        if o is None:
            m = CommentedMap()
            m['applicable_to'] = s['name']
            m['platform'] = list(s['platforms']) or ['all']
            new_seq.append(m)
            changes.append(f"machine group '{s['name']}' added ({', '.join(m['platform'])})")
            continue
        if s['name'] != s['orig']:
            o['applicable_to'] = s['name']
            renames[s['orig'].lower()] = s['name']
            changes.append(f"machine group '{s['orig']}' renamed to '{s['name']}'")
        want = list(s['platforms']) or ['all']
        if {p.lower() for p in _platforms_of(o)} != {p.lower() for p in want}:
            changes.append(f"machine group '{s['name']}' platforms: {', '.join(_platforms_of(o))} -> {', '.join(want)}")
            o['platform'] = want
        new_seq.append(o)
    if [id(x) for x in new_seq] != [id(x) for x in (doc.get('systems') or [])]:
        doc['systems'] = new_seq
    if renames:
        for ds in doc.get('data_sources') or []:
            for d in _details(ds):
                at = d.get('applicable_to') or []
                for idx, a in enumerate(at):
                    if a is not None and str(a).lower() in renames:
                        at[idx] = renames[str(a).lower()]
    return changes


def _new_detail(e: dict) -> CommentedMap:
    m = CommentedMap()
    m['applicable_to'] = list(e['applicable_to'])
    m['date_registered'] = dt.date.fromisoformat(e['date_registered']) if e['date_registered'] else None
    m['date_connected'] = dt.date.fromisoformat(e['date_connected']) if e['date_connected'] else None
    m['products'] = list(e['products'])
    m['available_for_data_analytics'] = e['analytics']
    m['comment'] = _comment_value(e['comment'])
    m['data_quality'] = CommentedMap((k, e['dq'][k]) for k in DQ_DIMENSIONS)
    return m


def _comment_value(text: str) -> str:
    return LiteralScalarString(text + '\n') if '\n' in text else text


def _update_detail(d: Any, e: dict, label: str, changes: list[str]) -> None:
    """Write only fields whose value changed; keep original objects otherwise."""

    def ch(what: str, a: object, b: object) -> None:
        changes.append(f'{label}: {what} {a!s} -> {b!s}')

    if [str(a) for a in (d.get('applicable_to') or []) if a is not None] != e['applicable_to']:
        ch('applies to', ', '.join(map(str, d.get('applicable_to') or [])), ', '.join(e['applicable_to']))
        d['applicable_to'] = list(e['applicable_to'])
    for f in ('date_registered', 'date_connected'):
        if _iso(d.get(f)) != e[f]:
            ch(f.replace('_', ' '), _iso(d.get(f)) or '(empty)', e[f] or '(empty)')
            d[f] = dt.date.fromisoformat(e[f]) if e[f] else None
    if [str(p) for p in (d.get('products') or []) if p is not None] != e['products']:
        ch('products', ', '.join(map(str, d.get('products') or [])) or '(none)', ', '.join(e['products']) or '(none)')
        d['products'] = list(e['products'])
    if (d.get('available_for_data_analytics') is True) != e['analytics']:
        ch(
            'available for data analytics',
            'yes' if d.get('available_for_data_analytics') else 'no',
            'yes' if e['analytics'] else 'no',
        )
        d['available_for_data_analytics'] = e['analytics']
    if _text(d.get('comment')) != e['comment']:
        ch('comment', repr(_text(d.get('comment'))), repr(e['comment']))
        d['comment'] = _comment_value(e['comment'])
    dq = d.get('data_quality')
    if not isinstance(dq, dict):
        dq = d['data_quality'] = CommentedMap()
    for k in DQ_DIMENSIONS:
        if dq.get(k) != e['dq'][k]:
            ch(k.replace('_', ' '), dq.get(k), e['dq'][k])
            dq[k] = e['dq'][k]


def apply_entries(doc: Any, entries: list[dict]) -> list[str]:
    """Rebuild doc['data_sources'] from the edited entries, reusing original objects. Returns changes."""
    changes = []
    old_ds = list(doc.get('data_sources') or [])
    by_name = {str(ds.get('data_source_name')): ds for ds in old_ds}
    order, grouped = [], {}
    for e in entries:
        if e['ds'] not in grouped:
            order.append(e['ds'])
            grouped[e['ds']] = []
        grouped[e['ds']].append(e)
    new_seq = CommentedSeq()
    for name in order:
        live = [e for e in grouped[name] if not e.get('remove')]
        for e in grouped[name]:
            if e.get('remove') and e['src']:
                changes.append(f"'{name}': entry for {', '.join(e['applicable_to']) or '(none)'} removed")
        orig = by_name.get(name)
        if not live:
            if orig is not None:
                changes.append(f"'{name}' removed from the file (no entries left)")
            continue
        if orig is None:
            orig = CommentedMap()
            orig['data_source_name'] = name
            orig['data_source'] = CommentedSeq()
            changes.append(f"'{name}' added")
        old_details = _details(orig)
        new_details = CommentedSeq()
        for e in live:
            src = None
            if e['src'] and re.fullmatch(r'\d+\.\d+', e['src']):
                i, j = map(int, e['src'].split('.'))
                if i < len(old_ds) and str(old_ds[i].get('data_source_name')) == name and j < len(_details(old_ds[i])):
                    src = _details(old_ds[i])[j]
            if src is None:
                new_details.append(_new_detail(e))
                if name in by_name:
                    changes.append(f"'{name}': new entry for {', '.join(e['applicable_to'])}")
            else:
                _update_detail(src, e, f"'{name}' ({', '.join(e['applicable_to'])})", changes)
                new_details.append(src)
        same = len(new_details) == len(old_details) and all(
            a is b for a, b in zip(new_details, old_details, strict=False)
        )
        if not same:
            orig['data_source'] = new_details
        new_seq.append(orig)
    if [id(x) for x in new_seq] != [id(x) for x in old_ds]:
        doc['data_sources'] = new_seq
    return changes


def edit(text: str, systems: list[dict] | None = None, entries: list[dict] | None = None) -> tuple[str, list[str]]:
    """Apply edits to file text. Returns (new_text, changes)."""
    doc = load_rt(text)
    changes = []
    if systems is not None:
        changes += apply_systems(doc, systems)
    if entries is not None:
        changes += apply_entries(doc, entries)
    _strip_anchors(doc)
    return dump_rt(doc), changes


def commit_message(title: str, changes: list[str]) -> str:
    """Git message for a saved edit: first change in the subject, all changes in the body."""
    head = f'{title}: ' + (changes[0] if changes else 'no change')
    if len(changes) > 1:
        head += f' (+{len(changes) - 1} more)'
    if len(head) > 150:
        head = head[:147] + '...'
    return head + '\n\n' + '\n'.join('- ' + c for c in changes)


def check_new_text(settings: Settings, new_text: str, cat: 'Catalogue') -> list[str]:
    """Kashif checks + DeTT&CT health on the edited file before it is saved. Returns the problems (none = save)."""
    _, errors, _ = dsf.validate_import(new_text, cat)
    if errors:
        return errors
    m = model_from_doc(dsf.load(new_text))
    errors = check_systems(m['systems'], cat) + check_entries(m['entries'], m['systems'], cat)[0]
    if errors:
        return errors
    if '&id' in new_text or '*id' in new_text:
        return ['Internal check: the output would contain YAML anchors; not saved.']
    h = dsf.health(settings, new_text)
    return [] if h.ok else ['File check: ' + x for x in h.messages]
