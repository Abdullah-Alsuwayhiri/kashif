"""Threat scenarios = DeTT&CT group-administration files (format of DeTT&CT sample-data/groups.yaml).

Three ways in:
  a. ATT&CK 18.1 groups / campaigns (IDs passed to `dettect.py g -g/-c`; can also seed a scenario)
  b. import your own group-administration YAML
  c. scenario builder: pick techniques, save as group-administration YAML (versioned)
"""

import io
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from . import yamltext

if TYPE_CHECKING:
    from ..engine.attack import Attack

TID = re.compile(r'^T\d{4}(\.\d{3})?$')


def load(text: str) -> Any:
    """Parse YAML text (safe loader)."""
    return yamltext.load(text)


def technique_ids(group: dict) -> list[str]:
    """Technique IDs of one group entry (list, single ID or ID -> count map)."""
    t = group.get('technique_id')
    if isinstance(t, dict):  # DeTT&CT also allows a map technique -> count
        return [str(k) for k in t]
    if isinstance(t, str):
        return [t]
    return [str(x) for x in (t or []) if x is not None]


def brace(what: str) -> str:
    """Why a name may not have a closing brace: DeTT&CT 2.2.0 puts a line break after every "}, " in the layer it writes, also inside
    a name, and then the layer is no longer valid JSON."""
    return f'{what} has a "}}" in it. DeTT&CT cannot write a layer with that sign in a name: leave it out.'


def typed(form: Any) -> list[str]:
    """The techniques of a form: the ticked ones, then the IDs that were pasted into the search field (without a script)."""
    ids = [
        x.upper() for x in re.split(r'[\s,;|]+', str(form.get('ids') or '')) if re.fullmatch(r'[Tt]\d{4}(\.\d{3})?', x)
    ]
    return list(dict.fromkeys([*(t.strip() for t in form.getlist('technique') if t.strip()), *ids]))


def unknown(ids: Iterable[str], att: 'Attack') -> list[str]:
    """The chosen IDs that are no techniques of this ATT&CK version, in one line ([] = all are known)."""
    bad = [att.why_not(t) for t in ids if t not in att.techniques]
    return ['Unknown techniques: ' + ' '.join(bad)] if bad else []


def validate(text: str, att: 'Attack') -> tuple[dict | None, list[str], list[str]]:
    """(doc, errors, warnings) in plain words."""
    if not text or not text.strip():
        return None, ['The file is empty.'], []
    try:
        doc = load(text)
    except YAMLError as e:
        return None, [yamltext.said(e)], []
    if not isinstance(doc, dict):
        return None, ['The file does not look like a DeTT&CT file.'], []
    if doc.get('file_type') != 'group-administration':
        return (
            None,
            [
                f"This is not a group file (file_type is '{doc.get('file_type')}'). "
                'A threat scenario is a DeTT&CT group-administration file.'
            ],
            [],
        )
    errors, warnings = [], []
    if doc.get('version') not in (1, 1.0):
        errors.append(f"Group file version is {doc.get('version')!r}; DeTT&CT 2.2.0 uses version 1.")
    if doc.get('domain', 'enterprise-attack') != 'enterprise-attack':
        errors.append("Only domain 'enterprise-attack' is supported.")
    groups = doc.get('groups')
    if not isinstance(groups, list) or not groups:
        errors.append('The file has no groups.')
        return doc, errors, warnings
    for i, g in enumerate(groups, 1):
        if not isinstance(g, dict) or not str(g.get('group_name') or '').strip():
            errors.append(f'Group #{i} has no group_name.')
            continue
        name = g['group_name']
        for label, value in (('name', name), ('campaign', g.get('campaign'))):
            if '}' in str(value or ''):
                errors.append(f"Group '{name}': " + brace(f'the {label}'))
        ids = technique_ids(g)
        if not ids:
            errors.append(f"Group '{name}' has no technique_id.")
        for t in ids:
            if not TID.match(t):
                errors.append(f"Group '{name}': '{t}' is not a technique ID (format T1234 or T1234.001).")
            elif t not in att.techniques:
                errors.append(f"Group '{name}': {att.why_not(t)}")
        if g.get('enabled') is False:
            warnings.append(f"Group '{name}' is disabled (enabled: false); DeTT&CT leaves it out.")
    return doc, errors, warnings


def build(group_name: str, campaign: str | None, techniques: Iterable[str], platform: Iterable[str] = ('all',)) -> str:
    """Group-administration YAML text (layout of DeTT&CT sample-data/groups.yaml)."""
    doc = {
        'version': 1,
        'file_type': 'group-administration',
        'domain': 'enterprise-attack',
        'platform': list(platform),
        'groups': [
            {
                'group_name': group_name,
                'campaign': campaign or '',
                'technique_id': list(techniques),
                'software_id': [],
                'enabled': True,
            }
        ],
    }
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue()


def build_groups(groups: list[tuple[str, list[str]]], platform: Iterable[str] = ('all',)) -> str:
    """Group-administration YAML text with one group per (name, techniques), for example one per report.
    DeTT&CT then counts, per technique, how many of them use it."""
    doc = {
        'version': 1,
        'file_type': 'group-administration',
        'domain': 'enterprise-attack',
        'platform': list(platform),
        'groups': [
            {'group_name': n, 'campaign': '', 'technique_id': list(t), 'software_id': [], 'enabled': True}
            for n, t in groups
        ],
    }
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue()


def title(doc: dict, name: str) -> str:
    """The name of a threat: the one a person gave it. A file with several groups has no other name than that of the file."""
    groups = doc.get('groups') or []
    return str(groups[0].get('group_name') or name) if len(groups) == 1 else name


def summary(doc: dict) -> dict:
    """Group names, enabled technique IDs and campaigns of a group-administration file."""
    groups = doc.get('groups') or []
    ids = sorted({t for g in groups if g.get('enabled', True) is not False for t in technique_ids(g)})
    return {
        'groups': [g.get('group_name') for g in groups],
        'techniques': ids,
        'campaigns': [g.get('campaign') for g in groups if g.get('campaign')],
    }
