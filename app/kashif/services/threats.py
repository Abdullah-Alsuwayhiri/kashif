"""Threat scenarios = DeTT&CT group-administration files (format of DeTT&CT sample-data/groups.yaml).

Three ways in:
  a. ATT&CK 16.1 groups / campaigns (IDs passed to `dettect.py g -g/-c`; can also seed a scenario)
  b. import your own group-administration YAML
  c. scenario builder: pick techniques, save as group-administration YAML (versioned)
"""

import io
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

if TYPE_CHECKING:
    from ..engine.attack import Attack

TID = re.compile(r'^T\d{4}(\.\d{3})?$')


def load(text: str) -> Any:
    """Parse YAML text (safe loader)."""
    return YAML(typ='safe').load(text)


def technique_ids(group: dict) -> list[str]:
    """Technique IDs of one group entry (list, single ID or ID -> count map)."""
    t = group.get('technique_id')
    if isinstance(t, dict):  # DeTT&CT also allows a map technique -> count
        return [str(k) for k in t]
    if isinstance(t, str):
        return [t]
    return [str(x) for x in (t or []) if x is not None]


def validate(text: str, att: 'Attack') -> tuple[dict | None, list[str], list[str]]:
    """(doc, errors, warnings) in plain words."""
    if not text or not text.strip():
        return None, ['The file is empty.'], []
    try:
        doc = load(text)
    except YAMLError as e:
        return None, [f'The file is not valid YAML ({str(e).splitlines()[0]}).'], []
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
        errors.append(f"Group file version is {doc.get('version')!r}; DeTT&CT 2.0.0 uses version 1.")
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
        ids = technique_ids(g)
        if not ids:
            errors.append(f"Group '{name}' has no technique_id.")
        for t in ids:
            if not TID.match(t):
                errors.append(f"Group '{name}': '{t}' is not a technique ID (format T1234 or T1234.001).")
            elif t not in att.techniques:
                errors.append(
                    f"Group '{name}': {t} is not an active technique in ATT&CK 16.1 "
                    '(unknown, revoked or deprecated).'
                )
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


def summary(doc: dict) -> dict:
    """Group names, enabled technique IDs and campaigns of a group-administration file."""
    groups = doc.get('groups') or []
    ids = sorted({t for g in groups if g.get('enabled', True) is not False for t in technique_ids(g)})
    return {
        'groups': [g.get('group_name') for g in groups],
        'techniques': ids,
        'campaigns': [g.get('campaign') for g in groups if g.get('campaign')],
    }
