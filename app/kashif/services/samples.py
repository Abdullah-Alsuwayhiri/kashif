""" "Try it with sample data": the fictional-company sample (Harbor & Pine Logistics) from samples/ (log sources, rules,
threat) loaded into the data folder under clearly marked names, and removed again with one click.

What was added is listed in <data>/sample.yaml, so removal only touches sample files (and their runs/reports). They go to the Trash;
<data>/trash/sample.json says which ones and keeps sample.yaml, so that one press puts everything back as it was.
"""

import contextlib
import json
import os
from typing import TYPE_CHECKING

from ruamel.yaml import YAML

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..storage.repo import git, locked
from ..storage.side_files import read_side
from ..storage.store import Store
from . import myrules as mr

if TYPE_CHECKING:
    from ..config import Settings

DS = 'sample-company-logs'
RULES = 'sample-rules'
THREAT = 'sample-invoice-phishing'
TITLE = 'Sample: invoice phishing (3 groups, 10 techniques)'


def _manifest_path(settings: 'Settings') -> str:
    return os.path.join(settings.data, 'sample.yaml')


def status(settings: 'Settings') -> dict | None:
    """The sample manifest (sample.yaml), or None when no sample is loaded."""
    p = _manifest_path(settings)
    if not os.path.exists(p):
        return None
    return read_side(p, dict)


def datasource_name(settings: 'Settings') -> str | None:
    """Name of the log-source set the loaded sample added (from sample.yaml; older samples used other names)."""
    m = status(settings)
    return (m.get('datasource') or DS) if m is not None else None


def _write(settings: 'Settings', m: dict) -> None:
    y = YAML()
    y.default_flow_style = False
    with open(_manifest_path(settings), 'w') as f:
        y.dump(m, f)


def rule_set(settings: 'Settings') -> str | None:
    """Name of the rule set the loaded sample added (None: no sample, or one from before rule sets existed)."""
    return (status(settings) or {}).get('rule_set')


@locked
def load(settings: 'Settings', samples_dir: str) -> tuple[dict, str]:
    """Add the sample files; returns (manifest, assessment ID)."""
    from . import rulesets
    from . import wizard as wz

    with open(os.path.join(samples_dir, 'sample-datasources-email.yaml')) as f:
        ds_text = f.read()
    with open(os.path.join(samples_dir, 'sample-groups-email.yaml')) as f:
        threat_text = f.read()
    with open(os.path.join(samples_dir, 'sample-rules-email.csv'), 'rb') as f:
        rows, errors = mr.parse_upload('sample-rules-email.csv', f.read())
    att = attack(settings.core)
    checked = mr.validate_rows(rows, att)
    bad = [e for _, es in checked for e in es]
    if errors or bad:
        raise ValueError('The sample rules file is not valid: ' + '; '.join(errors + bad))
    sample_rules = [r for r, _ in checked]
    ds, ts = Store(settings, 'datasources'), Store(settings, 'threats')
    if not ds.exists(DS):
        ds.create(
            DS, ds_text, 'Sample data: log sources of a fictional company (samples/sample-datasources-email.yaml)'
        )
    if not ts.exists(THREAT):
        ts.create(THREAT, threat_text, 'Sample data: invoice-phishing threat (samples/sample-groups-email.yaml)')
    m = status(settings) or {'datasource': DS, 'threat': THREAT, 'rules': [], 'assessments': []}
    if not m.get('rule_set') and not m['rules']:  # a set of its own: never mixed with the user's rules
        name, n = RULES, 1
        while rulesets.name_error(settings, name):
            n += 1
            name = f'{RULES}-{n}'
        rulesets.save(
            settings,
            [dict(r, sample=True) for r in sample_rules],
            f'Sample data: {len(sample_rules)} rules (samples/sample-rules-email.csv)',
            name,
        )
        m['rule_set'] = name
        _write(settings, m)
    aid = wz.create(settings, TITLE, {'kind': 'scenario', 'scenario': THREAT}, sample=True)
    m['assessments'] = list(dict.fromkeys((m.get('assessments') or []) + [aid]))
    _write(settings, m)
    return m, aid


def _removed_path(settings: 'Settings') -> str:
    return os.path.join(settings.data, 'trash', 'sample.json')


def _keep(settings: 'Settings', record: dict | None) -> None:
    """Write (or, with None, forget) what the last removal took away. It is versioned like the list of the Trash."""
    path, rel = _removed_path(settings), 'trash/sample.json'
    if record is None:
        git(settings, 'rm', '-q', '--', rel)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(record, f, indent=1)  # YAML would fold the text and add a space
        git(settings, 'add', '--', rel)
    git(settings, 'commit', '-q', '-m', 'Sample data: ' + ('put back' if record is None else 'removed'), '--', rel)


@locked
def remove(settings: 'Settings') -> list[str]:
    """Move everything the sample added to the Trash: files, sample rules, its runs and reports. undo() puts it back."""
    from ..storage import items as itm
    from . import report as rpt
    from . import rulesets
    from . import wizard as wz

    m = status(settings)
    if not m:
        return []
    gone, ids, record = [], [], {}
    with open(_manifest_path(settings), encoding='utf-8') as f:
        record['manifest'] = f.read()

    def away(kind: str, name: str, what: str) -> None:
        if itm.exists(settings, kind, name):
            ids.append(itm.delete(settings, kind, name)['id'])
            gone.append(what)

    aids = set(m.get('assessments') or [])
    run_ids = set()
    for r in runsmod.list_runs(settings):
        p = r.get('params') or {}
        if (
            p.get('assessment') in aids
            or p.get('datasource_file') == m['datasource']
            or (p.get('threat') or {}).get('name') == m['threat']
        ):
            run_ids.add(r['id'])
    rs = Store(settings, 'reports')
    for n in rs.list():
        with contextlib.suppress(Exception):  # a report that cannot be read is not the sample's
            if rpt.load(rs.read(n)).get('run') in run_ids:
                away('reports', n, f'report {n}')
    st = wz.astore(settings)
    for a in sorted(aids):
        if st.exists(a):
            away('assessments', a, f'assessment {a}')
    away('datasources', m['datasource'], f'datasources/{m["datasource"]}')  # and the scores saved with them
    away('threats', m['threat'], f'threats/{m["threat"]}')
    if name := m.get('rule_set'):
        away('rules', name, f'{len(rulesets.read(settings, name))} sample rules')
    # a sample from before rule sets existed: its rules are inside the user's list
    keys = {tuple(k.lower().split('\x1f', 1)) for k in m.get('rules') or []}
    rules = rulesets.read(settings)
    keep = [r for r in rules if mr.key(r) not in keys and not r.get('sample')]
    if len(keep) != len(rules):
        mine = Store(settings, 'rules')
        was = mine.head(rulesets.FIRST)
        rulesets.save(settings, keep, f'Remove sample data: {len(rules) - len(keep)} sample rules')
        record['rules'] = {'was': was, 'now': mine.head(rulesets.FIRST)}
        gone.append(f'{len(rules) - len(keep)} sample rules')
    for rid in sorted(run_ids):
        away('runs', rid, f'run {rid}')
    os.remove(_manifest_path(settings))
    _keep(settings, {**record, 'items': ids})
    return gone


def removed(settings: 'Settings') -> dict | None:
    """What the last removal took away, while it can still be put back."""
    p = _removed_path(settings)
    if status(settings) is not None or not os.path.exists(p):
        return None
    with open(p, encoding='utf-8') as f:
        return json.load(f)


@locked
def undo(settings: 'Settings') -> None:
    """Put back what remove() took away, all of it with the bytes it had. ValueError, and nothing changed, when something new is in the
    way: an item with the same name, or rules that were changed since."""
    from ..storage import items as itm
    from . import rulesets

    record = removed(settings)
    if record is None:
        raise ValueError('There is no removed sample data to put back.')
    there = {x['id']: x for x in itm.trash_list(settings)}
    back = [there[i] for i in record['items'] if i in there]
    if len(back) != len(record['items']):
        raise ValueError(
            'Some of the sample data is no longer in Deleted items. The rest can be restored there, one by one.'
        )
    if taken := next((x['name'] for x in back if itm.exists(settings, x['kind'], x['name'])), ''):
        raise ValueError(f'Something new is called “{taken}”, as in the sample. Rename or delete it first.')
    rs, rules = Store(settings, 'rules'), record.get('rules')
    if rules and rs.head(rulesets.FIRST) != rules['now']:
        raise ValueError('The rules changed after the sample data was removed. They stay as they are.')
    for x in reversed(back):  # the rule set before the log sources: the scores of the pair need both
        itm.restore(settings, x['id'])
    if rules:
        rs.save_version(rulesets.FIRST, rs.read(rulesets.FIRST, rules['was']), 'Sample data: rules put back')
    with open(_manifest_path(settings), 'w', encoding='utf-8') as f:
        f.write(record['manifest'])
    _keep(settings, None)


def rule_keys(settings: 'Settings') -> set[tuple[str, ...]]:
    """Keys (system, name) of the rules the sample added (from sample.yaml), lower-case like myrules.key."""
    m = status(settings) or {}
    return {tuple(k.lower().split('\x1f', 1)) for k in m.get('rules') or []}
