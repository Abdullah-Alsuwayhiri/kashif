""" "Try it with sample data": the fictional-company sample (Harbor & Pine Logistics) from samples/ (log sources, rules,
threat) loaded into the data folder under clearly marked names, and removed again with one click.

What was added is listed in <data>/sample.yaml, so removal only touches sample files (and their runs/reports).
"""

import os
import shutil
from collections.abc import Callable
from typing import TYPE_CHECKING

from ruamel.yaml import YAML

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..storage.store import Store
from . import myrules as mr

if TYPE_CHECKING:
    from ..config import Settings

DS = 'sample-company-logs'
THREAT = 'sample-invoice-phishing'
TITLE = 'Sample: invoice phishing (3 groups, 10 techniques)'


def _manifest_path(settings: 'Settings') -> str:
    return os.path.join(settings.data, 'sample.yaml')


def status(settings: 'Settings') -> dict | None:
    """The sample manifest (sample.yaml), or None when no sample is loaded."""
    p = _manifest_path(settings)
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return YAML(typ='safe').load(f) or {}


def datasource_name(settings: 'Settings') -> str | None:
    """Name of the log-source set the loaded sample added (from sample.yaml; older samples used other names)."""
    m = status(settings)
    return (m.get('datasource') or DS) if m is not None else None


def _write(settings: 'Settings', m: dict) -> None:
    y = YAML()
    y.default_flow_style = False
    with open(_manifest_path(settings), 'w') as f:
        y.dump(m, f)


def load(
    settings: 'Settings',
    samples_dir: str,
    rules_store_fns: tuple[Callable[[], list[dict]], Callable[[list[dict], str], str]],
) -> tuple[dict, str]:
    """Add the sample files; returns the manifest. rules_store_fns = (read rules, save rules)."""
    from . import wizard as wz

    get_rules, save_rules = rules_store_fns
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
    before = {mr.key(r) for r in get_rules()}
    new_rules = [
        dict(r, sample=True) for r in sample_rules if mr.key(r) not in before
    ]  # never take over the user's own rules
    rules, added, _ = mr.merge(get_rules(), new_rules)
    if added:
        save_rules(rules, f'Sample data: {added} rules (samples/sample-rules-email.csv)')
    aid = wz.create(settings, TITLE, {'kind': 'scenario', 'scenario': THREAT}, sample=True)
    m = status(settings) or {'datasource': DS, 'threat': THREAT, 'rules': [], 'assessments': []}
    m['rules'] = sorted({f'{r["system"]}\x1f{r["name"]}' for r in new_rules} | set(m.get('rules') or []))
    m['assessments'] = list(dict.fromkeys((m.get('assessments') or []) + [aid]))
    _write(settings, m)
    return m, aid


def remove(
    settings: 'Settings', rules_store_fns: tuple[Callable[[], list[dict]], Callable[[list[dict], str], str]]
) -> list[str]:
    """Delete everything the sample added: files (history kept in git), sample rules, its runs and reports."""
    from . import report as rpt
    from . import wizard as wz

    m = status(settings)
    if not m:
        return []
    get_rules, save_rules = rules_store_fns
    gone = []
    keys = {tuple(k.lower().split('\x1f', 1)) for k in m.get('rules') or []}
    rules = get_rules()
    keep = [r for r in rules if mr.key(r) not in keys and not r.get('sample')]
    if len(keep) != len(rules):
        save_rules(keep, f'Remove sample data: {len(rules) - len(keep)} sample rules')
        gone.append(f'{len(rules) - len(keep)} sample rules')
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
        try:
            if rpt.load(rs.read(n)).get('run') in run_ids:
                rs.delete(n, 'Remove sample data: report')
                gone.append(f'report {n}')
        except Exception:
            pass
    st = wz.astore(settings)
    for a in aids:
        if st.exists(a):
            st.delete(a, 'Remove sample data: assessment')
            gone.append(f'assessment {a}')
    for folder, name in (('techniques', m['datasource']), ('datasources', m['datasource']), ('threats', m['threat'])):
        s = Store(settings, folder)
        if s.exists(name):
            s.delete(name, f'Remove sample data: {folder}/{name}')
            gone.append(f'{folder}/{name}')
    for rid in run_ids:
        shutil.rmtree(os.path.join(runsmod.runs_root(settings), rid), ignore_errors=True)
    if run_ids:
        gone.append(f'{len(run_ids)} runs')
    os.remove(_manifest_path(settings))
    return gone


def rule_keys(settings: 'Settings') -> set[tuple[str, ...]]:
    """Keys (system, name) of the rules the sample added (from sample.yaml), lower-case like myrules.key."""
    m = status(settings) or {}
    return {tuple(k.lower().split('\x1f', 1)) for k in m.get('rules') or []}
