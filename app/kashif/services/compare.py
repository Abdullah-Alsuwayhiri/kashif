"""Compare two runs of the same kind (only reads their saved outputs)."""

import json
import os
from typing import TYPE_CHECKING, Any

from . import ways as wy

if TYPE_CHECKING:
    from ..engine.attack import Attack
    from ..engine.runs import Run


WAYS_ROWS = (
    ('reviewed', 'techniques with reviewed ways'),
    ('covered', 'ways with a rule'),
    ('applicable', 'counted ways'),
    ('partly', 'partly covered techniques'),
)


def _n(res: dict, key: str) -> object:
    """A total; a percentage without anything to count is “–”."""
    v = res['totals'][key]
    return '–' if v is None else v


def _ways(technique: dict) -> str:
    w = technique.get('ways')
    return f'{w["covered"]} of {w["applicable"]}: {w["text"]}' if w else 'not reviewed'


def _load(run: 'Run', name: str) -> Any:
    with open(os.path.join(run.dir, 'output', name)) as f:
        return json.load(f)


def inputs_diff(ma: dict, mb: dict) -> list[dict]:
    """Input files of two runs side by side: version in each and whether the content is the same."""
    a = {i['source']: i for i in ma.get('inputs', [])}
    b = {i['source']: i for i in mb.get('inputs', [])}
    rows = []
    for src in sorted(set(a) | set(b)):
        x, y = a.get(src), b.get(src)
        rows.append(
            {
                'source': src,
                'a': (x or {}).get('version', '–') if x else 'not used',
                'b': (y or {}).get('version', '–') if y else 'not used',
                'same': bool(x and y and x['sha256'] == y['sha256']),
            }
        )
    return rows


def compare(ra: 'Run', rb: 'Run', att: 'Attack | None' = None) -> dict:
    """Compare two finished runs of the same kind: parameters, inputs, totals and changed techniques."""
    ma, mb = ra.meta(), rb.meta()
    if ma['kind'] != mb['kind']:
        raise ValueError(f"Runs of different kinds cannot be compared ({ma['kind']} vs {mb['kind']}).")
    if ma['status'] != 'done' or mb['status'] != 'done':
        raise ValueError('Both runs must be finished.')
    keys = sorted(set(ma.get('params') or {}) | set(mb.get('params') or {}))
    params = [
        {
            'what': k.replace('_', ' '),
            'a': (ma.get('params') or {}).get(k) or '–',
            'b': (mb.get('params') or {}).get(k) or '–',
        }
        for k in keys
    ]
    out = {
        'kind': ma['kind'],
        'a': ma,
        'b': mb,
        'inputs': inputs_diff(ma, mb),
        'rows': [],
        'totals': [],
        'params': params,
    }
    if ma['kind'] == 'coverage':
        ca, cb = _load(ra, 'coverage.json'), _load(rb, 'coverage.json')
        for k in (
            'techniques',
            'visible',
            'pct',
            'techniques_all',
            'visible_all',
            'pct_all',
            'avg_visibility_pct',
            'gaps',
        ):
            out['totals'].append({'what': k.replace('_', ' '), 'a': ca['totals'][k], 'b': cb['totals'][k]})
        sa, sb = ca['scores'], cb['scores']
        for tid in sorted(set(sa) | set(sb)):
            if sa.get(tid) != sb.get(tid):
                name = att.techniques.get(tid, {}).get('name', '') if att else ''
                out['rows'].append(
                    {'id': tid, 'name': name, 'cols': [('visibility', sa.get(tid, '–'), sb.get(tid, '–'))]}
                )
    elif ma['kind'] == 'assessment':
        aa, ab = _load(ra, 'assessment.json'), _load(rb, 'assessment.json')
        for k in (
            'techniques',
            'groups',
            'visibility_pct',
            'detection_pct',
            'no_visibility',
            'no_detection',
            'visible_not_detected',
            'overrides',
        ):
            out['totals'].append({'what': k.replace('_', ' '), 'a': _n(aa, k), 'b': _n(ab, k)})
        wa, wb = aa.get('ways') or {}, ab.get('ways') or {}
        if wa.get('reviewed') or wb.get('reviewed'):  # runs from before the ways: '–'
            for k, what in WAYS_ROWS:
                out['totals'].append({'what': what, 'a': wa.get(k, '–'), 'b': wb.get(k, '–')})
        ta = {t['id']: t for t in aa['techniques']}
        tb = {t['id']: t for t in ab['techniques']}
        for tid in sorted(set(ta) | set(tb)):
            x, y = ta.get(tid, {}), tb.get(tid, {})
            cols = [
                (k, x.get(k, '–'), y.get(k, '–'))
                for k in ('groups', 'visibility', 'detection')
                if x.get(k, '–') != y.get(k, '–')
            ]
            if wy.comparable(x.get('ways')) != wy.comparable(y.get('ways')):
                cols.append(('ways', _ways(x), _ways(y)))
            if cols:
                out['rows'].append({'id': tid, 'name': (x or y).get('name', ''), 'cols': cols})
    return out
