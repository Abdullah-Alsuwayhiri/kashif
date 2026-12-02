"""Coverage of one data-source file against all of ATT&CK 16.1.

Commands (with -ya so every technique of the file's platforms is listed):
  ds -fd <file> --health
  ds -fd <file> [-a <system>] -l  --local-stix-path <16.1> -of datasources-layer
  ds -fd <file> [-a <system>] -y -ya --local-stix-path <16.1> -of techniques
  v  -ft output/techniques.yaml -l --local-stix-path <16.1> -of visibility-layer
  + Navigator copies with versions.attack = '16'
Everything shown on the page is read from these DeTT&CT outputs; Kashif only counts and sorts.
"""

import json
import os
from collections import Counter
from collections.abc import Callable
from typing import TYPE_CHECKING

from ruamel.yaml import YAML

from ..engine.attack import attack
from ..engine.core import score_scale
from . import datasources as dsf

if TYPE_CHECKING:
    import datetime as dt

    from ..config import Settings
    from ..engine.runs import Run

DETTECT_SUFFIX = ' [DeTT&CT data source]'


def latest(score_logbook: list[dict] | None) -> dict | None:
    """DeTT&CT generic.get_latest_score_obj: newest date wins; on equal dates the first one."""
    best, best_date = None, None
    for o in score_logbook or []:
        d = o.get('date')
        if best is None or (d is not None and best_date is not None and _key(d) > _key(best_date)):
            best, best_date = o, d
    return best


def _key(d: object) -> 'dt.datetime':
    import datetime as dt

    if isinstance(d, dt.datetime):
        return d.replace(tzinfo=None)
    if isinstance(d, dt.date):
        return dt.datetime(d.year, d.month, d.day)
    return dt.datetime.min


def objects_for(objs: list[dict] | None, system: str | None) -> list[dict]:
    """Score objects that apply to `system` (or "all"); every object when no system is given."""
    if not system:
        return list(objs or [])
    s = system.lower()
    return [o for o in objs or [] if any(str(a).lower() in (s, 'all') for a in o.get('applicable_to') or [])]


PLAN = [
    'Health check of the data-source file',
    'Data-source layer',
    'Technique file with auto visibility (all techniques of the platforms)',
    'Visibility layer',
]


def run_work(
    settings: 'Settings', ds_name: str, ds_text: str, ds_rev: str, system: str | None
) -> Callable[['Run'], dict]:
    """Run work for a coverage run of one log-source file (optionally one system)."""
    stix = os.path.join(settings.core, 'attack', 'stix-16.1')

    def work(run: 'Run') -> dict:
        run.update(plan=PLAN)
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        a = ['-a', system] if system else []
        rc, out = run.dettect('Health check of the data-source file', ['ds', '-fd', fd, '--health'])
        if rc != 0 or '[!]' in out:
            raise RuntimeError('DeTT&CT health check failed: ' + out.strip()[-1500:])
        par = [
            ('Data-source layer', ['ds', '-fd', fd, *a, '-l', '--local-stix-path', stix, '-of', 'datasources-layer']),
            (
                'Technique file with auto visibility (all techniques of the platforms)',
                ['ds', '-fd', fd, *a, '-y', '-ya', '--local-stix-path', stix, '-of', 'techniques'],
            ),
        ]
        for (label, _), (rc, out) in zip(par, run.dettect_parallel(par), strict=False):
            if rc != 0 or 'Traceback' in out:
                raise RuntimeError(f'{label} failed: ' + out.strip()[-1500:])
        label = 'Visibility layer'
        rc, out = run.dettect(
            label, ['v', '-ft', 'output/techniques.yaml', '-l', '--local-stix-path', stix, '-of', 'visibility-layer']
        )
        if rc != 0 or 'Traceback' in out:
            raise RuntimeError(f'{label} failed: ' + out.strip()[-1500:])
        run.navigator_copy('output/datasources-layer.json', 'datasources-layer.json')
        run.navigator_copy('output/visibility-layer.json', 'visibility-layer.json')
        res = compute(run.dir, settings.core, ds_text, system)
        with open(os.path.join(run.dir, 'output', 'coverage.json'), 'w') as f:
            json.dump(res, f, indent=1)
        run.kashif_step(
            'Coverage summary',
            'counts and sorting of the DeTT&CT outputs above -> output/coverage.json ' '(no new scores)',
            ['output/coverage.json'],
        )
        return res['totals']

    return work


def layer_sources(layer_path: str) -> dict[str, tuple[set[str], set[str]]]:
    """techniqueID -> (needed data sources, available data sources) from the DeTT&CT data-source layer."""
    with open(layer_path) as f:
        layer = json.load(f)
    out = {}
    for t in layer['techniques']:
        need, have = set(), set()
        for m in t.get('metadata', []):
            if m.get('divider') or 'name' not in m:
                continue
            vals = {v.strip() for v in str(m.get('value', '')).split(',') if v.strip() and v.strip() != '-'}
            if m['name'] in ('ATT&CK data sources', 'DeTT&CT data sources'):
                need |= vals
            elif m['name'] == 'Available data sources':
                have |= vals
        out[t['techniqueID']] = (need, have)
    return out


def compute(run_dir: str, core: str, ds_text: str, system: str | None) -> dict:
    """Coverage summary (totals, matrix, gaps, sources to add) from the DeTT&CT outputs of a run."""
    att = attack(core)
    vis_scale = score_scale(core, 'visibility')
    with open(os.path.join(run_dir, 'output', 'techniques.yaml')) as f:
        tdoc = YAML(typ='safe').load(f)
    doc = dsf.load(ds_text)
    sys_plats = None
    for s in doc.get('systems') or []:
        if system and str(s.get('applicable_to')).lower() == system.lower():
            p = s.get('platform') or []
            sys_plats = None if not p or 'all' in [x.lower() for x in p] else {x.lower() for x in p}
    vis = {}
    for t in tdoc.get('techniques') or []:
        tid = t['technique_id']
        info = att.techniques.get(tid)
        if info is None:
            continue
        if sys_plats is not None and not ({p.lower() for p in info['platforms']} & sys_plats):
            continue
        scores = [
            latest(o.get('score_logbook')).get('score')
            for o in objects_for(t.get('visibility'), system)
            if latest(o.get('score_logbook'))
        ]
        vis[tid] = max([s for s in scores if isinstance(s, int)], default=0)
    sources = layer_sources(os.path.join(run_dir, 'output', 'datasources-layer.json'))

    # matrix: parent techniques per tactic (ATT&CK matrix order); a parent is shown if it or a sub applies
    matrix, per_tactic = [], []
    parents_seen = set()
    for tac in att.tactics:
        cells = []
        for tid, info in att.techniques.items():
            if info['sub'] or tac['short'] not in info['tactics']:
                continue
            subs = [s for s in info['subs'] if s in vis]
            if tid not in vis and not subs:
                continue
            cells.append(
                {
                    'id': tid,
                    'name': info['name'],
                    'score': vis.get(tid),
                    'subs': [{'id': s, 'name': att.techniques[s]['name'], 'score': vis[s]} for s in subs],
                }
            )
            parents_seen.add(tid)
        cells.sort(key=lambda c: c['name'].lower())
        scored = [c for c in cells if c['score'] is not None]
        per_tactic.append(
            {
                'tactic': tac['name'],
                'short': tac['short'],
                'techniques': len(scored),
                'visible': sum(1 for c in scored if c['score'] > 0),
            }
        )
        matrix.append({'tactic': tac['name'], 'cells': cells})
    parents = [t for t in vis if not att.techniques[t]['sub']]
    legend = [
        {
            'value': s['value'],
            'name': s['name'],
            'text': s['text'],
            'count': sum(1 for t in parents if vis[t] == s['value']),
        }
        for s in vis_scale
    ]

    # gaps: applicable, visibility 0, with data sources listed in ATT&CK / DeTT&CT
    gaps, missing_counter, missing_examples = [], Counter(), {}
    for tid, score in vis.items():
        if score != 0:
            continue
        need, have = sources.get(tid, (set(), set()))
        if not need:
            continue
        missing = sorted(need - have)
        gaps.append(
            {
                'id': tid,
                'name': att.techniques[tid]['name'],
                'groups': att.group_use.get(tid, 0),
                'missing': [m.replace(DETTECT_SUFFIX, '') for m in missing],
            }
        )
        for m in missing:
            missing_counter[m] += 1
            missing_examples.setdefault(m, []).append(tid)
    gaps.sort(key=lambda g: (-g['groups'], g['id']))
    add_most = [
        {
            'name': n,
            'techniques': c,
            'examples': sorted(missing_examples[n], key=lambda t: -att.group_use.get(t, 0))[:5],
            'in_file': n in {d['data_source_name'] for d in doc.get('data_sources') or []},
        }
        for n, c in missing_counter.most_common(12)
    ]
    n_all = len(vis)
    n_vis = sum(1 for v in vis.values() if v > 0)
    n_par = len(parents)
    n_par_vis = sum(1 for t in parents if vis[t] > 0)
    totals = {
        'system': system or 'all systems',
        'techniques_all': n_all,
        'visible_all': n_vis,
        'pct_all': round(100 * n_vis / n_all) if n_all else 0,
        'techniques': n_par,
        'visible': n_par_vis,
        'pct': round(100 * n_par_vis / n_par) if n_par else 0,
        'avg_visibility_pct': round(100 * sum(vis[t] for t in parents) / (4 * n_par)) if n_par else 0,
        'gaps': len(gaps),
        'platforms': sorted(sys_plats) if sys_plats is not None else [str(p) for p in (tdoc.get('platform') or [])],
    }
    return {
        'totals': totals,
        'matrix': matrix,
        'per_tactic': per_tactic,
        'legend': legend,
        'gaps': gaps[:20],
        'gaps_total': len(gaps),
        'add_most': add_most,
        'scores': vis,
    }
