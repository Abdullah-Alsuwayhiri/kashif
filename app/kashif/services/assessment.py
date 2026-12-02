"""Assessment run: threat × visibility × detection, as a chain of DeTT&CT commands.

  ds -fd <ds> --health ;  d -ft <tech> --health
  g <threat> --local-stix-path <16.1> -of threat                                  threat profile (score = n groups)
  g <threat> -o <tech> -t visibility --local-stix-path <16.1> -of threat-visibility
  g <threat> -o <tech> -t detection  --local-stix-path <16.1> -of threat-detection
  ds -fd <ds> -l --local-stix-path <16.1> -of datasources-layer
  v -ft <tech> -l --local-stix-path <16.1> -of visibility-layer
  d -ft <tech> -l --local-stix-path <16.1> -of detection-layer
  + Navigator copies with versions.attack = '16'
<threat> = -g <scenario.yaml> | -g <group ID> ... -c <campaign ID> ... | (nothing = all ATT&CK groups)
The summary only reads these outputs and the technique file: scenario techniques and the number of groups come
from DeTT&CT's threat layer, scores from the technique file (DeTT&CT's latest-score rule), data sources from
DeTT&CT's data-source layer.
"""

import json
import os
from collections import Counter
from collections.abc import Callable
from typing import TYPE_CHECKING

from ..engine.attack import attack
from ..engine.core import score_scale
from . import datasources as dsf
from . import techfiles as tf
from . import threats as thr
from .coverage import DETTECT_SUFFIX, layer_sources

if TYPE_CHECKING:
    from ..config import Settings
    from ..engine.attack import Attack
    from ..engine.runs import Run

LAYERS = ['threat', 'threat-visibility', 'threat-detection', 'datasources-layer', 'visibility-layer', 'detection-layer']


PLAN = [
    'Health check of the data-source file',
    'Health check of the technique file',
    'Threat profile (number of groups per technique)',
    'Threat profile overlaid with visibility',
    'Threat profile overlaid with detection',
    'Data-source layer',
    'Visibility layer',
    'Detection layer',
]


def threat_args(threat: dict) -> list[str]:
    """threat = {'kind': 'scenario', 'path': 'inputs/x.yaml'} | {'kind': 'attack', 'groups': [...], 'campaigns': [...]}
    | {'kind': 'all'}"""
    if threat['kind'] == 'scenario':
        return ['-g', threat['path']]
    if threat['kind'] == 'attack':
        a = []
        for g in threat.get('groups', []):
            a += ['-g', g]
        for c in threat.get('campaigns', []):
            a += ['-c', c]
        return a
    return []


def run_work(
    settings: 'Settings',
    threat: dict,
    ds_name: str,
    ds_text: str,
    ds_rev: str,
    tech_name: str,
    tech_text: str,
    tech_rev: str,
    scen: tuple[str, str, str] | None = None,
) -> Callable[['Run'], dict]:
    """Run work for an assessment run: threat profile against visibility and detection."""
    stix = os.path.join(settings.core, 'attack', 'stix-16.1')

    def work(run: 'Run') -> dict:
        run.update(plan=PLAN if not scen else PLAN[:2] + ['Health check of the threat file'] + PLAN[2:])
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        ft = run.add_input(f'technique-{tech_name}.yaml', tech_text, f'techniques/{tech_name}.yaml', tech_rev)
        th = dict(threat)
        if scen:
            th['path'] = run.add_input(f'threat-{scen[0]}.yaml', scen[1], f'threats/{scen[0]}.yaml', scen[2])
        ta = threat_args(th)
        for label, args in [
            ('Health check of the data-source file', ['ds', '-fd', fd, '--health']),
            ('Health check of the technique file', ['d', '-ft', ft, '--health']),
        ]:
            rc, out = run.dettect(label, args)
            if rc != 0 or '[!]' in out:
                raise RuntimeError(f'{label} failed: ' + out.strip()[-1500:])
        S = ['--local-stix-path', stix]
        steps = [
            ('Threat profile (number of groups per technique)', ['g', *ta, *S, '-of', 'threat']),
            (
                'Threat profile overlaid with visibility',
                ['g', *ta, '-o', ft, '-t', 'visibility', *S, '-of', 'threat-visibility'],
            ),
            (
                'Threat profile overlaid with detection',
                ['g', *ta, '-o', ft, '-t', 'detection', *S, '-of', 'threat-detection'],
            ),
            ('Data-source layer', ['ds', '-fd', fd, '-l', *S, '-of', 'datasources-layer']),
            ('Visibility layer', ['v', '-ft', ft, '-l', *S, '-of', 'visibility-layer']),
            ('Detection layer', ['d', '-ft', ft, '-l', *S, '-of', 'detection-layer']),
        ]
        if scen:
            rc, out = run.dettect(
                'Health check of the threat file', ['g', '-g', th['path'], '--health', *S, '-of', 'threat-health']
            )
            if rc != 0 or '[!]' in out:
                raise RuntimeError('Health check of the threat file failed: ' + out.strip()[-1500:])
            os.remove(os.path.join(run.dir, 'output', 'threat-health.json'))
            run.kashif_step(
                'Remove health-check layer', 'output/threat-health.json (written by the health call) removed'
            )
        for (label, _), (rc, out) in zip(steps, run.dettect_parallel(steps), strict=False):
            if rc != 0 or 'Traceback' in out:
                raise RuntimeError(f'{label} failed: ' + out.strip()[-1500:])
        for n in LAYERS:
            run.navigator_copy(f'output/{n}.json', f'{n}.json')
        res = compute(run.dir, settings.core, ds_text, tech_text, th, scen[1] if scen else None)
        with open(os.path.join(run.dir, 'output', 'assessment.json'), 'w') as f:
            json.dump(res, f, indent=1, default=str)
        run.kashif_step(
            'Assessment summary',
            'read the DeTT&CT outputs and the technique file -> output/assessment.json ' '(no new scores)',
            ['output/assessment.json'],
        )
        return res['totals']

    return work


def compute(run_dir: str, core: str, ds_text: str, tech_text: str, threat: dict, scen_text: str | None = None) -> dict:
    """Assessment summary (techniques, groups, totals, per tactic) from the DeTT&CT outputs and the technique file."""
    att = attack(core)
    with open(os.path.join(run_dir, 'output', 'threat.json')) as f:
        tl = json.load(f)
    counts = {
        t['techniqueID']: t['score'] for t in tl['techniques'] if isinstance(t.get('score'), int) and t['score'] > 0
    }
    outside = _outside(att, {t: c for t, c in counts.items() if t not in att.techniques})
    counts = {t: c for t, c in counts.items() if t in att.techniques}
    tdoc = tf.load(tech_text)
    rows = tf.technique_rows(tdoc, att, only=sorted(counts))
    sources = layer_sources(os.path.join(run_dir, 'output', 'datasources-layer.json'))
    order = {t['short']: i for i, t in enumerate(att.tactics)}
    techs = []
    for r in rows:
        info = att.techniques.get(r['id'], {})
        first = min(info.get('tactics', []), key=lambda s: order.get(s, 99), default='')
        need, have = sources.get(r['id'], (set(), set()))
        manual = [v for v in r['visibility'] if v['manual'] and v['score'] != v['auto']]
        det = r['detection'][0] if r['detection'] else {}
        techs.append(
            {
                'id': r['id'],
                'name': r['name'],
                'tactic': att.tactic_name(first),
                'tactic_order': order.get(first, 99),
                'groups': counts[r['id']],
                'visibility': r['vis_max'],
                'auto': r['auto_max'],
                'override': bool(manual),
                'override_reason': '; '.join(v['reason'] for v in manual),
                'detection': r['det_max'],
                'basis': det.get('location', []),
                'det_comment': det.get('comment', ''),
                'available': sorted(x.replace(DETTECT_SUFFIX, '') for x in have & need),
                'missing': sorted(x.replace(DETTECT_SUFFIX, '') for x in need - have),
                'in_file': r['in_file'],
            }
        )
    techs.sort(key=lambda t: (t['tactic_order'], t['id']))
    missing = Counter(m for t in techs for m in t['missing'])
    groups = []
    if threat['kind'] == 'scenario' and scen_text:
        for g in thr.load(scen_text).get('groups') or []:
            groups.append(
                {
                    'name': g.get('group_name'),
                    'source': g.get('campaign') or '',
                    'techniques': len(thr.technique_ids(g)),
                    'enabled': g.get('enabled', True) is not False,
                }
            )
    elif threat['kind'] == 'attack':
        for gid in threat.get('groups', []) + threat.get('campaigns', []):
            d = att.groups.get(gid) or att.campaigns.get(gid)
            if d:
                groups.append(
                    {
                        'name': d['name'],
                        'source': f'MITRE ATT&CK 16.1 {gid}',
                        'techniques': len(d['techniques']),
                        'enabled': True,
                    }
                )
    else:
        groups.append(
            {
                'name': 'All ATT&CK 16.1 groups',
                'source': 'MITRE ATT&CK 16.1',
                'techniques': len(counts) + len(outside),
                'enabled': True,
            }
        )
    totals, per_tactic = _summary(techs, outside, len(groups))
    return {
        'totals': totals,
        'techniques': techs,
        'outside': outside,
        'per_tactic': per_tactic,
        'groups': groups,
        'missing_sources': missing.most_common(10),
        'threat': threat,
        'datasource_name': dsf.load(ds_text).get('name'),
        'technique_name': tdoc.get('name'),
    }


OUTSIDE_NOTE = (
    'Not part of the Enterprise matrix, so they have no Enterprise tactic and no visibility or detection '
    'score here; they are left out of the matrices, tables and averages. Assess them with the ICS or Mobile '
    'matrix of ATT&CK.'
)


def _outside(att: 'Attack', counts: dict) -> list[dict]:
    """Techniques of the threat that are not in ATT&CK Enterprise (ICS / Mobile, or unknown IDs)."""
    out = []
    for tid in sorted(counts):
        o = att.outside(tid) or {'id': tid, 'name': 'not in ATT&CK 16.1', 'domain': 'unknown'}
        out.append({**o, 'groups': counts[tid]})
    return out


def _summary(techs: list[dict], outside: list[dict], n_groups: int) -> tuple[dict, list[dict]]:
    """Totals and per-tactic percentages over the Enterprise techniques only."""
    n = len(techs)
    vis_avg = round(100 * sum(t['visibility'] for t in techs) / (4 * n)) if n else 0
    det_avg = round(100 * sum(max(t['detection'], 0) for t in techs) / (5 * n)) if n else 0
    per_tactic = []
    for tac in dict.fromkeys(t['tactic'] for t in techs):
        ts = [t for t in techs if t['tactic'] == tac]
        per_tactic.append(
            {
                'tactic': tac,
                'n': len(ts),
                'vis': round(100 * sum(t['visibility'] for t in ts) / (4 * len(ts))),
                'det': round(100 * sum(max(t['detection'], 0) for t in ts) / (5 * len(ts))),
            }
        )
    totals = {
        'techniques': n,
        'groups': n_groups,
        'visibility_pct': vis_avg,
        'detection_pct': det_avg,
        'no_visibility': sum(1 for t in techs if t['visibility'] == 0),
        'no_detection': sum(1 for t in techs if t['detection'] <= 0),
        'visible_not_detected': sum(1 for t in techs if t['visibility'] > 0 and t['detection'] <= 0),
        'overrides': sum(1 for t in techs if t['override']),
        'max_groups': max([t['groups'] for t in techs] + [0]),
        'outside': len(outside),
    }
    return totals, per_tactic


def normalize(res: dict, core: str) -> dict:
    """Results saved before techniques outside Enterprise were split off (tactic '?') get the same layout."""
    if 'outside' in res:
        return res
    att = attack(core)
    keep = [t for t in res['techniques'] if t['id'] in att.techniques]
    if len(keep) == len(res['techniques']):
        return {**res, 'outside': []}
    outside = _outside(att, {t['id']: t['groups'] for t in res['techniques'] if t['id'] not in att.techniques})
    totals, per_tactic = _summary(keep, outside, res.get('totals', {}).get('groups', len(res.get('groups') or [])))
    return {**res, 'techniques': keep, 'outside': outside, 'totals': totals, 'per_tactic': per_tactic}


def matrices(res: dict, core: str, layout: str = 'screen') -> dict:
    """The three SVG matrices (threat, visibility, detection); layout 'print' = report bands, legend below."""
    from .matrix import svg

    techs = res['techniques']
    tot = res['totals']
    n = len(techs)
    gmax = max(tot['max_groups'], 1)
    threat_scale = [{'value': v, 'name': f'{v} group{"s" if v != 1 else ""}'} for v in range(gmax, 0, -1)]
    vis_scale = [{'value': s['value'], 'name': s['name']} for s in reversed(score_scale(core, 'visibility'))]
    det_scale = [{'value': s['value'], 'name': s['name']} for s in reversed(score_scale(core, 'detection'))]
    base = [{'id': t['id'], 'name': t['name'], 'tactic': t['tactic']} for t in techs]
    thr_rows = [{**b, 'value': t['groups']} for b, t in zip(base, techs, strict=False)]
    vis_rows = [
        {**b, 'value': t['visibility'], 'marker': f"✎ auto {t['auto']}" if t['override'] else ''}
        for b, t in zip(base, techs, strict=False)
    ]
    det_rows = [{**b, 'value': t['detection']} for b, t in zip(base, techs, strict=False)]
    no_rule = sum(1 for t in techs if t['detection'] <= 0)
    where = 'below' if layout == 'print' else 'on the right'
    return {
        'threat': svg(
            'Threat profile',
            f'{n} techniques used by the threat; colour = number of groups (legend {where}).',
            thr_rows,
            threat_scale,
            't',
            gmax,
            'groups',
            layout=layout,
        ),
        'visibility': svg(
            '' if layout == 'print' else 'Visibility',
            f'Average visibility: {tot["visibility_pct"]}% of the maximum score. '
            f'{tot["no_visibility"]} of {n} techniques have no visibility. Colour = score (legend {where}).',
            vis_rows,
            vis_scale,
            'v',
            4,
            'visibility',
            '✎ = manual override of the automatic score (reason in the table).' if tot['overrides'] else '',
            layout=layout,
        ),
        'detection': svg(
            '' if layout == 'print' else 'Detection',
            f'Average detection: {tot["detection_pct"]}% of the maximum score. '
            f'{no_rule} of {n} techniques have no detection. Colour = score (legend {where}).',
            det_rows,
            det_scale,
            'd',
            5,
            'detection',
            layout=layout,
        ),
    }


def load_result(run_dir: str, core: str) -> dict:
    """The summary of a finished assessment run (output/assessment.json), in the current layout."""
    with open(os.path.join(run_dir, 'output', 'assessment.json')) as f:
        return normalize(json.load(f), core)


def next_steps(res: dict) -> dict:
    """'What to do next' from the results only."""
    no_data = [t for t in res['techniques'] if t['visibility'] == 0]
    no_rule = [t for t in res['techniques'] if t['visibility'] > 0 and t['detection'] <= 0]
    add = Counter(m for t in no_data for m in t['missing'])
    return {'no_data': no_data, 'no_rule': no_rule, 'add_sources': add.most_common(6)}
