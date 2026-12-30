"""Assessment run: threat × visibility × detection, as a chain of DeTT&CT commands.

  ds -fd <ds> --health ;  d -ft <tech> --health
  g <threat> --local-stix-path <18.1> -of threat                                  threat profile (score = n groups)
  g <threat> -o <tech> -t visibility --local-stix-path <18.1> -of threat-visibility
  g <threat> -o <tech> -t detection  --local-stix-path <18.1> -of threat-detection
  ds -fd <ds> -l --local-stix-path <18.1> -of datasources-layer
  v -ft <tech> -l --local-stix-path <18.1> -of visibility-layer
  d -ft <tech> -l --local-stix-path <18.1> -of detection-layer
  + Navigator copies with versions.attack = '18'
<threat> = -g <scenario.yaml> | -g <group ID> ... -c <campaign ID> ... | (nothing = all ATT&CK groups)
The summary only reads these outputs and the technique file: scenario techniques and the number of groups come
from DeTT&CT's threat layer, each technique's score from DeTT&CT's visibility and detection layers (with several
machine groups that is DeTT&CT's rounded average; the score of each group stands beside it), data sources from its data-source
layer. The ways of a technique (services/ways.py) come from the user's rule set and stand beside the score.
"""

import json
import os
from collections import Counter
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING

from ..engine import dettect
from ..engine.attack import attack
from ..engine.core import score_scale
from . import asked, machines, myrules, percent
from . import datasources as dsf
from . import techfiles as tf
from . import threats as thr
from . import ways as wy
from .coverage import DETTECT_SUFFIX, layer_scores, layer_sources, no_techniques
from .numbers import average

if TYPE_CHECKING:
    from ..config import Settings
    from ..engine.attack import Attack
    from ..engine.runs import Run

SCHEMA = 2  # of output/assessment.json (docs/ASSESSMENT_JSON.md); files without a number are from before it was counted

LAYERS = ['threat', 'threat-visibility', 'threat-detection', 'datasources-layer', 'visibility-layer', 'detection-layer']

NOTHING_TO_ASSESS = (
    'Nothing to assess: no technique is visible with these logs, and no score '
    'is set. Set at least one detection score, or add log sources, and try again.'
)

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
    rule_set: tuple[str, str, str] | None = None,
) -> Callable[['Run'], dict]:
    """Run work for an assessment run: threat profile against visibility and detection.
    rule_set = (name, text, version) of the rules whose ways are counted; None = a run that knows no rule set."""
    stix = os.path.join(settings.core, 'attack', 'stix-18.1')

    def work(run: 'Run') -> dict:
        if no_techniques(tech_text):
            raise RuntimeError(NOTHING_TO_ASSESS)
        run.update(plan=PLAN if not scen else PLAN[:2] + ['Health check of the threat file'] + PLAN[2:])
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        ft = run.add_input(f'technique-{tech_name}.yaml', tech_text, f'techniques/{tech_name}.yaml', tech_rev)
        th = dict(threat)
        if scen:
            th['path'] = run.add_input(f'threat-{scen[0]}.yaml', scen[1], f'threats/{scen[0]}.yaml', scen[2])
        set_doc = myrules.load(rule_set[1]) if rule_set else {}
        ways, rules = wy.clean(set_doc.get('ways')), set_doc.get('rules') or []
        if ways or rules:
            run.add_input(
                f'rules-{rule_set[0]}.yaml', myrules.in_run(rule_set[1]), f'rules/{rule_set[0]}.yaml', rule_set[2]
            )
        ta = threat_args(th)
        for label, args in [
            ('Health check of the data-source file', ['ds', '-fd', fd, '--health']),
            ('Health check of the technique file', ['d', '-ft', ft, '--health']),
        ]:
            rc, out = run.dettect(label, args)
            if dettect.failed(rc, out):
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
            if dettect.failed(rc, out):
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
        marks = asked.clean(set_doc.get('asked'))
        res = compute(run.dir, settings.core, ds_text, tech_text, th, scen[1] if scen else None, ways, rules, marks)
        with open(os.path.join(run.dir, 'output', 'assessment.json'), 'w') as f:
            json.dump(res, f, indent=1, default=str)
        run.kashif_step(
            'Assessment summary',
            'read the DeTT&CT outputs, the technique file and the rules -> output/assessment.json (no new scores)',
            ['output/assessment.json'],
        )
        return res['totals']

    return work


def compute(
    run_dir: str,
    core: str,
    ds_text: str,
    tech_text: str,
    threat: dict,
    scen_text: str | None = None,
    ways: dict | None = None,
    rules: list[dict] | None = None,
    marks: dict | None = None,
) -> dict:
    """Assessment summary (techniques, groups, totals, per tactic) from the DeTT&CT outputs, the technique file and the rule set.
    ways = the choices per way of the rule set (none: the summary has no `ways` at all, like a run from before them); marks = which
    rules the user was asked about (services/asked.py; None = not known, so nothing is said about it).
    The fields are described in docs/ASSESSMENT_JSON.md; a change of them needs a new SCHEMA number."""
    att, out = attack(core), os.path.join(run_dir, 'output')
    with open(os.path.join(out, 'threat.json')) as f:
        tl = json.load(f, strict=False)
    counts = {
        t['techniqueID']: t['score'] for t in tl['techniques'] if isinstance(t.get('score'), int) and t['score'] > 0
    }
    outside = _outside(att, {t: c for t, c in counts.items() if t not in att.techniques})
    counts = {t: c for t, c in counts.items() if t in att.techniques}
    tdoc, ds_doc, rules = tf.load(tech_text), dsf.load(ds_text), rules or []
    rows = tf.technique_rows(tdoc, att, only=sorted(counts))
    sources = layer_sources(os.path.join(out, 'datasources-layer.json'))
    visibility = layer_scores(os.path.join(out, 'visibility-layer.json'))
    detection = layer_scores(os.path.join(out, 'detection-layer.json'))
    groups_ = machines.of(ds_doc)
    env = wy.Env.of(rules, groups_, att)
    order = {t['short']: i for i, t in enumerate(att.tactics)}
    applicable = {r['id']: r['detection'][0]['applicable_to'] for r in rows}
    pre = myrules.prefill(rules, counts, applicable, {t: env.here(t) for t in applicable})
    waiting = asked.open_rules(core, rules, ways, marks) if ways and marks is not None else {}
    techs = []
    for r in rows:
        info = att.techniques.get(r['id'], {})
        tactics = sorted(info.get('tactics', []), key=lambda s: order.get(s, 99))
        need, have = sources.get(r['id'], (set(), set()))
        manual = [v for v in r['visibility'] if v['manual'] and v['score'] != v['auto']]
        platforms, det = info.get('platforms') or [], r['detection'][0]
        here = env.here(r['id'])
        basis = list(dict.fromkeys(x for d in r['detection'] for x in d['location']))
        score = detection.get(r['id'], -1)
        entries = [d['applicable_to'] for d in r['detection']]
        from_rules = [pre.get(r['id'])]
        if len(entries) > 1:
            from_rules = [
                myrules.prefill(rules, [r['id']], {r['id']: a}, {r['id']: here}).get(r['id']) for a in entries
            ]
        techs.append(
            {
                'id': r['id'],
                'name': r['name'],
                'tactic': att.tactic_name(tactics[0] if tactics else ''),
                'tactics': [att.tactic_name(x) for x in tactics],
                'tactic_order': order.get(tactics[0], 99) if tactics else 99,
                'groups': counts[r['id']],
                'visibility': visibility.get(r['id'], 0),
                'visibility_groups': per_group(r['visibility'], here),
                'auto': r['auto'],
                'override': bool(manual),
                'override_reason': '; '.join(v['reason'] for v in manual),
                'detection': score,
                'detection_groups': per_group(r['detection'], []),
                'score_from': _score_from(r['detection'], from_rules),
                'basis': basis,
                'det_comment': det.get('comment', ''),
                'available': sorted(x.replace(DETTECT_SUFFIX, '') for x in have & need),
                'missing': sorted(x.replace(DETTECT_SUFFIX, '') for x in need - have),
                'in_file': r['in_file'],
                **({'limited': _reaches_all(x, here)} if (x := myrules.limited(rules, r['id'], entries, here)) else {}),
                **({'no_machines': True, 'platforms': platforms} if groups_ and platforms and not here else {}),
                **({'ways': w} if ways and (w := wy.result(core, ways, r['id'], env)) else {}),
                **({'unanswered': list(waiting[r['id']])} if r['id'] in waiting and r['id'] in ways else {}),
            }
        )
    techs.sort(key=lambda t: (t['tactic_order'], t['id']))
    missing = Counter(m for t in counted(techs) for m in t['missing'])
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
                        'source': f'MITRE ATT&CK 18.1 {gid}',
                        'techniques': len(d['techniques']),
                        'enabled': True,
                    }
                )
    else:
        groups.append(
            {
                'name': 'All ATT&CK 18.1 groups',
                'source': 'MITRE ATT&CK 18.1',
                'techniques': len(counts) + len(outside),
                'enabled': True,
            }
        )
    totals, per_tactic = _summary(techs, outside, len(groups), [t['name'] for t in att.tactics])
    return {
        'schema': SCHEMA,
        'totals': totals,
        'techniques': techs,
        'outside': outside,
        'per_tactic': per_tactic,
        'groups': groups,
        'missing_sources': missing.most_common(10),
        'threat': threat,
        'machine_groups': [g.name for g in groups_],
        'no_logs': machines.without_logs(ds_doc),
        'datasource_name': ds_doc.get('name'),
        'technique_name': tdoc.get('name'),
        **({'ways': wy.totals(techs)} if ways else {}),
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
        o = att.outside(tid) or {'id': tid, 'name': 'not in ATT&CK 18.1', 'domain': 'unknown'}
        out.append({**o, 'groups': counts[tid]})
    return out


def per_group(entries: list[dict], groups: list[str]) -> list[dict]:
    """[{'groups', 'score'}] when the score of a technique is made of several, [] when there is only one to show.
    groups = the machine groups the technique can happen on: one that DeTT&CT has no score for is in the list with score None."""
    known = [
        {'groups': [str(a) for a in e['applicable_to']], 'score': e['score']} for e in entries if not e.get('missing')
    ]
    named = {a.casefold() for e in known for a in e['groups']}
    left = [] if 'all' in named or not known else [g for g in groups if g.casefold() not in named]
    out = known + [{'groups': [g], 'score': None} for g in left]
    return out if len(out) > 1 else []


def groups_text(scores: list[dict] | None) -> str:
    """“workstations 3, servers 1; linux-servers: no logs, not in this number” ('' = one score for all)."""
    named = [x for x in scores or [] if x['score'] is not None]
    left = machines.listed(g for x in scores or [] if x['score'] is None for g in x['groups'])
    parts = [', '.join(f'{" and ".join(x["groups"])} {x["score"] if x["score"] >= 0 else "none"}' for x in named)]
    # DeTT&CT's average is of the scores that are 0 or more
    none = (
        machines.listed(g for x in named if x['score'] < 0 for g in x['groups'])
        if any(x['score'] >= 0 for x in named)
        else ''
    )
    parts += [f'{none}: no score, not in this number'] if none else []
    return '; '.join(parts + ([f'{left}: no logs, not in this number'] if left else []))


def _score_from(entries: list[dict], rules: list[dict | None]) -> str:
    """Where the detection score of a technique came from, given its entries and what the rules say for each (myrules.prefill):
    'rules' = the highest score of the rules, as Kashif filled it in; 'hand' = the user changed it; '' = there is no score and no rule."""
    said = [(p['score'], set(p['rules'])) if p and p['rules'] else None for p in rules]
    if entries and all(p and p == (e['score'], set(e['location'])) for e, p in zip(entries, said, strict=True)):
        return 'rules'
    return 'hand' if any(said) or any(e['score'] >= 0 or e['location'] for e in entries) else ''


def counted(techs: list[dict]) -> list[dict]:
    """The techniques the averages are made of: not those that can only happen on machines the user has not registered."""
    return [t for t in techs if not t.get('no_machines')]


def left_out_text(res: dict) -> str:
    """The line about the techniques that are left out of the averages ('' = none is)."""
    return machines.not_registered([t for t in res['techniques'] if t.get('no_machines')], len(res['techniques']))


def no_rule(tech: dict) -> bool:
    """Not detected, and there is no rule for some of the machines either."""
    return tech['detection'] <= 0 and not tech.get('limited')


def _reaches_all(limited: dict, here: list[str]) -> dict:
    """The limited rules of a technique, and whether they reach every group it can happen on all together."""
    on = {g.casefold() for g in limited['groups']}
    return {**limited, 'all': bool(here) and {g.casefold() for g in here} <= on}


def limited_text(tech: dict) -> str:
    """“rule on workstations only”; when the rules together reach every group, without the “only”."""
    x = tech['limited']
    what = 'rule' if len(x['rules']) == 1 else 'rules'
    return f'{what} on {machines.listed(x["groups"])}{"" if x.get("all") else " only"}'


def tactics_of(tech: dict) -> list[str]:
    """All its tactics, in the order of the ATT&CK matrix. Runs from before SCHEMA 2 kept only the first."""
    return tech.get('tactics') or [tech['tactic']]


def _summary(
    techs: list[dict], outside: list[dict], n_groups: int, tactics: Iterable[str] = ()
) -> tuple[dict, list[dict]]:
    """Totals and per-tactic percentages over the counted Enterprise techniques. A technique with several tactics is in the line
    of each of them, as in the ATT&CK Navigator; in the totals it is there once."""
    ts = counted(techs)
    pct = lambda ts, what, top: average([t[what] for t in ts], top)
    per_tactic = []
    for tac in dict.fromkeys([*tactics, *(x for t in ts for x in tactics_of(t))]):
        if mine := [t for t in ts if tac in tactics_of(t)]:
            per_tactic.append(
                {'tactic': tac, 'n': len(mine), 'vis': pct(mine, 'visibility', 4), 'det': pct(mine, 'detection', 5)}
            )
    totals = {
        'techniques': len(techs),
        'counted': len(ts),
        'groups': n_groups,
        'visibility_pct': pct(ts, 'visibility', 4),
        'detection_pct': pct(ts, 'detection', 5),
        'no_visibility': sum(1 for t in ts if t['visibility'] == 0),
        'no_detection': sum(1 for t in ts if no_rule(t)),
        'some_machines': sum(1 for t in ts if t['detection'] <= 0 and t.get('limited')),
        'visible_not_detected': sum(1 for t in ts if t['visibility'] > 0 and no_rule(t)),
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
    n_groups = res.get('totals', {}).get('groups', len(res.get('groups') or []))
    totals, per_tactic = _summary(keep, outside, n_groups, [t['name'] for t in att.tactics])
    return {**res, 'techniques': keep, 'outside': outside, 'totals': totals, 'per_tactic': per_tactic}


def one_group(res: dict) -> dict | None:
    """The group of a threat that is a single group (most reports are); None when there are several to compare."""
    on = [g for g in res.get('groups') or [] if g.get('enabled', True)]
    return on[0] if len(on) == 1 and res['totals'].get('max_groups', 0) <= 1 else None


def matrices(res: dict, core: str, layout: str = 'screen', best: dict[str, int] | None = None) -> dict:
    """The three SVG matrices (threat, visibility, detection); layout 'print' = report bands, legend below. best = {technique: its visibility
    on the machine group that sees it best}: the visibility matrix shows that; without it DeTT&CT's score for all groups together."""
    from .matrix import svg

    techs = res['techniques']
    tot = res['totals']
    n, said = tot.get('counted', len(techs)), percent.result(res)
    gmax = max(tot['max_groups'], 1)
    threat_scale = [{'value': v, 'name': f'{v} group{"s" if v != 1 else ""}'} for v in range(gmax, 0, -1)]
    vis_scale = [{'value': s['value'], 'name': s['name']} for s in reversed(score_scale(core, 'visibility'))]
    det_scale = [{'value': s['value'], 'name': s['name']} for s in reversed(score_scale(core, 'detection'))]
    order = [t['name'] for t in attack(core).tactics]
    # a technique has a cell under each of its tactics, as in the ATT&CK Navigator
    cells = [
        (tac, t)
        for tac in dict.fromkeys([*order, *(x for t in techs for x in tactics_of(t))])
        for t in techs
        if tac in tactics_of(t)
    ]
    row = lambda tac, t, **kw: {'id': t['id'], 'name': t['name'], 'tactic': tac, **kw}
    off = lambda t: 'not counted' if t.get('no_machines') else ''
    thr_rows = [row(tac, t, value=t['groups']) for tac, t in cells]
    vis_rows = [
        row(
            tac,
            t,
            value=(best or {}).get(t['id'], t['visibility']),
            marker=f"✎ auto {t['auto']}" if t['override'] else off(t),
        )
        for tac, t in cells
    ]
    ways = lambda t: f"{t['ways']['covered']} of {t['ways']['applicable']}" if t.get('ways') else ''
    det_rows = [row(tac, t, value=t['detection'], extra=ways(t), marker=off(t)) for tac, t in cells]
    silent = sum(1 for t in counted(techs) if no_rule(t))
    some = sum(1 for t in counted(techs) if t['detection'] <= 0 and t.get('limited'))
    where = 'below' if layout == 'print' else 'on the right'
    only = one_group(res)
    says = lambda text: '' if layout == 'print' else text  # in the report the text above the figure says it already
    return {
        'threat': svg(
            f'Threat profile: {only["name"]}' if only else 'Threat profile',
            ''
            if only and layout == 'print'  # the report says it in the text above the figure
            else f'{len(techs)} technique{"s" if len(techs) != 1 else ""} used by the threat.'
            if only
            else f'Colour = number of groups (legend {where}).'
            if layout == 'print'
            else f'{len(techs)} technique{"s" if len(techs) != 1 else ""} used by the threat; colour = number of groups (legend {where}).',
            thr_rows,
            threat_scale,
            't',
            gmax,
            'groups',
            layout=layout,
            plain=bool(only),
        ),
        'visibility': svg(
            '' if layout == 'print' else 'Visibility',
            says(f'Average visibility: {said["visibility"]} of the maximum score. ')
            + says(
                f'{tot["no_visibility"]} of {n} technique{"s" if n != 1 else ""} {"have" if tot["no_visibility"] != 1 else "has"} no visibility. '
            )
            + f'Colour = score{" on the best machine group" if best else ""} (legend {where}).',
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
            says(f'Average detection: {said["detection"]} of the maximum score. ')
            + says(
                f'{silent} of {n} technique{"s" if n != 1 else ""} {"have" if silent != 1 else "has"} no detection. '
            )
            + says(
                f'{some} more {"has a rule" if some == 1 else "have rules"} for some machines only. ' if some else ''
            )
            + f'Colour = score (legend {where}).',
            det_rows,
            det_scale,
            'd',
            5,
            'detection',
            '“2 of 6” in a cell = ways with a rule, of the counted ways of the technique.'
            if any(r['extra'] for r in det_rows)
            else '',
            layout=layout,
        ),
    }


def load_result(run_dir: str, core: str) -> dict:
    """The summary of a finished assessment run (output/assessment.json), in the current layout."""
    with open(os.path.join(run_dir, 'output', 'assessment.json')) as f:
        return _mark_no_ways(normalize(json.load(f), core), core)


def _mark_no_ways(res: dict, core: str) -> dict:
    """In a run with reviewed ways: the techniques MITRE lists no way for get 'no_ways', and res['ways'] how many can be reviewed
    ('of') and how many can not ('none'). Worked out when it is read; the files of a run stay as they are."""
    if not (res.get('ways') or {}).get('reviewed'):
        return res
    for t in res['techniques']:
        if not t.get('ways') and wy.none_listed(core, t['id']):
            t['no_ways'] = True
    if none := sum(1 for t in res['techniques'] if t.get('no_ways')):
        res['ways'] = {**res['ways'], 'none': none, 'of': len(res['techniques']) - none}
    return res


def next_steps(res: dict) -> dict:
    """'What to do next' from the results only. Techniques for machines the user has not registered are not in it."""
    techs = counted(res['techniques'])
    no_data = [t for t in techs if t['visibility'] == 0]
    seen = [t for t in techs if t['visibility'] > 0]
    add = Counter(m for t in no_data for m in t['missing'])
    # detected techniques with counted ways that no rule covers; one without a rule is in the point above already
    left = lambda t: t['ways']['applicable'] - t['ways']['covered'] if t.get('ways') else 0
    open_ways = [
        {**t, 'open': n, 'some': t['ways'].get('some', 0)} for t in seen if t['detection'] > 0 and (n := left(t))
    ]
    return {
        'no_data': no_data,
        'no_rule': [t for t in seen if no_rule(t)],
        'limited': [t for t in seen if t['detection'] <= 0 and t.get('limited')],
        'open_ways': open_ways,
        'unanswered': [t for t in techs if t.get('unanswered')],
        'add_sources': add.most_common(6),
    }
