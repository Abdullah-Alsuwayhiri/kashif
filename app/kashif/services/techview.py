"""What is known about each technique on each machine group, read from files that exist: nothing is calculated, written or started here.

Given the technique file of a run, the machine groups of its log sources, the data-source layer of the same run (or nothing) and a
rule set (or nothing). It does not care which run made the file: the map gives it the file of the map's run (visibility from the logs
alone), the results of an assessment give it the file of that assessment.

A score is always the one in DeTT&CT's file. A machine group without a score has None, never a 0 that DeTT&CT did not give."""

import json
from collections.abc import Iterable, Mapping

from ..engine.attack import attack
from . import machines, myrules
from . import techfiles as tf
from .coverage import DETTECT_SUFFIX, objects_for
from .numbers import dettect_score

ALL = 'all'  # the name of the only group when the log sources name none


def view(
    core: str,
    tech_text: str,
    groups: list[machines.Machines],
    layer_path: str = '',
    rules: Iterable[dict] | None = None,
) -> dict:
    """{'machine_groups': [names], 'techniques': [technique], 'cannot_happen': number of the others}

    technique = {'id', 'visibility' and 'detection' (DeTT&CT's score for all groups together; None = it gave none), 'groups': [
        {'group', 'visibility': {'score' (None = DeTT&CT has none for this group), 'by_hand'},
         'detection': {'saved': False} or {'saved': True, 'score', 'by_hand'},
         'from_rules': None or {'score' (the highest of the rules that reach this group; -1 = they have none), 'rules': [[tool, name]]},
         'logs': {'known': False} or {'known': True, 'needed': [...], 'collected': [...]}}]}

    Only techniques that can happen on one of the groups, each with exactly those groups."""
    att = attack(core)
    here = groups or [machines.Machines(ALL, frozenset())]
    in_file = {t['technique_id']: t for t in tf.load(tech_text).get('techniques') or []}
    logs = layer_logs(layer_path) if layer_path else None
    named: dict[str, list[dict]] = {}
    for r in rules or []:
        for tid in dict.fromkeys(r.get('techniques') or []):
            named.setdefault(tid, []).append(r)
    out, cannot = [], 0
    for tid, info in att.techniques.items():
        names = machines.about(here, info['platforms'])
        if not names:
            cannot += 1
            continue
        t, mine = in_file.get(tid) or {}, named.get(tid, [])
        out.append(
            {
                'id': tid,
                'visibility': _score(t.get('visibility')),
                'detection': _score(t.get('detection')),
                'groups': [
                    {
                        'group': g,
                        'visibility': _visibility(t, g),
                        'detection': _detection(t, g, from_rules := _from_rules(mine, g)),
                        'from_rules': from_rules,
                        'logs': _logs(logs, tid, g),
                    }
                    for g in names
                ],
            }
        )
    return {'machine_groups': [g.name for g in here], 'techniques': out, 'cannot_happen': cannot}


def with_rules(view: Mapping, rules: Iterable[dict]) -> dict:
    """The same view with the rules of another moment: from_rules is worked out again, every score from the logs stays."""
    named: dict[str, list[dict]] = {}
    for r in rules:
        for tid in dict.fromkeys(r.get('techniques') or []):
            named.setdefault(tid, []).append(r)
    out = []
    for t in view['techniques']:
        mine = named.get(t['id'], [])
        out.append({**t, 'groups': [{**g, 'from_rules': _from_rules(mine, g['group'])} for g in t['groups']]})
    return {**view, 'techniques': out}


def _score(objects: list[dict] | None) -> int | None:
    """DeTT&CT's one score for these entries (numbers.dettect_score), None when none of them has a score."""
    n = dettect_score((tf.current(o).get('score') for o in objects or []), -1)
    return None if n < 0 else n


def _visibility(technique: Mapping, group: str) -> dict:
    entries = objects_for(technique.get('visibility'), group)
    return {'score': _score(entries), 'by_hand': any(map(tf.is_manual, entries))}


def _from_rules(rules: list[dict], group: str) -> dict | None:
    """The score of the rules that reach this group: what step 3 fills in for it. A rule with the score -1 ("None") gives no score there
    (myrules.by_group); when no other rule reaches the group, the score here is -1: a rule, and no score on it."""
    on = [r for r in rules if myrules.covers(r, [group])]
    if not on:
        return None
    on = [r for r in on if int(r['score']) >= 0] or on
    return {'score': max(int(r['score']) for r in on), 'rules': [[r.get('system') or '', r['name']] for r in on]}


def _detection(technique: Mapping, group: str, from_rules: dict | None) -> dict:
    """Saved = somebody pressed Save; the entry a technique file is generated with has no date and the score -1."""
    entries = [
        o
        for o in objects_for(technique.get('detection'), group)
        if tf.current(o).get('date') or tf.current(o).get('score', -1) != -1
    ]
    if not entries:
        return {'saved': False}
    score = dettect_score((tf.current(o).get('score') for o in entries), -1)
    return {'saved': True, 'score': score, 'by_hand': score != (from_rules or {}).get('score', -1)}


def _logs(logs: dict | None, tid: str, group: str) -> dict:
    if logs is None:
        return {'known': False}
    per_group = logs.get(tid, {})
    needed, collected = per_group.get(group.casefold()) or per_group.get(ALL) or (set(), set())
    return {'known': True, 'needed': sorted(needed), 'collected': sorted(collected & needed)}


def layer_logs(layer_path: str) -> dict[str, dict[str, tuple[set[str], set[str]]]]:
    """{technique: {machine group in lower case: (needed, collected log sources)}} from DeTT&CT's data-source layer, which has one part per
    machine group. coverage.layer_sources reads the same lists for all groups together."""
    with open(layer_path) as f:
        layer = json.load(f, strict=False)
    listed = lambda value: [x.strip() for x in str(value).split(',') if x.strip() and x.strip() != '-']
    out: dict = {}
    for t in layer['techniques']:
        parts = [{}]
        for m in t.get('metadata') or []:
            if m.get('divider'):
                parts.append({})
            elif 'name' in m:
                parts[-1][m['name']] = m.get('value', '')
        for p in filter(None, parts):
            source = lambda name, p=p: {x.replace(DETTECT_SUFFIX, '') for x in listed(p.get(name, ''))}
            logs = source('ATT&CK data sources') | source('DeTT&CT data sources'), source('Available data sources')
            for g in listed(p.get('Applicable to', ALL)):
                out.setdefault(t['techniqueID'], {})[g.casefold()] = logs
    return out
