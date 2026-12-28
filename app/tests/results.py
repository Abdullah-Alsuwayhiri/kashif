"""A small assessment result, made without a run: for tests of the texts, the matrices and the report."""

from kashif.services import assessment as asm
from kashif.services import ways as wy


def technique(tid, vis=2, det=2, ways=(), **kw):
    """ways = one entry per way: a rule's name, '' (no rule), 'na' or ('other', way it repeats)."""
    out = {
        'id': tid,
        'name': f'Name of {tid}',
        'tactic': 'Execution',
        'tactic_order': 3,
        'groups': 1,
        'visibility': vis,
        'auto': vis,
        'override': False,
        'override_reason': '',
        'detection': det,
        'basis': ['SIEM: Rule'] if det > 0 else [],
        'det_comment': '',
        'available': ['Process Creation'],
        'missing': [] if vis else ['Command Execution'],
        'in_file': True,
        **kw,
    }
    if ways:
        rows = []
        for i, w in enumerate(ways, 1):
            choice = 'na' if w == 'na' else 'other' if isinstance(w, tuple) else 'rule' if w else 'none'
            row = {'way': f'way {i}', 'own': False, 'choice': choice, 'rules': [w] if choice == 'rule' else []}
            rows.append(row | ({'repeats': w[1]} if choice == 'other' else {}))
        counted = [r for r in rows if r['choice'] in ('rule', 'none')]
        covered = [r for r in counted if r['choice'] == 'rule']
        out['ways'] = {
            'covered': len(covered),
            'applicable': len(counted),
            'not_counted': len(rows) - len(counted),
            'list': rows,
            'text': '',
        }
    return out


def result(techs, groups=('paper-report',)):
    """The result of a threat with these techniques; every group uses all of them."""
    techs = [{**t, 'groups': len(groups)} for t in techs]
    totals, per_tactic = asm._summary(techs, [], len(groups))
    return {
        'totals': totals,
        'techniques': techs,
        'outside': [],
        'per_tactic': per_tactic,
        'groups': [{'name': g, 'source': '', 'techniques': len(techs), 'enabled': True} for g in groups],
        'missing_sources': [('Command Execution', 1)] if any(t['missing'] for t in techs) else [],
        **({'ways': wy.totals(techs)} if any(t.get('ways') for t in techs) else {}),
    }
