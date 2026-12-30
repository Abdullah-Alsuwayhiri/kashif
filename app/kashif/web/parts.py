"""/parts: every part a page is made of, with invented content, in light, in dark and at phone width."""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from .common import render

router = APIRouter()

GROUPS = ('workstations', 'servers', 'kiosks')
DIMENSIONS = ('Device completeness', 'Data field completeness', 'Timeliness', 'Consistency', 'Retention')


def _per_group(*values: object) -> list:
    return [list(x) for x in zip(GROUPS, values, strict=True)]


def _rule(score: int, *names: tuple[str, str]) -> dict:
    return {'score': score, 'rules': names}


def _ways(covered: int, all_: int, open_: int = 0) -> dict:
    return {'covered': covered, 'all': all_, 'open': open_, 'answered': not open_}


def _quality(*scores: int | None) -> list:
    return [list(x) for x in zip(DIMENSIONS, scores, strict=True)]


# the invented lab of the tests: its techniques, rules and machine groups. One value for all, then one per machine group.
PS, DUMP = ('SIEM', 'PowerShell in-memory'), ('EDR', 'LSASS memory dump')
ONE = {
    'name': ('T1059.001', 'PowerShell'),
    **{'visibility': 3, 'detection': 3, 'rule_score': _rule(3, PS), 'ways': _ways(1, 4)},
    **{'quality': _quality(3, 3, 3, 3, 3), 'attack_groups': 2, 'published': 12, 'count': 7},
}
EACH = {
    'name': ('T1003.001', 'LSASS Memory'),
    'visibility': _per_group(4, 1, None),
    'detection': _per_group(4, 0, None),
    'rule_score': _per_group(_rule(4, DUMP), _rule(0, DUMP), None),
    'ways': _per_group(_ways(1, 1), _ways(0, 1), _ways(0, 1, 1)),
    'quality': _per_group(_quality(4, 4, 5, 3, 2), _quality(3, 2, 3, 3, 1), _quality(None, None, 3, None, None)),
    **{'attack_groups': _per_group(3, 1, 0), 'published': _per_group(9, 1, 0), 'count': _per_group(12, 3, 0)},
}


LOOKS = ('v4 watch', 'v3 watch', 'v2 records', 'v2 unsaved', 'v2 ', 'v1 ', 'vp watch', 'v0 cannot', 'v0 ')
FIELD = [
    {
        'tactic': 'Execution',
        'count': len(LOOKS),
        'cells': [
            {'id': f'T00{i:02d}', 'name': 'Invented technique', 'ground': g, 'rule': r, 'says': 'Its state in words.'}
            for i, (g, r) in enumerate(x.split(' ') for x in LOOKS)
        ],
    }
]
COUNTS = {'dark': 2, 'some': 1, 'seen': 6, 'watch': 3, 'records': 1, 'unsaved': 1, 'cannot': 1}


# in a result and in step 2: seen, seen on some machine groups only (the number is DeTT&CT's for all together, also 0), in the dark; then the
# cells of a threat, darker = more of its groups use it
_CELLS = (('v4', 3, 4), ('vp b2', 0, 2), ('vp b0', -1, 0), ('v0', -1, 0), ('g1', None, None), ('g3', None, None))
THREAT = [
    {
        'tactic': 'Execution',
        'count': len(_CELLS),
        'cells': [
            {
                'id': f'T00{i:02d}',
                'name': 'Invented technique',
                'ground': g,
                'score': s,
                'number': n,
                'says': 'Its state in words.',
            }
            for i, (g, s, n) in enumerate(_CELLS)
        ],
    }
]


@router.get('/parts', response_class=HTMLResponse)
def parts_page(request: Request) -> HTMLResponse:
    return render(request, 'parts.html', one=ONE, each=EACH, groups=GROUPS, field=FIELD, threat=THREAT, counts=COUNTS)
