"""Threat assessment, step 3: which rule set does this assessment use?"""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..services import rulesets
from ..services import techfiles as tf
from ..services import ways as wy
from ..services import wizard as wz
from . import common
from .assess import _wz, _wz_ctx
from .common import S, render, tfstore
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/assess/{aid}/rules', response_class=HTMLResponse)
def assess_rules(request: Request, aid: str, errors: list[str] | None = None, status_code: int = 200) -> Response:
    """Step 3: pick the rule set of this assessment."""
    doc = _wz(aid)
    if not doc.get('techniques'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    sets = rulesets.listing(S())
    chosen, gone = rulesets.chosen(S(), doc), rulesets.deleted(S(), doc)
    for x in sets:  # which sets already have scores for these log sources (scores are made per set)
        file = rulesets.technique_file(doc['datasource'], x['name'])
        x['ways'] = wy.summary(
            S().core, rulesets.read_ways(S(), x['name']), rulesets.env(S(), x['name'], doc['datasource'])
        )
        x['saved'] = tf.saved_scores(tfstore().read(file)) if tfstore().exists(file) else 0
    return render(
        request,
        'wz_rules.html',
        status_code=status_code,
        sets=sets,
        chosen=chosen,
        suggested=('', '') if chosen or gone else _suggested(doc, sets),
        rules_deleted=gone,
        errors=errors or [],
        **_wz_ctx(aid, doc, 'detection'),
    )


def _suggested(doc: dict, sets: list[dict]) -> tuple[str, str]:
    """(set, why) to preselect: the one used last with these log sources, else the only one that has rules ('' = neither).
    Only a suggestion: nothing is chosen before the user presses the button."""
    names = {x['name'] for x in sets if not x['sample']}
    for a in wz.listing(S()):  # most recently changed first
        if a['doc'].get('datasource') == doc['datasource'] and a['doc'].get('rules') in names:
            return a['doc']['rules'], 'used last with these log sources'
    filled = [x['name'] for x in sets if x['rules'] and not x['sample']]
    return (filled[0], 'the only one with rules') if len(filled) == 1 else ('', '')


@router.post('/assess/{aid}/rules', response_class=HTMLResponse)
def assess_rules_pick(request: Request, aid: str, set_name: str = Form('', alias='set')) -> Response:
    """Step 3: use the chosen rule set; its own scores are shown next."""
    doc = _wz(aid)
    if not doc.get('techniques'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    if set_name not in [x['name'] for x in rulesets.listing(S())]:
        return assess_rules(request, aid, errors=['Pick one of your rule sets.'], status_code=422)
    doc.pop('rules_deleted', None)
    started = wz.use_rules(S(), aid, doc, set_name, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/' + ('logs?then=detection' if started else 'detection'), status_code=303)
