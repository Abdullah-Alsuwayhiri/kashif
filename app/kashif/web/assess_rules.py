"""Threat assessment, step 3: which rule set does this assessment use?"""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..services import rulesets
from ..services import wizard as wz
from . import common
from .assess import _wz, _wz_ctx, rule_sets_for
from .common import S, render
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/assess/{aid}/rules', response_class=HTMLResponse)
def assess_rules(request: Request, aid: str, errors: list[str] | None = None, status_code: int = 200) -> Response:
    """Step 3: pick the rule set of this assessment."""
    doc = _wz(aid)
    if not doc.get('techniques'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    return render(
        request,
        'wz_rules.html',
        status_code=status_code,
        **rule_sets_for(doc),
        errors=errors or [],
        **_wz_ctx(aid, doc, 'detection'),
    )


@router.post('/assess/{aid}/rules', response_class=HTMLResponse)
def assess_rules_pick(request: Request, aid: str, set_name: str = Form('', alias='set')) -> Response:
    """Step 3: use the chosen rule set; its own scores are shown next."""
    doc = _wz(aid)
    if not doc.get('techniques'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    if set_name not in [x['name'] for x in rulesets.listing(S())]:
        return assess_rules(request, aid, errors=['Choose a rule set.'], status_code=422)
    doc.pop('rules_deleted', None)
    started = wz.use_rules(S(), aid, doc, set_name, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/' + ('logs?then=detection' if started else 'detection'), status_code=303)
