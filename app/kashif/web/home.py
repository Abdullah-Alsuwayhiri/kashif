"""Home page and health check."""

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from starlette.responses import Response

from ..engine.core import verify_core
from ..services import datasources as dsf
from ..services import myrules as mr
from ..services import overview
from ..services import samples as smp
from .common import S, all_rules, my_rules, render, rstore, store
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/healthz', response_class=PlainTextResponse)
def healthz() -> Response:
    """Health check: 'ok', or the CORE problems with status 500."""
    problems = verify_core(S().core)
    return PlainTextResponse(
        'ok' if not problems else 'core problems:\n' + '\n'.join(problems), status_code=200 if not problems else 500
    )


@router.get('/', response_class=HTMLResponse)
def home_v2(request: Request) -> Response:
    """The home page: setup state, recent work and the main choices."""
    s = S()
    sample = smp.status(s)
    all_sets = dsf.file_rows(store(), smp.datasource_name(S()))
    # count the user's own items only; the sample is counted apart
    sample_ds = smp.datasource_name(s)
    sets = [x for x in all_sets if x['name'] != sample_ds]
    ready = [x for x in sets if x['filled']]
    keys = smp.rule_keys(s)
    rules = all_rules()
    old_sample = sum(1 for r in rules if mr.is_sample(r, keys))  # a sample from before rule sets existed
    sample_rules = old_sample + len(my_rules(smp.rule_set(s) or ''))
    env = {
        'sets': len(sets),
        'ready': len(ready),
        'not_scored': len(sets) - len(ready),
        'empty_sets': [x['name'] for x in sets if not x['filled']],
        'rules': len(rules) - old_sample,
        'sample_rules': sample_rules,
        'sample_sets': len(all_sets) - len(sets),
        'reports': len(rstore().list()),
    }
    return render(
        request,
        'home.html',
        problems=verify_core(s.core),
        env=env,
        recent=overview.recent_work(S()),
        sample=sample,
        setup=not ready and not sample,
    )
