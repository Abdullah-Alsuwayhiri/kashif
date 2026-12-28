"""Settings page."""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from ..engine.attack import attack
from ..engine.core import DamagedError, load_manifest, verify_core
from ..services import plugins
from .common import S, render
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/settings', response_class=HTMLResponse)
def settings_page(request: Request) -> Response:
    """The Settings page: CORE files, ATT&CK version and report preferences."""
    s = S()
    try:
        manifest = load_manifest(s.core)
    except (FileNotFoundError, DamagedError):
        manifest = None
    from ..storage import prefs

    return render(
        request,
        'settings.html',
        problems=verify_core(s.core),
        plugin_problems=plugins.problems(),
        sources=plugins.rule_sources(),
        manifest=manifest,
        attack_version=attack(s.core).version,
        prefs=prefs.load(s),
        saved=request.query_params.get('saved', ''),
    )


@router.post('/settings/reports')
def settings_reports(author_credit: str = Form('')) -> Response:
    """Save the report preferences."""
    from ..storage import prefs

    prefs.save(S(), report_author_credit=author_credit == 'on')
    return RedirectResponse('/settings?saved=reports#report-card', 303)
