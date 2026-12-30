"""Settings page."""

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from .. import edition as ed
from ..engine.attack import attack
from ..engine.core import DamagedError, load_manifest, verify_core
from ..services import plugins
from ..services import samples as smp
from .common import S, links, render
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/settings', response_class=HTMLResponse)
def settings_page(request: Request) -> Response:
    """The Settings page: CORE files, ATT&CK version and report preferences."""
    return page(request)


def page(request: Request, status_code: int = 200, program_problem: str = '') -> Response:
    """The page, also after the approval of a plugin was refused (program_problem says why)."""
    s = S()
    try:
        manifest = load_manifest(s.core)
    except (FileNotFoundError, DamagedError):
        manifest = None
    from ..storage import prefs

    return render(
        request,
        'settings.html',
        status_code=status_code,
        program_problem=program_problem,
        problems=verify_core(s.core),
        plugin_problems=plugins.problems(),
        sources=plugins.rule_sources(),
        manifest=manifest,
        attack_version=attack(s.core).version,
        prefs=prefs.load(s),
        saved=request.query_params.get('saved', ''),
    )


@router.get('/more', response_class=HTMLResponse)
def more_page(request: Request) -> Response:
    """Everything that has no place of its own in the navigation."""
    on, to = ed.features(), links(request)
    groups = [
        (
            '',
            [
                ('/settings', 'Settings', 'Appearance, edition, reports, data, plugins'),
                ('/trash', 'Deleted items', 'Restore or delete permanently'),
                ('/settings#about', 'About', 'Version, credits, licences'),
            ],
        ),
        (
            'For experts',
            [
                ('/runs', 'Runs', 'Calculations with files and commands'),
                ('/techniques', 'Score files', 'Visibility and scores of each technique'),
                ('/expert/export', 'Export', 'Layer files (JSON) for ATT&CK Navigator'),
                *(
                    [(to['navigator'], 'Open in Navigator ↗', 'ATT&CK Navigator, on this machine.')]
                    if on['navigator']
                    else []
                ),
                *([(to['editor'], 'DeTT&CT Editor ↗', 'Log sources and score files')] if on['editor'] else []),
            ],
        ),
    ]
    return render(request, 'more.html', groups=groups, sample=smp.status(S()))


@router.post('/settings/reports')
def settings_reports(author_credit: str = Form('')) -> Response:
    """Save the report preferences."""
    from ..storage import prefs

    prefs.save(S(), report_author_credit=author_credit == 'on')
    return RedirectResponse('/settings?saved=reports#report-card', 303)
