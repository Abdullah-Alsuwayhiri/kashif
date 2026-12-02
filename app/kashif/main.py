"""Kashif web app: assembles the routers of every area, static files, the start-up warm-up and the
redirect for renamed items. The pages live in kashif/web, the logic in kashif/services."""

import logging
import os
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from .engine import warm
from .services import plugins
from .storage import items as itm
from .web import (
    assess,
    common,
    coverage,
    datasources,
    home,
    items,
    reports,
    rules,
    runs,
    settings,
    sigma,
    techniques,
    threats,
)


@asynccontextmanager
async def _lifespan(app_: FastAPI) -> AsyncIterator[None]:
    warm.start(common.S())
    yield


app = FastAPI(title='Kashif', lifespan=_lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount('/static', StaticFiles(directory=os.path.join(common.PKG_DIR, 'static')), name='static')
plugins.load_from_env()

# Order matters where paths overlap: FastAPI serves the first route registered for a path.
for r in (datasources, home, coverage, threats, techniques, assess, reports, runs, sigma, rules, settings, items):
    app.include_router(r.router)


@app.middleware('http')
async def _no_stale_static(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    resp = await call_next(request)
    if request.url.path.startswith('/static/'):
        resp.headers['Cache-Control'] = 'no-cache'  # always revalidate (ETag), never use a stale copy
    return resp


RENAMED_PATH = re.compile(r'^/(datasources|threats|techniques|reports)/([a-z0-9][a-z0-9_\-]{1,62})(/.*)?$')


@app.exception_handler(StarletteHTTPException)
async def _renamed_items_still_open(request: Request, exc: StarletteHTTPException) -> Response:
    """Old links (from runs, reports, bookmarks) to a renamed item open the new name."""
    if exc.status_code == 404:
        m = RENAMED_PATH.match(request.url.path)
        if m:
            s = common.S()
            new = itm.resolve(s, m.group(1), m.group(2))
            if new and itm.exists(s, m.group(1), new):
                q = ('?' + request.url.query) if request.url.query else ''
                return RedirectResponse(f'/{m.group(1)}/{new}{m.group(3) or ""}{q}', status_code=307)
    if _wants_html(request):
        return _error_page(request, exc.status_code, str(exc.detail or ''))
    return await http_exception_handler(request, exc)


@app.exception_handler(Exception)
async def _server_error(request: Request, exc: Exception) -> Response:
    """Unexpected errors: logged with the traceback; the browser gets a plain page, never a stack trace."""
    log.exception('Unhandled error on %s %s', request.method, request.url.path)
    if _wants_html(request):
        return _error_page(request, 500, '')
    return Response('Internal Server Error', status_code=500, media_type='text/plain')


log = logging.getLogger('kashif')

AREAS = {
    'datasources': 'Log sources',
    'rules': 'Detection rules',
    'threats': 'Threat scenarios',
    'techniques': 'Technique files',
    'assess': 'Threat assessment',
    'coverage': 'Coverage',
    'reports': 'Reports',
    'runs': 'Runs',
    'sigma': 'Sigma suggestions',
    'settings': 'Settings',
}
MESSAGES = {
    404: (
        'Page not found',
        'There is nothing at this address. The item may have been renamed, deleted or moved '
        'to the Trash (Settings → Trash), or the link is mistyped.',
    ),
    405: ('Not allowed', 'This address does not accept that kind of request.'),
    500: (
        'Something went wrong',
        'Kashif hit an unexpected error while preparing this page. Your data was not '
        'changed by it. Try again; if it keeps happening, the app log has the details '
        '(docker compose logs kashif).',
    ),
}


def _wants_html(request: Request) -> bool:
    """Browsers get a page; scripts, polling calls and static files keep the plain JSON/text answer."""
    return 'text/html' in request.headers.get('accept', '') and not request.url.path.startswith('/static/')


def _error_page(request: Request, code: int, detail: str) -> Response:
    """Friendly error page in the app layout, with a link back to the area the address belongs to."""
    heading, message = MESSAGES.get(code, ('Request not completed', 'Kashif could not complete this request.'))
    area = request.url.path.strip('/').split('/')[0]
    back_url, back_label = (f'/{area}', AREAS[area]) if area in AREAS else ('/', 'Home')
    shown = detail if code != 500 and detail and detail not in ('Not Found', heading) else ''
    try:
        return common.render(
            request,
            'error.html',
            status_code=code,
            code=code,
            heading=heading,
            message=message,
            detail=shown,
            back_url=back_url,
            back_label=back_label,
        )
    except Exception:  # the layout itself failed: still answer with a readable page
        log.exception('Error page could not be rendered')
        return HTMLResponse(
            f'<!doctype html><title>{heading}</title><h1>{heading}</h1><p>{message}</p>'
            '<p><a href="/">Go to Home</a></p>',
            status_code=code,
        )
