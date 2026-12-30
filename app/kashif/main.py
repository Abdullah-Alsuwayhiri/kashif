"""Kashif web app: assembles the routers of every area, static files, the start-up warm-up and the
redirect for renamed items. The pages live in kashif/web, the logic in kashif/services."""

import logging
import os
import re
import threading
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from .engine import runs as runsmod
from .engine import warm
from .engine.core import verify_core
from .services import plugins, rule_sources
from .services.ext import runner
from .storage import items as itm
from .storage.repo import ChangedError, StoreError, UnreadableError
from .storage.store import drop_expired
from .web import (
    assess,
    assess_rules,
    common,
    coverage,
    datasources,
    forms,
    guard,
    home,
    items,
    parts,
    plugin_pages,
    reports,
    review,
    rules,
    run_again,
    runs,
    settings,
    sigma,
    tech_return,
    techniques,
    threats,
    ways,
)


def _clean_uploads(stop: threading.Event) -> None:
    """Uploads that were not confirmed go when their time is over, also while nobody opens a page."""
    while True:
        try:
            drop_expired(common.S())
        except OSError as e:
            log.warning('Old uploads could not be removed: %s', e.strerror)
        if stop.wait(3600):
            return


def _prepare() -> None:
    """What every first page needs, in the order in which it is needed: the map, then the published rules, and beside them ATT&CK for
    DeTT&CT's first calculation. The first page waits for the map (home.prepared), so nothing is loaded twice at the same time."""
    s = common.S()
    try:
        if not os.environ.get('KASHIF_NO_WARM'):
            home.prepare(s)
    except Exception as e:  # the page itself says what is wrong
        log.warning('The map could not be prepared: %s', type(e).__name__)
    finally:
        home.prepared.set()
    warm.start(s)
    if not os.environ.get('KASHIF_NO_WARM'):
        rule_sources.warm(s.core)


@asynccontextmanager
async def _lifespan(app_: FastAPI) -> AsyncIterator[None]:
    for run_id in runsmod.mark_interrupted(common.S()):
        log.warning('Run %s was interrupted by a stop or restart', run_id)
    runner.sweep()  # work folders of plugins that a sudden stop left behind
    home.prepared.clear()
    threading.Thread(target=_prepare, name='prepare', daemon=True).start()
    stop = threading.Event()
    threading.Thread(target=_clean_uploads, args=(stop,), name='old-uploads', daemon=True).start()
    yield
    stop.set()


# nothing leaves the machine: FastAPI's built-in OpenTelemetry stays off whatever the environment says
NO_TELEMETRY = {'auto_configure': False, 'tracing': False, 'metrics': False, 'logs': False}
app = FastAPI(
    title='Kashif', lifespan=_lifespan, docs_url=None, redoc_url=None, openapi_url=None, telemetry=NO_TELEMETRY
)
app.add_middleware(forms.BodyLimit)
app.mount('/static', StaticFiles(directory=os.path.join(common.PKG_DIR, 'static')), name='static')
plugins.load_all()

# Order matters where paths overlap: FastAPI serves the first route registered for a path.
ROUTERS = (
    *(datasources, home, coverage, threats, techniques, tech_return, assess, assess_rules),
    *(reports, runs, run_again, sigma, ways, review, rules, settings, items, parts, plugin_pages),
)
for r in ROUTERS:
    app.include_router(r.router)


@app.middleware('http')
async def _own_pages_only(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    no = guard.refusal(request.method, request.headers)
    if no:
        return PlainTextResponse(no[1], status_code=no[0])
    return await call_next(request)


@app.middleware('http')
async def _headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    resp = await call_next(request)
    for name, value in guard.HEADERS.items():
        resp.headers.setdefault(name, value)
    return resp


@app.middleware('http')
async def _no_stale_static(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    resp = await call_next(request)
    if request.url.path.startswith('/static/'):
        resp.headers['Cache-Control'] = 'no-cache'  # always revalidate (ETag), never use a stale copy
    return resp


RENAMED_PATH = re.compile(r'^/(datasources|threats|techniques|reports)/([a-z0-9][a-z0-9_\-.]{1,126})(/.*)?$')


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


@app.exception_handler(RequestValidationError)
async def _incomplete(request: Request, exc: RequestValidationError) -> Response:
    """An address or a form without something it needs, for example an upload without a file."""
    if not _wants_html(request):
        errors = [
            {k: v for k, v in e.items() if k not in ('input', 'ctx')} for e in exc.errors()
        ]  # what was sent is not repeated
        return await request_validation_exception_handler(request, RequestValidationError(errors))
    names = list(dict.fromkeys(str(e['loc'][-1]) for e in exc.errors() if e.get('loc')))
    file = 'file' in names
    return _error_page(
        request, 422, 'Choose a file first.' if file else f'Missing or not usable: {", ".join(names)}.' if names else ''
    )


@app.exception_handler(ChangedError)
async def _changed_meanwhile(request: Request, exc: ChangedError) -> Response:
    """Two windows saved the same thing at the same moment, on a page that has no message of its own for it."""
    if _wants_html(request):
        return _error_page(request, 409, str(exc))
    return PlainTextResponse(str(exc), status_code=409)


@app.exception_handler(UnreadableError)
async def _unreadable(request: Request, exc: UnreadableError) -> Response:
    """A file of the data folder that cannot be used: the page says which and why, and gives it back or deletes it."""
    log.warning('%s/%s cannot be read: %s', exc.folder, exc.name, exc.why)
    if not _wants_html(request):
        return PlainTextResponse(str(exc), status_code=422)
    k = itm.KINDS.get(exc.folder) or {'one': 'file', 'list': '/', 'label': 'Home'}
    return common.render(request, 'unreadable.html', status_code=422, folder=exc.folder, bad=exc, k=k)


@app.exception_handler(StoreError)
async def _store_error(request: Request, exc: StoreError) -> Response:
    """The data folder could not be used; the message says why."""
    log.error('%s %s: %s', request.method, request.url.path, exc)
    if _wants_html(request):
        return _error_page(request, 503, str(exc))
    return PlainTextResponse(str(exc), status_code=503)


@app.exception_handler(Exception)
async def _server_error(request: Request, exc: Exception) -> Response:
    """Unexpected errors: logged with the traceback; the browser gets a plain page, never a stack trace."""
    log.exception('Unhandled error on %s %s', request.method, request.url.path)
    if _wants_html(request):
        try:
            damaged = verify_core(common.S().core)
        except Exception:
            damaged = []
        return _error_page(request, 500, '', damaged)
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
    'other-reports': 'Other reports',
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
    413: ('Too large', 'Kashif did not take what was sent.'),
    422: ('Something is missing', 'Go back, complete the page and try again. Nothing was saved.'),
    503: ('The data folder cannot be used', 'Kashif could not read or write its data folder.'),
    409: ('Nothing was saved', 'Go back, open the page again and repeat your change.'),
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


def _error_page(request: Request, code: int, detail: str, damaged: Sequence[str] = ()) -> Response:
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
            problems=damaged,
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
