"""Home page (the map) and health check."""

import datetime as dt
import threading
from collections.abc import Iterable, Mapping
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.responses import Response

from ..config import Settings
from ..engine import runs as runsmod
from ..engine.core import verify_core
from ..services import datasources as dsf
from ..services import lightmap, overview, review, rulesets, states, words
from ..services import samples as smp
from ..storage import prefs
from . import run_again
from .common import S, check_ds_name, my_rules, render, rulestore, store
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)
prepared = threading.Event()  # not set = the start-up is loading the map now (main._prepare)
prepared.set()


def prepare(s: Settings) -> None:
    """Load what the first page needs, before somebody asks for it: ATT&CK and the map of Home."""
    kept = prefs.load(s)
    logs, rules = lightmap.pair(s, kept['home_logs'], kept['home_rules'])
    _map(lightmap.find(s, logs), logs, rules)


@router.get('/healthz', response_class=PlainTextResponse)
def healthz() -> Response:
    """Health check: 'ok', or the CORE problems with status 500."""
    problems = verify_core(S().core)
    return PlainTextResponse(
        'ok' if not problems else 'core problems:\n' + '\n'.join(problems), status_code=200 if not problems else 500
    )


@router.get('/', response_class=HTMLResponse)
def home_v2(request: Request) -> Response:
    """The map: what the logs show and what the rules watch. It reads what was calculated; it starts nothing."""
    prepared.wait(60)
    return home(request)


def home(request: Request, status_code: int = 200, problems: Iterable[str] = ()) -> Response:
    """The page, also after something went wrong (problems)."""
    s = S()
    kept = prefs.load(s)
    logs, rules = lightmap.pair(s, kept['home_logs'], kept['home_rules'])
    ctx = {
        'problems': [*problems, *verify_core(s.core)],
        'logs': logs,
        'rules': rules,
        'found': lightmap.find(s, logs),
        'sample': smp.status(s),
        'sample_gone': smp.removed(s) if request.query_params.get('removed') else None,
        'next': [],
    }
    ctx.update(_map(ctx['found'], logs, rules))
    return render(request, 'home.html', status_code=status_code, **ctx)


def _map(found: lightmap.Found, logs: str, rules: str) -> dict:
    """The mode of the page and everything it needs from the map."""
    s = S()
    if not logs:
        steps = [
            _step('Log sources', '/datasources/new', 'Add'),
            _step('Rules', '/rules', 'Add'),
            _step('Assessment of a threat', '/assessments', 'Open'),
        ]
        return {'mode': 'day_one', 'field': lightmap.plain(s.core), 'next': steps}
    st = store()
    text = st.read(logs)
    names = {'logs': st.list(), 'rules': [x['name'] for x in rulesets.listing(s)] or [rules]}
    out: dict = {'choice': names if len(names['logs']) > 1 or len(names['rules']) > 1 else None}
    if found.working:
        out['prog'] = runsmod.progress(runsmod.Run(s, found.working['id']))
    if not found.done:
        filled = lightmap.has_quality(text)
        out['mode'] = 'uncalculated' if filled else 'empty'
        out['field'] = lightmap.can_happen(s.core, text)
        out['about_seconds'] = _last_time()
        if not filled:
            out['next'] = [_step(f'Quality scores missing: {logs}', f'/datasources/{logs}', 'Open')]
        return out
    of_set = my_rules(rules)
    view = lightmap.view(s, found.done, of_set)
    now = states.of_view(view, of_set)
    rows = lightmap.rows(s.core, view, now, of_set)
    field = lightmap.field_of(s.core, rows)
    counts = states.count(now.values())
    out.update(
        mode='now' if found.fits else 'old',
        field=field,
        counts=counts,
        logs_now=dsf.review_state(text),
        day=day(found.done),
        about_seconds=_seconds(found.done),
        by_hand=lightmap.by_hand(s, logs, rules),
    )
    if found.fits:
        out['next'] = _next(logs, rules, rows, counts, of_set, found.done['id'])
    return out


def _step(fact: str, url: str = '', action: str = '') -> dict:
    return {'fact': fact, 'url': url, 'action': action}


def _next(logs: str, rules: str, rows: list, counts: Mapping, of_set: list[dict], run_id: str) -> list[dict]:
    """At most three things to do, each with its number. The order is fixed: logs, rules and their ways."""
    out = []
    if best := lightmap.best_log(rows):
        out.append(_step(f'Add log: {best[0]}', f'/datasources/{logs}?add={quote(best[0])}&then=/#here', 'Add'))
    if not of_set:
        out.append(_step('Rules: none', f'/rules?set={rules}', 'Add'))
    elif wait := _unanswered(rules):
        out.append(
            _step(
                f'Ways not reviewed: {wait[0]} ({wait[1]})', f'/rules/review?set={rules}&threat=a:{wait[2]}', 'Review'
            )
        )
    if of_set and (none := counts['no_rule']):
        url = f'/coverage/result/{run_id}?rules={rules}&show=no_rule&order=groups'
        out.append(_step(f'{words.NO_RULE.label}: {none}', url, 'Show'))
    return out[:3]


def _unanswered(rules: str) -> tuple[int, str, str] | None:
    """(how many techniques wait for an answer, title, id) of the newest assessment made with this rule set."""
    s = S()
    if not (last := overview.last_threat(s, rules)):
        return None
    todo = review.of_set(s, rules, only=last['ids'])
    n = len(todo['quick']) + len(todo['choice'])
    return (n, last['title'], last['id']) if n else None


def day(meta: Mapping) -> str:
    """The day of a run in words: 29 Dec 2026."""
    return words.day(meta['created_local'])


def _seconds(meta: Mapping) -> int:
    """How long a run took; 0 = not known."""
    try:
        return round(
            (dt.datetime.fromisoformat(meta['finished']) - dt.datetime.fromisoformat(meta['created'])).total_seconds()
        )
    except (KeyError, TypeError, ValueError):
        return 0


def _last_time() -> int:
    return next((n for m in runsmod.list_runs(S(), 'coverage') if m['status'] == 'done' and (n := _seconds(m))), 0)


# ---------------------------------------------------------------- the two buttons
@router.post('/map/calculate', response_class=HTMLResponse)
def map_calculate(logs: Annotated[str, Form()]) -> Response:
    """Calculate the map of one set of log sources. One run at a time, and none when the map fits already."""
    check_ds_name(logs)
    if not store().exists(logs):
        raise HTTPException(404, 'Unknown log sources.')
    if not lightmap.find(S(), logs).fits:
        head, text = store().current(logs)
        if lightmap.has_quality(text):
            run_again.coverage(logs, head, text, '')
    prefs.save(S(), home_logs=logs)
    return RedirectResponse('/', status_code=303)


@router.post('/map/pair', response_class=HTMLResponse)
def map_pair(logs: Annotated[str, Form()] = '', rules: Annotated[str, Form()] = '') -> Response:
    """Show another set of log sources or another rule set on Home. Kashif remembers it."""
    known = {
        'home_logs': logs if store().exists(logs) else '',
        'home_rules': rules if rulestore().exists(rules) else '',
    }
    prefs.save(S(), **known)
    return RedirectResponse('/', status_code=303)
