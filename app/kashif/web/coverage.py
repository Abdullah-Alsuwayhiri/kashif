"""Log coverage pages: check one log-source set against all of ATT&CK."""

import json
import os

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..services import datasources as dsf
from ..services import lightmap, rule_sources, states, words
from ..storage import prefs
from . import run_again
from .common import S, check_ds_name, get_run, my_rules, navigator_url, render, store
from .forms import PageRoute
from .home import day

router = APIRouter(route_class=PageRoute)


# ---------------------------------------------------------------- C: coverage
@router.get('/coverage', response_class=HTMLResponse)
def coverage_page(request: Request, file: str = '') -> Response:
    """Log coverage: pick a log-source set (and system) to check against ATT&CK."""
    return render(
        request,
        'coverage.html',
        files=dsf.file_rows(store(), history=False),
        chosen=file,
        runs=runsmod.list_runs(S(), 'coverage'),
    )


@router.post('/coverage', response_class=HTMLResponse)
def coverage_start(request: Request, file: str = Form(...), system: str = Form('')) -> Response:
    """Start a coverage run for one log-source set."""
    check_ds_name(file)
    st = store()
    if not st.exists(file):
        raise HTTPException(404, 'Unknown data-source file')
    head, text = st.current(file)
    if not next((f for f in dsf.file_rows(store(), history=False) if f['name'] == file), {}).get('filled'):
        return render(
            request,
            'coverage.html',
            status_code=422,
            files=dsf.file_rows(store(), history=False),
            chosen=file,
            runs=runsmod.list_runs(S(), 'coverage'),
            errors=[f'No quality scores: {file}'],
        )
    systems = [str(x.get('applicable_to')) for x in dsf.load(text).get('systems') or []]
    if system and system not in systems:
        raise HTTPException(400, 'Unknown system for this file')
    run = run_again.coverage(file, head, text, system or '')
    return RedirectResponse(f'/coverage/result/{run.id}', status_code=303)


@router.get('/coverage/result/{run_id}', response_class=HTMLResponse)
def coverage_result(
    request: Request, run_id: str, rules: str = '', show: str = '', q: str = '', tactic: str = '', order: str = ''
) -> Response:
    """Every technique of a coverage run in a table, or its progress."""
    run = get_run(run_id)
    meta = run.meta()
    if meta['kind'] != 'coverage':
        raise HTTPException(404, 'Not a coverage result')
    ctx = {'run': run, 'meta': meta, 'commands': run.commands(), 'files': run.files()}
    if meta['status'] in ('created', 'running'):
        return render(request, 'cov_result.html', mode='wait', prog=runsmod.progress(run), **ctx)
    if meta['status'] != 'done':
        return render(request, 'cov_result.html', mode='failed', **ctx)
    with open(os.path.join(run.dir, 'output', 'coverage.json')) as f:
        res = json.load(f)
    nav = {
        k: navigator_url(request, run, f'output/navigator/{k}.json') for k in ('visibility-layer', 'datasources-layer')
    }
    return render(
        request, 'cov_result.html', mode='show', res=res, nav=nav, **ctx, **_table(meta, rules, show, q, tactic, order)
    )


def _table(meta: dict, rules: str, show: str, q: str, tactic: str, order: str) -> dict:
    """The rows of the table, and how many techniques each filter has."""
    s, logs = S(), meta['params'].get('datasource_file') or ''
    rules = lightmap.pair(s, logs, rules or prefs.load(s)['home_rules'])[1]
    of_set = my_rules(rules)
    view = lightmap.view(s, meta, of_set)
    now = states.of_view(view, of_set)
    every, counts = lightmap.rows(s.core, view, now, of_set), states.count(now.values())
    listed = lightmap.logs_of(s, meta)
    show = {'watch': states.WITH_RULE, 'unsaved': states.NO_SCORE}.get(show, show)  # the names in older addresses
    rows = lightmap.shown(every, show, q, tactic)
    if order == 'groups':
        rows.sort(key=lambda r: (-r.used_by, r.id))
    found = lightmap.find(s, logs) if not meta['params'].get('system') else None
    shows = [
        ('well', words.WELL.label),
        ('little', words.LITTLE.label),
        ('you_see', 'Visible or weak'),
        *((k, w.label) for k, w in states.SIGHT.items()),
        (states.WITH_RULE, words.WATCH.label),
        (states.PART, words.PART.label),
        (states.RECORDS, words.RECORDS.label),
        (states.NO_SCORE, words.UNSAVED.label),
        (states.CANNOT, words.CANNOT.label),
    ]
    return {
        'logs': logs,
        'rules': rules,
        'rows': rows,
        'counts': counts,
        'gaps': sum(r.state.sight == states.DARK and bool(r.missing) for r in every),
        'shows': [*shows, ('no_rule', words.NO_RULE.label)],
        'show': show,
        'q': q,
        'tactic': tactic,
        'order': order,
        'tactics': [t for t in lightmap.tactics(s.core) if any(t in r.tactics for r in every)],
        'add_most': [
            {'name': log, 'techniques': len(ids), 'examples': _most_used(ids), 'in_file': log in listed}
            for log, ids in lightmap.logs_to_add(every)[:12]
        ],
        'published': _published() if show == 'no_rule' else None,
        'same': lambda x: all(y == x[0] for y in x),
        'old': bool(
            found and found.logs and store().exists(logs) and not (found.fits and _same_input(found.done, meta))
        ),
        'changed': found.what if found and found.done and found.done['id'] == meta['id'] else 'logs changed',
        'day': day(meta),
    }


def _most_used(ids: list[str]) -> list[str]:
    """The five techniques that most ATT&CK groups use."""
    use = attack(S().core).group_use
    return sorted(ids, key=lambda t: (-use.get(t, 0), t))[:5]


def _published() -> dict[str, int] | None:
    """{technique: how many published Sigma rules name it}, from the rules that come with Kashif; None when they are not here.
    They are ideas: no count, score or state of the page uses them."""
    source = rule_sources.get('sigma')
    found = rule_sources.index(S().core, source)['by_tech'] if source else {}
    return {t: len(rules) for t, rules in found.items()} or None


def _same_input(a: dict, b: dict) -> bool:
    """Were both runs made from the same log-source file?"""
    return a['inputs'][0]['sha256'] == b['inputs'][0]['sha256']
