"""Rule suggestions per technique from the rule sources (read-only). The address stays /sigma: links and bookmarks use it."""

from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..services import assessment as asm
from ..services import plugins, rule_sources
from ..storage import prefs
from . import common
from .common import S, get_run, render
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/sigma', response_class=HTMLResponse)
def sigma_page(
    request: Request, run: str = '', t: str = '', source: Annotated[list[str] | None, Query()] = None
) -> Response:
    """Suggestions per technique: from an assessment run, or for technique IDs typed in (t=T1566.001,T1204).
    source = the rule sources to show (default: the ones chosen earlier on this page)."""
    att = attack(S().core)
    ids, title, res = [], '', None
    if run:
        r = get_run(run)
        if r.meta()['kind'] != 'assessment' or r.meta()['status'] != 'done':
            raise HTTPException(400, 'Pick a finished assessment run')
        res = asm.load_result(r.dir, S().core)
        ids = [x['id'] for x in res['techniques']]
        title = r.meta()['title']
    elif t:
        ids = [x.strip().upper() for x in t.split(',') if x.strip().upper() in att.techniques]
    every = plugins.rule_sources()
    shown = [s for s in every if s.id in source] if source else rule_sources.chosen(S())
    shown = shown or every[:1]
    found = [(s, rule_sources.suggestions(S().core, s, ids)) for s in shown]
    info = {x['id']: x for x in (res or {}).get('techniques', [])}
    return render(
        request,
        'sigma.html',
        rows=[{'id': tid, 'found': [(s, f[i]) for s, f in found]} for i, tid in enumerate(ids)],
        sources=[(s, s in shown, len(rule_sources.index(S().core, s)['rules']) if s in shown else 0) for s in every],
        names=' and '.join(s.name for s in shown),
        plugin_problems=plugins.problems(),
        att=att,
        run=run,
        title=title,
        t=t,
        info=info,
        runs=[x for x in runsmod.list_runs(S(), 'assessment') if x['status'] == 'done'],
    )


@router.post('/sigma/sources')
def sigma_sources(
    run: Annotated[str, Form()] = '',
    t: Annotated[str, Form()] = '',
    source: Annotated[list[str] | None, Form()] = None,
) -> Response:
    """Remember which rule sources this page shows, then show it."""
    known = [s.id for s in plugins.rule_sources()]
    kept = [x for x in prefs.load(S())['rule_sources'] if x not in known]  # a plugin that is broken today
    prefs.save(S(), rule_sources=[x for x in known if x in (source or [])] + kept)
    return RedirectResponse('/sigma?' + urlencode({k: v for k, v in (('run', run), ('t', t)) if v}), status_code=303)


def _rule_text(source: str, path: str) -> tuple[plugins.RuleSource, str]:
    s = rule_sources.get(source)
    if s is None or s.read is None:
        raise HTTPException(404, 'Unknown rule')
    try:
        return s, s.read(S().core, path)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown rule') from None


@router.get('/sigma/rule', response_class=HTMLResponse)
def sigma_rule(request: Request, path: str, source: str = 'sigma') -> Response:
    """Read-only view of one rule."""
    s, text = _rule_text(source, path)
    return render(
        request,
        'file_view.html',
        run=None,
        rel=f'{s.ref} {s.commit[:7]}: {path}',
        size=len(text.encode()),
        code=common.highlight(text, 'x.yml'),
        cut=False,
        download=f'/sigma/rule/raw?source={s.id}&path={quote(path)}',
        back='/sigma',
    )


@router.get('/sigma/rule/raw')
def sigma_rule_raw(path: str, source: str = 'sigma') -> Response:
    """Download one rule file."""
    _, text = _rule_text(source, path)
    name = path.rsplit('/', 1)[-1].replace('"', '')
    headers = {'Content-Disposition': f'attachment; filename="{name}"'}
    return Response(text.encode(), media_type='application/x-yaml', headers=headers)
