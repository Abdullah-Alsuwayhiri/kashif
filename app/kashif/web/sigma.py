"""Sigma suggestions pages (read-only)."""

import os
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..services import assessment as asm
from ..services import sigma as sig
from . import common
from .common import S, get_run, render

router = APIRouter()


@router.get('/sigma', response_class=HTMLResponse)
def sigma_page(request: Request, run: str = '', t: str = '') -> Response:
    """Sigma suggestions per technique: from an assessment run, or for technique IDs typed in (t=T1566.001,T1204)."""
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
    rows = sig.suggestions(S().core, ids)
    info = {x['id']: x for x in (res or {}).get('techniques', [])}
    return render(
        request,
        'sigma.html',
        rows=rows,
        att=att,
        run=run,
        title=title,
        t=t,
        info=info,
        total=len(sig.index(S().core)['rules']),
        runs=[x for x in runsmod.list_runs(S(), 'assessment') if x['status'] == 'done'],
    )


@router.get('/sigma/rule', response_class=HTMLResponse)
def sigma_rule(request: Request, path: str) -> Response:
    """Read-only view of one Sigma rule."""
    try:
        p = sig.rule_path(S().core, path)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown rule') from None
    with open(p) as f:
        text = f.read()
    return render(
        request,
        'file_view.html',
        run=None,
        rel=f'SigmaHQ 698f091: {path}',
        size=len(text.encode()),
        code=common.highlight(text, 'x.yml'),
        cut=False,
        download=f'/sigma/rule/raw?path={quote(path)}',
        back='/sigma',
    )


@router.get('/sigma/rule/raw')
def sigma_rule_raw(path: str) -> Response:
    """Download one Sigma rule file."""
    try:
        p = sig.rule_path(S().core, path)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown rule') from None
    with open(p, 'rb') as f:
        return Response(
            f.read(),
            media_type='application/x-yaml',
            headers={'Content-Disposition': f'attachment; filename="{os.path.basename(p)}"'},
        )
