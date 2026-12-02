"""Log coverage pages: check one log-source set against all of ATT&CK."""

import json
import os

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from ..engine import runs as runsmod
from ..services import coverage as cov
from ..services import datasources as dsf
from . import common
from .common import S, check_ds_name, get_run, navigator_url, render, store

router = APIRouter()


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
    text = st.read(file)
    if not next((f for f in dsf.file_rows(store(), history=False) if f['name'] == file), {}).get('filled'):
        return render(
            request,
            'coverage.html',
            status_code=422,
            files=dsf.file_rows(store(), history=False),
            chosen=file,
            runs=runsmod.list_runs(S(), 'coverage'),
            errors=[f"'{file}' has no quality scores yet, so the result would be empty. Press “Fill it in” first."],
        )
    systems = [str(x.get('applicable_to')) for x in dsf.load(text).get('systems') or []]
    if system and system not in systems:
        raise HTTPException(400, 'Unknown system for this file')
    run = runsmod.Run.create(
        S(), 'coverage', f'{file} {system or "all"}', {'datasource_file': file, 'system': system or ''}
    )
    runsmod.start(run, cov.run_work(S(), file, text, st.head(file), system), background=common.BACKGROUND_RUNS)
    return RedirectResponse(f'/coverage/result/{run.id}', status_code=303)


@router.get('/coverage/result/{run_id}', response_class=HTMLResponse)
def coverage_result(request: Request, run_id: str) -> Response:
    """Result of a coverage run (or its progress)."""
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
    return render(request, 'cov_result.html', mode='show', res=res, nav=nav, **ctx)
