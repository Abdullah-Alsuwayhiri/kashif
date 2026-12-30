"""Run pages: list, one run, compare, run files, layer export, stored-file view."""

import json
import os

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import assessment as asm
from ..services import compare as cmp
from ..services import roundtrip
from ..storage.store import StoreError
from . import common
from .common import (
    S,
    check_ds_name,
    check_tech_name,
    get_run,
    links,
    logs_state,
    navigator_url,
    render,
    rstore,
    store,
    tfstore,
    tstore,
)
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


# registered before /runs/{run_id} so 'compare' is not taken as a run id
@router.get('/runs/compare', response_class=HTMLResponse)
def runs_compare(request: Request, a: str = '', b: str = '') -> Response:
    """Compare two runs of the same kind."""
    if not a or not b or a == b:
        return render(
            request,
            'runs.html',
            status_code=422,
            runs=runsmod.list_runs(S()),
            kind='',
            kinds=['coverage', 'assessment', 'techgen'],
            errors=['Tick exactly two different runs to compare.'],
        )
    try:
        c = cmp.compare(get_run(a), get_run(b), attack(S().core))
        starting = [(label, logs_state(get_run(r))) for label, r in (('A', a), ('B', b))]
    except ValueError as e:
        return render(
            request,
            'runs.html',
            status_code=422,
            runs=runsmod.list_runs(S()),
            kind='',
            kinds=['coverage', 'assessment', 'techgen'],
            errors=[str(e)],
        )
    return render(request, 'runs_compare.html', c=c, starting=starting)


@router.get('/runs/{run_id}', response_class=HTMLResponse)
def run_page(request: Request, run_id: str) -> Response:
    """One run: progress, or its results, commands and files."""
    run = get_run(run_id)
    meta = run.meta()
    ctx = {'run': run, 'meta': meta, 'commands': run.commands(), 'files': run.files()}
    if meta['status'] in ('created', 'running'):
        return render(request, 'run_wait.html', prog=runsmod.progress(run), **ctx)
    if meta['status'] == 'done' and meta['kind'] == 'coverage':
        with open(os.path.join(run.dir, 'output', 'coverage.json')) as f:
            res = json.load(f)
        nav = {
            k: navigator_url(request, run, f'output/navigator/{k}.json')
            for k in ('visibility-layer', 'datasources-layer')
        }
        return render(request, 'run_coverage.html', res=res, nav=nav, **ctx)
    if meta['status'] == 'done' and meta['kind'] == 'assessment':
        res = asm.load_result(run.dir, S().core)
        nav = {k: navigator_url(request, run, f'output/navigator/{k}.json') for k in asm.LAYERS}
        return render(
            request,
            'run_assessment.html',
            res=res,
            nav=nav,
            svgs=asm.matrices(res, S().core),
            one_group=asm.one_group(res),
            det_scale={s['value']: s for s in score_scale(S().core, 'detection')},
            vis_scale={s['value']: s for s in score_scale(S().core, 'visibility')},
            **ctx,
        )
    return render(request, 'run_generic.html', **ctx)


def navigator_origins(request: Request) -> set[str]:
    """The ATT&CK Navigator pages that may load a layer from Kashif: the bundled one and MITRE's own."""
    return {links(request)['navigator'].rstrip('/'), 'https://mitre-attack.github.io'}


@router.get('/runs/{run_id}/raw/{rel:path}')
def run_raw(request: Request, run_id: str, rel: str) -> Response:
    """Read-only file of a run, with CORS so ATT&CK Navigator can load layers by #layerURL=."""
    try:
        p = get_run(run_id).path(rel)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown file') from None
    media = 'application/json' if p.endswith('.json') else 'text/plain; charset=utf-8'
    with open(p, 'rb') as f:
        data = f.read()
    headers = {'Cache-Control': 'no-store', 'Vary': 'Origin'}
    origin = request.headers.get('origin')
    if _is_navigator_layer(run_id, p) and origin and origin in navigator_origins(request):
        headers['Access-Control-Allow-Origin'] = origin  # ATT&CK Navigator only, not any page in the browser
    return Response(data, media_type=media, headers=headers)


def _is_navigator_layer(run_id: str, path: str) -> bool:
    """True for the layers made for the Navigator; the inputs and reports of a run are not for another page."""
    folder, name = os.path.split(os.path.relpath(path, os.path.realpath(get_run(run_id).dir)))
    return folder == os.path.join('output', 'navigator') and name.endswith('.json')


def _is_technique_file(rel: str) -> bool:
    return rel.startswith('inputs/technique-') and rel.endswith('.yaml')


@router.get('/runs/{run_id}/download/{rel:path}')
def run_download(run_id: str, rel: str) -> Response:
    """Download one file of a run."""
    try:
        p = get_run(run_id).path(rel)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown file') from None
    with open(p, 'rb') as f:
        data = f.read()
    if _is_technique_file(rel):  # may be opened in the DeTT&CT Editor: one score per day (services/roundtrip.py)
        data = roundtrip.for_download(data.decode('utf-8')).encode('utf-8')
    return Response(
        data,
        media_type='application/octet-stream',
        headers={'Content-Disposition': f'attachment; filename="{run_id}-{os.path.basename(p)}"'},
    )


VIEW_LIMIT = 2 * 1024 * 1024


@router.get('/runs/{run_id}/view/{rel:path}', response_class=HTMLResponse)
def run_view(request: Request, run_id: str, rel: str) -> Response:
    """Read-only, highlighted view of one file of a run."""
    run = get_run(run_id)
    try:
        p = run.path(rel)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown file') from None
    size = os.path.getsize(p)
    with open(p, 'rb') as f:
        raw = f.read(VIEW_LIMIT)
    try:
        text = raw.decode('utf-8')
        code = common.highlight(text, rel)
    except UnicodeDecodeError:
        code = None
    return render(
        request,
        'file_view.html',
        run=run,
        rel=rel,
        size=size,
        code=code,
        cut=size > VIEW_LIMIT,
        download=f'/runs/{run.id}/download/{rel}',
        exact=f'/runs/{run.id}/raw/{rel}' if _is_technique_file(rel) else '',
        back=f'/runs/{run.id}',
    )


@router.get('/runs', response_class=HTMLResponse)
def runs_page(request: Request, kind: str = '') -> Response:
    """List of all runs (optionally of one kind)."""
    runs = runsmod.list_runs(S(), kind or None)
    return render(
        request,
        'runs.html',
        runs=runs,
        broken_runs=runsmod.broken_runs(S()),
        kind=kind,
        kinds=['coverage', 'assessment', 'techgen'],
        errors=[],
    )


LAYER_LABELS = {
    'visibility-layer': 'Visibility (all techniques)',
    'datasources-layer': 'Log sources (all techniques)',
    'detection-layer': 'Detection (all techniques)',
    'threat': 'Threat profile',
    'threat-visibility': 'Threat + visibility',
    'threat-detection': 'Threat + detection',
}


@router.get('/expert/export', response_class=HTMLResponse)
def expert_export(request: Request) -> Response:
    """Expert tools: download each result as an ATT&CK layer file (JSON) for any compatible viewer;
    in the Full edition also open it in the bundled Navigator."""
    rows = []
    for m in runsmod.list_runs(S()):
        if m.get('status') != 'done' or m.get('kind') not in ('coverage', 'assessment'):
            continue
        d = os.path.join(runsmod.runs_root(S()), m['id'], 'output', 'navigator')
        files = sorted(f[:-5] for f in os.listdir(d) if f.endswith('.json')) if os.path.isdir(d) else []
        if not files:
            continue
        run = get_run(m['id'])
        rows.append(
            {
                'run': m,
                'layers': [
                    {
                        'key': f,
                        'label': LAYER_LABELS.get(f, f.replace('-', ' ')),
                        'download': f'/runs/{m["id"]}/download/output/navigator/{f}.json',
                        'open': navigator_url(request, run, f'output/navigator/{f}.json'),
                    }
                    for f in files
                ],
            }
        )
    return render(request, 'expert_export.html', rows=rows)


FOLDERS = {'datasources': store, 'threats': tstore, 'techniques': tfstore, 'reports': rstore}


@router.get('/files/{folder}/{name}', response_class=HTMLResponse)
def stored_file_view(request: Request, folder: str, name: str, rev: str = '') -> Response:
    """Read-only, highlighted view of a stored (versioned) input file, any version."""
    if folder not in FOLDERS:
        raise HTTPException(404, 'Unknown folder')
    (check_tech_name if folder == 'techniques' else check_ds_name)(name)
    st = FOLDERS[folder]()
    if not st.exists(name):
        raise HTTPException(404, 'Unknown file')
    try:
        text = st.read(name, rev or None)
    except StoreError:
        raise HTTPException(404, 'Unknown version') from None
    back = {
        'datasources': f'/datasources/{name}',
        'threats': f'/threats/{name}',
        'techniques': f'/techniques/{name}',
        'reports': f'/reports/{name}',
    }[folder]
    rel = f'{folder}/{name}.yaml' + (f' @ {rev}' if rev else '')
    return render(
        request,
        'file_view.html',
        run=None,
        rel=rel,
        size=len(text.encode()),
        code=common.highlight(text, 'x.yaml'),
        cut=False,
        stored_scores=folder == 'techniques',
        download=f'{back}/download' + (f'?rev={rev}' if rev else ''),
        back=back,
    )
