"""Technique-file pages: list, generate, import, editor, download."""

import os
from collections.abc import Iterable
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import datasources as dsf
from ..services import techfiles as tf
from ..services import threats as thr
from ..storage.store import StoreError
from . import common
from .common import MAX_UPLOAD, S, check_ds_name, render, slug_name, store, tfstore, tstore

router = APIRouter()


@router.get('/techniques', response_class=HTMLResponse)
def techniques_page(request: Request, errors: str = '') -> Response:
    """List of technique files (visibility and detection scores)."""
    fs = tfstore()
    att = attack(S().core)
    rows = []
    for n in fs.list():
        doc = tf.load(fs.read(n))
        r = tf.technique_rows(doc, att)
        h = fs.history(n)
        rows.append(
            {
                'name': n,
                'techniques': len(r),
                'detected': sum(1 for x in r if x['det_max'] >= 1),
                'manual': sum(1 for x in r if any(v['manual'] for v in x['visibility'])),
                'changed': h[0]['date'] if h else '',
            }
        )
    return render(
        request, 'techniques.html', rows=rows, ds_files=store().list(), runs=runsmod.list_runs(S(), 'techgen')
    )


@router.post('/techniques/generate', response_class=HTMLResponse)
def techniques_generate(request: Request, file: str = Form(...), name: str = Form('')) -> Response:
    """Start a run that generates a technique file from a log-source file."""
    check_ds_name(file)
    st = store()
    if not st.exists(file):
        raise HTTPException(404, 'Unknown data-source file')
    target = slug_name(name) or file
    fs = tfstore()
    if dsf.check_file_name(target) or fs.exists(target):
        return render(
            request,
            'techniques.html',
            status_code=422,
            rows=[],
            ds_files=st.list(),
            runs=[],
            errors=[
                f"A technique file named '{target}' already exists (or the name is not valid). " 'Give another name.'
            ],
        )
    work = tf.generate_work(S(), file, st.read(file), st.head(file), target, fs)
    run = runsmod.Run.create(
        S(), 'techgen', f'{target} from {file}', {'datasource_file': file, 'technique_file': target}
    )
    runsmod.start(run, work, background=common.BACKGROUND_RUNS)
    return RedirectResponse(f'/runs/{run.id}', status_code=303)


@router.post('/techniques/import', response_class=HTMLResponse)
async def techniques_import(request: Request, file: UploadFile, name: str = Form('')) -> Response:
    """Import a DeTT&CT technique file (checked before it is saved)."""
    raw = await file.read(MAX_UPLOAD * 4 + 1)
    name = slug_name(name or os.path.splitext(file.filename or '')[0])
    errors, warnings = [], []
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        text, errors = '', ['The file is not a text (UTF-8) file.']
    if not errors:
        _, errors, warnings = tf.validate(text, attack(S().core))
    if not errors:
        h = tf.health(S(), text)
        if not h.ok:
            errors = ['File check: ' + m for m in h.messages]
    if not errors and dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Technique file name'))
    if not errors:
        try:
            tfstore().create(name, text, f'Import technique file {file.filename}')
        except StoreError:
            errors.append(f"A technique file named '{name}' already exists.")
    if errors:
        return render(
            request,
            'techniques.html',
            status_code=422,
            rows=[],
            ds_files=store().list(),
            runs=[],
            errors=errors,
            warnings=warnings,
        )
    return RedirectResponse(f'/techniques/{name}?saved=new', status_code=303)


def _tech_editor(
    request: Request,
    name: str,
    threat: str = '',
    q: str = '',
    show: str = '',
    status_code: int = 200,
    errors: Iterable[str] = (),
    saved: str = '',
    posted: object = None,
) -> Response:
    fs = tfstore()
    att = attack(S().core)
    text = fs.read(name)
    doc = tf.load(text)
    scen = None
    if threat:
        ts = tstore()
        if ts.exists(threat):
            scen = thr.summary(thr.load(ts.read(threat)))
    if scen:
        rows = tf.technique_rows(doc, att, only=scen['techniques'])
    else:
        rows = tf.technique_rows(doc, att)
        if q:
            ql = q.lower()
            rows = [r for r in rows if ql in r['id'].lower() or ql in r['name'].lower()]
        elif show != 'all':
            rows = [r for r in rows if r['det_max'] >= 0 or any(v['manual'] for v in r['visibility'])]
    return render(
        request,
        'tech_editor.html',
        status_code=status_code,
        name=name,
        rows=rows,
        threat=threat,
        q=q,
        show=show,
        threats=tstore().list(),
        base=fs.head(name),
        errors=list(errors),
        saved=saved,
        vis_scale=score_scale(S().core, 'visibility'),
        det_scale=score_scale(S().core, 'detection'),
        history=fs.history(name),
        total=len(doc.get('techniques') or []),
        doc=doc,
    )


@router.get('/techniques/{name}', response_class=HTMLResponse)
def tech_edit_page(
    request: Request, name: str, threat: str = '', q: str = '', show: str = '', saved: str = ''
) -> Response:
    """Editor of one technique file."""
    check_ds_name(name)
    if not tfstore().exists(name):
        raise HTTPException(404, 'Unknown technique file')
    return _tech_editor(request, name, threat, q, show, saved=saved)


@router.post('/techniques/{name}', response_class=HTMLResponse)
async def tech_edit_save(request: Request, name: str) -> Response:
    """Save edited scores of a technique file as a new version."""
    check_ds_name(name)
    fs = tfstore()
    if not fs.exists(name):
        raise HTTPException(404, 'Unknown technique file')
    form = await request.form()
    keep = {'threat': form.get('threat') or '', 'q': form.get('q') or '', 'show': form.get('show') or ''}
    if form.get('base') != fs.head(name):
        return _tech_editor(
            request,
            name,
            status_code=409,
            errors=['The file changed since you opened this page. Nothing was saved; reload and do the change again.'],
            **keep,
        )
    edits, errors = tf.edits_from_form(form)
    new_text, changes, errs2 = tf.apply(fs.read(name), edits, attack(S().core))
    errors += errs2
    if not errors and changes:
        h = tf.health(S(), new_text)
        if not h.ok:
            errors = ['File check: ' + m for m in h.messages]
    if errors:
        return _tech_editor(request, name, status_code=422, errors=errors, **keep)
    if not changes:
        rev = 'same'
    else:
        msg = f'Edit scores: {changes[0]}' + (f' (+{len(changes) - 1} more)' if len(changes) > 1 else '')
        rev = fs.save_version(name, new_text, msg[:150] + '\n\n' + '\n'.join('- ' + c for c in changes)) or 'same'
    qs = '&'.join(f'{k}={quote(v)}' for k, v in keep.items() if v)
    return RedirectResponse(f'/techniques/{name}?saved={rev}' + ('&' + qs if qs else ''), status_code=303)


@router.get('/techniques/{name}/download')
def tech_download(name: str, rev: str = '') -> Response:
    """Download a technique file (any version)."""
    check_ds_name(name)
    fs = tfstore()
    if not fs.exists(name):
        raise HTTPException(404, 'Unknown technique file')
    return Response(
        fs.read(name, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )
