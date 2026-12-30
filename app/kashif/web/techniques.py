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
from ..services import roundtrip, rulesets
from ..services import techfiles as tf
from ..services import threats as thr
from ..services import ways as wy
from ..services import wizard as wz
from ..services.score_saves import Saved, save_edits, typed, version
from ..storage.items import TECH_NAME
from ..storage.store import ChangedError, StoreError, TakenError
from . import run_again, tech_return
from .common import S, check_ds_name, check_tech_name, render, slug_name, store, tfstore, tstore
from .forms import MAX_TECH, PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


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
                'detected': sum(1 for x in r if x['det'] >= 1),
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
    run = run_again.techniques(file, target)
    return RedirectResponse(f'/runs/{run.id}', status_code=303)


@router.post('/techniques/import', response_class=HTMLResponse)
def techniques_import(request: Request, file: UploadFile, name: str = Form('')) -> Response:
    """Import a DeTT&CT technique file (checked before it is saved)."""
    raw = file.file.read(MAX_TECH + 1)
    stem = os.path.splitext(file.filename or '')[0]
    if not name.strip() and TECH_NAME.fullmatch(stem) and tfstore().exists(stem):
        return tech_return.preview(request, stem, raw, file.filename or '')  # a file from here comes back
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
        warnings = [*warnings, *h.warnings]
        if not h.ok:
            errors = ['File check: ' + m for m in h.messages]
    if not errors and dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Technique file name'))
    if not errors:
        try:
            tfstore().create(name, text, f'Import technique file {file.filename}')
        except TakenError:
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
            rows = [r for r in rows if r['det'] >= 0 or any(v['manual'] for v in r['visibility'])]
    logs, rule_set = rulesets.pair_of(S(), name)
    ways = rulesets.read_ways(S(), rule_set) if rule_set else {}
    env = rulesets.env(S(), rule_set, logs) if ways else None
    for r in rows:
        r['ways'] = wy.result(S().core, ways, r['id'], env) if r['id'] in ways else None
    return render(
        request,
        'tech_editor.html',
        status_code=status_code,
        name=name,
        logs=logs,
        old_loader=wz.made_before(fs, name),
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
        posted=posted or {},
    )


@router.get('/techniques/{name}', response_class=HTMLResponse)
def tech_edit_page(
    request: Request, name: str, threat: str = '', q: str = '', show: str = '', saved: str = ''
) -> Response:
    """Editor of one technique file."""
    check_tech_name(name)
    if not tfstore().exists(name):
        raise HTTPException(404, 'Unknown technique file')
    return _tech_editor(request, name, threat, q, show, saved=saved)


@router.post('/techniques/{name}', response_class=HTMLResponse)
def tech_edit_save(request: Request, form: PageForm, name: str) -> Response:
    """Save edited scores of a technique file as a new version."""
    check_tech_name(name)
    fs = tfstore()
    if not fs.exists(name):
        raise HTTPException(404, 'Unknown technique file')
    keep = {'threat': form.get('threat') or '', 'q': form.get('q') or '', 'show': form.get('show') or ''}
    edits, errors = tf.edits_from_form(form)
    out = Saved(errors=errors)
    if not errors:
        try:
            out = save_edits(S(), name, form.get('base') or '', edits, attack(S().core))
        except ChangedError as e:
            out = Saved(clash=[str(e)])
    if out.clash:
        errors = [
            'Not saved: the file changed after this page was opened. The input is still below; check it and '
            f'save again. Changed meanwhile: {"; ".join(out.clash[:8])}'
            + (f'; and {len(out.clash) - 8} more.' if len(out.clash) > 8 else '.')
        ]
    if errors := errors or out.errors:
        shown = version(fs, name, form.get('base') or '') or fs.read(name)
        return _tech_editor(
            request, name, status_code=409 if out.clash else 422, errors=errors, posted=typed(form, shown), **keep
        )
    rev = out.rev or 'same'
    qs = '&'.join(f'{k}={quote(v)}' for k, v in keep.items() if v)
    return RedirectResponse(f'/techniques/{name}?saved={rev}' + ('&' + qs if qs else ''), status_code=303)


@router.post('/techniques/{name}/calculate', response_class=HTMLResponse)
def tech_calculate(name: str) -> Response:
    """Calculate the visibility in this file again from its log sources; the scores a person saved stay."""
    check_tech_name(name)
    logs, _ = rulesets.pair_of(S(), name)
    if not tfstore().exists(name) or not store().exists(logs):
        raise HTTPException(404, 'The log sources of these scores are not there any more.')
    run = run_again.scores(logs, name)
    return RedirectResponse(f'/runs/{run.id}' if run else f'/techniques/{name}', status_code=303)


@router.get('/techniques/{name}/download')
def tech_download(name: str, rev: str = '') -> Response:
    """Download a technique file (any version) with one score per day, as the DeTT&CT Editor needs it."""
    check_tech_name(name)
    fs = tfstore()
    if not fs.exists(name):
        raise HTTPException(404, 'Unknown technique file')
    try:
        text = roundtrip.for_download(fs.read(name, rev or None))
    except StoreError:
        raise HTTPException(404, 'Unknown version') from None
    return Response(
        text,
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )
