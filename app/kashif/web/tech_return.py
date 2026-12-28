"""Bring a technique file back from the DeTT&CT Editor: check it, show what changes, add it to the stored history."""

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import roundtrip
from ..services import techfiles as tf
from ..storage.store import ChangedError, StoreError
from .common import S, check_tech_name, render, tfstore
from .forms import MAX_TECH, PageRoute

router = APIRouter(route_class=PageRoute)


def _known(name: str) -> None:
    check_tech_name(name)
    if not tfstore().exists(name):
        raise HTTPException(404, 'Unknown technique file')


def preview(request: Request, name: str, raw: bytes, filename: str) -> Response:
    """What the uploaded file would change. Nothing is saved yet."""
    fs = tfstore()
    changes, notes, warnings, token, head = [], [], [], '', fs.head(name)
    try:
        text = raw.decode('utf-8-sig')
        _, errors, warnings = tf.validate(text, attack(S().core))
    except UnicodeDecodeError:
        errors = ['The file is not a text (UTF-8) file.']
    if not errors:
        h = tf.health(S(), text)
        errors, warnings = [] if h.ok else ['File check: ' + m for m in h.messages], [*warnings, *h.warnings]
    if not errors:
        head, now = fs.current(name)
        new, changes, notes = roundtrip.merge(now, text)
        h = tf.health(S(), new)
        errors = [] if h.ok else ['File check: ' + m for m in h.messages]
        token = '' if errors or new == now else fs.put_pending(name, text)
    scales = {k: {s['value']: s['name'] for s in score_scale(S().core, k)} for k in tf.KINDS_OF_SCORE}
    return render(
        request,
        'tech_return.html',
        status_code=422 if errors else 200,
        name=name,
        filename=filename,
        errors=errors,
        warnings=warnings,
        changes=changes,
        notes=notes,
        token=token,
        base=head,
        scales=scales,
    )


@router.post('/techniques/{name}/return', response_class=HTMLResponse)
def tech_return(request: Request, name: str, file: UploadFile) -> Response:
    """Check a file that was edited in the DeTT&CT Editor and show what it changes."""
    _known(name)
    return preview(request, name, file.file.read(MAX_TECH + 1), file.filename or '')


@router.post('/techniques/{name}/return/{token}', response_class=HTMLResponse)
def tech_return_save(request: Request, name: str, token: str, base: str = Form('')) -> Response:
    """Add the checked file to the stored one, as a new version."""
    _known(name)
    fs = tfstore()
    try:
        target, text = fs.get_pending(token)
    except StoreError as e:
        raise HTTPException(410, str(e)) from None
    if target != name:
        raise HTTPException(400, 'Upload belongs to another file')
    head, now = fs.current(name)
    again = lambda: preview(request, name, text.encode('utf-8'), f'{name}.yaml')
    if base != head:  # scores changed in Kashif after the preview: show it again with the new ones
        return again()
    new, changes, _ = roundtrip.merge(now, text)
    lines = [f'- {c["id"]}: {c["kind"]} {c["old"]} -> {c["new"]} ({c["systems"]}, {c["what"]})' for c in changes]
    try:
        rev = fs.save_version(name, new, 'Scores edited in the DeTT&CT Editor\n\n' + '\n'.join(lines), was=now)
    except ChangedError:
        return again()
    fs.drop_pending(token)
    return RedirectResponse(f'/techniques/{name}?saved={rev or "same"}', status_code=303)
