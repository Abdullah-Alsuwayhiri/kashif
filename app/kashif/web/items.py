"""Item actions on every list: delete to the Trash, rename, duplicate; the Trash page."""

from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from starlette.responses import Response

from ..engine import runs as runsmod
from ..services import report as rpt
from ..services import wizard as wz
from ..services.ext import results
from ..storage import items as itm
from ..storage.store import Store
from .common import S, my_rules, one_change, render, rstore, slug_name
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


def _item_title(kind: str, name: str) -> str:
    try:
        if kind == 'reports':
            return rpt.load(rstore().read(name)).get('title') or name
        if kind == 'assessments':
            return (wz.get(S(), name) or {}).get('title') or name
        if kind == 'runs':
            return runsmod.Run(S(), name).meta().get('title') or name
        if kind == 'results':
            return results.meta(S(), name).get('title') or name
        if kind == 'rules':
            n = len(my_rules(name))
            return f'{name} ({n} rule{"s" if n != 1 else ""})'
    except Exception:
        pass
    return name


def _require_item(kind: str, name: str) -> None:
    if kind not in itm.KINDS or not itm.exists(S(), kind, name):
        raise HTTPException(404, 'Unknown item')


@router.get('/items/{kind}/{name}/delete', response_class=HTMLResponse)
def item_delete_confirm(request: Request, kind: str, name: str) -> Response:
    """Confirm page for moving an item to the Trash (shows what still uses it)."""
    _require_item(kind, name)
    return render(
        request,
        'item_action.html',
        action='delete',
        scores=itm.scores_of(S(), kind, name),
        kind=kind,
        name=name,
        k=itm.KINDS[kind],
        title=_item_title(kind, name),
        users=itm.users(S(), kind, name),
        errors=[],
    )


@router.get('/items/{kind}/{name}/file')
def item_file(kind: str, name: str) -> Response:
    """The file of an item as it is on the disk, also when Kashif cannot read it."""
    _require_item(kind, name)
    if kind == 'runs':
        raise HTTPException(404, 'A run is a folder')
    return FileResponse(Store(S(), kind).path(name), media_type='application/octet-stream', filename=f'{name}.yaml')


@router.post('/items/{kind}/{name}/delete', response_class=HTMLResponse)
@one_change
def item_delete(kind: str, name: str) -> Response:
    """Move an item to the Trash."""
    _require_item(kind, name)
    readable = kind == 'runs' and name not in runsmod.broken_runs(S())
    if readable and runsmod.Run(S(), name).meta().get('status') in ('created', 'running'):
        raise HTTPException(409, 'This run is still working; delete it when it has finished.')
    e = itm.delete(S(), kind, name, _item_title(kind, name))
    back = itm.KINDS[kind]['list']
    return RedirectResponse(f'{back}{"&" if "?" in back else "?"}trashed=' + quote(e['id']), status_code=303)


@router.get('/items/{kind}/{name}/rename', response_class=HTMLResponse)
def item_rename_form(request: Request, kind: str, name: str) -> Response:
    """Rename form for an item."""
    _require_item(kind, name)
    if not itm.KINDS[kind]['rename']:
        raise HTTPException(404, 'This item cannot be renamed')
    return render(
        request,
        'item_action.html',
        action='rename',
        kind=kind,
        name=name,
        k=itm.KINDS[kind],
        title=_item_title(kind, name),
        users=itm.users(S(), kind, name),
        errors=[],
        new=_item_title(kind, name) if kind == 'results' else name,
    )


@router.post('/items/{kind}/{name}/rename', response_class=HTMLResponse)
def item_rename(request: Request, kind: str, name: str, new: str = Form('')) -> Response:
    """Rename an item (old links redirect to the new name)."""
    _require_item(kind, name)
    new = new if kind == 'results' else slug_name(new)
    try:
        if kind == 'results':
            results.rename(S(), name, new)
            return RedirectResponse('/reports', status_code=303)
        itm.rename(S(), kind, name, new)
    except ValueError as e:
        return render(
            request,
            'item_action.html',
            status_code=422,
            action='rename',
            kind=kind,
            name=name,
            k=itm.KINDS[kind],
            title=_item_title(kind, name),
            users=itm.users(S(), kind, name),
            errors=[str(e)],
            new=new,
        )
    return RedirectResponse(
        itm.KINDS[kind]['url'].format(n=new)
        + ('?' if '?' not in itm.KINDS[kind]['url'] else '&')
        + 'renamed='
        + quote(name),
        status_code=303,
    )


def _duplicate_page(
    request: Request, kind: str, name: str, new: str, errors: list[str], status_code: int = 200
) -> Response:
    k = itm.KINDS[kind]
    ctx = {'action': 'duplicate', 'kind': kind, 'name': name, 'k': k, 'new': new, 'errors': errors}
    return render(request, 'item_action.html', status_code=status_code, **ctx)


@router.get('/items/{kind}/{name}/duplicate', response_class=HTMLResponse)
def item_duplicate_form(request: Request, kind: str, name: str) -> Response:
    """Asks for the name of the copy."""
    _require_item(kind, name)
    if not itm.KINDS[kind]['duplicate']:
        raise HTTPException(404, 'This item cannot be duplicated')
    return _duplicate_page(request, kind, name, itm.free_name(S(), kind, name), [])


@router.post('/items/{kind}/{name}/duplicate', response_class=HTMLResponse)
@one_change
def item_duplicate(request: Request, kind: str, name: str, new: str = Form('')) -> Response:
    """Make a copy of an item, under the name that was typed or under a free one."""
    _require_item(kind, name)
    typed, new = bool(new), slug_name(new) if new else itm.free_name(S(), kind, name)
    try:
        itm.duplicate(S(), kind, name, new)
    except ValueError as e:
        if typed:
            return _duplicate_page(request, kind, name, new, [str(e)], 422)
        raise HTTPException(400, str(e)) from None
    return RedirectResponse(itm.KINDS[kind]['url'].format(n=new), status_code=303)


@router.get('/trash', response_class=HTMLResponse)
def trash_page(request: Request, purge: str = '') -> Response:
    """The Trash: deleted items, restore or delete for good."""
    items = itm.trash_list(S())
    target = next((x for x in items if x['id'] == purge), None) if purge else None
    return render(request, 'trash.html', items=items, target=target)


@router.post('/trash/restore', response_class=HTMLResponse)
def trash_restore(id: str = Form(...)) -> Response:
    """Restore an item from the Trash."""
    try:
        kind, name = itm.restore(S(), id)
    except FileNotFoundError:
        raise HTTPException(404, 'Not in Deleted items') from None
    return RedirectResponse(itm.KINDS[kind]['url'].format(n=name), status_code=303)


@router.post('/trash/purge', response_class=HTMLResponse)
def trash_purge(id: str = Form(...)) -> Response:
    """Delete an item from the Trash for good."""
    try:
        it = itm.purge(S(), id)
    except FileNotFoundError:
        raise HTTPException(404, 'Not in Deleted items') from None
    return RedirectResponse('/trash?purged=' + quote(it['title']), status_code=303)
