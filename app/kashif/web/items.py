"""Item actions on every list: delete to the Trash, rename, duplicate; the Trash page."""

from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from ..engine import runs as runsmod
from ..services import report as rpt
from ..services import wizard as wz
from ..storage import items as itm
from .common import S, my_rules, render, rstore, slug_name

router = APIRouter()


def _item_title(kind: str, name: str) -> str:
    try:
        if kind == 'reports':
            return rpt.load(rstore().read(name)).get('title') or name
        if kind == 'assessments':
            return (wz.get(S(), name) or {}).get('title') or name
        if kind == 'runs':
            return runsmod.Run(S(), name).meta().get('title') or name
        if kind == 'rules':
            return f'all {len(my_rules())} detection rules'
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
        kind=kind,
        name=name,
        k=itm.KINDS[kind],
        title=_item_title(kind, name),
        users=itm.users(S(), kind, name),
        errors=[],
    )


@router.post('/items/{kind}/{name}/delete', response_class=HTMLResponse)
def item_delete(kind: str, name: str) -> Response:
    """Move an item to the Trash."""
    _require_item(kind, name)
    if kind == 'runs' and runsmod.Run(S(), name).meta().get('status') in ('created', 'running'):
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
        new=name,
    )


@router.post('/items/{kind}/{name}/rename', response_class=HTMLResponse)
def item_rename(request: Request, kind: str, name: str, new: str = Form('')) -> Response:
    """Rename an item (old links redirect to the new name)."""
    _require_item(kind, name)
    new = slug_name(new)
    try:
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


@router.post('/items/{kind}/{name}/duplicate', response_class=HTMLResponse)
def item_duplicate(kind: str, name: str) -> Response:
    """Make a copy of an item under a free name."""
    _require_item(kind, name)
    new = itm.free_name(S(), kind, name)
    try:
        itm.duplicate(S(), kind, name, new)
    except ValueError as e:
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
        raise HTTPException(404, 'Not in the Trash') from None
    return RedirectResponse(itm.KINDS[kind]['url'].format(n=name), status_code=303)


@router.post('/trash/purge', response_class=HTMLResponse)
def trash_purge(id: str = Form(...)) -> Response:
    """Delete an item from the Trash for good."""
    try:
        it = itm.purge(S(), id)
    except FileNotFoundError:
        raise HTTPException(404, 'Not in the Trash') from None
    return RedirectResponse('/trash?purged=' + quote(it['title']), status_code=303)
