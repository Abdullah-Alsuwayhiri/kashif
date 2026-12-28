"""Log-source (data-source file) pages: list, create, upload, edit, restore, import, download; a small JSON API."""

import os
from collections.abc import Iterable

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..engine.core import quality_table
from ..services import datasources as dsf
from ..services import editing, presets, suggest
from ..services import samples as smp
from ..storage.store import ChangedError, StoreError, TakenError
from .common import SAMPLES_DIR, S, cat, check_ds_name, local_today, render, slug_name, store
from .forms import MAX_UPLOAD, PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


# ---------------------------------------------------------------- home / status
@router.get('/datasources', response_class=HTMLResponse)
def ds_list(request: Request) -> Response:
    """List of log-source sets."""
    return render(request, 'ds_list.html', files=dsf.file_rows(store(), smp.datasource_name(S())), how=None)


@router.get('/datasources/edit')
def ds_list_edit(request: Request) -> Response:
    """Old address: redirect to the log-source list."""
    q = request.url.query
    return RedirectResponse('/datasources' + (f'?{q}' if q else ''), 303)  # the list is the landing page


@router.get('/datasources/upload', response_class=HTMLResponse)
def ds_upload_form(request: Request) -> Response:
    """Form for uploading a ready log-source (data-source) file."""
    return render(request, 'ds_list.html', files=[], how='upload', errors=[])


@router.get('/datasources/example.yaml')
def ds_example() -> Response:
    """Download the example log-source file."""
    with open(os.path.join(SAMPLES_DIR, 'sample-datasources-email.yaml')) as f:
        return Response(
            f.read(),
            media_type='application/x-yaml',
            headers={'Content-Disposition': 'attachment; filename="example-log-sources.yaml"'},
        )


@router.post('/datasources/upload', response_class=HTMLResponse)
def ds_upload(request: Request, file: UploadFile, name: str = Form('')) -> Response:
    """Upload a ready DeTT&CT data-source file as a NEW set of log sources (same checks as the import from the Editor)."""
    raw = file.file.read(MAX_UPLOAD + 1)
    name = slug_name(name or os.path.splitext(file.filename or '')[0])
    errors, warnings = [], []
    text = None
    if len(raw) > MAX_UPLOAD:
        errors = ['The file is larger than 5 MB; this is not a log-source (data-source) file.']
    else:
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            errors = ['The file is not a text file.']
    if text is not None and not errors:
        doc, errors, warnings = dsf.validate_import(text, cat())
        if not errors:
            h = dsf.health(S(), text)
            if not h.ok:
                errors = ['File check: ' + m for m in h.messages]
        if not errors:
            m = editing.model_from_doc(doc)
            errors = editing.check_systems(m['systems'], cat())
            rule_errors, warnings = editing.check_entries(m['entries'], m['systems'], cat())
            errors += rule_errors
    if not errors and dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Name') + ' Type a name in the box.')
    if not errors:
        try:
            store().create(name, text, f'Upload {file.filename} as new log sources')
        except TakenError:
            errors.append(
                f"Log sources called '{name}' already exist. Type another name in the box, "
                'or open them and use “Import a newer version”.'
            )
    if errors:
        return render(
            request,
            'ds_list.html',
            status_code=422,
            files=[],
            how='upload',
            errors=errors,
            warnings=warnings,
            filename=file.filename,
        )
    return RedirectResponse(f'/datasources/{name}?created=1', status_code=303)


# ---------------------------------------------------------------- create
EMPTY_SYS = [{'name': '', 'orig': '', 'platforms': [], 'remove': False}]


@router.get('/datasources/new', response_class=HTMLResponse)
def ds_new_form(request: Request) -> Response:
    """Form for a new set of log sources."""
    return render(
        request,
        'ds_new.html',
        cat=cat(),
        errors=[],
        suggested_systems=suggest.SYSTEMS,
        presets=presets.presets(attack(S().core), cat()),
        starting=dsf.STARTING,
        qt=quality_table(S().core),
        form={'name': '', 'systems': EMPTY_SYS, 'selected': [], 'presets': [], 'quality': 1},
    )


@router.post('/datasources/new', response_class=HTMLResponse)
def ds_new(request: Request, form: PageForm) -> Response:
    """Create a new set of log sources."""
    name = (form.get('name') or '').strip()
    systems = [x for x in editing.systems_from_form(form) if x['name'] or x['platforms']]
    selected = form.getlist('ds')
    chosen = form.getlist('preset')
    st, c = store(), cat()
    errors = dsf.validate_create(name, selected, systems, c, st.list())
    raw = form.get('quality') or '1'  # 1 = the lowest score that makes a log source count
    quality = int(raw) if raw in map(str, dsf.STARTING) else 0
    if not quality:
        errors.append('Choose the starting quality: 1, 2, 3, 4 or 5.')
    if not errors:
        order = {n: i for i, n in enumerate(c.names)}  # keep the official list order
        att = attack(S().core)
        from_product = presets.products_for(att, c, chosen)  # the product a ticked preset stands for
        on = {p: presets.systems_for(att, p, systems) for p in chosen}
        applies = {
            n: [s['name'] for s in systems if any(s['name'] in on[p] for p in ps)] for n, ps in from_product.items()
        }
        ordered = sorted(selected, key=order.get)
        text = dsf.dump(dsf.build(name, ordered, systems, local_today(), quality, from_product, applies))
        h = dsf.health(S(), text)
        if not h.ok:
            errors = ['File check failed: ' + m for m in h.messages]
        else:
            try:
                st.create(
                    name,
                    text,
                    f'Create {name} ({len(selected)} data sources, '
                    f'{len(systems)} system{"s" if len(systems) != 1 else ""})',
                )
            except TakenError as e:
                errors = [str(e)]
    if errors:
        return render(
            request,
            'ds_new.html',
            status_code=422,
            cat=c,
            errors=errors,
            suggested_systems=suggest.SYSTEMS,
            presets=presets.presets(attack(S().core), c),
            starting=dsf.STARTING,
            qt=quality_table(S().core),
            form={
                'name': name,
                'systems': systems or EMPTY_SYS,
                'selected': selected,
                'presets': chosen,
                'quality': quality,
            },
        )
    return RedirectResponse(f'/datasources/{name}?created=1', status_code=303)


# ---------------------------------------------------------------- detail / download
def _page(
    request: Request,
    name: str,
    status_code: int = 200,
    systems: list[dict] | None = None,
    entries: list[dict] | None = None,
    sys_errors: Iterable[str] = (),
    entry_errors: Iterable[str] = (),
    created: int = 0,
    saved: str = '',
    restored: str = '',
    stale: bool = False,
    imported: int = 0,
    fill: str = '',
    fill_errors: Iterable[str] = (),
) -> Response:
    st, c = store(), cat()
    text = st.read(name)
    doc = dsf.load(text)
    model = editing.model_from_doc(doc)
    # rules are always checked on what is shown, so warnings never disappear silently
    shown_sys = systems if systems is not None else model['systems']
    shown_entries = entries if entries is not None else model['entries']
    known = suggest.known_products(st)
    rule_errors, warnings = editing.check_entries(shown_entries, shown_sys, c, suggest.all_spellings(st))
    _, imp_errors, _ = dsf.validate_import(text, c)
    file_errors = list(imp_errors)
    if entries is None and systems is None:
        file_errors += rule_errors
    last_changes = []
    if saved and saved != 'same':
        last_changes = [ln[2:] for ln in st.body(saved).splitlines() if ln.startswith('- ')]
    used = {x['ds'] for x in shown_entries}
    return render(
        request,
        'ds_detail.html',
        status_code=status_code,
        name=name,
        doc=doc,
        cat=c,
        systems=shown_sys,
        entries=shown_entries,
        dims=dsf.DQ_DIMENSIONS,
        history=st.history(name),
        base=st.head(name),
        created=created,
        saved=saved,
        restored=restored,
        imported=imported,
        stale=stale,
        sys_errors=list(sys_errors),
        entry_errors=list(entry_errors),
        errors=file_errors,
        warnings=warnings,
        last_changes=last_changes,
        addable=[n for n in c.names if n not in used],
        qt=quality_table(S().core),
        add_groups=suggest.grouped_datasources(c, [x['platforms'] for x in model['systems']], used),
        product_groups=suggest.products_for,
        used_products=suggest.used_products(st),
        known_products=known,
        suggested_systems=suggest.SYSTEMS,
        file_systems=[x['name'] for x in model['systems']],
        fill_products=(products := editing.products_to_fill(model['entries'])),
        fill=next((p for p in products if p['product'] == fill), products[0] if products else None),
        fill_open=bool(fill),
        fill_errors=list(fill_errors),
    )


CHANGED = (
    'The file changed since you opened this page (another save or import). '
    'Nothing was saved. Reload the page and do the change again.'
)


def _require(name: str) -> None:
    check_ds_name(name)
    if not store().exists(name):
        raise HTTPException(404, 'Unknown data-source file')


@router.get('/datasources/{name}', response_class=HTMLResponse)
def ds_detail(
    request: Request,
    name: str,
    created: int = 0,
    saved: str = '',
    restored: str = '',
    imported: int = 0,
    product: str = '',
) -> Response:
    """One set of log sources: systems, entries with quality scores, history."""
    _require(name)
    return _page(request, name, created=created, saved=saved, restored=restored, imported=imported, fill=product)


@router.post('/datasources/{name}/systems', response_class=HTMLResponse)
def ds_edit_systems(request: Request, form: PageForm, name: str) -> Response:
    """Save edited systems as a new version."""
    _require(name)
    st, c = store(), cat()
    systems = editing.systems_from_form(form)
    changed = lambda: _page(request, name, 409, systems=systems, stale=True, sys_errors=[CHANGED])
    head, text = st.current(name)
    if form.get('base') != head:
        return changed()
    current = editing.model_from_doc(dsf.load(text))
    errors = editing.check_systems(systems, c)
    for x in systems:
        if x['remove'] and x['orig']:
            users = editing.systems_in_use(current['entries'], x['orig'].lower())
            if users:
                errors.append(
                    f"Machine group '{x['orig']}' is still used by: {', '.join(users)}. "
                    'Change those entries first (or rename the group instead of removing it).'
                )
    if not errors:
        new_text, changes = editing.edit(text, systems=systems)
        if not changes:
            return RedirectResponse(f'/datasources/{name}?saved=same', status_code=303)
        errors = editing.check_new_text(S(), new_text, cat())
        if not errors:
            try:
                rev = st.save_version(name, new_text, editing.commit_message('Edit systems', changes), was=text)
            except ChangedError:
                return changed()
            return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}', status_code=303)
    return _page(request, name, 422, systems=systems, sys_errors=errors)


@router.post('/datasources/{name}/entries', response_class=HTMLResponse)
def ds_edit_entries(request: Request, form: PageForm, name: str) -> Response:
    """Save edited log-source entries as a new version."""
    _require(name)
    st, c = store(), cat()
    entries, errors = editing.entries_from_form(form)
    editing.drop_start_notes(entries)
    changed = lambda: _page(request, name, 409, entries=entries, stale=True, entry_errors=[CHANGED])
    head, text = st.current(name)
    if form.get('base') != head:
        return changed()
    for e in entries:
        if not c.is_official(e['ds']):
            errors.append(f"'{e['ds']}' is not an official data-source name.")
    systems = editing.model_from_doc(dsf.load(text))['systems']
    errors += editing.check_entries(entries, systems, c)[0]
    if not errors:
        new_text, changes = editing.edit(text, entries=entries)
        if not changes:
            return RedirectResponse(f'/datasources/{name}?saved=same', status_code=303)
        errors = editing.check_new_text(S(), new_text, cat())
        if not errors:
            try:
                rev = st.save_version(name, new_text, editing.commit_message('Edit data sources', changes), was=text)
            except ChangedError:
                return changed()
            return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}', status_code=303)
    return _page(request, name, 422, entries=entries, entry_errors=errors)


@router.post('/datasources/{name}/fill-product', response_class=HTMLResponse)
def ds_fill_product(request: Request, form: PageForm, name: str) -> Response:
    """Score all log sources of one product at once (the same five scores, typed once by the user)."""
    _require(name)
    st = store()
    changed = lambda: _page(request, name, 409, stale=True, entry_errors=[CHANGED])
    head, text = st.current(name)
    if form.get('base') != head:
        return changed()
    product = (form.get('product') or '').strip()
    dq, errors = {}, []
    for dim in dsf.DQ_DIMENSIONS:
        raw = (form.get(f'dq_{dim}') or '').strip()
        if form.get(f'dq_{dim}') == '':
            continue  # the entries differ and the user left the box alone: each keeps its own score
        if raw not in ('0', '1', '2', '3', '4', '5'):
            errors.append(f"{dim.replace('_', ' ')} must be a whole number from 0 to 5.")
        else:
            dq[dim] = int(raw)
    entries = editing.model_from_doc(dsf.load(text))['entries']
    if not errors:
        only = form.get('only_unscored') == 'yes'
        filled = editing.fill_product(
            entries, product, dq, None if form.get('analytics') == '' else form.get('analytics') == 'yes', only
        )
        if not filled:
            errors.append(
                f"No log source of '{product}'{' is left that is not reviewed yet' if only else ' was found'}."
            )
    if not errors:
        new_text, changes = editing.edit(text, entries=entries)
        errors = editing.check_new_text(S(), new_text, cat())
        if not errors:
            note = f'Fill {filled} log sources of {product}'
            try:
                rev = st.save_version(name, new_text, editing.commit_message(note, changes), was=text)
            except ChangedError:
                return changed()
            return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}', status_code=303)
    return _page(request, name, 422, fill=product, fill_errors=errors)


@router.post('/datasources/{name}/restore', response_class=HTMLResponse)
def ds_restore(request: Request, name: str, rev: str = Form(...)) -> Response:
    """Restore an older version (saved as a new version)."""
    _require(name)
    st = store()
    hist = st.history(name)
    match = [h for h in hist if h['rev'] == rev]
    if not match:
        raise HTTPException(404, 'Unknown version')
    old, now = st.read(name, rev), st.read(name)
    if old == now:
        return RedirectResponse(f'/datasources/{name}?saved=same', status_code=303)
    errors = editing.check_new_text(S(), old, cat())
    if errors:
        return _page(request, name, 422, entry_errors=[f"Version {match[0]['number']} cannot be restored:"] + errors)
    changes = [
        f"{c['kind']}: {c['what']}" + (f" {c['old']} -> {c['new']}" if 'old' in c else '')
        for c in dsf.diff(dsf.load(now), dsf.load(old))
    ]
    message = editing.commit_message(
        f"Restore version {match[0]['number']} ({rev})", changes or ['same content, layout only']
    )
    try:
        new = st.save_version(name, old, message, was=now)
    except ChangedError:
        return _page(request, name, 409, stale=True, entry_errors=[CHANGED])
    return RedirectResponse(f'/datasources/{name}?saved={new or "same"}&restored={rev}', status_code=303)


@router.get('/datasources/{name}/download')
def ds_download(name: str, rev: str = '') -> Response:
    """Download a log-source file (any version)."""
    check_ds_name(name)
    st = store()
    if not st.exists(name):
        raise HTTPException(404, 'Unknown data-source file')
    try:
        text = st.read(name, rev or None)
    except StoreError:
        raise HTTPException(404, 'Unknown version') from None
    fn = f'{name}.yaml' if not rev else f'{name}@{rev}.yaml'
    return Response(
        text, media_type='application/x-yaml', headers={'Content-Disposition': f'attachment; filename="{fn}"'}
    )


# ---------------------------------------------------------------- fill in the DeTT&CT Editor / import
@router.get('/datasources/{name}/fill', response_class=HTMLResponse)
def ds_fill(request: Request, name: str) -> Response:
    """Page for importing a newer version filled in elsewhere."""
    check_ds_name(name)
    if not store().exists(name):
        raise HTTPException(404, 'Unknown data-source file')
    return render(request, 'ds_fill.html', name=name, errors=[])


@router.post('/datasources/{name}/import', response_class=HTMLResponse)
def ds_import(request: Request, name: str, file: UploadFile) -> Response:
    """Check an uploaded newer version and show the changes before saving."""
    check_ds_name(name)
    st = store()
    if not st.exists(name):
        raise HTTPException(404, 'Unknown data-source file')
    raw = file.file.read(MAX_UPLOAD + 1)
    errors, warnings, changes, token = [], [], [], None
    if len(raw) > MAX_UPLOAD:
        errors = ['The file is larger than 5 MB; this is not a data-source file.']
    else:
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            text, errors = None, ['The file is not a text (UTF-8) file.']
        if text is not None:
            doc, errors, warnings = dsf.validate_import(text, cat())
            if not errors:
                h = dsf.health(S(), text)
                if not h.ok:
                    errors = ['File check: ' + m for m in h.messages]
            if not errors:
                m = editing.model_from_doc(doc)
                errors = editing.check_systems(m['systems'], cat())
                rule_errors, warnings = editing.check_entries(m['entries'], m['systems'], cat())
                errors += rule_errors
            if not errors:
                old = dsf.load(st.read(name))
                changes = dsf.diff(old, doc)
                if doc.get('name') != name:
                    warnings.insert(
                        0,
                        f"The name inside the file is '{doc.get('name')}', not '{name}'. "
                        'It will be saved as a new version of '
                        f"'{name}' anyway.",
                    )
                token = st.put_pending(name, text)
    if errors:
        return render(request, 'ds_fill.html', status_code=422, name=name, errors=errors, filename=file.filename)
    return render(
        request,
        'ds_import_preview.html',
        name=name,
        token=token,
        changes=changes,
        warnings=warnings,
        filename=file.filename,
        removed=[c for c in changes if c['kind'] == 'removed'],
    )


@router.post('/datasources/{name}/import/{token}', response_class=HTMLResponse)
def ds_import_confirm(request: Request, name: str, token: str, confirm_removed: str = Form('')) -> Response:
    """Save a checked upload as a new version."""
    check_ds_name(name)
    st = store()
    try:
        target, text = st.get_pending(token)
    except StoreError as e:
        return render(request, 'ds_fill.html', status_code=410, name=name, errors=[str(e)])
    if target != name:
        raise HTTPException(400, 'Upload belongs to another file')
    doc, now = dsf.load(text), st.read(name)
    removed = [c for c in dsf.diff(dsf.load(now), doc) if c['kind'] == 'removed']
    if removed and confirm_removed != 'yes':
        return render(
            request,
            'ds_fill.html',
            status_code=422,
            name=name,
            errors=['Some data sources would be removed. Tick the confirmation box to accept that.'],
        )
    try:
        rev = st.save_version(name, text, f'Import {name} from DeTT&CT Editor', was=now)
    except ChangedError as e:
        return render(request, 'ds_fill.html', status_code=409, name=name, errors=[f'{e} Upload the file again.'])
    st.drop_pending(token)
    return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}&imported=1', status_code=303)


# ---------------------------------------------------------------- small JSON API
@router.get('/api/core/datasource-names')
def api_names(platform: list[str] | None = None):
    """JSON: official data-source names for the given platforms."""
    return {'names': cat().names_for_platforms(platform or [])}
