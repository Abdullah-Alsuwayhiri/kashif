"""Log-source (data-source file) pages: list, create, upload, edit, restore, import, download; a small JSON API."""

import json
import os
import re
from collections.abc import Iterable, Mapping
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..engine.core import Catalogue, quality_table
from ..services import datasources as dsf
from ..services import editing, lightmap, logs_excel, presets, suggest, usual_sources
from ..services import samples as smp
from ..storage.store import ChangedError, StoreError, TakenError
from .common import SAMPLES_DIR, S, cat, check_ds_name, local_today, render, slug_name, store
from .forms import MAX_UPLOAD, PageForm, PageRoute
from .home import map_calculate

router = APIRouter(route_class=PageRoute)
XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
NEW = '+new'  # the choice "a new set" of the upload page
FROM_EXCEL = 'logs-excel'  # the kind of a pending file with a checked upload
LEFT_OUT = 'logs-left-out'  # the kind of a pending file with the wrong rows of an upload


# ---------------------------------------------------------------- the list
@router.get('/datasources', response_class=HTMLResponse)
def ds_list(request: Request) -> Response:
    """List of log-source sets."""
    return render(request, 'ds_list.html', files=dsf.file_rows(store(), smp.datasource_name(S())), how=None)


@router.get('/datasources/edit')
def ds_list_edit(request: Request) -> Response:
    """Old address: redirect to the log-source list."""
    q = request.url.query
    return RedirectResponse('/datasources' + (f'?{q}' if q else ''), 303)  # the list is the landing page


def _upload_page(request: Request, status_code: int = 200, **kw: object) -> Response:
    ctx = {'files': [], 'how': 'upload', 'errors': [], 'sets': store().list(), 'into': NEW} | kw
    return render(request, 'ds_list.html', status_code=status_code, **ctx)


@router.get('/datasources/upload', response_class=HTMLResponse)
def ds_upload_form(request: Request, into: str = NEW) -> Response:
    """Form for uploading log sources: Excel, CSV or DeTT&CT's YAML, into a new set or one that is there."""
    return _upload_page(request, into=into if into in store().list() else NEW)


@router.get('/datasources/template.xlsx')
def ds_template() -> Response:
    """The empty Excel template, with one example row that is never read."""
    return _excel(logs_excel.workbook(cat(), quality_table(S().core)), 'kashif-log-sources-template')


@router.get('/datasources/{name}/logs.xlsx')
def ds_excel(name: str) -> Response:
    """The template filled with one set."""
    _require(name)
    model = editing.model_from_doc(dsf.load(store().read(name)))
    return _excel(logs_excel.workbook(cat(), quality_table(S().core), model), f'log-sources-{name}')


def _excel(data: bytes, name: str) -> Response:
    return Response(data, media_type=XLSX, headers={'Content-Disposition': f'attachment; filename="{name}.xlsx"'})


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
def ds_upload(request: Request, file: UploadFile, name: str = Form(''), into: str = Form(NEW)) -> Response:
    """Upload log sources. Excel and CSV: show first what would change. DeTT&CT's own YAML: a new set is saved after the checks, and for
    a set that is there the changes are shown, as for the import from the Editor."""
    if into != NEW:
        _require(into)
    if (file.filename or '').lower().endswith(('.xlsx', '.csv', '.xls')):
        return _excel_preview(request, file, name, into)
    if into != NEW:
        return ds_import(request, into, file)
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
            errors = ['The file is not a text file. Allowed: Excel (.xlsx), CSV, YAML of DeTT&CT.']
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
        return _upload_page(request, 422, errors=errors, warnings=warnings, filename=file.filename)
    return RedirectResponse(f'/datasources/{name}?created=1', status_code=303)


def _excel_preview(request: Request, file: UploadFile, name: str, into: str) -> Response:
    """What an uploaded Excel or CSV file would change. Nothing is saved yet."""
    new = into == NEW
    filename = os.path.basename(file.filename or '')
    refuse = lambda *errors: _upload_page(request, 422, errors=errors, into=into, name=name, filename=filename)
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        return refuse('The file is larger than 5 MB.')
    if filename.lower().endswith('.xls'):
        return refuse('Old Excel files (.xls) are not supported. In Excel use Save As → .xlsx or CSV.')
    st = store()
    target = slug_name(name or os.path.splitext(filename)[0]) if new else into
    if new and (problem := dsf.check_file_name(target)):
        return refuse(problem.replace('File name', 'Name') + ' Type a name in the box.')
    if new and st.exists(target):
        return refuse(f"Log sources called '{target}' already exist. Type another name, or choose the set in the list.")
    head, old = ('', None) if new else st.current(target)
    try:
        table, groups = logs_excel.table_of(filename, data)
    except logs_excel.NotRead as e:
        return refuse(str(e))
    plan = logs_excel.plan(table, groups, cat(), suggest.known_products(st), local_today().isoformat(), target, old)
    if not plan.errors and plan.text:
        plan.errors = editing.check_new_text(S(), plan.text, cat())
    if plan.errors:
        return refuse(*plan.errors)
    token = left = ''
    if plan.text:
        kept = {'set': target, 'new': new, 'base': head, 'text': plan.text, 'file': filename, 'changes': plan.changes}
        token = st.put_pending(FROM_EXCEL, json.dumps(kept))
    if plan.wrong:
        left = st.put_pending(LEFT_OUT, json.dumps(plan.wrong))
    return render(
        request, 'ds_excel_preview.html', plan=plan, set_name=target, new=new, filename=filename, token=token, left=left
    )


@router.get('/datasources/upload/left-out/{token}.xlsx')
def ds_left_out(token: str) -> Response:
    """The wrong rows of an uploaded file, with the reasons."""
    try:
        kind, text = store().get_pending(token)
    except StoreError as e:
        raise HTTPException(410, str(e)) from None
    if kind != LEFT_OUT:
        raise HTTPException(404, 'Unknown file')
    return _excel(logs_excel.left_out(json.loads(text)), 'log-sources-left-out')


@router.post('/datasources/upload/{token}', response_class=HTMLResponse)
def ds_excel_confirm(request: Request, token: str) -> Response:
    """Save a checked Excel or CSV upload."""
    st = store()
    try:
        kind, text = st.get_pending(token)
    except StoreError as e:
        return _upload_page(request, 410, errors=[str(e)])
    if kind != FROM_EXCEL:
        raise HTTPException(404, 'Unknown upload')
    kept = json.loads(text)
    name = kept['set']
    message = editing.commit_message(f'Upload {kept["file"]}', kept['changes'])
    changed = f"'{name}' changed after the upload. Nothing was saved. Upload the file again."
    try:
        if kept['new']:
            st.create(name, kept['text'], message)
            to = f'/datasources/{name}?created=2'
        else:
            _require(name)
            head, was = st.current(name)
            if head != kept['base']:
                return _upload_page(request, 409, errors=[changed], into=name)
            rev = st.save_version(name, kept['text'], message, was=was)
            to = f'/datasources/{name}?saved={rev or "same"}'
    except TakenError as e:
        return _upload_page(request, 409, errors=[str(e)])
    except ChangedError:
        return _upload_page(request, 409, errors=[changed], into=name)
    st.drop_pending(token)
    return RedirectResponse(to, status_code=303)


# ---------------------------------------------------------------- create
EMPTY_SYS = [{'name': '', 'orig': '', 'platforms': [], 'remove': False}]


def _new_page(request: Request, form: dict, errors: Iterable[str] = (), status_code: int = 200) -> Response:
    return render(
        request,
        'ds_new.html',
        status_code=status_code,
        cat=cat(),
        errors=list(errors),
        suggested_systems=suggest.SYSTEMS,
        presets=presets.presets(attack(S().core), cat()),
        without_list=presets.without_list(),
        starting=dsf.STARTING,
        qt=quality_table(S().core),
        form={'own': [], **form},
    )


@router.get('/datasources/new', response_class=HTMLResponse)
def ds_new_form(request: Request) -> Response:
    """Form for a new set of log sources."""
    name = '' if store().exists('my-logs') else 'my-logs'
    return _new_page(request, {'name': name, 'systems': EMPTY_SYS, 'selected': [], 'presets': [], 'quality': 1})


def _own_products(form: PageForm) -> dict[str, list[str]]:
    """{kind of log: [products]} that the person ticked for a product ATT&CK has no list for. A field holds "product|kind of log"."""
    known = {p for _, items in presets.without_list() for p in items}
    out: dict[str, list[str]] = {}
    for x in dict.fromkeys(form.getlist('own')):
        product, _, kind = str(x).partition('|')
        if product in known and kind:
            out.setdefault(kind, []).append(product)
    return out


@router.post('/datasources/new', response_class=HTMLResponse)
def ds_new(request: Request, form: PageForm) -> Response:
    """Create a new set of log sources."""
    name = (form.get('name') or '').strip()
    systems = [x for x in editing.systems_from_form(form) if x['name'] or x['platforms']]
    chosen, own = form.getlist('preset'), _own_products(form)
    selected = list(dict.fromkeys([*form.getlist('ds'), *own]))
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
        for (
            n,
            ps,
        ) in (
            own.items()
        ):  # nobody knows on which machines these run: they start on all, as a kind that is ticked by hand
            from_product.setdefault(n, []).extend(ps)
            applies.pop(n, None)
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
        kept = {'selected': selected, 'presets': chosen, 'own': form.getlist('own'), 'quality': quality}
        return _new_page(request, {'name': name, 'systems': systems or EMPTY_SYS, **kept}, errors, 422)
    if form.get('light'):
        return map_calculate(name)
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
    opens: Mapping[str, str] | None = None,
) -> Response:
    """opens = what this visit is for: add (a log to add), log and group (a log to open), review (the row to go on from)."""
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
    if entries is None:
        shown_entries = [*shown_entries, *_open_rows(shown_entries, opens or {}, c)]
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
        add_groups=usual_sources.groups(c, used),
        product_groups=suggest.products_for,
        used_products=suggest.used_products(st),
        known_products=known,
        suggested_systems=suggest.SYSTEMS,
        file_systems=[x['name'] for x in model['systems']],
        fill_products=(products := editing.products_to_fill(model['entries'])),
        fill=next((p for p in products if p['product'] == fill), products[0] if products else None),
        fill_open=bool(fill),
        fill_errors=list(fill_errors),
        new_entry=editing.new_entry('', local_today().isoformat()),
        reviewing='review' in (opens or {}),
        to_review=[e for e in model['entries'] if e['start']],
        reviewed=dsf.review_state(text),
        map=lightmap.find(S(), name),
    )


def _open_rows(entries: list[dict], opens: Mapping[str, str], c: Catalogue) -> list[dict]:
    """Mark the rows this visit is for (e['here']); returns the new row for a log that is not in the set yet."""
    if 'review' in opens:
        todo = [e for e in entries if e['start']]
        if todo:  # the first one after the row that was saved last
            place = lambda src: tuple(int(x) for x in src.split('.')) if re.fullmatch(r'\d+\.\d+', src) else (-1, -1)
            next((e for e in todo if place(e['src']) > place(opens['review'])), todo[0])['here'] = True
        return []
    wanted, group = opens.get('add') or opens.get('log') or '', opens.get('group') or ''
    names = [n for n in c.names if wanted and wanted in (n, dsf.clean_name(n))]
    rows = [e for e in entries if wanted and wanted in (e['ds'], dsf.clean_name(e['ds']))]
    if rows and not opens.get('add'):
        at = [e for e in rows if group in e['applicable_to']] or rows
        for e in at:
            e['here'] = True
    elif rows or (names and opens.get('add')):  # a log can stand on more than one row: one for other machine groups
        for e in rows:
            e['here'] = True
        if not rows:
            return [{**editing.new_entry(names[0], local_today().isoformat()), 'here': True}]
    return []


CHANGED = (
    'The file changed after this page was opened (another save or import). '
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
    """One set of log sources: systems, entries with quality scores, history. add, log (with group) and review open the row they name."""
    _require(name)
    opens = {k: v for k, v in request.query_params.items() if k in ('add', 'log', 'group', 'review')}
    kept = {'created': created, 'saved': saved, 'restored': restored, 'imported': imported}
    return _page(request, name, fill=product, opens=opens, **kept)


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
    keep = form.get('keep')  # "I checked it": this row, or all of them, saved together with every other change
    for e in entries:
        if keep and keep in ('all', e['src'] or f'new-{e["k"]}'):
            e['comment'] = dsf.without_start(e['comment'])
    editing.drop_start_notes(entries)
    changed = lambda: _page(request, name, 409, entries=entries, stale=True, entry_errors=[CHANGED])
    head, text = st.current(name)
    if form.get('base') != head:
        return changed()
    # a person who reviews the logs one after another goes on with the next one
    goes_on = f'&review={quote(str(form.get("review") or ""))}#here' if 'review' in form else ''
    for e in entries:
        if not c.is_official(e['ds']):
            errors.append(f"'{e['ds']}' is not an official data-source name.")
    systems = editing.model_from_doc(dsf.load(text))['systems']
    errors += editing.check_entries(entries, systems, c)[0]
    if not errors:
        new_text, changes = editing.edit(text, entries=entries)
        if not changes:
            return RedirectResponse(f'/datasources/{name}?saved=same{goes_on}', status_code=303)
        errors = editing.check_new_text(S(), new_text, cat())
        if not errors:
            try:
                rev = st.save_version(name, new_text, editing.commit_message('Edit data sources', changes), was=text)
            except ChangedError:
                return changed()
            return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}{goes_on}', status_code=303)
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
                f"No log source of '{presets.product_name(product)}'{' is left that is not reviewed yet' if only else ' was found'}."
            )
    if not errors:
        new_text, changes = editing.edit(text, entries=entries)
        errors = editing.check_new_text(S(), new_text, cat())
        if not errors:
            note = f'Fill {filled} log source{"" if filled == 1 else "s"} of {presets.product_name(product)}'
            try:
                rev = st.save_version(name, new_text, editing.commit_message(note, changes), was=text)
            except ChangedError:
                return changed()
            return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}', status_code=303)
    return _page(request, name, 422, fill=product, fill_errors=errors)


@router.post('/datasources/{name}/review', response_class=HTMLResponse)
def ds_review(request: Request, form: PageForm, name: str) -> Response:
    """The logs nobody reviewed yet: keep the starting quality (one log or all of them), or save the scores that were changed.
    What is saved is the same as confirming each log by hand: the note "not reviewed yet" goes, the scores are the person's."""
    _require(name)
    st = store()
    changed = lambda: _page(request, name, 409, stale=True, entry_errors=[CHANGED])
    head, text = st.current(name)
    if form.get('base') != head:
        return changed()
    entries = editing.model_from_doc(dsf.load(text))['entries']
    keep, n = form.get('keep') or '', 0
    for e in entries:
        if not e['start']:
            continue
        if keep in ('all', e['src']):
            e['comment'] = dsf.without_start(e['comment'])
            n += 1
            continue
        dq = {d: form.get(f'r-{e["src"]}-{d}') or '' for d in dsf.DQ_DIMENSIONS}
        if all(v in ('0', '1', '2', '3', '4', '5') for v in dq.values()):
            new = {d: int(v) for d, v in dq.items()}
            n += new != e['dq']
            e['dq'] = new
    editing.drop_start_notes(entries)
    new_text, changes = editing.edit(text, entries=entries)
    if not changes:
        return RedirectResponse(f'/datasources/{name}?saved=same', status_code=303)
    if errors := editing.check_new_text(S(), new_text, cat()):
        return _page(request, name, 422, entry_errors=errors)
    try:
        rev = st.save_version(
            name, new_text, editing.commit_message(f'Review {n} log source{"s" if n != 1 else ""}', changes), was=text
        )
    except ChangedError:
        return changed()
    return RedirectResponse(f'/datasources/{name}?saved={rev or "same"}', status_code=303)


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
