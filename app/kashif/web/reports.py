"""Report pages: list, new, editor, preview, export (HTML/PDF), download."""

import os

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine import runs as runsmod
from ..services import assessment as asm
from ..services import datasources as dsf
from ..services import pdf_service, plugins
from ..services import report as rpt
from ..services import wizard as wz
from ..storage.store import ChangedError, TakenError
from .common import PKG_DIR, S, check_ds_name, get_run, one_change, render, rstore, slug_name, templates
from .forms import PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


def _report_ctx(name: str, rev: str | None = None, doc: dict | None = None) -> dict:
    doc = doc if doc is not None else rpt.load(rstore().read(name, rev))
    return {'name': name, **rpt.context(S(), get_run(doc['run']), doc)}


@router.get('/reports', response_class=HTMLResponse)
def reports_page(request: Request) -> Response:
    """List of reports and finished assessments that have none yet."""
    rs = rstore()
    rows = []
    for n in rs.list():
        d = rpt.load(rs.read(n))
        h = rs.history(n)
        rows.append({'name': n, 'title': d.get('title'), 'run': d.get('run'), 'changed': h[0]['date'] if h else ''})
    done = [r for r in runsmod.list_runs(S(), 'assessment') if r['status'] == 'done']
    with_report = {r['run'] for r in rows}
    done_ids = {r['id'] for r in done}
    assessments = wz.listing(S())
    sample_runs = {a['doc'].get('run') for a in assessments if a['doc'].get('sample')}
    of_run = {a['doc'].get('run'): a['id'] for a in assessments}
    for r in rows:
        r['sample'] = r['run'] in sample_runs
        r['assessment'] = of_run.get(r['run'], '')
    ready = [a for a in assessments if a['doc'].get('run') in done_ids and a['doc'].get('run') not in with_report]
    return render(request, 'reports.html', rows=rows, runs=done, ready=ready)


@router.get('/reports/new', response_class=HTMLResponse)
def report_new_form(request: Request, run: str = '') -> Response:
    """Form for a new report from a finished assessment run."""
    done = [r for r in runsmod.list_runs(S(), 'assessment') if r['status'] == 'done']
    return render(request, 'report_new.html', runs=done, chosen=run, today=rpt.today_riyadh(), errors=[])


@router.post('/reports/new', response_class=HTMLResponse)
def report_create(
    request: Request,
    run: str = Form(...),
    name: str = Form(...),
    title: str = Form(...),
    author: str = Form(''),
    date: str = Form(''),
) -> Response:
    """Create a new report from a finished assessment run."""
    errors = []
    name = slug_name(name)
    if dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Report name'))
    try:
        r = get_run(run)
        if r.meta()['kind'] != 'assessment' or r.meta()['status'] != 'done':
            errors.append('Pick a finished assessment run.')
    except HTTPException:
        errors.append('Unknown run.')
    if not title.strip():
        errors.append('Give the report a title.')
    if not errors:
        doc = rpt.new_report(
            run, asm.load_result(r.dir, S().core), title.strip(), author.strip(), date or rpt.today_riyadh()
        )
        try:
            rstore().create(name, rpt.dump(doc), f'New report from run {run}')
            return RedirectResponse(f'/reports/{name}', status_code=303)
        except TakenError:
            errors.append(f"A report named '{name}' already exists.")
    done = [x for x in runsmod.list_runs(S(), 'assessment') if x['status'] == 'done']
    return render(
        request, 'report_new.html', status_code=422, runs=done, chosen=run, today=rpt.today_riyadh(), errors=errors
    )


def _require_report(name: str) -> None:
    check_ds_name(name)
    if not rstore().exists(name):
        raise HTTPException(404, 'Unknown report')


def _assessment_of(doc: dict) -> str:
    """ID of the assessment this report was made from ('' when it is gone)."""
    return next((a['id'] for a in wz.listing(S()) if a['doc'].get('run') == doc.get('run')), '')


def _newer(doc: dict) -> dict | None:
    """The assessment of this report, when it was run again after the report was made: {'id', 'run'}."""
    try:
        aid = get_run(doc.get('run') or '').meta()['params'].get('assessment') or ''
    except (HTTPException, KeyError, AttributeError):
        return None
    now = wz.get(S(), aid) if aid else None
    if not now or not now.get('run') or now['run'] == doc.get('run'):
        return None
    return {'id': aid, 'run': now['run']}


@router.get('/reports/{name}', response_class=HTMLResponse)
def report_edit(request: Request, name: str, saved: str = '') -> Response:
    """Report editor with live preview."""
    _require_report(name)
    ctx = _report_ctx(name)
    return render(
        request,
        'report_edit.html',
        base=rstore().head(name),
        saved=saved,
        history=rstore().history(name),
        drafters=plugins.available(),
        generated=rpt.generated(ctx['res']),
        assessment=_assessment_of(ctx['doc']),
        newer=_newer(ctx['doc']),
        **ctx,
    )


@router.post('/reports/{name}/live-preview', response_class=HTMLResponse)
def report_live_preview(request: Request, form: PageForm, name: str) -> Response:
    """Preview of the UNSAVED editor content (nothing is stored)."""
    _require_report(name)
    doc = rpt.apply_form(rpt.current(rpt.load(rstore().read(name)), _report_ctx(name)['res']), form)
    return HTMLResponse(templates.get_template('report_doc.html').render(request=request, **_report_ctx(name, doc=doc)))


@router.post('/reports/{name}', response_class=HTMLResponse)
def report_save(request: Request, form: PageForm, name: str) -> Response:
    """Save the edited report text as a new version."""
    _require_report(name)
    return _report_save(request, name, form)


@one_change
def _report_save(request: Request, name: str, form: FormData) -> Response:
    rs = rstore()
    if form.get('base') != rs.head(name):
        return render(
            request,
            'report_edit.html',
            status_code=409,
            base=rs.head(name),
            saved='',
            history=rs.history(name),
            drafters=plugins.available(),
            generated=rpt.generated(_report_ctx(name)['res']),
            assessment=_assessment_of(rpt.load(rs.read(name))),
            errors=['The report changed since you opened this page. Nothing was saved; reload and try again.'],
            **_report_ctx(name),
        )
    doc = rpt.apply_form(rpt.current(rpt.load(rs.read(name)), _report_ctx(name)['res']), form)
    rev = rs.save_version(name, rpt.dump(doc), 'Edit report text')
    return RedirectResponse(f'/reports/{name}?saved={rev or "same"}', status_code=303)


@router.post('/reports/{name}/reset/{key}')
@one_change
def report_reset(name: str, key: str) -> Response:
    """Reset one report section to the generated text."""
    _require_report(name)
    rs = rstore()
    doc = rpt.load(rs.read(name))
    if key not in [k for k, _, _ in rpt.SECTIONS]:
        raise HTTPException(404, 'Unknown section')
    doc['texts'][key] = {'text': rpt.generated(_report_ctx(name)['res'])[key], 'source': 'generated'}
    rev = rs.save_version(name, rpt.dump(doc), f'Reset {key} to the generated text')
    return RedirectResponse(f'/reports/{name}?saved={rev or "same"}#sec-{key}', status_code=303)


@router.post('/reports/{name}/ai-draft/{key}')
def report_ai_draft(name: str, key: str, plugin: str = Form(...)) -> Response:
    """Replace one report section with a draft from an installed AI plugin."""
    _require_report(name)
    if plugin not in plugins.available():
        raise HTTPException(404, 'No such AI plugin installed')
    rs = rstore()
    now = rs.read(name)
    doc = rpt.load(now)
    if key not in [k for k, _, _ in rpt.SECTIONS]:
        raise HTTPException(404, 'Unknown section')
    try:
        text = plugins.draft(plugin, key, _report_ctx(name)['res'])  # run outputs only
    except plugins.PluginError as e:
        raise HTTPException(502, f'{e} The report was not changed.') from None
    doc['texts'][key] = {'text': text, 'source': 'ai-draft', 'plugin': plugin}
    try:
        rev = rs.save_version(name, rpt.dump(doc), f'AI draft ({plugin}) for {key}', was=now)
    except ChangedError as e:
        raise HTTPException(409, str(e)) from None
    return RedirectResponse(f'/reports/{name}?saved={rev or "same"}#sec-{key}', status_code=303)


_REPORT_FONTS = None


def report_fonts() -> str:
    """@font-face rules with the fonts inlined, so an exported report (HTML/PDF) is self-contained."""
    global _REPORT_FONTS
    if _REPORT_FONTS is None:
        import base64

        css = []
        for fam, w, f in (
            ('IBM Plex Sans', 400, 'ibm-plex-sans-latin-400-normal'),
            ('IBM Plex Sans', 600, 'ibm-plex-sans-latin-600-normal'),
            ('IBM Plex Mono', 400, 'ibm-plex-mono-latin-400-normal'),
        ):
            with open(os.path.join(PKG_DIR, 'static', 'fonts', f + '.woff2'), 'rb') as fh:
                b = base64.b64encode(fh.read()).decode()
            css.append(
                f'@font-face {{ font-family:"{fam}"; font-weight:{w}; src:url(data:font/woff2;base64,{b}) format("woff2"); }}'
            )
        _REPORT_FONTS = '\n'.join(css)
    return _REPORT_FONTS


def _report_html(request: Request, name: str, print_page: bool = False) -> str:
    from ..storage import prefs

    return templates.get_template('report_doc.html').render(
        request=request,
        report_fonts=report_fonts(),
        print_page=print_page,
        author_credit=prefs.load(S())['report_author_credit'],
        **_report_ctx(name),
    )


@router.get('/reports/{name}/print', response_class=HTMLResponse)
def report_print(request: Request, name: str) -> Response:
    """Lite edition PDF: a print-ready page that opens the browser's print window (Save as PDF)."""
    _require_report(name)
    return HTMLResponse(_report_html(request, name, print_page=True))


@router.get('/reports/{name}/preview', response_class=HTMLResponse)
def report_preview(request: Request, name: str) -> Response:
    """Preview of the saved report as one HTML page."""
    _require_report(name)
    return HTMLResponse(_report_html(request, name))


@router.get('/reports/{name}/export.html')
def report_export_html(request: Request, name: str) -> Response:
    """Download the report as a self-contained HTML file."""
    _require_report(name)
    return Response(
        _report_html(request, name),
        media_type='text/html; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{name}.html"'},
    )


@router.get('/reports/{name}/export.pdf')
def report_export_pdf(request: Request, name: str) -> Response:
    """Full edition: the PDF service (headless Chromium) prints the same HTML as the preview.
    Lite edition: no server-side PDF, so the print-ready page is opened instead."""
    _require_report(name)
    from .. import edition as ed

    if not ed.features()['pdf']:
        return RedirectResponse(f'/reports/{name}/print', 303)
    pdf = pdf_service.make(ed.pdf_url(), _report_html(request, name))
    if pdf is None:
        return RedirectResponse(f'/reports/{name}/print', 303)
    return Response(
        pdf, media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename="{name}.pdf"'}
    )


@router.get('/reports/{name}/download')
def report_download(name: str, rev: str = '') -> Response:
    """Download the report file (YAML, any version)."""
    _require_report(name)
    return Response(
        rstore().read(name, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )
