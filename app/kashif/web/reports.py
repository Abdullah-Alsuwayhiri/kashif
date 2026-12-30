"""Report pages: list, new, editor, preview, export (HTML/PDF), download."""

import datetime as dt
import os
import re
from collections.abc import Iterable
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine import runs as runsmod
from ..services import assessment as asm
from ..services import datasources as dsf
from ..services import pdf_service, plugins
from ..services import report as rpt
from ..services import wizard as wz
from ..services.ext import permission, results
from ..storage.store import ChangedError, TakenError
from .common import PKG_DIR, S, check_ds_name, get_run, one_change, render, rstore, slug_name, templates
from .forms import PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


def _report_ctx(name: str, rev: str | None = None, doc: dict | None = None) -> dict:
    doc = doc if doc is not None else rpt.load(rstore().read(name, rev))
    return {'name': name, **rpt.context(S(), get_run(doc['run']), doc)}


@router.get('/reports', response_class=HTMLResponse)
def reports_page(request: Request) -> Response:
    """One list of every report, whoever made it, the newest first."""
    rows = [*_of_assessments(), *_of_plugins()]
    return render(request, 'reports.html', rows=sorted(rows, key=lambda r: r['date'], reverse=True))


def _of_assessments() -> list[dict]:
    """The reports a person can edit: 'date' = the last change; 'since' = '' or what happened to their data."""
    rs, rows = rstore(), []
    assessments = wz.listing(S())
    of_run = {a['doc'].get('run'): a for a in assessments}
    of_id = {a['id']: a for a in assessments}
    for n in rs.list():
        d, h = rpt.load(rs.read(n)), rs.history(n)
        mine = of_run.get(d.get('run')) or of_id.get((_newer(d) or {}).get('id', ''))
        doc = mine['doc'] if mine else None
        since = {
            'newer': 'newer result',
            'changed': 'logs, rules, ways or scores changed',
        }
        rows.append(
            {
                'name': n,
                'kind': 'reports',
                'title': d.get('title') or n,
                'url': f'/reports/{n}',
                'open': f'/reports/{n}/read',
                'date': h[0]['date'] if h else str(d.get('date') or ''),
                'formula': _formula(d.get('run') or ''),
                'threat': _threat_of(d, doc),
                'sample': bool(doc and doc.get('sample')),
                'since': since.get(_since(d, doc), ''),
            }
        )
    return rows


def _of_plugins() -> list[dict]:
    """The reports Kashif made from the data as a whole (the Environment report, the data check)."""
    rows = []
    for m in results.listing(S()):
        url, changed = f'/other-reports/results/{m["id"]}', results.since(S(), m)
        rows.append(
            {
                'name': m['id'],
                'kind': 'results',
                'title': m['title'],
                'url': url,
                'open': url,
                'date': m['when'],
                'formula': {'logs': m['logs'], 'rules': m['rules']} if m['logs'] else {},
                'threat': '',
                'sample': False,
                'since': f'{" and ".join(changed)} changed'.replace('the ', '') if changed else '',
            }
        )
    return rows


@router.get('/reports/new', response_class=HTMLResponse)
def report_new_form(request: Request, run: str = '', source: Annotated[str, Query(alias='from')] = '') -> Response:
    """What should the new report answer? Or, for one threat: from which assessment."""
    if not run and source != 'assessment':
        return render(request, 'report_new.html', others=[e.plugin.manifest for e in permission.overview(S()).usable])
    return _from_assessment(request, run)


def _from_assessment(request: Request, run: str, errors: Iterable[str] = (), status_code: int = 200) -> Response:
    """The finished assessments without a report (one press makes it), and the form for any finished calculation."""
    done = [r for r in runsmod.list_runs(S(), 'assessment') if r['status'] == 'done']
    rs, ids = rstore(), {r['id'] for r in done}
    have = {rpt.load(rs.read(n)).get('run') for n in rs.list()}
    unreported = [a for a in wz.listing(S()) if a['doc'].get('run') in ids - have]
    return render(
        request,
        'report_new.html',
        status_code=status_code,
        how='assessment',
        unreported=unreported,
        runs=done,
        chosen=run,
        today=rpt.today_riyadh(),
        errors=list(errors),
    )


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
        errors.append('Title missing.')
    if not errors:
        doc = rpt.new_report(
            run, asm.load_result(r.dir, S().core), title.strip(), author.strip(), date or rpt.today_riyadh()
        )
        try:
            rstore().create(name, rpt.dump(doc), f'New report from run {run}')
            return RedirectResponse(f'/reports/{name}', status_code=303)
        except TakenError:
            errors.append(f'Report name already exists: {name}')
    return _from_assessment(request, run, errors, 422)


def _require_report(name: str) -> None:
    check_ds_name(name)
    if not rstore().exists(name):
        raise HTTPException(404, 'Unknown report')


def _assessment_of(doc: dict) -> str:
    """ID of the assessment this report was made from ('' when it is gone)."""
    return next((a['id'] for a in wz.listing(S()) if a['doc'].get('run') == doc.get('run')), '')


def _threat_of(doc: dict, assessment: dict | None) -> str:
    """The name of the threat, as the report has it."""
    names = [str(g.get('name') or '') for g in doc.get('groups') or []]
    return doc.get('threat_name') or (
        names[0] if len(names) == 1 else (assessment or {}).get('title') or ', '.join(names[:2])
    )


def _formula(run_id: str) -> dict:
    """{'threat', 'logs', 'rules', 'made'} of the run a report was made from, for the list ({} = the run is gone)."""
    try:
        meta = get_run(run_id).meta()
    except HTTPException:
        return {}
    logs = next((i['source'] for i in meta.get('inputs', []) if i['source'].startswith('datasources/')), '')
    params = meta.get('params') or {}
    return {
        'logs': logs.removeprefix('datasources/').removesuffix('.yaml'),
        'rules': params.get('rule_set') or '',
        'made': str(meta.get('created_local') or ''),
    }


def _since(doc: dict, assessment: dict | None) -> str:
    """What happened to the assessment of a report after it was made: 'newer' = it has a newer result, 'changed' = its log sources, rules
    or answers changed, 'gone' = it is not there any more, '' = nothing. A report never changes by itself."""
    if _newer(doc):
        return 'newer'
    if not assessment:
        return 'gone'
    try:
        return 'changed' if wz.stale(S(), assessment, get_run(doc['run']).meta()) else ''
    except HTTPException:
        return ''


def _written_before(name: str, doc: dict) -> list[str]:
    """The texts a person wrote before the assessment had its newer result. A text from before Kashif kept its time counts from the last
    change of the report."""
    now = _newer(doc)
    if not now:
        return []
    made = str(get_run(now['run']).meta().get('created') or '')
    written = doc.get('written') or {}
    keys = [k for k, v in doc['texts'].items() if v.get('source') != 'generated']
    keys += ['decision'] if doc.get('decision') else []
    return [
        k
        for k in keys
        if not made or dt.datetime.fromisoformat(written.get(k) or made) <= dt.datetime.fromisoformat(made)
    ]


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
        before=_written_before(name, ctx['doc']),
        **ctx,
    )


@router.get('/reports/{name}/read', response_class=HTMLResponse)
def report_read(request: Request, name: str) -> Response:
    """The report to read, inside Kashif's frame."""
    _require_report(name)
    doc = rpt.load(rstore().read(name))
    return render(request, 'report_read.html', name=name, doc=doc, newer=_newer(doc))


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
            before=[],
            errors=['Not saved: the report changed after this page was opened. Reload the page.'],
            **_report_ctx(name),
        )
    ctx = _report_ctx(name)
    fields = dict(form)
    if (
        form.get('use_decision') and ctx['suggestion']
    ):  # "Use it" without a script: saved together with the rest of the form
        fields['decision'] = ctx['suggestion']
    doc = rpt.apply_form(rpt.current(rpt.load(rs.read(name)), ctx['res']), fields)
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


_REPORT_CSS = None


def report_css() -> str:
    """Kashif's own stylesheet with its fonts inside, so an exported report (HTML/PDF) needs no other file."""
    global _REPORT_CSS
    if _REPORT_CSS is None:
        import base64

        static = os.path.join(PKG_DIR, 'static')

        def inside(m: re.Match) -> str:
            with open(os.path.join(static, m[1]), 'rb') as f:
                return f'url(data:font/woff2;base64,{base64.b64encode(f.read()).decode()})'

        with open(os.path.join(static, 'kashif.css'), encoding='utf-8') as f:
            _REPORT_CSS = re.sub(r'url\((fonts/[\w.-]+\.woff2)\)', inside, f.read())
    return _REPORT_CSS


def _report_html(request: Request, name: str, print_page: bool = False) -> str:
    from ..storage import prefs

    return templates.get_template('report_doc.html').render(
        request=request,
        report_css=report_css(),
        print_page=print_page,
        author_credit=prefs.load(S())['report_author_credit'],
        **_report_ctx(name),
    )


@router.get('/reports/{name}/print', response_class=HTMLResponse)
def report_print(request: Request, name: str) -> Response:
    """Lite edition PDF: a print-without_report page that opens the browser's print window (Save as PDF)."""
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
    Lite edition: no server-side PDF, so the print-without_report page is opened instead."""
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
