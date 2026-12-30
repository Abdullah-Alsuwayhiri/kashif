"""Other reports: the pages where a person starts a plugin, reads what it made, and decides which plugins may run. No page takes the code of
a plugin. A function that runs one is a plain function: FastAPI gives it a thread of its own, and the other pages go on."""

import functools
from collections.abc import Mapping
from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from markupsafe import Markup
from starlette.responses import Response

from .. import edition as ed
from ..config import Settings
from ..engine import runs as runsmod
from ..engine.attack import attack
from ..services import lightmap, pdf_service, rulesets, words
from ..services import wizard as wz
from ..services.ext import data, manifest, permission, response, results, runner
from ..storage import items as itm
from ..storage import prefs
from ..storage.store import Store
from . import guard, run_again, settings
from .common import S, get_run, render, templates, tfstore, tstore
from .forms import PageForm, PageRoute
from .reports import report_css

router = APIRouter(route_class=PageRoute)


class Links:
    """Where a technique, a log or a rule in a report leads to: the page where a person can do something about it. back = the address of the
    report: a page for log sources leads back to it."""

    def __init__(self, logs: str, rules: str, back: str, renew: Markup) -> None:
        self.logs, self.rules, self.back, self.renew = logs, quote(rules), quote(back), renew
        self.scores_file = rulesets.technique_file(logs, rules) if logs else ''
        done = lightmap.find(S(), logs).done if logs and Store(S()).exists(logs) else None
        self.named = {t for r in rulesets.read(S(), rules) for t in r.get('techniques') or []} if rules else set()
        self.map = f'/coverage/result/{done["id"]}?rules={self.rules}' if done else ''

    def technique(self, tid: str) -> str:
        """Its row in the table of the map; without a map the rules that name it, or the published rules when none does."""
        if self.map:
            return f'{self.map}#{tid}'
        return f'/rules?set={self.rules}&q={tid}' if tid in self.named else f'/sigma?set={self.rules}&t={tid}'

    def log(self, name: str, group: str = '') -> str:
        """The log itself, open in its set."""
        at = f'&group={quote(group)}' if group else ''
        return (
            f'/datasources/{quote(self.logs)}?log={quote(name)}{at}&then={self.back}#here'
            if self.logs
            else '/datasources'
        )

    def rule(self, r: Mapping) -> str:
        """The rule in the list of rules."""
        return f'/rules?set={self.rules}&q={quote(r["name"])}'

    def look(self, where: str, v: Mapping) -> str:
        """The page where a person corrects it."""
        if where == 'rule':
            return self.rule(v)
        if where == 'log_source':
            return self.log(v['log'], v.get('group') or '')
        return self.scores(v['id']) if where == 'scores' else self.technique(v['id'])

    def scores(self, tid: str = '') -> str:
        """The saved detection scores of the pair, at this technique: in the newest assessment that has it, else in the file with all scores."""
        if self.scores_file and tfstore().exists(self.scores_file):
            for aid, ids in self._assessments:
                if not tid or tid in ids:
                    return f'/assess/{aid}/detection{"#d-" + tid if tid else ""}'
            return f'/techniques/{self.scores_file}{"?q=" + tid if tid else ""}'
        return f'/rules?set={self.rules}'  # nobody saved one: the scores are those of the rules

    @functools.cached_property
    def _assessments(self) -> list[tuple[str, set[str]]]:
        """[(id, its techniques)] of the assessments that save into this file, the newest first."""
        docs = [(a['id'], a['doc']) for a in wz.listing(S()) if a['doc'].get('techniques') == self.scores_file]
        return [(aid, set(wz.threat_techniques(doc, attack(S().core), tstore()))) for aid, doc in docs]

    def button(self, action: str) -> Markup:
        """What a note of a plugin asks a person to do (response.ACTIONS)."""
        if action == 'calculate':
            return self.renew
        to, text = {
            'scores': (self.scores(), 'Review scores'),
            'review': (f'/datasources/{quote(self.logs)}?review=&then={self.back}#here', 'Review'),
        }[action]
        return Markup('<a class="ghost" href="{}">{}</a>').format(to, text)


templates.env.globals['plugin_overview'] = lambda: permission.overview(S())
templates.env.globals['plain_parts'] = permission.words
templates.env.globals['look_words'] = response.LOOK


@router.get('/other-reports', response_class=HTMLResponse)
def other_list() -> Response:
    """The list is on the Reports page."""
    return RedirectResponse('/reports', 303)


# ------------------------------------------------------------------ start
@router.get('/other-reports/{name}', response_class=HTMLResponse)
def other_start(request: Request, name: str) -> Response:
    """What the plugin asks before it runs."""
    try:
        e = permission.allowed(S(), name)
    except runner.Stopped as err:
        raise HTTPException(404, str(err)) from None
    return _start(request, e, dict(request.query_params))


def _start(
    request: Request, e: permission.Entry, form: Mapping, error: runner.Stopped | manifest.Fault | None = None
) -> Response:
    s, m = S(), e.plugin.manifest
    kept = prefs.load(s)
    logs, rules = lightmap.pair(
        s, str(form.get('logs') or kept['home_logs']), str(form.get('rules') or kept['home_rules'])
    )
    return render(
        request,
        'plugin_start.html',
        status_code=422 if error else 200,
        m=m,
        reads=permission.words(e.reads),
        values=manifest.defaults(m) | {k: v for k, v in form.items() if k in {p['name'] for p in m.params}},
        logs=logs,
        rules=rules,
        sets={'logs': Store(s).list(), 'rules': [x['name'] for x in rulesets.table(s)]},
        source=data.pair(s, logs, rules).source if logs else '',
        error=error,
        printed=getattr(error, 'printed', ''),
    )


@router.post('/other-reports/{name}', response_class=HTMLResponse)
def other_run(request: Request, form: PageForm, name: str) -> Response:
    """Run the plugin and open what it made."""
    said = {k: str(v) for k, v in form.items()}
    try:
        e = permission.allowed(S(), name)
    except runner.Stopped as err:
        raise HTTPException(409, str(err)) from None
    try:
        made = results.make(S(), name, said, said.get('logs', ''), said.get('rules', ''))
    except (runner.Stopped, manifest.Fault) as err:
        return _start(request, e, said, err)
    return RedirectResponse(f'/other-reports/results/{made}', 303)


# ------------------------------------------------------------------ calculate again, then make the report again
def _old_run(s: Settings, logs: str, rules: str) -> str:
    """Start what is needed for numbers of today; the ID of the run, or '' when the numbers fit the log sources."""
    head, text = Store(s).current(logs)
    if data.pair(s, logs, rules).source != 'assessment':
        found = lightmap.find(s, logs)
        return '' if found.fits or not lightmap.has_quality(text) else run_again.coverage(logs, head, text, '').id
    run = run_again.scores(logs, rulesets.technique_file(logs, rules))
    return run.id if run else ''


@router.post('/other-reports/{name}/renew', response_class=HTMLResponse)
def other_renew(request: Request, form: PageForm, name: str) -> Response:
    """Calculate again what is older than the log sources, and make the report again."""
    said, s = {k: str(v) for k, v in form.items()}, S()
    logs, rules = said.get('logs', ''), said.get('rules', '')
    run = _old_run(s, logs, rules) if logs and Store(s).exists(logs) else ''
    if not run:
        return other_run(request, form, name)
    return RedirectResponse(f'/other-reports/{name}/renew?{urlencode({**said, "run": run})}', 303)


@router.get('/other-reports/{name}/renew', response_class=HTMLResponse)
def other_renewing(request: Request, name: str, run: str = '') -> Response:
    """Shows that DeTT&CT is working; when it is done, the page makes the report (without a script a button does)."""
    try:
        e = permission.allowed(S(), name)
    except runner.Stopped as err:
        raise HTTPException(404, str(err)) from None
    r = get_run(run)
    said = {k: v for k, v in request.query_params.items() if k != 'run'}
    ctx = {'m': e.plugin.manifest, 'said': said, 'run': r.meta(), 'prog': runsmod.progress(r)}
    return render(request, 'plugin_renew.html', working=ctx['run']['status'] in runsmod.WORKING, **ctx)


# ------------------------------------------------------------------ what it made
def _result(name: str) -> tuple[dict, dict]:
    s = S()
    if not itm.exists(s, 'results', name):
        raise HTTPException(404, 'Report not found. See Deleted items.')
    meta, answer = results.meta(s, name), results.answer(s, name)
    if not meta or answer is None:
        raise HTTPException(422, 'The files of this report cannot be read.')
    return meta, answer


def _about(meta: Mapping) -> str:
    """The line under the title: from what and when."""
    made_from = [f'Logs: {meta["logs"]} · Rules: {meta["rules"]}'] if meta['logs'] else []
    made_from += [f'{c["label"]}: {c["value"]}' for c in meta.get('chosen', [])]
    return ' · '.join([*made_from, words.day(meta['when'])])


@router.get('/other-reports/results/{name}', response_class=HTMLResponse)
def other_result(request: Request, name: str) -> Response:
    """The kept report. Nothing runs."""
    meta, answer = _result(name)
    e = permission.overview(S()).entries.get(meta['plugin'])
    again = e if e and e.state == permission.ON else None
    renew = Markup(templates.get_template('_renew.html').render(meta=meta, text='Update')) if again else Markup('')
    return render(
        request,
        'plugin_result.html',
        meta=meta,
        answer=answer,
        first=bool(_first_page(answer)),
        url=Links(meta['logs'], meta['rules'], f'/other-reports/results/{name}', renew),
        since=results.since(S(), meta),
        again=again,
    )


def _first_page(answer: dict) -> list:
    """The sections before the first one that starts a new page; [] when the plugin made no such first page."""
    n = next((i for i, s in enumerate(answer['sections']) if s['new_page']), 0)
    return answer['sections'][:n]


def _document(name: str, print_page: bool = False, first: bool = False) -> str:
    meta, answer = _result(name)
    if first and _first_page(answer):
        there = _first_page(answer)
        ids = {s.get('id') for s in there}
        # a list that is not on this page has no link
        cut = lambda b: {k: v for k, v in b.items() if k != 'opens' or v in ids}
        answer = {**answer, 'sections': [{**s, 'blocks': [cut(b) for b in s['blocks']]} for s in there]}
    answer = {**answer, 'title': meta['title']}
    page = templates.get_template('_plugin_doc.html')
    return page.render(answer=answer, meta=meta, about=_about(meta), report_css=report_css(), print_page=print_page)


@router.get('/other-reports/results/{name}/print', response_class=HTMLResponse)
def other_print(name: str, first: str = '') -> Response:
    """A page for printing. first=1: only what stands on its first page."""
    return HTMLResponse(_document(name, print_page=True, first=first == '1'))


@router.get('/other-reports/results/{name}/export.html')
def other_html(name: str) -> Response:
    """The report as one file."""
    return HTMLResponse(_document(name), headers={'Content-Disposition': f'attachment; filename="{name}.html"'})


@router.get('/other-reports/results/{name}/export.pdf')
def other_pdf(name: str) -> Response:
    """Full edition: the PDF. Lite edition, or when the PDF service does not answer: the page for printing."""
    page = _document(name)
    pdf = pdf_service.make(ed.pdf_url(), page) if ed.features()['pdf'] else None
    if pdf is None:
        return RedirectResponse(f'/other-reports/results/{name}/print', 303)
    return Response(
        pdf, media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename="{name}.pdf"'}
    )


@router.get('/other-reports/results/{name}/files/{file}.csv')
def other_csv(name: str, file: str) -> Response:
    """One of its tables as a CSV file, with the values that are on the page."""
    _, answer = _result(name)
    f = next((x for x in answer['downloads'] if x['name'] == file), None)
    if f is None:
        raise HTTPException(404, 'There is no such file')
    text = '\ufeff' + response.as_csv(
        S().core, response.table_of(answer, f['table'])
    )  # the mark tells Excel that it is UTF-8
    return Response(
        text,
        media_type='text/csv; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{file}.csv"'},
    )


# ------------------------------------------------------------------ Settings
def _own_page(request: Request) -> None:
    """Stricter than the check of every request (guard.py): the browser has to say that this comes from Kashif's own page. A request without
    an Origin is refused too. A program on this machine can write any header; docs/SECURITY.md says so."""
    origin, host = request.headers.get('origin'), request.headers.get('host')
    if not origin or not guard.host_ok(host) or not guard.origin_ok('POST', origin, host):
        raise HTTPException(403, 'Allowed only from the page Settings. Nothing was changed.')


def _settings() -> Response:
    return RedirectResponse('/settings#programs', 303)


@router.post('/settings/programs/others')
def programs_switch(request: Request, on: Annotated[str, Form()] = '') -> Response:
    """Turn plugins that somebody else wrote on or off."""
    _own_page(request)
    permission.switch(S(), on == 'on')
    return _settings()


@router.post('/settings/programs/approve')
def programs_approve(
    request: Request,
    name: Annotated[str, Form()],
    shown: Annotated[str, Form()] = '',
    reads: Annotated[list[str], Form()] = (),
) -> Response:
    """Approve one plugin as it was shown."""
    _own_page(request)
    if problem := permission.approve(S(), name, shown, reads):
        return settings.page(request, 409, program_problem=problem)
    return _settings()


@router.post('/settings/programs/use')
def programs_use(name: Annotated[str, Form()], on: Annotated[str, Form()] = '') -> Response:
    """Turn one plugin off, or one that comes with Kashif on again."""
    permission.turn(S(), name, on == 'on')
    return _settings()
