"""Shared page helpers for every router: templates and filters, render(), settings, the item stores."""

import contextlib
import datetime as dt
import functools
import hashlib
import json
import os
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import HTTPException, Query, Request
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from pygments import highlight as _hl
from pygments.formatters import HtmlFormatter
from pygments.lexers import TextLexer, get_lexer_for_filename  # at the start: loading it for two pages at once broke it
from starlette.responses import Response

from .. import edition as ed
from ..config import Settings, load_settings
from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import Catalogue, catalogue, score_scale
from ..services import assessment as asm
from ..services import cti, guide, hints, numbers, percent, presets, rulesets, usual_sources, words
from ..services import datasources as dsf
from ..services import ways as wy
from ..storage import items
from ..storage.items import TECH_NAME
from ..storage.repo import data_lock
from ..storage.store import DISPLAY_TZ, Store
from . import pages

PKG_DIR = os.path.dirname(os.path.dirname(__file__))
SAMPLES_DIR = os.environ.get('KASHIF_SAMPLES', '/srv/samples')
BACKGROUND_RUNS = True  # tests set False to run analyses in the request

templates = Jinja2Templates(directory=os.path.join(PKG_DIR, 'templates'))


def plain_value(v: object) -> str:
    """A YAML value in plain words (lists joined, booleans as yes/no)."""
    if v is None or v == '':
        return '(empty)'
    if isinstance(v, bool):
        return 'yes' if v else 'no'
    if isinstance(v, list | tuple):
        return ', '.join(map(str, v)) if v else '(none)'
    if isinstance(v, dict):
        return ', '.join(f'{k}: {plain_value(x)}' for k, x in v.items())
    return str(v)


def ds_display(name: str | list | tuple) -> str | list:
    """Log-source names as shown on screens: the official name without DeTT&CT's ' [DeTT&CT data source]' tag
    (the file keeps the official name)."""
    if isinstance(name, list | tuple):
        return [ds_display(n) for n in name]
    return str(name).replace(' [DeTT&CT data source]', '').replace(' (DeTT&CT)', '')


# in a sentence: a path, a registry key, a program, a switch, a function: what a person types or reads in a log
_CODE = re.compile(
    r"""(?:[A-Za-z]:|\\{1,2}[\w<>$-]+|HK(?:LM|CU|EY_\w+)|%\w+%|[A-Z][A-Za-z]+Cache)
        (?:\\+(?:Windows\ NT|Program\ Files(?:\ \(x86\))?|Start\ Menu|[^\s\\,;)"'”’]+))+  # paths, keys
    | \b[\w.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|dmp|docx?|docm|xlsm|sh|plist|conf|log|txt|lnk|sys|msi|so|dylib|py)\b
    | (?<![\w/])(?:/[A-Za-z][a-z]{1,14}|/[A-Z](?=\s)|--?[A-Za-z][A-Za-z-]{2,24})(?![\w/-])  # switches: /Create, -EncodedCommand
    | \b(?:schtasks|powershell|rundll32|regsvr32|certutil|wmic|cmd|sc|net|reg|whoami|nltest|psexec)\b(?=\s+/)
    | \b[a-z_]+\.[a-z_]+(?:\.[a-z_]+)*(?=\s*(?:=|!=|includes|contains|set|points|matches))  # fields: process.command_line
    | \b[A-Z][a-z]+(?:[A-Z][a-z]+)*-[A-Z]\w+ | \b[A-Z][a-z]+(?:[A-Z][a-z0-9]+){1,}W?\b(?=\()""",
    re.VERBOSE,
)


def code_text(text: object) -> Markup:
    """MITRE's words with paths, programs, commands and registry keys in the code font; everything is escaped."""
    text, out, at = str(text).replace('\u2011', '-'), Markup(''), 0
    for m in _CODE.finditer(text):
        out += Markup('{}<code>{}</code>').format(text[at : m.start()], m.group(0))
        at = m.end()
    return out + text[at:]


def technique_links(text: object, url: Any = None) -> Markup:
    """The text of a plugin: escaped, and with url each technique ID in it is a link (url.technique(id))."""
    out, at, text = Markup(''), 0, str(text)
    for m in re.finditer(r'\bT\d{4}(?:\.\d{3})?\b', text) if url else ():
        if m[0] in attack(S().core).techniques:
            out += Markup('{}<a href="{}">{}</a>').format(text[at : m.start()], url.technique(m[0]), m[0])
            at = m.end()
    return out + text[at:]


def static_url(name: str) -> str:
    """/static/<name>?v=<content hash>: a changed file gets a new URL, so no browser keeps an old copy."""
    try:
        with open(os.path.join(PKG_DIR, 'static', name), 'rb') as f:
            v = hashlib.sha256(f.read()).hexdigest()[:10]
    except OSError:
        v = '0'
    return f'/static/{name}?v={v}'


templates.env.filters['plain'] = plain_value
templates.env.filters['ds'] = ds_display
templates.env.filters['no_start'] = dsf.without_start
templates.env.globals['usual_from'] = usual_sources.of
templates.env.filters['hyphens'] = lambda text: str(text).replace('\u2011', '-')  # the page font has no such sign
templates.env.globals['guide_of'] = guide.of
templates.env.globals['score_help'] = guide.SCORES.get
templates.env.globals['broken'] = lambda folder: Store(S(), folder).broken()
templates.env.filters['together'] = lambda scores: numbers.dettect_score(scores, -1)
templates.env.filters['brief'] = hints.brief
templates.env.filters['marked'] = hints.marked
templates.env.filters['code'] = code_text
templates.env.filters['technique_links'] = technique_links
NUMBER = re.compile(r'(no group|none|–|)|\d[\d,]*( (published )?(rule|group|technique)s?)?( \d+ without a quality)?')


def number_columns(rows: Iterable[Sequence[object]]) -> set[int]:
    """The columns of a table that hold only numbers: they stand to the right, under a header that does too."""
    found = set()
    for i, column in enumerate(zip(*rows, strict=False)):
        cells = [Markup(str(c)).striptags() for c in column]
        if all(NUMBER.fullmatch(c) for c in cells) and any(c[:1].isdigit() for c in cells):
            found.add(i)
    return found


templates.env.globals['static_url'] = static_url
templates.env.globals['number_columns'] = number_columns
templates.env.globals['outside_note'] = asm.OUTSIDE_NOTE


def logs_state(run: runsmod.Run) -> tuple[int, int, int]:
    """(log sources the visibility of a run rests on, how many of them nobody had reviewed), from the run's own files. An assessment
    rests on the log sources that see its techniques, a coverage run on all of its file; (0, 0) when the run has no such file."""
    name = next((i['name'] for i in run.meta().get('inputs') or [] if i['source'].startswith('datasources/')), '')
    path = os.path.join(run.dir, 'inputs', name)
    if not name or not os.path.exists(path):
        return 0, 0, 0
    used = None
    if os.path.exists(os.path.join(run.dir, 'output', 'assessment.json')):
        used = {a for x in asm.load_result(run.dir, S().core)['techniques'] for a in x['available']}
    with open(path) as f:
        return dsf.review_state(f.read(), used)


def by_old_loader(run_id: str) -> bool:
    """Was this run made by a version of Kashif that could show the visibility of network techniques one too low?"""
    try:
        return runsmod.before_loader(runsmod.Run(S(), run_id or '-').meta())
    except FileNotFoundError:
        return False


def file_state(name: str, used: set[str] | None = None) -> tuple[int, int, int]:
    """The same for a log-source file as it is now."""
    return dsf.review_state(store().read(name), used) if name and store().exists(name) else (0, 0, 0)


templates.env.globals['logs_state'] = logs_state
templates.env.globals['file_state'] = file_state
templates.env.globals['by_old_loader'] = by_old_loader
templates.env.globals['NO_QUALITY'] = (
    'Data quality is not part of this number.'  # under DeTT&CT's own text of a visibility score
)
templates.env.globals['ways_tally'] = wy.tally
templates.env.globals['ways_lines'] = wy.lines
templates.env.globals['only_on'] = wy.only_on
templates.env.filters['mark_ids'] = lambda text, ids: Markup(cti.mark(text, ids))  # it escapes the text
templates.env.globals['share'] = numbers.share
templates.env.filters['pct'] = numbers.show
templates.env.filters['day'] = words.day  # 29 Dec 2026
templates.env.filters['moment'] = words.moment  # 29 Dec 2026, 10:51
templates.env.globals['pct_of'] = percent.of
templates.env.globals['pct_result'] = percent.result
templates.env.globals['pct_coverage'] = percent.coverage
templates.env.globals['pct_run'] = lambda run_id, summary: percent.saved(
    runsmod.Run(S(), run_id).dir, S().core, summary or {}
)
templates.env.filters['product'] = presets.product_name
templates.env.filters['s'] = lambda n: '' if n == 1 else 's'  # 1 technique, 2 techniques
templates.env.filters['many'] = words.many  # {{ n|many('rule') }}
templates.env.globals['groups_text'] = asm.groups_text
templates.env.globals['limited_text'] = asm.limited_text
templates.env.globals['left_out_text'] = asm.left_out_text


class _Levels:
    """DeTT&CT's own names of the scores, for the parts: levels.visibility[3], levels.detection[-1]."""

    def __getattr__(self, kind: str) -> dict[int, str]:
        if kind not in ('visibility', 'detection'):
            raise AttributeError(kind)
        return {x['value']: x['name'] for x in score_scale(S().core, kind)}


templates.env.globals['words'] = words
templates.env.globals['levels'] = _Levels()


def local_today() -> dt.date:
    """Today's date where the users are (Asia/Riyadh), not the server's UTC date."""
    return dt.datetime.now(DISPLAY_TZ).date()


def S() -> Settings:
    """Current settings (from the environment)."""
    return load_settings()


def one_change(fn: Callable) -> Callable:
    """For a page function that looks at a file and saves it: all of it is one change of the data folder (storage/repo.py).
    Not for functions that run DeTT&CT (seconds) or that are async (another request would get in on the same thread)."""

    @functools.wraps(fn)
    def inner(*args: Any, **kw: Any) -> Any:
        with data_lock(S()):
            return fn(*args, **kw)

    return inner


def store() -> Store:
    """Log-source files."""
    return Store(S())


def tstore() -> Store:
    """Threat scenarios."""
    return Store(S(), 'threats')


def tfstore() -> Store:
    """Technique files (visibility and detection scores)."""
    return Store(S(), 'techniques')


def rstore() -> Store:
    """Reports."""
    return Store(S(), 'reports')


def rulestore() -> Store:
    """The rule sets."""
    return Store(S(), 'rules')


def cat() -> Catalogue:
    """ATT&CK data-source catalogue from CORE."""
    return catalogue(S().core)


def my_rules(name: str = rulesets.FIRST) -> list[dict]:
    """The rules of one rule set (empty when none saved)."""
    return rulesets.read(S(), name)


def save_rules(rules: list[dict], message: str, name: str = rulesets.FIRST, **kw: Any) -> str | None:
    """Save a rule set as a new version; returns the version. kw: ways, renamed, answered, asked (rulesets.save)."""
    return rulesets.save(S(), rules, message, name, **kw)


# Pages about rules work on one rule set, named in the address (?set=edr); without it, on the default one.
SetName = Annotated[str, Query(alias='set')]


def known_set(name: str) -> str:
    """The rule set of a request (404 when it does not exist; the first set may still be empty)."""
    if not name:
        return rulesets.default(S())
    if not items.exists(S(), 'rules', name):
        name = items.resolve(S(), 'rules', name) or name  # renamed: old links open the new name
    if not items.exists(S(), 'rules', name) and name not in (rulesets.default(S()), rulesets.FIRST):
        raise HTTPException(404, 'Unknown rule set')
    return name


NEW_SET = '+new'  # the choice "New rule set" of the upload page; no set can have this name
NewSet = Annotated[
    str, Query(alias='new')
]  # an upload into a set that does not exist yet (?new=edr): it is made with the first save


def target_set(name: str, new: str) -> str:
    """The rule set an upload goes into: a new one, or one that is there."""
    if not new:
        return known_set(name)
    if problem := rulesets.name_error(S(), new):
        raise HTTPException(409, f'The new rule set cannot be made. {problem}')
    return new


def base_of(name: str) -> str:
    """The version of a rule set a page was made from ('' = no such set yet)."""
    rs = rulestore()
    return rs.head(name) if rs.exists(name) else ''


def all_rules() -> list[dict]:
    """The rules of every set of the user (without the sample)."""
    return [r for n in rulesets.own(S()) for r in my_rules(n)]


def links(request: Request) -> dict:
    """Addresses of the optional Editor and Navigator containers, on the host the browser used."""
    host = request.url.hostname or 'localhost'
    s = S()
    return {'editor': f'http://{host}:{s.editor_port}/#/datasources', 'navigator': f'http://{host}:{s.navigator_port}/'}


THEN_RE = re.compile(
    r'^/((assess/a-\d{8}-\d{6}(-\d+)?/(logs|results)|coverage)(\?change=1)?'
    r'|coverage/result/[\w.-]+(\?rules=[\w-]+)?|other-reports/results/[\w.-]+)?$'
)
CAME_FROM = (('/assess', 'an assessment'), ('/coverage/result', 'Techniques'), ('/coverage', 'Coverage'),
             ('/other-reports', 'a report'), ('/', 'the map'))  # fmt: skip


def render(request: Request, tpl: str, status_code: int = 200, **ctx: object) -> Response:
    """Render a page. A page that was opened by a button of another page (?then=) shows a link back to it, also after a Save there: the
    cookie holds the area of that page and the way back. It ends with the way back, with any page of the menu and with any other area."""
    ctx.update(request=request, links=links(request), edition=ed.info())
    q = request.query_params.get('then') or ''
    path = request.url.path
    area, _, c = (request.cookies.get('kashif_then') or '').partition(':')
    here = path.strip('/').split('/')[0]
    stays = area == here and path not in pages.MENU and THEN_RE.match(c)
    then = q if THEN_RE.match(q) else (c if stays else '')
    back_home = then and request.url.path == then.split('?')[0]
    ctx.setdefault('then', '' if back_home else then)
    ctx['came_from'] = next((words for start, words in CAME_FROM if then.startswith(start)), '')
    ctx.update(pages.frame(tpl, request.url.path, ctx))
    resp = templates.TemplateResponse(request, tpl, ctx, status_code=status_code)
    if c and (back_home or not then):
        resp.delete_cookie('kashif_then')
    elif q and THEN_RE.match(q):
        resp.set_cookie('kashif_then', f'{here}:{q}', max_age=4 * 3600, samesite='lax', httponly=True)
    return resp


def check_ds_name(name: str) -> None:
    """404 for a log-source file name that is not a valid name."""
    if dsf.check_file_name(name):
        raise HTTPException(404, 'Unknown data-source file')


def check_tech_name(name: str) -> None:
    """404 for a technique-file name that is not valid; "<log sources>.<rule set>" is."""
    if not TECH_NAME.fullmatch(name):
        raise HTTPException(404, 'Unknown technique file')


def slug_name(raw: str, limit: int = 63) -> str:
    """File-safe name: lower case, '-' between words, cut at a word boundary within `limit` characters."""
    s = re.sub(r'[^a-z0-9_-]+', '-', (raw or '').lower()).strip('-')
    if len(s) <= limit:
        return s
    cut = s[: limit + 1].rfind('-')
    return (s[:cut] if cut > 0 else s[:limit]).strip('-')


def attack_actors() -> list[dict]:
    """ATT&CK 18.1 groups and campaigns for the pickers."""
    att = attack(S().core)
    return [
        {'id': d['id'], 'name': d['name'], 'aliases': d['aliases'], 'kind': d['kind'], 'techniques': d['techniques']}
        for d in att.search('')
    ]


def get_run(run_id: str) -> runsmod.Run:
    """A run by ID, or 404."""
    try:
        return runsmod.Run(S(), run_id)
    except FileNotFoundError:
        raise HTTPException(404, 'Unknown run') from None


def navigator_url(request: Request, run: runsmod.Run, rel: str) -> str:
    """Navigator link that loads one of the run's layer files by URL."""
    raw = str(request.base_url).rstrip('/') + f'/runs/{run.id}/raw/{rel}'
    return links(request)['navigator'] + '#layerURL=' + quote(raw, safe='')


def highlight(text: str, rel: str) -> str:
    """Read-only, server-side syntax highlighting (Pygments); colours come from the theme variables."""
    try:
        lexer = get_lexer_for_filename(rel if not rel.endswith('.log') else 'x.txt')
    except Exception:
        lexer = TextLexer()
    if rel.endswith('.json'):
        with contextlib.suppress(ValueError):
            text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)  # layers are one line
    return _hl(text, lexer, HtmlFormatter(nowrap=True, classstyle=True))
