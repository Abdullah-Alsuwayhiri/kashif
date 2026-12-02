"""Shared page helpers for every router: templates and filters, render(), settings, the item stores."""

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
from urllib.parse import quote

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from starlette.responses import Response

from .. import edition as ed
from ..config import Settings, load_settings
from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import Catalogue, catalogue
from ..services import assessment as asm
from ..services import datasources as dsf
from ..services import myrules as mr
from ..storage.store import DISPLAY_TZ, Store

PKG_DIR = os.path.dirname(os.path.dirname(__file__))
MAX_UPLOAD = 5 * 1024 * 1024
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
templates.env.globals['static_url'] = static_url
templates.env.globals['outside_note'] = asm.OUTSIDE_NOTE


def local_today() -> dt.date:
    """Today's date where the users are (Asia/Riyadh), not the server's UTC date."""
    return dt.datetime.now(DISPLAY_TZ).date()


def S() -> Settings:
    """Current settings (from the environment)."""
    return load_settings()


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
    """The detection-rules list."""
    return Store(S(), 'rules')


def cat() -> Catalogue:
    """ATT&CK data-source catalogue from CORE."""
    return catalogue(S().core)


def my_rules() -> list[dict]:
    """The user's detection rules (empty when none saved)."""
    rs = rulestore()
    return mr.load(rs.read(mr.FILE)).get('rules') or [] if rs.exists(mr.FILE) else []


def save_rules(rules: list[dict], message: str) -> str:
    """Save the rules list as a new version; returns the version."""
    rs = rulestore()
    text = mr.dump({'rules': rules})
    if rs.exists(mr.FILE):
        return rs.save_version(mr.FILE, text, message)
    return rs.create(mr.FILE, text, message)


def links(request: Request) -> dict:
    """Addresses of the optional Editor and Navigator containers, on the host the browser used."""
    host = request.url.hostname or 'localhost'
    s = S()
    return {'editor': f'http://{host}:{s.editor_port}/#/datasources', 'navigator': f'http://{host}:{s.navigator_port}/'}


THEN_RE = re.compile(r'^/((assess/a-\d{8}-\d{6}(-\d+)?/logs|coverage)(\?change=1)?)?$')


def render(request: Request, tpl: str, status_code: int = 200, **ctx: object) -> Response:
    """Render a page. Also carries a "continue where you were" link (cookie) while the user sets up log
    sources from a wizard."""
    ctx.update(request=request, links=links(request), edition=ed.info())
    q = request.query_params.get('then') or ''
    c = request.cookies.get('kashif_then') or ''
    then = q if THEN_RE.match(q) else (c if THEN_RE.match(c) else '')
    back_home = then and request.url.path == then.split('?')[0]
    ctx.setdefault('then', '' if back_home else then)
    resp = templates.TemplateResponse(request, tpl, ctx, status_code=status_code)
    if back_home and c:
        resp.delete_cookie('kashif_then')
    elif q and THEN_RE.match(q):
        resp.set_cookie('kashif_then', q, max_age=4 * 3600, samesite='lax', httponly=True)
    return resp


def check_ds_name(name: str) -> None:
    """404 for a log-source file name that is not a valid name."""
    if dsf.check_file_name(name):
        raise HTTPException(404, 'Unknown data-source file')


def slug_name(raw: str, limit: int = 63) -> str:
    """File-safe name: lower case, '-' between words, cut at a word boundary within `limit` characters."""
    s = re.sub(r'[^a-z0-9_-]+', '-', (raw or '').lower()).strip('-')
    if len(s) <= limit:
        return s
    cut = s[: limit + 1].rfind('-')
    return (s[:cut] if cut > 0 else s[:limit]).strip('-')


def attack_actors() -> list[dict]:
    """ATT&CK 16.1 groups and campaigns for the pickers."""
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
    from pygments import highlight as _hl
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import TextLexer, get_lexer_for_filename

    try:
        lexer = get_lexer_for_filename(rel if not rel.endswith('.log') else 'x.txt')
    except Exception:
        lexer = TextLexer()
    if rel.endswith('.json'):
        with contextlib.suppress(ValueError):
            text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)  # layers are one line
    return _hl(text, lexer, HtmlFormatter(nowrap=True, classstyle=True))
