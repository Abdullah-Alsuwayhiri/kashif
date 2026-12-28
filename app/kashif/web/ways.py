"""The ways page: for every technique its known ways, and per way the rules that detect it, or a reason not to count it.

The page and the Excel workbook post the same choices to services/ways.apply().
"""

import json
from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine.attack import attack
from ..services import datasources as dsf
from ..services import hints, machines, review, rulesets, ways_excel
from ..services import myrules as mr
from ..services import threats as thr
from ..services import ways as wy
from ..services import wizard as wz
from ..storage.store import Store, StoreError
from .common import (
    NewSet,
    S,
    SetName,
    base_of,
    known_set,
    my_rules,
    one_change,
    render,
    rulestore,
    save_rules,
    slug_name,
    store,
    target_set,
)
from .forms import PageForm, PageRoute

router = APIRouter(route_class=PageRoute)
PER_PAGE = 40
SHOW = {
    'rules': 'only techniques I have rules for',
    'threat': 'only the techniques of a threat',
    'platforms': 'techniques on my platforms',
    'open': 'only techniques I have not reviewed',
    'partly': 'only techniques with a way that is not (fully) covered',
    'all': 'all techniques',
}


def my_platforms() -> list[str]:
    """ATT&CK platforms of the systems in the user's log-source files ([] = none set up: no filter)."""
    st, out = store(), []
    for n in st.list():
        for sysm in dsf.load(st.read(n)).get('systems') or []:
            p = sysm.get('platform') or []
            for x in [p] if isinstance(p, str) else p:
                if str(x).lower() != 'all' and x not in out:
                    out.append(str(x))
    return out


def _threats() -> list[tuple[str, list[tuple[str, str]]]]:
    """[(group, [(value, label)])] to filter by: the assessments, then the saved threat scenarios."""
    assessments = [(f'a:{a["id"]}', a['title']) for a in wz.listing(S())]
    scenarios = [(f's:{n}', n) for n in Store(S(), 'threats').list()]
    return [(k, v) for k, v in (('Assessments', assessments), ('Threat scenarios', scenarios)) if v]


def threat_ids(threat: str) -> set[str] | None:
    """Techniques of the chosen threat; None = no filter."""
    kind, _, name = threat.partition(':')
    ts = Store(S(), 'threats')
    if kind == 's' and ts.exists(name):
        return set(thr.summary(thr.load(ts.read(name)))['techniques'])
    if kind == 'a' and (doc := wz.get(S(), name)):
        return set(wz.threat_techniques(doc, attack(S().core), ts))
    return None


def _listed(rules: list[dict], ways: dict, env: wy.Env, q: str, tactic: str, show: str, threat: str) -> list[str]:
    """IDs of the techniques the filters leave, by tactic and then by ID, as in the results and the report."""
    att, core = attack(S().core), S().core
    plats, wanted, text = set(my_platforms()), threat_ids(threat), q.strip().casefold()
    tagged = {t for r in rules for t in r.get('techniques') or []}
    tagged |= {t for t, es in ways.items() if any(e['choice'] == wy.RULE for e in es)}

    def keep(tid: str, tech: dict) -> bool:
        if wanted is not None and tid not in wanted:
            return False
        if tactic and tactic not in (tech.get('tactics') or []):
            return False
        ws = wy.rows(core, ways, tid, env)
        if text and not any(text in x.casefold() for x in [tid, tech['name'], *(w['way'] for w in ws)]):
            return False
        if show == 'threat':
            return wanted is not None
        if show == 'rules':
            return tid in tagged
        if show == 'partly':
            return wy.reviewed(ws) and wy.count(ws)[0] < wy.count(ws)[1]
        # a technique with a choice or a rule stays in the list, whatever its platforms; so does every one of a chosen threat
        mine = (
            show == 'all'
            or wanted is not None
            or not plats
            or bool(plats & set(tech.get('platforms') or []))
            or tid in tagged
            or tid in ways
        )
        return mine and not (show == 'open' and (not ws or wy.reviewed(ws)))

    return review.in_order(att, (t for t, x in att.techniques.items() if keep(t, x)))


def _filters(name: str, q: str, tactic: str, show: str, threat: str) -> dict:
    """The filters of a request. Without `show`: the chosen threat, else the techniques I have rules for, when I have rules."""
    if show not in SHOW:
        mine = not q and any(r.get('techniques') for r in my_rules(name))
        show = 'threat' if threat else 'rules' if mine else 'platforms'
    return {'q': q, 'tactic': tactic, 'show': show, 'threat': threat}


def _as_posted(ways_rows: list[dict], posted: list[dict]) -> list[dict]:
    """The rows with what the user had typed, after a refused save."""
    at = {wy.norm(c['way']): c for c in posted}
    out = [
        {**w, **{k: v for k, v in at.pop(wy.norm(w['way']), {}).items() if k not in ('way', 'own')}} for w in ways_rows
    ]
    return out + [{'steps': [], 'logs': [], **c, 'own': True, 'typed': True} for c in at.values() if c['way']]


def _for_script(rule: dict) -> dict:
    """What the page's script knows of a rule: label, techniques, score, and the machine groups it runs on ([] = all)."""
    on = [str(a) for a in rule.get('applies_to') or []]
    return {
        'l': mr.label(rule),
        't': rule.get('techniques') or [],
        's': rule['score'],
        'g': [] if 'all' in {a.casefold() for a in on} else on,
    }


def _page(
    request: Request, name: str, f: dict, page: int, status: int = 200, posted: dict | None = None, **kw: object
) -> Response:
    core, att = S().core, attack(S().core)
    rules, ways = my_rules(name), rulesets.read_ways(S(), name)
    env = rulesets.env(S(), name)
    ids = _listed(rules, ways, env, **f)
    pages = max(1, -(-len(ids) // PER_PAGE))
    page = min(max(1, page), pages)
    shown = review.in_order(att, posted) if posted else ids[(page - 1) * PER_PAGE : page * PER_PAGE]
    by_tech: dict[str, list[str]] = {}
    for r in rules:
        for t in r.get('techniques') or []:
            by_tech.setdefault(t, []).append(mr.label(r))
    rows = []
    for tid in shown:
        ws = wy.rows(core, ways, tid, env)
        why = {wy.norm(p[x]['way']): p['reason'] for p in hints.pairs(core, tid, ws) for x in ('a', 'b')}
        for w in ws:
            w['like_why'] = why.get(wy.norm(w['way']), '')
            w['was'] = json.dumps(
                [w['choice'], sorted(w['rules']), w['repeats'], sorted(w['machines'])], ensure_ascii=False
            )
            w['can_repeat'] = any(x is not w and x['choice'] not in wy.REASONS for x in ws)
        done = wy.reviewed(ws)
        covered, applicable = wy.count(ws)
        rows.append(
            {
                'id': tid,
                'name': att.name(tid),
                'tactics': [att.tactic_name(t) for t in att.techniques[tid].get('tactics') or []],
                'ways': _as_posted(ws, posted[tid]) if posted else ws,
                'reviewed': done,
                'groups': machines.about(env.groups, att.techniques[tid].get('platforms') or []),
                'tally': wy.tally({'covered': covered, 'applicable': applicable, 'not_counted': 0, 'list': ws}),
                'mostly_out': wy.mostly_left_out(ws),
                'no_way': [r for r in by_tech.get(tid, []) if ws and not any(r in w['rules'] for w in ws)],
            }
        )
    q = review.of_set(S(), name, threat_ids(f['threat']))
    ctx = {
        'set_name': name,
        'todo': len(q['quick']) + len(q['choice']),
        'sets': rulesets.table(S()),
        'base': base_of(name),
        'f': f,
        'query': urlencode({'set': name, **{k: v for k, v in f.items() if v}}),
        'page': page,
        'pages': pages,
        'total': len(ids),
        'rows': rows,
        'sums': wy.summary(core, ways, env),
        'show_options': SHOW,
        'tactics': att.tactics,
        'threats': _threats(),
        'has_list': bool(wy.catalogue(core)),
        'note': wy.NOTE,
        'rules_json': json.dumps([_for_script(r) for r in rules], ensure_ascii=False).replace('<', '\\u003c'),
        'tools_json': json.dumps(mr.tools(rules) or list(mr.SYSTEMS), ensure_ascii=False).replace('<', '\\u003c'),
        'reasons': wy.REASONS,
        'errors': [],
        'saved': '',
    }
    return render(request, 'ways.html', status_code=status, **{**ctx, **kw})


@router.get('/rules/ways', response_class=HTMLResponse)
def ways_page(
    request: Request,
    q: str = '',
    tactic: str = '',
    show: str = '',
    threat: str = '',
    page: int = 1,
    saved: str = '',
    name: SetName = '',
) -> Response:
    """The techniques with their ways, filtered, some per page."""
    name = known_set(name)
    return _page(request, name, _filters(name, q, tactic, show, threat), page, saved=saved)


def _posted(form: FormData) -> dict[str, list[dict]]:
    """{technique: choices} of the page's form. Fields: way/<technique>/<n>, and with the same ending
    rule and new (one per tag), only (machine groups; more than one), add (typed, not made a tag), reason, drop (its rules may be
    taken off for that reason), repeats (the way it is counted as one with), own, remove, was (the choice when the page was made).
    reviewed/<technique> says that its ways without a rule or reason are "No rule"."""
    out: dict[str, list[dict]] = {}
    for k, v in form.multi_items():
        kind, _, rest = k.partition('/')
        if kind != 'way':
            continue
        get = lambda what, rest=rest: ' '.join(str(form.get(f'{what}/{rest}') or '').split())
        tid, name, add = rest.split('/')[0], ' '.join(str(v).split()), get('add')
        rules = [str(x) for x in form.getlist(f'rule/{rest}')]
        c = {'way': name, 'own': bool(get('own')), 'rules': rules, 'new': [str(x) for x in form.getlist(f'new/{rest}')]}
        c['add'] = add
        if add and get('addnew'):
            c['new'].append(add)
        was = _was(get('was'))
        c['machines'] = sorted(str(x) for x in form.getlist(f'only/{rest}')) if f'groups/{rest}' in form else was[3]
        settled = was[0] or c['own'] or form.get(f'reviewed/{tid}') or c['machines'] != was[3]
        c['repeats'] = get('repeats') if get('reason') == wy.OTHER else ''
        c['choice'] = get('reason') or (wy.RULE if rules or add else wy.NONE if settled else '')
        if c['choice'] in wy.REASONS and not get('remove'):
            # leaving a way out never takes its rules off silently: the user said so (drop), or ways.apply() refuses it
            c['rules'] = rules = [] if get('drop') else rules or was[1]
        if get('remove'):
            c['remove'] = True
        elif (c['choice'], sorted(rules), c['repeats'], c['machines']) == was and not add:
            continue  # not touched: when the set was changed in another window meanwhile, this must not undo it
        if not name and c['choice'] == wy.NONE:
            continue  # the empty row for a way of one's own
        out.setdefault(tid, []).append(c)
    return out


def _was(text: str) -> tuple[str, list[str], str, list[str]]:
    try:
        choice, rules, repeats, only = json.loads(text)
        return str(choice), sorted(str(r) for r in rules), str(repeats), sorted(str(m) for m in only)
    except (ValueError, TypeError):
        return '', [], '', []


def _merged(posted: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """For ways.apply(): a name typed into the field counts like a tag."""
    return {
        t: [{**c, 'rules': [*c['rules'], c['add']] if c['add'] else c['rules']} for c in cs] for t, cs in posted.items()
    }


def _message(out: wy.Outcome, how: str) -> str:
    head = f'{how}: {", ".join(out.changed[:5])}' + (f' (+{len(out.changed) - 5} more)' if len(out.changed) > 5 else '')
    return head + (f'; {len(out.new_rules)} new rule(s)' if out.new_rules else '')


@router.post('/rules/ways', response_class=HTMLResponse)
def ways_save(
    request: Request,
    form: PageForm,
    q: str = '',
    tactic: str = '',
    show: str = '',
    threat: str = '',
    page: int = 1,
    name: SetName = '',
) -> Response:
    """Save the choices of one page as one new version of the rule set."""
    name = known_set(name)
    return _save(request, form, name, _filters(name, q, tactic, show, threat), page)


@one_change
def _save(request: Request, form: FormData, name: str, f: dict, page: int) -> Response:
    posted = _posted(form)
    if (form.get('base') or '') != base_of(name):
        msg = (
            'This rule set was changed in another window since you opened this page. Nothing was saved; '
            'the choices you changed are still below. Check them and press Save again.'
        )
        return _page(request, name, f, page, 409, posted, errors=[msg])
    out = wy.apply(S().core, attack(S().core), my_rules(name), rulesets.read_ways(S(), name), _merged(posted))
    if out.errors:
        return _page(request, name, f, page, 422, posted, errors=out.errors)
    if out.changed:
        save_rules(out.rules, _message(out, 'Ways'), name, ways=out.ways)
    query = urlencode({'set': name, **{k: v for k, v in f.items() if v}, 'page': page, 'saved': len(out.changed)})
    return RedirectResponse(f'/rules/ways?{query}', status_code=303)


# ---------------------------------------------------------------- the same list as Excel
@router.get('/rules/ways.xlsx')
def ways_download(q: str = '', tactic: str = '', show: str = '', threat: str = '', name: SetName = '') -> Response:
    """The listed techniques (all pages) as a workbook."""
    name = known_set(name)
    f = _filters(name, q, tactic, show, threat)
    rules, ways = my_rules(name), rulesets.read_ways(S(), name)
    ids = _listed(rules, ways, rulesets.env(S(), name), **f)
    data = ways_excel.workbook(S().core, attack(S().core), ids, rules, ways, f'rule set “{name}”, {SHOW[f["show"]]}')
    return Response(
        data,
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': f'attachment; filename="ways-{slug_name(name)}.xlsx"'},
    )


def upload_preview(
    request: Request, name: str, filename: str, table: list[list], looks: list[list], new: str = ''
) -> Response:
    """What an uploaded workbook would change (looks = its sheet of rules). Nothing is saved yet."""
    core, att, rules, ways = S().core, attack(S().core), my_rules(name), rulesets.read_ways(S(), name)
    posted, problems = ways_excel.read(table, rules, ways)
    out = wy.apply(core, att, rules, ways, posted)
    env = rulesets.env(S(), name)
    after = wy.Env.of(out.rules, env.groups, att)
    texts, too_long = ways_excel.read_looks(looks, out.rules)
    errors = problems + out.errors + too_long
    changes = [
        {
            'id': t,
            'name': att.name(t),
            'before': wy.result(core, ways, t, env),
            'after': wy.result(core, out.ways, t, after),
        }
        for t in out.changed
    ]
    token = ''
    if not errors and (changes or texts):
        token = rulestore().put_pending('ways-upload', json.dumps({'posted': posted, 'looks': texts}))
    return render(
        request,
        'ways_preview.html',
        into=urlencode({'new': new} if new else {'set': name}),
        new=new,
        status_code=422 if errors else 200,
        set_name=name,
        filename=filename,
        listed=len(posted),
        changes=[] if errors else changes,
        texts=[] if errors else [mr.label({'system': a, 'name': b}) for a, b, _ in texts],
        new_rules=[] if errors else out.new_rules,
        errors=errors[:50],
        more=max(0, len(errors) - 50),
        token=token,
        base=base_of(name),
    )


@router.post('/rules/ways/upload/{token}', response_class=HTMLResponse)
@one_change
def ways_upload_confirm(
    token: str, base: Annotated[str, Form()] = '', name: SetName = '', new: NewSet = ''
) -> Response:
    """Save the choices of a checked workbook."""
    name, rs = target_set(name, new), rulestore()
    if base != base_of(name):
        raise HTTPException(
            409, 'This rule set was changed since the file was checked. Nothing was saved; upload it again.'
        )
    try:
        _, text = rs.get_pending(token)
    except StoreError as e:
        raise HTTPException(410, str(e)) from None
    doc = json.loads(text)
    if 'posted' not in doc:  # checked by an older version, in the minute of the update
        raise HTTPException(410, 'Upload the file again: Kashif was updated since it was checked.')
    out = wy.apply(S().core, attack(S().core), my_rules(name), rulesets.read_ways(S(), name), doc['posted'])
    if out.errors:
        raise HTTPException(409, 'The file no longer fits this rule set. Nothing was saved; upload it again.')
    texts = {mr.key({'system': a, 'name': b}): t for a, b, t in doc['looks']}
    if out.changed or texts:
        rules = [{**r, mr.LOOKS: texts[mr.key(r)]} if mr.key(r) in texts else r for r in out.rules]
        message = _message(out, 'Upload ways') if out.changed else f'Upload what {len(texts)} rule(s) look for'
        save_rules(rules, message, name, ways=out.ways)
    rs.drop_pending(token)
    return RedirectResponse(f'/rules/ways?set={quote(name)}&saved={len(out.changed)}', status_code=303)


# addresses of the use-case checklist of earlier versions
@router.get('/rules/register.xlsx')
def old_register(name: SetName = '') -> Response:
    """The checklist was replaced by the ways."""
    return RedirectResponse(f'/rules/ways.xlsx?set={quote(known_set(name))}&show=platforms')


@router.get('/rules/checklist/{aid}.xlsx')
def old_checklist(aid: str) -> Response:
    """The checklist of one assessment was replaced by its ways."""
    doc = wz.get(S(), aid)
    if doc is None:
        raise HTTPException(404, 'Unknown assessment')
    name = rulesets.chosen(S(), doc) or rulesets.default(S())
    return RedirectResponse(f'/rules/ways.xlsx?set={quote(name)}&show=all&threat=a:{quote(aid)}')
