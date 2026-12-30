"""Detection rules pages: rule sets, and in each one list, add, edit, delete, duplicate, upload, examples, download."""

import json
import re
from collections.abc import Iterable, Mapping
from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import asked, hints, lightmap, overview, review, rulesets, states, ways_excel
from ..services import checklist as ckl
from ..services import datasources as dsf
from ..services import myrules as mr
from ..services import samples as smp
from ..services import ways as wy
from ..storage import items as itm
from ..storage import prefs
from ..storage.store import StoreError
from . import common, ways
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
from .forms import MAX_UPLOAD, PageForm, PageRoute

router = APIRouter(route_class=PageRoute)
ROWS = 'rules-rows'  # the kind of a pending file with the rows of an upload, to check them again
LEFT_OUT = 'rules-left-out'  # the kind of a pending file with the wrong rows of an upload


def _back(name: str, saved: str, left: str = '', was: str = '') -> Response:
    """To the rules, after a save. left = the token of the rows that an upload left out; was = the version before it, to offer Undo."""
    more = (f'&left={left}' if left else '') + (f'&was={quote(was)}&now={quote(base_of(name))}' if was else '')
    return RedirectResponse(f'/rules?set={quote(name)}&saved={quote(saved)}{more}', status_code=303)


# ---------------------------------------------------------------- rule sets and their rules
PAGE = 25  # rules on one page
TABS = ('', 'open', 'owner', 'records', 'cannot')  # all, not answered, waiting for the owner, records only, cannot fire


def _asked_for(request: Request) -> dict:
    """What the address asks the page to show."""
    q = request.query_params
    tab = q.get('tab', '')
    return {
        'tab': tab if tab in TABS else '',
        'tool': q.get('tool', '')[:200],
        'q': q.get('q', '')[:200].strip(),
        'threat': '1' if q.get('threat') else '',
        'page': int(n) if (n := q.get('page', '')).isdigit() and len(n) < 6 else 1,
    }


def _cannot(rules: list[dict]) -> dict:
    """Which rules cannot fire on at least one machine group (states.cannot_fire), by the map of the log sources Home shows: {'logs', 'ids'
    (of the techniques), 'rules' ({id(rule): [(technique, why)]}), 'day', 'old'}. Without a map 'ids' is None: Kashif does not know."""
    s, kept = S(), prefs.load(S())
    logs, _ = lightmap.pair(s, kept['home_logs'], kept['home_rules'])
    found = lightmap.find(s, logs)
    if not logs or not found.done:
        return {'logs': logs, 'ids': None}
    try:
        view = lightmap.view(s, found.done, rules)
    except (OSError, ValueError, KeyError):  # a damaged run has a page of its own
        return {'logs': logs, 'ids': None}
    found_ = states.that_cannot(view, rules)
    known = {g.casefold() for g in view['machine_groups']}
    return {
        'logs': logs,
        'ids': {t for _, on in found_ for t in on},
        'rules': {id(r): [(t, lightmap.where_not(groups, known)) for t, groups in on.items()] for r, on in found_},
        'day': str(found.done['created_local'])[:10],
        'old': not found.fits,
        'what': found.what,
    }


def _shown(rules: list[dict], ask: Mapping, last: Mapping | None, cannot: Mapping) -> tuple[list[dict], dict[str, int]]:
    """(the rules the search, the tool and the threat leave, how many of them stand on each tab)"""
    words, att = ask['q'].casefold().split(), attack(S().core)
    text = lambda r: ' '.join(
        [r['name'], r.get('system') or '', r.get('note') or '', *(f'{t} {att.name(t)}' for t in r['techniques'])]
    ).casefold()
    left = [r for r in rules if all(w in text(r) for w in words)]
    if last and ask['threat']:
        left = [r for r in left if last['ids'] & set(r['techniques'])]
    if ask['tool']:
        left = [r for r in left if (r.get('system') or '').casefold() == ask['tool'].casefold()]
    for r in left:
        r['_tabs'] = {
            '': True,
            'open': any(w['open'] for w in r['_ways']),
            'owner': any(w['owner'] for w in r['_ways']),
            'records': r['score'] == 0,
            'cannot': id(r) in cannot.get('rules', {}),
        }
    return left, {t: sum(r['_tabs'][t] for r in left) for t in TABS}


def rules_list(request: Request, name: str, status_code: int = 200, **kw: object) -> Response:
    core, s = S().core, S()
    rules, att, rs, keys = my_rules(name), attack(core), rulestore(), smp.rule_keys(s)
    ways_now, env = rulesets.read_ways(s, name), rulesets.env(s, name)
    todo = review.of_set(s, name)
    waits = asked.waiting(rules, rulesets.read_asked(s, name))
    days = {(x['rule'], x['technique']): x['day'] for x in waits}
    for i, r in enumerate(rules):
        r['_i'], r['_sample'], label = i, mr.is_sample(r, keys), mr.label(r)
        r['_ways'] = wy.rule_summary(core, ways_now, r, env)
        for w in r['_ways']:
            w['open'] = label in todo['open'].get(w['id'], {})
            w['owner'] = days.get((label, w['id']), '')
            w['r'] = review.rule_id(label)
    ask, last, cannot = _asked_for(request), overview.last_threat(s, name), _cannot(rules)
    left, tabs = _shown(rules, ask, last, cannot)
    listed = [r for r in left if r['_tabs'][ask['tab']]]
    pages = max(1, -(-len(listed) // PAGE))
    page = min(max(1, ask['page']), pages)
    here = listed[(page - 1) * PAGE : page * PAGE]
    if ask['tab'] == 'cannot' and cannot['ids']:
        for r in here:
            r['_why'] = cannot['rules'][id(r)]
    by_tool = [(t, sum((r.get('system') or '').casefold() == t.casefold() for r in rules)) for t in mr.tools(rules)]
    keep = {'set': name, **{k: ask[k] for k in ('tab', 'tool', 'q', 'threat') if ask[k]}}
    saved = kw.get('saved')
    ctx = {
        'rules': rules,
        'shown': here,
        'n_listed': len(listed),
        'first': (page - 1) * PAGE + 1,
        'page': page,
        'pages': pages,
        'tabs': tabs,
        'ask': ask,
        'link': lambda **new: '/rules?' + urlencode({k: v for k, v in (keep | new).items() if v}),
        'tools': by_tool,
        'last': last,
        'last_open': len({*todo['quick'], *todo['choice']} & last['ids']) if last else 0,
        'cannot': cannot,
        'waits': waits,
        'att': att,
        'set_name': name,
        'sets': rulesets.table(s),
        'todo': todo,
        'named': len({t for r in rules for t in r['techniques']}),
        'sums': wy.summary(core, ways_now, env),
        'saved_rule': next((r for r in rules if saved and mr.label(r) == saved), None),
        'base': base_of(name),
        'history': rs.history(name) if rs.exists(name) else [],
        'errors': [],
        'saved': '',
        'det_scale': score_scale(core, 'detection'),
        'sample': smp.status(s),
    }
    ctx.update(kw)
    return render(request, 'rules.html', status_code=status_code, **ctx)


@router.get('/rules', response_class=HTMLResponse)
def rules_page(
    request: Request,
    saved: str = '',
    left: str = '',
    was: str = '',
    now: str = '',
    deleted: str = '',
    name: SetName = '',
) -> Response:
    """The rules of one set, versioned: 25 on a page, by tab, tool, threat and search (_asked_for). was, now = the versions before and
    after a save that cleared answers: Undo is offered while nothing came after it."""
    # the set the Map uses, until the address names another one
    name = known_set(name or lightmap.pair(S(), *(prefs.load(S())[k] for k in ('home_logs', 'home_rules')))[1])
    undo = was if now and now == base_of(name) else ''
    if deleted:
        gone = {'name': deleted[:300], 'set': name, 'was': undo, 'now': now} if undo else None
        return rules_list(request, name, saved='' if gone else 'deleted', undo_rule=gone)
    return rules_list(request, name, saved=saved, undo=undo, left=left if re.fullmatch('[0-9a-f]{16}', left) else '')


@router.post('/rules/new', response_class=HTMLResponse)
@one_change
def rules_new(request: Request, name: str = Form(''), copy_na: str = Form('')) -> Response:
    """Make an empty rule set. copy_na = the set whose "Cannot happen in my environment" ways it starts with."""
    new = slug_name(name)
    if problem := rulesets.name_error(S(), new):
        return rules_list(request, known_set(''), 422, errors=[problem], new_name=name)
    na = wy.not_applicable(rulesets.read_ways(S(), known_set(copy_na))) if copy_na else None
    note = f' (exclusions copied from {copy_na})' if na else ''
    save_rules([], f'New rule set: {new}{note}', new, ways=na)
    return RedirectResponse(f'/rules?set={quote(new)}', status_code=303)


def _sections(name: str, rule: dict, before: dict | None, ticked: dict[str, list[str]] | None = None) -> list[dict]:
    """Per technique of the rule form: its ways, which of them this rule detects, and what is known about each already.
    before = the rule as it is saved. A technique it has ways for without being tagged with it is listed too."""
    core, att, saved = S().core, attack(S().core), rulesets.read_ways(S(), name)
    mine = wy.of_rule(saved, before) if before else {}
    label = mr.label(before).casefold() if before else ''
    tids = [t for t in mr.split_ids(rule.get('techniques')) if t in att.techniques]
    old = (before or {}).get('techniques') or []
    out = []
    for tid in dict.fromkeys([*tids, *(t for t in mine if t not in old)]):
        ways_rows = wy.rows(core, saved, tid)
        on = {wy.norm(n) for n in (ticked[tid] if ticked and tid in ticked else mine.get(tid, []))}
        look = hints.steps_for(core, tid, ways_rows, [review.words_of(rule)])
        for w in ways_rows:
            w['on'] = wy.norm(w['way']) in on
            w['others'] = [r for r in w['rules'] if r.casefold() != label]
            w['look'] = look.get(wy.norm(w['way']), [])
            w['reason'] = f'duplicate of “{w["repeats"]}”' if w['repeats'] else wy.REASONS.get(w['choice'], '').lower()
        extra = [n for n in (ticked or {}).get(tid, []) if wy.norm(n) not in {wy.norm(w['way']) for w in ways_rows}]
        out.append(
            {
                'id': tid,
                'name': att.name(tid),
                'ways': ways_rows,
                'tagged': tid in tids,
                'extra': extra[0] if extra else '',
            }
        )
    return out


def _rule_form(
    request: Request,
    name: str,
    status_code: int = 200,
    rule: dict | None = None,
    index: int | None = None,
    errors: Iterable[str] = (),
    ticked: dict[str, list[str]] | None = None,
    clears: Mapping[str, list[str]] | None = None,
    missing: Iterable[str] = (),
) -> Response:
    """The form of one rule. missing = the fields that were left empty. ticked = {technique: ways} as posted; None = the ways
    saved for the rule. clears = the answers that saving would clear (asked.cleared): the page says so, and the next press saves."""
    att = attack(S().core)
    before = my_rules(name)[index] if index is not None and index < len(my_rules(name)) else None
    found = sorted(
        {str(x.get('applicable_to')) for n in store().list() for x in dsf.load(store().read(n)).get('systems') or []}
    )
    groups = list({g.casefold(): g for g in reversed(found) if g.casefold() != 'all'}.values())[::-1]
    to = (rule or {}).get('applies_to') or ['all']
    known = {g.casefold() for g in groups} | {'all'}
    return render(
        request,
        'rule_form.html',
        status_code=status_code,
        groups=groups,
        applies={x.casefold() for x in to},
        unknown_groups=[x for x in to if x.casefold() not in known],
        rule=rule or {'name': '', 'system': '', 'techniques': [], 'score': '', 'note': '', 'applies_to': ['all']},
        index=index,
        errors=list(errors),
        missing=list(missing),
        clears=[{'id': t, 'name': att.name(t), 'ways': ws} for t, ws in (clears or {}).items()],
        set_name=name,
        base=base_of(name),
        det_scale=score_scale(S().core, 'detection'),
        tech_names={k: v['name'] for k, v in att.techniques.items()},
        sections=_sections(name, rule or {}, before, ticked),
        systems=sorted(mr.tools(my_rules(name)), key=str.casefold) or list(mr.SYSTEMS),
    )


@router.get('/rules/add', response_class=HTMLResponse)
def rule_add_form(request: Request, name: SetName = '') -> Response:
    """Form for a new detection rule."""
    return _rule_form(request, known_set(name))


@router.get('/rules/form-ways', response_class=HTMLResponse)
def rule_form_ways(request: Request, t: str = '', index: int | None = None, name: SetName = '') -> Response:
    """The ways of the techniques typed into the rule form, as a piece of that form."""
    name = known_set(name)
    rules = my_rules(name)
    before = rules[index] if index is not None and 0 <= index < len(rules) else None
    wanted = {'techniques': mr.split_ids(t)}
    sections = [s for s in _sections(name, wanted, before) if s['tagged']]
    return render(request, '_rule_ways.html', sections=sections, set_name=name)


@router.get('/rules/{index}/edit', response_class=HTMLResponse)
def rule_edit_form(request: Request, index: int, name: SetName = '') -> Response:
    """Form for editing one detection rule."""
    name = known_set(name)
    rules = my_rules(name)
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    return _rule_form(request, name, rule=rules[index], index=index)


@router.post('/rules/save', response_class=HTMLResponse)
def rule_save(request: Request, form: PageForm, name: SetName = '') -> Response:
    """Save a new or edited detection rule."""
    return _rule_save(request, form, known_set(name))


@one_change
def _rule_save(request: Request, form: FormData, name: str) -> Response:
    att = attack(S().core)
    ticked = _ticked(form)
    raw = {k: form.get(k) or '' for k in (*mr.COLUMNS, mr.LOOKS)}
    raw['applies_to'] = to = [str(x) for x in form.getlist('applies_to') if str(x).strip()]
    idx = form.get('index')
    index = int(idx) if (idx or '').isdigit() else None
    rule, errors = mr.check(raw, att)
    missing = [
        k for k in ('name', 'techniques', 'score') if not str(raw[k]).strip()
    ]  # each has its message under the field
    if missing:
        errors = [
            e for e in errors if not e.startswith(('the rule has no name', 'add at least one', 'detection score must'))
        ]
    if len(to) > 1 and 'all' in [x.lower() for x in to]:
        errors.append('Machine groups: tick “all”, or the groups the rule runs on, not both.')
    rules = my_rules(name)
    if form.get('show_ways'):  # without a script: the button that lists the ways of the typed techniques
        typed = {**raw, 'techniques': mr.split_ids(raw['techniques'])}
        return _rule_form(request, name, rule=typed, index=index, ticked=ticked)
    if (form.get('base') or '') != base_of(name):
        errors = ['Not saved: the rules were changed in another window. Open the rule again.']
    if index is not None and not 0 <= index < len(rules):
        errors.append('This rule no longer exists.')
    if not errors and not missing:
        others = [r for i, r in enumerate(rules) if i != index]
        rule = mr.same_spelling(rule, others)
        if any(mr.key(r) == mr.key(rule) for r in others):
            errors.append(f"A rule called '{mr.label(rule)}' already exists. Give it another name or edit that rule.")
    renamed, old = None, None
    if not errors and not missing:
        old = rules[index] if index is not None else None
        after = [*rules, rule] if index is None else [rule if i == index else r for i, r in enumerate(rules)]
        renamed = {mr.key(old): mr.key(rule)} if old else None
        out = _rule_ways(name, after, rule, old, ticked, renamed)
        errors = out.errors
    if errors or missing:
        return _rule_form(
            request,
            name,
            422,
            missing=missing,
            rule={**raw, 'techniques': mr.split_ids(raw['techniques']), 'applies_to': to},
            index=index,
            errors=errors,
            ticked=ticked,
        )
    gone = asked.cleared(old, rule, rulesets.read_ways(S(), name), rulesets.read_asked(S(), name)) if old else {}
    if not set(gone) <= set(form.getlist('clear')):
        return _rule_form(request, name, rule=rule, index=index, ticked=ticked, clears=gone)
    was = base_of(name) if gone else ''
    if index is None:
        msg = f'Add rule: {mr.label(rule)} ({", ".join(rule["techniques"])}, score {rule["score"]})'
    else:
        msg = f'Edit rule: {mr.label(rule)} ({", ".join(rule["techniques"])}, score {rule["score"]})'
    save_rules(out.rules, msg, name, ways=out.ways, renamed=renamed)
    return _back(name, mr.label(rule), was=was)


def _ticked(form: FormData) -> dict[str, list[str]]:
    """{technique: ways} of the rule form, for the techniques whose ways were shown (the others are not touched)."""
    out = {}
    for tid in form.getlist('shown'):
        typed = ' '.join(str(form.get(f'other/{tid}') or '').split())
        out[str(tid)] = [str(w) for w in form.getlist(f'detects/{tid}')] + ([typed] if typed else [])
    return out


def _rule_ways(
    name: str,
    rules: list[dict],
    rule: dict,
    old: dict | None,
    chosen: dict[str, list[str]],
    renamed: dict | None = None,
) -> wy.Outcome:
    """The rule set after this rule was saved with these ways. A technique taken off the rule takes its ways along."""
    core, att = S().core, attack(S().core)
    now = wy.follow_rules(rulesets.read_ways(S(), name), rules, renamed)
    dropped = [t for t in (old or {}).get('techniques') or [] if t not in rule['techniques']]
    mine = {t: names for t, names in chosen.items() if t in att.techniques and t not in dropped}
    mine |= {t: [] for t in dropped if t in now and t in att.techniques}
    return wy.apply(core, att, rules, now, wy.state_ways(core, now, rule, mine))


@router.post('/rules/{index}/delete', response_class=HTMLResponse)
@one_change
def rule_delete(request: Request, index: int, base: str = Form(''), name: SetName = '') -> Response:
    """Delete one detection rule."""
    name = known_set(name)
    rules = my_rules(name)
    if base != base_of(name) or not 0 <= index < len(rules):
        return rules_list(
            request,
            name,
            409,
            errors=['Not deleted: the rules were changed in another window. Try again.'],
        )
    gone = rules.pop(index)
    save_rules(rules, f'Delete rule: {mr.label(gone)}', name)
    said = urlencode({'set': name, 'deleted': mr.label(gone), 'was': base, 'now': base_of(name)})
    return RedirectResponse(f'/rules?{said}', status_code=303)


@router.post('/rules/undelete', response_class=HTMLResponse)
@one_change
def rule_undelete(
    was: Annotated[str, Form()], now: Annotated[str, Form()], rule: Annotated[str, Form()] = '', name: SetName = ''
) -> Response:
    """Undo a delete: the rule set gets the text back that it had before. Not when something was saved in it since."""
    name = known_set(name)
    if now != base_of(name):
        raise HTTPException(
            409,
            f'The rule set changed after the rule “{rule}” was deleted. Later changes stay; the rule was not put back.',
        )
    rs = common.rulestore()
    rs.save_version(name, rs.read(name, was), f'Undo: delete rule {rule}')
    return RedirectResponse(f'/rules?{urlencode({"set": name, "saved": "undeleted"})}', status_code=303)


def _upload_page(request: Request, set_name: str, new: str = '', **kw: object) -> Response:
    """The upload page. new = the name of a rule set that is made by saving the upload."""
    sets = [x for x in rulesets.table(S()) if not x['sample'] or x['name'] == set_name]
    into = {'new': new} if new else {'set': set_name}
    ctx = {'errors': [], 'preview': None, 'sets': sets, 'pick': common.NEW_SET if new else set_name, 'new_name': new}
    return render(request, 'rules_upload.html', set_name=set_name, new=new, into=urlencode(into), **ctx | kw)


@router.get('/rules/upload', response_class=HTMLResponse)
def rules_upload_form(request: Request, name: SetName = '', new: NewSet = '') -> Response:
    """Form for uploading rules from Excel or CSV, with the rule set they go into."""
    return _upload_page(request, known_set(name), slug_name(new))


@router.post('/rules/upload', response_class=HTMLResponse)
def rules_upload(
    request: Request,
    file: UploadFile,
    into: Annotated[str, Form()] = '',
    new_name: Annotated[str, Form()] = '',
    name: SetName = '',
    new: NewSet = '',
) -> Response:
    """Check an uploaded rules file and show a preview before saving. into = the set chosen on the page (or a new one, new_name)."""
    if into == common.NEW_SET:
        new = slug_name(new_name)
        if problem := rulesets.name_error(S(), new):
            return _upload_page(
                request,
                known_set(name),
                '',
                status_code=422,
                errors=[f'New rule set: {problem}'],
                pick=into,
                new_name=new_name,
            )
    elif into:
        name, new = into, ''
    name = target_set(name, new)
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        return _upload_page(
            request,
            name,
            new,
            status_code=422,
            errors=['The file is larger than 5 MB.'],
        )
    if (file.filename or '').lower().endswith(('.xlsx', '.csv')):
        table = mr.raw_table(file.filename, data)
        if ways_excel.is_questions(table):
            to = 'Rules, tab “Waiting for the owner”'
            return _upload_page(
                request,
                name,
                new,
                status_code=422,
                errors=[f'This file holds the answers of rule owners. Upload it here: {to}.'],
            )
        if ways_excel.is_ways(table):
            looks = mr.xlsx_table(data, ways_excel.RULES_SHEET) if file.filename.lower().endswith('.xlsx') else []
            return ways.upload_preview(request, name, file.filename, table, looks, new)
    rows, errors = mr.parse_upload(file.filename, data)
    if errors:
        return _upload_page(request, name, new, status_code=422, errors=errors)
    gone = ckl.removals(file.filename, data, my_rules(name))  # a use-case register: rows no longer marked "yes"
    in_file = _ways_in(file.filename, data)  # a downloaded rule set brings its ways and answers along
    return _preview(request, name, file.filename or '', rows, gone, *in_file, new=new)


@router.post('/rules/upload/{token}/new-ids', response_class=HTMLResponse)
def rules_upload_new_ids(request: Request, token: str, name: SetName = '', new: NewSet = '') -> Response:
    """Check an uploaded file again, with the IDs that ATT&CK put in the place of old ones. Nothing is saved yet."""
    name, rs = target_set(name, new), rulestore()
    try:
        kind, text = rs.get_pending(token)
    except StoreError as e:
        return _upload_page(request, name, new, status_code=410, errors=[str(e)])
    if kind != ROWS:
        raise HTTPException(404, 'Unknown upload')
    rs.drop_pending(token)
    doc = json.loads(text)
    wanted = {tuple(k) for k in doc['gone']}
    gone = [r for r in my_rules(name) if mr.key(r) in wanted]
    rows = mr.use_new_ids(doc['rows'], attack(S().core))
    return _preview(
        request, name, doc['filename'], rows, gone, wy.clean(doc['ways']), asked.clean(doc['asked']), new=new
    )


def _preview(
    request: Request,
    name: str,
    filename: str,
    rows: list[dict],
    gone: list[dict],
    in_file: dict,
    marks: dict,
    new: str = '',
) -> Response:
    """Every row of an uploaded file with its problems, and the buttons that save it. gone = rules it removes (a register);
    in_file = its choices per way, marks = which rules they were asked about (a rule set)."""
    att = attack(S().core)
    checked = mr.validate_rows(rows, att)
    seen = my_rules(name)
    for rule, _ in checked:  # one spelling per tool: the set's, else the first one in the file
        rule.update(mr.same_spelling(rule, seen))
        seen.append(rule)
    detects = _ways_column(name, rows, checked)
    mistakes = sum(1 for _, e in checked if e)
    dup = mr.mark_duplicates(checked, rows)
    good = [r for r, e in checked if not e]
    bad = sum(1 for _, e in checked if e)
    token = ''
    stated = [[*mr.key(r), d] for (r, e), d in zip(checked, detects, strict=True) if d and not e]
    trial = (
        _with_ways(ckl.sync(my_rules(name), good, gone)[0], name, in_file, stated, None) if in_file or stated else None
    )
    refused = trial.errors if trial else []
    left = _left_out(rows, checked)
    left_token = rulestore().put_pending(LEFT_OUT, json.dumps(left)) if left and good and not refused else ''
    # with wrong rows in the file, the page offers to leave those out; nothing is left out unless the user says so
    if good and not refused:
        text = mr.dump({'rules': good, 'ways': in_file, 'asked': marks}) + f'stated: {json.dumps(stated)}\n'
        text += f'left_out: {json.dumps([left_token, len(left)] if left else [])}\n'
        if gone:
            text += 'remove:\n' + ''.join(f'  - {json.dumps([r["system"], r["name"]])}\n' for r in gone)
        token = rulestore().put_pending('rules-upload', text)
    existing = {mr.key(r) for r in my_rules(name)}
    old_ids = sum(any(t in att.replaced for t in r['techniques']) for r, _ in checked)
    ids_token = ''
    if old_ids:
        keys = [mr.key(r) for r in gone]
        doc = {'filename': filename, 'rows': rows, 'gone': keys, 'ways': in_file, 'asked': marks}
        ids_token = rulestore().put_pending(ROWS, json.dumps(doc, default=str))
    return _upload_page(
        request,
        name,
        new,
        status_code=200 if token and not bad else 422,
        errors=refused[:20],
        filename=filename,
        preview=[
            {
                'rule': r,
                'errors': e,
                'replaces': mr.key(r) in existing,
                'old_ids': row.get(mr.OLD_IDS) or [],
                'detects': d,
                'typed': str(row.get('ways') or '').strip(),
            }
            for row, (r, e), d in zip(rows, checked, detects, strict=True)
        ],
        old_ids=old_ids,
        ids_token=ids_token,
        bad=bad,
        dup=dup,
        mistakes=mistakes,
        token=token,
        left_token=left_token,
        att=att,
        gone=gone,
        ways_n=len(in_file),
        looks_column=any(str(row.get(mr.LOOKS) or '').strip() for row in rows),
        ways_column=any(str(row.get('ways') or '').strip() for row in rows),
    )


def _left_out(rows: list[dict], checked: list[tuple]) -> list[dict]:
    """The wrong rows of a file as they were written, with their number and what is wrong."""
    return [
        {**{k: v for k, v in row.items() if k != mr.ROW}, 'row': (n := row.get(mr.ROW, i)), 'why': _reasons(errors, n)}
        for i, (row, (_, errors)) in enumerate(zip(rows, checked, strict=True), 2)
        if errors
    ]


def _reasons(errors: list[str], number: int) -> str:
    return ' '.join(e.removeprefix(f'Row {number}: ') for e in errors)


@router.get('/rules/upload/left-out/{token}.xlsx')
def rules_left_out(token: str) -> Response:
    """The rows of an uploaded file that are not saved with the correct ones, with the reasons."""
    try:
        kind, text = rulestore().get_pending(token)
    except StoreError as e:
        raise HTTPException(410, str(e)) from None
    if kind != LEFT_OUT:
        raise HTTPException(404, 'Unknown file')
    return Response(
        mr.left_out_xlsx(json.loads(text)),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': 'attachment; filename="rules-left-out.xlsx"'},
    )


def _ways_column(name: str, rows: list[dict], checked: list[tuple]) -> list[dict]:
    """Per row {technique: [ways]} from the optional column `ways` ({} = it says nothing); adds its problems to the checked rows."""
    out, now = [], rulesets.read_ways(S(), name)
    for i, (row, (rule, errors)) in enumerate(zip(rows, checked, strict=True), 2):
        out.append({})
        if errors:
            continue
        found, problems = wy.read_column(
            S().core, now, rule, row.get('ways') if isinstance(row.get('ways'), str) else ''
        )
        errors += [f'Row {row.get(mr.ROW, i)}: {p}' for p in problems]
        if found and not problems:
            out[-1] = found
    return out


def _ways_in(filename: str | None, data: bytes) -> tuple[dict, dict]:
    """(the choices per way, which rules were asked about) in an uploaded rule-set file (YAML); empty for every other file."""
    if not (filename or '').lower().endswith(('.yaml', '.yml')):
        return {}, {}
    doc = mr.load(data.decode('utf-8-sig', errors='replace'))
    return wy.clean(doc.get('ways')), asked.clean(doc.get('asked'))


def _with_ways(rules: list[dict], name: str, in_file: dict, stated: list[list], renamed: dict | None) -> wy.Outcome:
    """The rule set after an upload: its rules, and its choices per way with those of the file on top.
    in_file = the part `ways` of a rule-set file; stated = [[system, name, {technique: [ways]}]] from the column `ways`."""
    now = wy.follow_rules(rulesets.read_ways(S(), name), rules, renamed)
    posted = {
        t: [
            {**e, 'unnamed': True, 'rules': [mr.label({'system': a, 'name': b}) for a, b in e.get('rules') or []]}
            for e in es
        ]
        for t, es in in_file.items()
    }
    out = wy.apply(S().core, attack(S().core), rules, now, posted)
    for system, rule_name, chosen in stated:
        one = {'system': system, 'name': rule_name}
        step = wy.apply(S().core, attack(S().core), out.rules, out.ways, wy.state_ways(S().core, out.ways, one, chosen))
        out.ways, out.errors = step.ways, out.errors + step.errors
    return out


@router.post('/rules/upload/{token}', response_class=HTMLResponse)
@one_change
def rules_upload_confirm(request: Request, token: str, name: SetName = '', new: NewSet = '') -> Response:
    """Save the rules of a checked upload (merged with the rules of the set)."""
    name = target_set(name, new)
    rs = rulestore()
    try:
        _, text = rs.get_pending(token)
    except StoreError as e:
        return _upload_page(request, name, new, status_code=410, errors=[str(e)])
    doc = mr.load(text)
    current = my_rules(name)
    wanted = {(str(k[0]).lower(), str(k[1]).lower()) for k in doc.get('remove') or [] if len(k) == 2}
    gone = [r for r in current if mr.key(r) in wanted]
    rules, added, replaced, removed = ckl.sync(current, doc['rules'], gone)
    out = _with_ways(rules, name, wy.clean(doc.get('ways')), doc.get('stated') or [], ckl.moved(current, doc['rules']))
    if out.errors:
        return _upload_page(request, name, new, status_code=409, errors=out.errors[:20])
    moved = ckl.moved(current, doc['rules'])
    save_rules(
        out.rules,
        f'Upload rules: {added} added, {replaced} replaced, {removed} removed',
        name,
        ways=out.ways,
        renamed=moved,
        # a rule whose file says which ways it catches has its answer, also for the techniques where it names none
        answered=[(t, mr.key({'system': a, 'name': b})) for a, b, d in doc.get('stated') or [] for t in d],
        asked=asked.clean(doc.get('asked')),
    )
    rs.drop_pending(token)
    left, n = doc.get('left_out') or ['', 0]
    done = f'{added} added, {replaced} updated' + (f', {removed} removed' if removed else '')
    return _back(name, done + (f', {n} left out' if n else ''), left)


@router.get('/rules/example.csv')
def rules_example_csv() -> Response:
    """Download the example rules file (CSV)."""
    return Response(
        mr.example_csv(),
        media_type='text/csv',
        headers={'Content-Disposition': 'attachment; filename="my-rules-example.csv"'},
    )


@router.get('/rules/example.xlsx')
def rules_example_xlsx() -> Response:
    """Download the example rules file (Excel)."""
    return Response(
        mr.example_xlsx(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': 'attachment; filename="my-rules-example.xlsx"'},
    )


@router.get('/rules/download')
def rules_download(rev: str = '', name: SetName = '') -> Response:
    """Download a rule set (YAML, any version)."""
    rs, name = rulestore(), known_set(name)
    if not rs.exists(name):
        raise HTTPException(404, 'No rules yet')
    return Response(
        rs.read(name, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )


@router.get('/rules/{index}/delete', response_class=HTMLResponse)
def rule_delete_confirm(request: Request, index: int, name: SetName = '') -> Response:
    """Confirm page for deleting one detection rule."""
    name = known_set(name)
    rules = my_rules(name)
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    return render(
        request,
        'item_action.html',
        action='delete-rule',
        kind='rules',
        name=str(index),
        k=itm.KINDS['rules'],
        title=mr.label(rules[index]),
        users=[],
        errors=[],
        base=base_of(name),
        set_name=name,
        rule=rules[index],
    )


@router.post('/rules/{index}/duplicate', response_class=HTMLResponse)
@one_change
def rule_duplicate(index: int, name: SetName = '') -> Response:
    """Copy one detection rule and open the copy."""
    name = known_set(name)
    rules = my_rules(name)
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    r = dict(rules[index])
    base, n = r['name'], 1
    while any(mr.key(x) == mr.key({**r, 'name': r['name']}) for x in rules):
        n += 1
        r['name'] = f'{base} (copy{"" if n == 2 else " " + str(n - 1)})'
    r.pop('sample', None)
    detects = wy.of_rule(rulesets.read_ways(S(), name), rules[index])
    rules.insert(index + 1, r)
    out = _rule_ways(name, rules, r, None, detects)  # the copy detects what the rule detects
    save_rules(out.rules, f'Duplicate rule: {mr.label(rules[index])}', name, ways=out.ways)
    return RedirectResponse(f'/rules/{index + 1}/edit?set={quote(name)}', status_code=303)
