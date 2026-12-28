"""The guided review of the ways: one question at a time, the count always in sight, every answer saved and easy to undo.

It writes the same choices as the ways page, through services/ways.apply(). The ways page stays for filling in many at once.
"""

from typing import Annotated
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine.attack import attack
from ..services import hints, plugins, review, rulesets
from ..services import myrules as mr
from ..services import samples as smp
from ..services import ways as wy
from ..services import wizard as wz
from . import ways
from .common import S, SetName, base_of, known_set, my_rules, one_change, render, rulestore, save_rules, tstore
from .forms import PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


def _place(name: str, threat: str) -> dict:
    """Where the review was opened from: the rule set, or an assessment (threat = "a:<id>", as on the ways page)."""
    aid = threat[2:] if threat.startswith('a:') else ''
    doc = wz.get(S(), aid) if aid else None
    scenario = threat[2:] if threat.startswith('s:') and tstore().exists(threat[2:]) else ''
    return {
        'threat': threat,
        'step3': bool(doc),
        'back': f'/assess/{aid}/detection' if doc else f'/rules?set={quote(name)}',
        'back_text': f'Back to step 3 of “{doc["title"]}”' if doc else 'Back to my rules',
        'assessment': doc['title'] if doc else scenario,
    }


def _link(name: str, threat: str = '', **more: str) -> str:
    """The address of the review with these fields (the empty ones are left out)."""
    return '/rules/review?' + urlencode({k: v for k, v in {'set': name, 'threat': threat, **more}.items() if v})


def _env(name: str, threat: str) -> wy.Env:
    """The machine groups: those of the assessment's log sources when the review belongs to one."""
    doc = wz.get(S(), threat[2:]) if threat.startswith('a:') else None
    return rulesets.env(S(), name, (doc or {}).get('datasource') or '')


def _queue(name: str, threat: str) -> dict:
    return review.of_set(S(), name, ways.threat_ids(threat))


def _page(
    request: Request,
    name: str,
    threat: str,
    tid: str = '',
    rule: str = '',
    status: int = 200,
    typed: dict | None = None,
    change: str = '',
    split: str = '',
    step: str = '',
    same: str = '',
    **kw: object,
) -> Response:
    """The next open question, or the one asked for: technique `tid` and one of its rules (`rule`, an id). change = also when it is
    answered; split = rules with similar names one by one. The first time a technique is asked about, the ways that may be one attack come
    before the list (step = "same"; "ways" = they were answered: same = "<number of a way>.<number of the way it is>", or without the
    second number for "different")."""
    core, att = S().core, attack(S().core)
    if tid and tid not in att.techniques:
        raise HTTPException(404, att.why_not(tid))
    rules, saved = my_rules(name), rulesets.read_ways(S(), name)
    env, q, only = _env(name, threat), _queue(name, threat), ways.threat_ids(threat)
    left = len(q['quick']) + len(q['choice'])
    ctx = {
        'set_name': name,
        'base': base_of(name),
        'q': q,
        'left': left,
        'total': left + len(q['answered']),
        'sums': review.sums(core, saved, env, only),
        'typed': typed or {},
        'errors': [],
        'flash': '',
        'undo': '',
        'att': att,
        'note': wy.NOTE,
        'wide': False,
        'query': urlencode({k: v for k, v in {'set': name, 'threat': threat}.items() if v}),
        **_place(name, threat),
        **kw,
    }
    if not tid and not left:
        no_rule = [t for t in review.in_order(att, only or []) if _open_without_rule(core, rules, saved, t)]
        if no_rule:
            return render(
                request, 'review_none.html', status, no_rule=no_rule, labels=[mr.label(r) for r in rules], **ctx
            )
        if ctx['step3'] and ctx['sums']['reviewed']:  # back to step 3, which says what was reached
            undo = {'was': ctx['undo'], 'now': ctx['base']} if ctx['undo'] else {}
            return RedirectResponse(f'{ctx["back"]}?{urlencode({"answered": 1, **undo})}', status_code=303)
        return render(request, 'review_done.html', status, rules_n=len(rules), **ctx)
    if not tid and q['quick']:
        shown = (kw.get('shown') or q['quick'])[: review.QUICK]
        cards = [review.card(core, att, rules, saved, env, t, q['open'].get(t, ())) for t in shown]
        by_label = {mr.label(r): r for r in rules}
        for c in cards:
            for a in c['asks']:
                a['mine'] = [by_label[x] for x in a['rules']]
            texts = [review.words_of(r) for a in c['asks'] for r in a['mine']]
            c['rows'][0]['look'] = hints.steps_for(core, c['id'], c['rows'], texts)[wy.norm(c['rows'][0]['way'])]
        return render(request, 'review_quick.html', status, cards=cards, **ctx)
    order = review.screens(q, rules, saved)
    if not tid:
        tid, rule = order[0]
    waiting = None if change or tid not in q['open'] else q['open'][tid]
    c = review.card(core, att, rules, saved, env, tid, waiting, bool(split))
    if not c['asks'] and waiting is not None:
        c = review.card(core, att, rules, saved, env, tid, None, bool(split))
    one = next((x for x in c['asks'] if x['id'] == rule), c['asks'][0] if c['asks'] else None)
    if one is None:
        one = {'id': '', 'rules': [], 'n': 0, 'of': 0, 'fits': {}}
    reasons = {q['open'].get(tid, {}).get(x) for x in one['rules']} - {None}
    skip = review.after(order, order, (tid, one['id'])) if (tid, one['id']) in order else None
    ctx |= {
        'c': c,
        'one': one,
        'why': next(iter(reasons), '') if c['reviewed'] else '',
        'action': _link(name, threat, change=change, split=split),
    }
    pairs = review.twins(core, c)
    never = not any(w['rules'] or w['repeats'] for w in c['rows']) and not rulesets.read_asked(S(), name).get(tid)
    if pairs and not typed and (step == 'same' or (not step and never and one['rules'])):
        return render(request, 'review_same.html', status, pairs=pairs, r=one['id'], **ctx)
    if typed:
        merged = {i: typed[f'repeats/{i}'][0] for i in range(len(c['rows'])) if f'repeats/{i}' in typed}
    else:
        merged = _same(same, c['rows'])
    by_label = {mr.label(r): r for r in rules}
    ctx['c'] = c = review.ask(core, c, one, merged, [review.words_of(by_label[x]) for x in one['rules']])
    return render(
        request,
        'review.html',
        status,
        labels=[mr.label(r) for r in rules],
        mine=[by_label[x] for x in one['rules']],
        edit=f'/rules/{rules.index(by_label[one["rules"][0]])}/edit?set={quote(name)}'
        if len(one['rules']) == 1
        else '',
        pairs_n=len(pairs),
        same_link=_link(name, threat, t=tid, r=one['id'], change=change, split=split, step='same'),
        skip=_link(name, threat, t=skip[0], r=skip[1]) if skip and skip != (tid, one['id']) else '',
        next_rule=_next_label(tid, one, c['asks'], skip, change),
        split_link=_link(name, threat, t=tid, r=one['id'], change=change, split='1', step='ways', same=same)
        if len(one['rules']) > 1
        else '',
        **ctx,
    )


def _next_label(tid: str, one: dict, asks: list[dict], skip: tuple | None, change: str) -> str:
    """The rule that is asked about next when it is one of the same technique ('' = the next technique)."""
    at = next((i for i, x in enumerate(asks) if x['id'] == one['id']), len(asks))
    if change:
        return ' · '.join(asks[at + 1]['rules']) if at + 1 < len(asks) else ''
    return next((' · '.join(x['rules']) for x in asks if skip == (tid, x['id']) and x is not one), '')


def _same(text: str, rows: list[dict]) -> dict[int, str]:
    """What the user said about ways that may be one, from the address: "3.1,5." = way 3 is the same as way 1, way 5 stays apart."""
    out = {}
    for part in text.split(','):
        n, _, to = part.partition('.')
        if n.isdigit() and int(n) < len(rows) and (not to or (to.isdigit() and int(to) < len(rows))):
            out[int(n)] = rows[int(to)]['way'] if to else ''
    return out


def _open_without_rule(core: str, rules: list[dict], saved: dict, tid: str) -> bool:
    rows = wy.rows(core, saved, tid)
    return bool(rows) and not wy.reviewed(rows) and not any(tid in (r.get('techniques') or []) for r in rules)


@router.get('/rules/review', response_class=HTMLResponse)
def review_page(
    request: Request,
    t: str = '',
    r: str = '',
    threat: str = '',
    done: str = '',
    was: str = '',
    now: str = '',
    change: str = '',
    split: str = '',
    step: str = '',
    same: str = '',
    name: SetName = '',
) -> Response:
    """The next question. t, r = this technique and rule; done, was, now = what was just saved, and the versions before and after it."""
    name = known_set(name)
    undo = was if now and now == base_of(name) else ''  # only the last change, and only while nothing came after it
    return _page(
        request,
        name,
        threat,
        t.strip().upper(),
        r,
        change=change[:1],
        split=split[:1],
        step=step,
        same=same,
        flash=done[:300],
        undo=undo,
    )


Answers = tuple[
    dict[str, list[dict]], list[tuple[str, tuple]], list[str]
]  # what to apply, (technique, rule) answered, errors


def _quick(form: FormData, name: str, saved: dict) -> Answers:
    """What the yes-or-no questions post: ans/<technique>/<rule id> = yes, no, na or nothing (later); rule/<technique>/<rule id> = the
    labels of the rules it is about. "Cannot happen here" is about the way, so it holds for every rule."""
    core, posted, answered, errors = S().core, {}, [], []
    keys = {mr.label(r): mr.key(r) for r in my_rules(name)}
    for tid in map(str, form.getlist('t')):
        rows = wy.rows(core, saved, tid)
        ids = [str(x) for x in form.getlist(f'ask/{tid}')]
        given = {i: str(form.get(f'ans/{tid}/{i}') or '') for i in ids}
        if not rows or not any(given.values()):
            continue
        about = {i: [str(x) for x in form.getlist(f'rule/{tid}/{i}')] for i in ids}
        yes = [x for i in ids if given[i] == 'yes' for x in about[i]]
        said = [x for i in ids if given[i] for x in about[i]]
        if 'na' in given.values():
            if yes:
                errors.append(f'{tid}: a rule catches it, and it cannot happen here. Choose one of the two.')
            said = [x for i in ids for x in about[i]]
            posted[tid] = [{'way': rows[0]['way'], 'own': rows[0]['own'], 'choice': wy.NA, 'rules': []}]
        else:
            on = [x for x in rows[0]['rules'] if x not in said] + yes
            choice = wy.RULE if on else wy.NONE
            posted[tid] = [{'way': rows[0]['way'], 'own': rows[0]['own'], 'choice': choice, 'rules': on}]
        answered += [(tid, keys[x]) for x in said if x in keys]
    return posted, answered, errors


def _card(form: FormData, name: str, saved: dict, tid: str) -> Answers:
    """What one question posts: rule (the labels it is about), and per way n: catch/<n> (the rule catches it), more/<n> (one more rule,
    typed), na/<n>, repeats/<n> (the way it is counted as one with). The other rules of a way stay."""
    rows, keys = wy.rows(S().core, saved, tid), {mr.label(r): mr.key(r) for r in my_rules(name)}
    about = [str(x) for x in form.getlist('rule')]
    choices: list[dict] = []
    for n, w in enumerate(rows):
        extra = ' '.join(str(form.get(f'more/{n}') or '').split())
        on = [x for x in w['rules'] if x not in about] + (about if form.get(f'catch/{n}') else [])
        on += [extra] if extra else []
        to = str(form.get(f'repeats/{n}') or '')
        if w['choice'] == wy.OTHER and not w['repeats'] and not to and not on:
            continue  # from an old file: a repeat without the name of the other way stays as it is
        c = {'way': w['way'], 'own': w['own'], 'rules': on, 'choice': wy.RULE if on else wy.NONE}
        if form.get(f'na/{n}'):
            c['choice'] = wy.NA  # with a rule ticked too, ways.apply() says what is wrong
        elif to:
            c |= {'choice': wy.OTHER, 'repeats': to}
        choices.append(c)
    at = {wy.norm(c['way']): c for c in choices}
    for c in choices:
        kept = at.get(wy.norm(c['repeats'])) if c.get('repeats') else None
        if kept and kept is not c and kept['choice'] not in wy.REASONS:  # its rules count for the way that stays
            kept['rules'] = list(dict.fromkeys(kept['rules'] + c['rules']))
            kept['choice'] = wy.RULE if kept['rules'] else kept['choice']
            c['rules'] = []
    return {tid: choices}, [(tid, keys[x]) for x in about if x in keys], []


def _no_rule(
    form: FormData, core: str, saved: dict, rules: list[dict], tids: list[str]
) -> tuple[dict[str, list[dict]], list[dict], list[str]]:
    """What the techniques without a rule post: has/<technique> = none, rule or nothing (later), pick/<technique> = the rule; all = no rule
    for every one of them. (what to apply, the rules with the picked techniques added, errors)"""
    rules, posted, errors = [dict(r) for r in rules], {}, []
    by_label = {mr.label(r).casefold(): r for r in rules}
    for t in tids:
        has, pick = str(form.get(f'has/{t}') or ''), ' '.join(str(form.get(f'pick/{t}') or '').split())
        if form.get('all') or has == 'none':
            posted[t] = [{'way': w['way'], 'own': w['own'], 'choice': wy.NONE} for w in wy.rows(core, saved, t)]
        elif has == 'rule' or pick:
            r = by_label.get(pick.casefold())
            if r is None:
                errors.append(
                    f'{t}: '
                    + (f'there is no rule “{pick}”. ' if pick else '')
                    + 'Pick one of your rules from the list.'
                )
            elif t not in r['techniques']:
                r['techniques'] = [*r['techniques'], t]
    return posted, rules, errors


@router.get('/rules/start', response_class=HTMLResponse)
def review_start(request: Request, name: SetName = '') -> Response:
    """How do you want to work: only the rules for one threat, or all rules of the set."""
    name, s = known_set(name), S()
    todo, sample = review.of_set(s, name), smp.rule_set(s) == name
    waiting = {*todo['quick'], *todo['choice']}
    if not waiting:
        return RedirectResponse(f'/rules?set={quote(name)}', status_code=303)
    threats = [
        {'title': a['doc'].get('title') or a['id'], 'threat': f'a:{a["id"]}', 'back': 'step 3 of your assessment'}
        for a in wz.listing(s)
        if bool(a['doc'].get('sample')) == sample and rulesets.chosen(s, a['doc']) == name
    ]
    threats += [{'title': n, 'threat': f's:{n}', 'back': ''} for n in tstore().list() if sample or n != smp.THREAT]
    for t in threats:
        t['n'] = len(waiting & (ways.threat_ids(t['threat']) or set()))
    return render(
        request,
        'review_start.html',
        set_name=name,
        n=len(waiting),
        answered=len(todo['answered']),
        threats=[t for t in threats if t['n']],
    )


@router.post('/rules/review', response_class=HTMLResponse)
@one_change
def review_save(
    request: Request, form: PageForm, threat: str = '', change: str = '', split: str = '', name: SetName = ''
) -> Response:
    """Save the answers of one screen as one version of the rule set, and go on with the next question."""
    name = known_set(name)
    core, att, saved, rules = S().core, attack(S().core), rulesets.read_ways(S(), name), my_rules(name)
    kind, tids = str(form.get('kind') or ''), [str(x) for x in form.getlist('t')]
    one = tids[0] if kind == 'card' and tids else ''
    rule = review.rule_id(str(form.get('rule') or '')) if one else ''
    if any(t not in att.techniques for t in tids):
        raise HTTPException(404, 'Unknown technique')
    typed = {k: [str(v) for v in form.getlist(k)] for k in form}
    again = lambda status, errors: _page(
        request,
        name,
        threat,
        one,
        rule,
        status,
        typed,
        change=change,
        split=split,
        errors=errors,
        **({} if one else {'shown': tids}),
    )
    if kind == 'same' and tids:  # nothing is saved yet: it goes along to the list of ways
        rows = wy.rows(core, saved, tids[0])
        at = {wy.norm(w['way']): str(i) for i, w in enumerate(rows)}
        said = [f'{i}.{at.get(wy.norm(str(form.get(f"same/{i}") or "")), "")}' for i in map(str, form.getlist('pair'))]
        r = str(form.get('r') or '')
        to = _link(name, threat, t=tids[0], r=r, change=change, split=split, step='ways', same=','.join(said))
        return RedirectResponse(to, status_code=303)
    if (form.get('base') or '') != base_of(name):
        return again(
            409,
            [
                'This rule set was changed in another window. Nothing was saved. Your answers are still below; save again.'
            ],
        )
    if kind == 'none':  # techniques of a threat that no rule is tagged with
        posted, rules, errors = _no_rule(form, core, saved, rules, tids)
        answered = []
    else:
        posted, answered, errors = _card(form, name, saved, one) if one else _quick(form, name, saved)
    out = wy.apply(core, att, rules, saved, posted)
    if errors or out.errors:
        return again(422, errors + out.errors)
    before, query = _queue(name, threat), {}
    order = review.screens(before, rules, saved)
    if out.changed or answered or rules != my_rules(name):
        env, was = _env(name, threat), base_of(name)
        about = list(dict.fromkeys([*out.changed, *(t for t, _ in answered)]))
        if kind == 'none':
            about = [t for t in tids if t in out.changed or any(t in r['techniques'] for r in rules)]
        done = f'{len(about)} techniques'
        if len(about) == 1:
            t = about[0]
            r = wy.result(core, out.ways, t, wy.Env.of(out.rules, env.groups, att))
            done = f'{t} {att.name(t)}' + (f', {wy.tally(r)}' if r else '')
        message = f'Ways: {", ".join(about[:5])}{" …" if len(about) > 5 else ""}'
        save_rules(out.rules, message, name, ways=out.ways, answered=answered)
        query = {'done': done, 'was': was, 'now': base_of(name)}
    now = review.screens(_queue(name, threat), out.rules, out.ways)
    if one and change:  # the next rule of the technique whose answers are looked at again
        asks = review.questions(one, rules, saved, None, bool(split))
        at = next((i for i, x in enumerate(asks) if x['id'] == rule), len(asks))
        nxt = (one, asks[at + 1]['id']) if at + 1 < len(asks) else None
        if not nxt:
            place = _place(name, threat)  # back to the technique the user came from
            return RedirectResponse(place['back'] + (f'#d-{one}' if place['step3'] else ''), status_code=303)
        query |= {'change': '1', 'split': split}
    elif one:
        nxt = review.after(order, now, (one, rule))  # what the user skipped comes back at the end
        query |= {'split': split} if nxt and nxt[0] == one else {}
    else:
        nxt = now[0] if kind == 'quick' and not answered and now else None
    query |= {'t': nxt[0], 'r': nxt[1]} if nxt else {}
    return RedirectResponse(_link(name, threat, **query), status_code=303)


@router.post('/rules/review/undo', response_class=HTMLResponse)
@one_change
def review_undo(
    was: Annotated[str, Form()],
    now: Annotated[str, Form()],
    to: Annotated[str, Form()] = '',
    threat: str = '',
    name: SetName = '',
) -> Response:
    """Put the rule set back as it was before the last answers. Nothing is removed from its history: this is one more version.
    to = rules: back to the list of rules, where the answers were cleared by an edit."""
    name = known_set(name)
    if now != base_of(name):
        raise HTTPException(
            409, 'The rule set was changed after that answer, so it was not taken back. Nothing was changed.'
        )
    rs = rulestore()
    rs.save_version(name, rs.read(name, was), 'Ways: the last answers taken back')
    if to == 'rules':
        return RedirectResponse(f'/rules?{urlencode({"set": name, "saved": "undone"})}', status_code=303)
    return RedirectResponse(_link(name, threat, done='Taken back. The question is open again.'), status_code=303)


# ---------------------------------------------------------------- help, on request only
@router.get('/rules/review/public', response_class=HTMLResponse)
def review_public(request: Request, t: str = '', way: str = '', r: str = '', name: SetName = '') -> Response:
    """Published rules that look for the same as the rule in question (r, its id; without one: every rule of the technique) in one way."""
    core, name = S().core, known_set(name)
    rows = wy.rows(core, rulesets.read_ways(S(), name), t)
    sources = [s for s in plugins.rule_sources() if s.read]
    rules = [x for x in my_rules(name) if t in x['techniques']]
    one = [x for x in rules if review.rule_id(mr.label(x)) == r] or rules
    found = hints.public_rules(core, t, rows, way, sources, [review.words_of(x) for x in one])
    return render(request, '_review_public.html', found=found, tid=t, names=' or '.join(s.name for s in sources))


@router.post('/rules/review/fits')
def review_fits(text: Annotated[str, Form()] = '', t: Annotated[str, Form()] = '', name: SetName = '') -> dict:
    """Which ways share rare words with the search of a rule: {way: [words]}. The text is compared and forgotten."""
    core, name = S().core, known_set(name)
    rows = wy.rows(core, rulesets.read_ways(S(), name), t)
    found = hints.fits(core, t, rows, text[:100_000])
    return {'fits': {w['way']: found[wy.norm(w['way'])] for w in rows if wy.norm(w['way']) in found}}
