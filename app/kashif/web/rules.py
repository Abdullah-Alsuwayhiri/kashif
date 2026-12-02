"""My rules pages: list, add, edit, delete, duplicate, upload, examples, download."""

from collections.abc import Iterable
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import datasources as dsf
from ..services import myrules as mr
from ..services import samples as smp
from ..storage import items as itm
from ..storage.store import StoreError
from .common import MAX_UPLOAD, S, my_rules, render, rulestore, save_rules, store

router = APIRouter()


# ---------------------------------------------------------------- My rules
def _rules_page(request: Request, status_code: int = 200, **kw: object) -> Response:
    rules = my_rules()
    att = attack(S().core)
    rs = rulestore()
    keys = smp.rule_keys(S())
    for i, r in enumerate(rules):
        r['_i'] = i
        r['_sample'] = mr.is_sample(r, keys)
    ctx = {
        'rules': rules,
        'att': att,
        'base': rs.head(mr.FILE) if rs.exists(mr.FILE) else '',
        'history': rs.history(mr.FILE) if rs.exists(mr.FILE) else [],
        'errors': [],
        'saved': '',
        'det_scale': score_scale(S().core, 'detection'),
        'sample': smp.status(S()),
    }
    ctx.update(kw)
    return render(request, 'rules.html', status_code=status_code, **ctx)


@router.get('/rules', response_class=HTMLResponse)
def rules_page(request: Request, saved: str = '') -> Response:
    """My rules: the detection rules in place, versioned."""
    return _rules_page(request, saved=saved)


def _rule_form(
    request: Request,
    status_code: int = 200,
    rule: dict | None = None,
    index: int | None = None,
    errors: Iterable[str] = (),
) -> Response:
    att = attack(S().core)
    rs = rulestore()
    groups = sorted(
        {str(x.get('applicable_to')) for n in store().list() for x in dsf.load(store().read(n)).get('systems') or []}
    )
    return render(
        request,
        'rule_form.html',
        status_code=status_code,
        groups=groups,
        rule=rule or {'name': '', 'system': '', 'techniques': [], 'score': '', 'note': '', 'applies_to': ['all']},
        index=index,
        errors=list(errors),
        base=rs.head(mr.FILE) if rs.exists(mr.FILE) else '',
        det_scale=score_scale(S().core, 'detection'),
        tech_names={k: v['name'] for k, v in att.techniques.items()},
        systems=sorted(
            {r['system'] for r in my_rules() if r.get('system')} | {'QRadar', 'Splunk', 'EDR', 'Microsoft Sentinel'}
        ),
    )


@router.get('/rules/add', response_class=HTMLResponse)
def rule_add_form(request: Request) -> Response:
    """Form for a new detection rule."""
    return _rule_form(request)


@router.get('/rules/{index}/edit', response_class=HTMLResponse)
def rule_edit_form(request: Request, index: int) -> Response:
    """Form for editing one detection rule."""
    rules = my_rules()
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    return _rule_form(request, rule=rules[index], index=index)


@router.post('/rules/save', response_class=HTMLResponse)
async def rule_save(request: Request) -> Response:
    """Save a new or edited detection rule."""
    form = await request.form()
    att = attack(S().core)
    raw = {k: form.get(k) or '' for k in mr.COLUMNS}
    idx = form.get('index')
    index = int(idx) if (idx or '').isdigit() else None
    rule, errors = mr.check(raw, att)
    rs = rulestore()
    rules = my_rules()
    if (form.get('base') or '') != (rs.head(mr.FILE) if rs.exists(mr.FILE) else ''):
        errors = [
            'Your rules changed in another window since you opened this page. Nothing was saved; open the rule again.'
        ]
    if index is not None and not 0 <= index < len(rules):
        errors.append('This rule no longer exists.')
    if not errors:
        others = [r for i, r in enumerate(rules) if i != index]
        if any(mr.key(r) == mr.key(rule) for r in others):
            errors.append(f"A rule called '{mr.label(rule)}' already exists. Give it another name or edit that rule.")
    if errors:
        return _rule_form(
            request,
            422,
            rule={**raw, 'techniques': mr.split_ids(raw['techniques']), 'applies_to': rule['applies_to']},
            index=index,
            errors=errors,
        )
    if index is None:
        rules.append(rule)
        msg = f'Add rule: {mr.label(rule)} ({", ".join(rule["techniques"])}, score {rule["score"]})'
    else:
        rules[index] = rule
        msg = f'Edit rule: {mr.label(rule)} ({", ".join(rule["techniques"])}, score {rule["score"]})'
    save_rules(rules, msg)
    return RedirectResponse('/rules?saved=' + quote(mr.label(rule)), status_code=303)


@router.post('/rules/{index}/delete', response_class=HTMLResponse)
def rule_delete(request: Request, index: int, base: str = Form('')) -> Response:
    """Delete one detection rule."""
    rules = my_rules()
    rs = rulestore()
    if base != (rs.head(mr.FILE) if rs.exists(mr.FILE) else '') or not 0 <= index < len(rules):
        return _rules_page(
            request, 409, errors=['Your rules changed since you opened this page. Nothing was deleted; try again.']
        )
    gone = rules.pop(index)
    save_rules(rules, f'Delete rule: {mr.label(gone)}')
    return RedirectResponse('/rules?saved=deleted', status_code=303)


@router.get('/rules/upload', response_class=HTMLResponse)
def rules_upload_form(request: Request) -> Response:
    """Form for uploading rules from Excel or CSV."""
    return render(request, 'rules_upload.html', errors=[], preview=None)


@router.post('/rules/upload', response_class=HTMLResponse)
async def rules_upload(request: Request, file: UploadFile) -> Response:
    """Check an uploaded rules file and show a preview before saving."""
    data = await file.read(MAX_UPLOAD + 1)
    att = attack(S().core)
    if len(data) > MAX_UPLOAD:
        return render(
            request, 'rules_upload.html', status_code=422, errors=['The file is larger than 5 MB.'], preview=None
        )
    rows, errors = mr.parse_upload(file.filename, data)
    if errors:
        return render(request, 'rules_upload.html', status_code=422, errors=errors, preview=None)
    checked = mr.validate_rows(rows, att)
    good = [r for r, e in checked if not e]
    dup = mr.duplicates(good)
    bad = sum(1 for _, e in checked if e)
    token = ''
    if not bad and not dup and good:
        token = rulestore().put_pending('rules-upload', mr.dump({'rules': good}))
    existing = {mr.key(r) for r in my_rules()}
    return render(
        request,
        'rules_upload.html',
        status_code=200 if token else 422,
        errors=[],
        filename=file.filename,
        preview=[{'rule': r, 'errors': e, 'replaces': mr.key(r) in existing} for r, e in checked],
        bad=bad,
        dup=dup,
        token=token,
        att=att,
    )


@router.post('/rules/upload/{token}', response_class=HTMLResponse)
def rules_upload_confirm(request: Request, token: str) -> Response:
    """Save the rules of a checked upload (merged with the current list)."""
    rs = rulestore()
    try:
        _, text = rs.get_pending(token)
    except StoreError as e:
        return render(request, 'rules_upload.html', status_code=410, errors=[str(e)], preview=None)
    new = mr.load(text)['rules']
    rules, added, replaced = mr.merge(my_rules(), new)
    save_rules(rules, f'Upload rules: {added} added, {replaced} replaced')
    rs.drop_pending(token)
    return RedirectResponse('/rules?saved=' + quote(f'{added} added, {replaced} updated'), status_code=303)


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
def rules_download(rev: str = '') -> Response:
    """Download the rules list (YAML, any version)."""
    rs = rulestore()
    if not rs.exists(mr.FILE):
        raise HTTPException(404, 'No rules yet')
    return Response(
        rs.read(mr.FILE, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': 'attachment; filename="my-rules.yaml"'},
    )


@router.get('/rules/{index}/delete', response_class=HTMLResponse)
def rule_delete_confirm(request: Request, index: int) -> Response:
    """Confirm page for deleting one detection rule."""
    rules = my_rules()
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    rs = rulestore()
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
        base=rs.head(mr.FILE),
        rule=rules[index],
    )


@router.post('/rules/{index}/duplicate', response_class=HTMLResponse)
def rule_duplicate(index: int) -> Response:
    """Copy one detection rule and open the copy."""
    rules = my_rules()
    if not 0 <= index < len(rules):
        raise HTTPException(404, 'Unknown rule')
    r = dict(rules[index])
    base, n = r['name'], 1
    while any(mr.key(x) == mr.key({**r, 'name': r['name']}) for x in rules):
        n += 1
        r['name'] = f'{base} (copy{"" if n == 2 else " " + str(n - 1)})'
    r.pop('sample', None)
    rules.insert(index + 1, r)
    save_rules(rules, f'Duplicate rule: {mr.label(rules[index])}')
    return RedirectResponse(f'/rules/{index + 1}/edit', status_code=303)
