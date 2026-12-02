"""The same actions for every user-created item: delete (to Trash), restore, permanent delete, rename,
duplicate, and "what still uses it".

Kinds: log-source sets (datasources/), threat scenarios (threats/), technique files (techniques/), reports (reports/),
threat assessments (assessments/), the detection-rules list (rules/my-rules.yaml) and runs (runs/<id>/, not in git).

Trash: a deleted file is moved (git mv, one commit) to trash/<kind>/<name>@<stamp>.yaml, so its history follows it;
a deleted run folder is moved to trash/runs/<id>@<stamp>/ (runs are not versioned). trash/index.yaml lists the
entries. Restore moves it back (under a new name if the old one is taken). Permanent delete removes the file from
the Trash (one commit); older versions stay in the data folder's git history – Kashif never rewrites history.

Finished runs keep a copy of their inputs, and reports read only their run, so both stay readable after a log-source
set, threat or technique file is deleted or renamed. Renames are kept in renames.yaml so old links still open.
"""

import datetime as dt
import io
import os
import re
import shutil
import subprocess

from ruamel.yaml import YAML

from ..config import Settings
from .store import DISPLAY_TZ, GIT_ID, Store, record_move

KINDS = {
    'datasources': {
        'label': 'Log sources',
        'one': 'log-source set',
        'url': '/datasources/{n}',
        'list': '/datasources',
        'rename': True,
        'duplicate': True,
    },
    'threats': {
        'label': 'Threat scenarios',
        'one': 'threat scenario',
        'url': '/threats/{n}',
        'list': '/threats',
        'rename': True,
        'duplicate': True,
    },
    'techniques': {
        'label': 'Detection scores (technique files)',
        'one': 'technique file',
        'url': '/techniques/{n}',
        'list': '/techniques',
        'rename': True,
        'duplicate': True,
    },
    'reports': {
        'label': 'Reports',
        'one': 'report',
        'url': '/reports/{n}',
        'list': '/reports',
        'rename': True,
        'duplicate': True,
    },
    'assessments': {
        'label': 'Threat assessments',
        'one': 'threat assessment',
        'url': '/assess/{n}',
        'list': '/assess',
        'rename': False,
        'duplicate': False,
    },
    'rules': {
        'label': 'Detection rules list',
        'one': 'detection rules list',
        'url': '/rules',
        'list': '/rules',
        'rename': False,
        'duplicate': False,
    },
    'runs': {'label': 'Runs', 'one': 'run', 'url': '/runs/{n}', 'list': '/runs', 'rename': False, 'duplicate': False},
}
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_\-]{1,62}$')
RUN_RE = re.compile(r'^[0-9]{8}-[0-9]{6}-[a-z]+-[a-z0-9-]+$')


def _y() -> YAML:
    y = YAML()
    y.default_flow_style = False
    return y


def _git(settings: Settings, *args: str, check: bool = True) -> str:
    p = subprocess.run(['git', *GIT_ID, '-C', settings.data, *args], capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(p.stderr.strip())
    return p.stdout


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


# ------------------------------------------------------------------ index files
def _index_path(settings: Settings) -> str:
    return os.path.join(settings.data, 'trash', 'index.yaml')


def trash_list(settings: Settings) -> list[dict]:
    """Trash entries, newest first, with display time and label."""
    p = _index_path(settings)
    if not os.path.exists(p):
        return []
    with open(p) as f:
        items = YAML(typ='safe').load(f) or []
    for it in items:
        it['when'] = dt.datetime.fromisoformat(it['deleted']).astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M')
        it['label'] = KINDS[it['kind']]['one']
    return sorted(items, key=lambda x: x['deleted'], reverse=True)


def _write_index(settings: Settings, items: list[dict]) -> None:
    os.makedirs(os.path.dirname(_index_path(settings)), exist_ok=True)
    clean = [{k: v for k, v in it.items() if k not in ('when', 'label')} for it in items]
    with open(_index_path(settings), 'w') as f:
        _y().dump(clean, f)


def renames(settings: Settings) -> dict[str, dict[str, str]]:
    """Recorded renames: {kind: {old name: new name}}."""
    p = os.path.join(settings.data, 'renames.yaml')
    if not os.path.exists(p):
        return {}
    with open(p) as f:
        return YAML(typ='safe').load(f) or {}


def resolve(settings: Settings, kind: str, name: str) -> str | None:
    """Current name of an item that was renamed (follows chains), or None."""
    r = renames(settings).get(kind, {})
    seen = set()
    while name in r and name not in seen:
        seen.add(name)
        name = r[name]
    return name if seen else None


def _gitignore(settings: Settings) -> None:
    gi = os.path.join(settings.data, '.gitignore')
    cur = []
    if os.path.exists(gi):
        with open(gi) as f:
            cur = f.read().split()
    if 'trash/runs/' not in cur:
        with open(gi, 'a') as f:
            f.write('trash/runs/\n')


# ------------------------------------------------------------------ existence and users
def exists(settings: Settings, kind: str, name: str) -> bool:
    """True if an item of this kind and name exists."""
    if kind == 'runs':
        return bool(RUN_RE.match(name)) and os.path.isdir(os.path.join(settings.data, 'runs', name))
    if kind == 'rules':
        return name == 'my-rules' and os.path.exists(os.path.join(settings.data, 'rules', 'my-rules.yaml'))
    if not NAME_RE.match(name or '') and not (kind == 'assessments' and re.match(r'^a-[\d-]+$', name or '')):
        return False
    return os.path.exists(os.path.join(settings.data, kind, f'{name}.yaml'))


def _load(path: str) -> dict:
    try:
        with open(path) as f:
            return YAML(typ='safe').load(f) or {}
    except Exception:
        return {}


def users(settings: Settings, kind: str, name: str) -> list[tuple[str, str]]:
    """What still uses the item: [(text, url)]. Only references that would change meaning are listed."""
    data = settings.data
    out = []
    asm_dir = os.path.join(data, 'assessments')
    assessments = (
        {f[:-5]: _load(os.path.join(asm_dir, f)) for f in sorted(os.listdir(asm_dir))} if os.path.isdir(asm_dir) else {}
    )
    runs_dir = os.path.join(data, 'runs')
    runs = {}
    if os.path.isdir(runs_dir):
        for d in sorted(os.listdir(runs_dir)):
            runs[d] = _load(os.path.join(runs_dir, d, 'run.yaml'))
    rep_dir = os.path.join(data, 'reports')
    reports = (
        {f[:-5]: _load(os.path.join(rep_dir, f)) for f in sorted(os.listdir(rep_dir))} if os.path.isdir(rep_dir) else {}
    )

    def run_users(rid: str) -> list[tuple[str, str]]:
        res = [(f"report “{d.get('title') or n}”", f'/reports/{n}') for n, d in reports.items() if d.get('run') == rid]
        res += [
            (f"threat assessment “{d.get('title') or a}”", f'/assess/{a}')
            for a, d in assessments.items()
            if rid in (d.get('run'), d.get('techgen_run'))
        ]
        return res

    if kind == 'datasources':
        out += [
            (f"threat assessment “{d.get('title') or a}”", f'/assess/{a}')
            for a, d in assessments.items()
            if d.get('datasource') == name
        ]
        if os.path.exists(os.path.join(data, 'techniques', f'{name}.yaml')):
            out.append((f'technique file “{name}” (made from these log sources)', f'/techniques/{name}'))
        rr = [r for r, m in runs.items() if (m.get('params') or {}).get('datasource_file') == name]
        if rr:
            out.append((f'{len(rr)} run(s) – they keep their own copy, so they stay readable', '/runs'))
        out += [
            (f"report “{d.get('title') or n}” – keeps its run's copy", f'/reports/{n}')
            for n, d in reports.items()
            if (runs.get(d.get('run')) or {}).get('params', {}).get('datasource_file') == name
        ]
    elif kind == 'threats':
        out += [
            (f"threat assessment “{d.get('title') or a}”", f'/assess/{a}')
            for a, d in assessments.items()
            if (d.get('threat') or {}).get('scenario') == name
        ]
        rr = [r for r, m in runs.items() if ((m.get('params') or {}).get('threat') or {}).get('name') == name]
        if rr:
            out.append((f'{len(rr)} run(s) – they keep their own copy, so they stay readable', '/runs'))
    elif kind == 'techniques':
        out += [
            (f"threat assessment “{d.get('title') or a}”", f'/assess/{a}')
            for a, d in assessments.items()
            if d.get('techniques') == name
        ]
        rr = [r for r, m in runs.items() if (m.get('params') or {}).get('technique_file') == name]
        if rr:
            out.append((f'{len(rr)} run(s) – they keep their own copy, so they stay readable', '/runs'))
    elif kind == 'runs':
        out += run_users(name)
    elif kind == 'assessments':
        d = assessments.get(name) or {}
        if d.get('run'):
            out += [
                (f"report “{r.get('title') or n}” – keeps working (it reads the run)", f'/reports/{n}')
                for n, r in reports.items()
                if r.get('run') == d.get('run')
            ]
    elif kind == 'rules':
        out += [
            (
                f"threat assessment “{d.get('title') or a}” – scores already saved stay; new ones are not prefilled",
                f'/assess/{a}',
            )
            for a, d in assessments.items()
            if d.get('datasource')
        ]
    return out


# ------------------------------------------------------------------ delete / restore / purge
def _stamp() -> str:
    return _now().astimezone(DISPLAY_TZ).strftime('%Y%m%d-%H%M%S')


def delete(settings: Settings, kind: str, name: str, title: str = '') -> dict:
    """Move the item to the Trash. Returns the trash entry."""
    if not exists(settings, kind, name):
        raise FileNotFoundError(name)
    _gitignore(settings)
    stamp = _stamp()
    tid = f'{kind}-{name}@{stamp}'
    if kind == 'runs':
        dst = os.path.join(settings.data, 'trash', 'runs', f'{name}@{stamp}')
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(os.path.join(settings.data, 'runs', name), dst)
        rel = f'trash/runs/{name}@{stamp}'
    else:
        Store(settings, kind)  # repo exists
        rel = f'trash/{kind}/{name}@{stamp}.yaml'
        os.makedirs(os.path.join(settings.data, 'trash', kind), exist_ok=True)
        _git(settings, 'mv', f'{kind}/{name}.yaml', rel)
    items = trash_list(settings)
    entry = {'id': tid, 'kind': kind, 'name': name, 'title': title or name, 'path': rel, 'deleted': _now().isoformat()}
    items.append(entry)
    _write_index(settings, items)
    _git(settings, 'add', '--', 'trash/index.yaml', '.gitignore')
    paths = ['trash/index.yaml', '.gitignore'] + ([] if kind == 'runs' else [f'{kind}/{name}.yaml', rel])
    _git(settings, 'commit', '-q', '-m', f'Move to Trash: {KINDS[kind]["one"]} {name}', '--', *paths)
    if kind != 'runs':
        record_move(settings, f'{kind}/{name}.yaml', rel)
    return entry


def restore(settings: Settings, tid: str) -> tuple[str, str]:
    """Move a Trash entry back (under a new name if taken); returns (kind, name)."""
    items = trash_list(settings)
    it = next((x for x in items if x['id'] == tid), None)
    if it is None:
        raise FileNotFoundError(tid)
    kind, name = it['kind'], it['name']
    target = name
    n = 1
    while exists(settings, kind, target) or (
        kind != 'runs' and os.path.exists(os.path.join(settings.data, kind, f'{target}.yaml'))
    ):
        n += 1
        target = f'{name}-restored' + (f'-{n - 1}' if n > 2 else '')
    if kind == 'runs':
        shutil.move(os.path.join(settings.data, it['path']), os.path.join(settings.data, 'runs', target))
        paths = ['trash/index.yaml']
    else:
        os.makedirs(os.path.join(settings.data, kind), exist_ok=True)
        _git(settings, 'mv', it['path'], f'{kind}/{target}.yaml')
        paths = ['trash/index.yaml', it['path'], f'{kind}/{target}.yaml']
    _write_index(settings, [x for x in items if x['id'] != tid])
    _git(settings, 'add', '--', 'trash/index.yaml')
    _git(settings, 'commit', '-q', '-m', f'Restore from Trash: {KINDS[kind]["one"]} {target}', '--', *paths)
    if kind != 'runs':
        record_move(settings, it['path'], f'{kind}/{target}.yaml')
    return kind, target


def purge(settings: Settings, tid: str) -> dict:
    """Delete a Trash entry permanently; returns the entry."""
    items = trash_list(settings)
    it = next((x for x in items if x['id'] == tid), None)
    if it is None:
        raise FileNotFoundError(tid)
    if it['kind'] == 'runs':
        p = os.path.join(settings.data, it['path'])
        for root, _dirs, _files in os.walk(p):
            os.chmod(root, 0o755)
        shutil.rmtree(p, ignore_errors=True)
        paths = ['trash/index.yaml']
    else:
        _git(settings, 'rm', '-q', '--', it['path'])
        paths = ['trash/index.yaml', it['path']]
    _write_index(settings, [x for x in items if x['id'] != tid])
    _git(settings, 'add', '--', 'trash/index.yaml')
    _git(settings, 'commit', '-q', '-m', f'Delete permanently: {KINDS[it["kind"]]["one"]} {it["name"]}', '--', *paths)
    if it['kind'] != 'runs':
        record_move(settings, it['path'], None)
    return it


# ------------------------------------------------------------------ rename / duplicate
def _record_rename(settings: Settings, kind: str, old: str, new: str) -> str:
    p = os.path.join(settings.data, 'renames.yaml')
    r = renames(settings)
    r.setdefault(kind, {})[old] = new
    with open(p, 'w') as f:
        _y().dump(r, f)
    return 'renames.yaml'


def _rewrite_refs(settings: Settings, kind: str, old: str, new: str) -> list[str]:
    """Update the assessments that point at the renamed item (their files are versioned too)."""
    changed = []
    d = os.path.join(settings.data, 'assessments')
    if not os.path.isdir(d):
        return changed
    y = YAML()
    y.preserve_quotes = True
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        with open(p) as fh:
            doc = y.load(fh)
        hit = False
        if kind == 'datasources' and doc.get('datasource') == old:
            doc['datasource'] = new
            hit = True
        if kind == 'techniques' and doc.get('techniques') == old:
            doc['techniques'] = new
            hit = True
        if kind == 'threats' and (doc.get('threat') or {}).get('scenario') == old:
            doc['threat']['scenario'] = new
            hit = True
        if hit:
            buf = io.StringIO()
            y.dump(doc, buf)
            with open(p, 'w') as fh:
                fh.write(buf.getvalue())
            changed.append(f'assessments/{f}')
    return changed


def rename(settings: Settings, kind: str, old: str, new: str) -> None:
    """Rename a file (git mv, history follows). Old links keep working (renames.yaml); runs and reports are not
    touched (they keep their own copies / run ids). Log sources: the technique file made from them is renamed too."""
    if not KINDS[kind]['rename']:
        raise ValueError('This item cannot be renamed.')
    if not NAME_RE.match(new or ''):
        raise ValueError('Name must be 2-63 characters: lower-case letters, digits, "-" or "_".')
    from ..services.datasources import RESERVED_NAMES

    if new in RESERVED_NAMES:
        raise ValueError(f"'{new}' is a reserved word in Kashif's web addresses; choose another name.")
    if exists(settings, kind, new):
        raise ValueError(f"'{new}' already exists.")
    paths = []
    _git(settings, 'mv', f'{kind}/{old}.yaml', f'{kind}/{new}.yaml')
    paths += [f'{kind}/{old}.yaml', f'{kind}/{new}.yaml']
    paths.append(_record_rename(settings, kind, old, new))
    paths += _rewrite_refs(settings, kind, old, new)
    if kind == 'datasources' and exists(settings, 'techniques', old) and not exists(settings, 'techniques', new):
        _git(settings, 'mv', f'techniques/{old}.yaml', f'techniques/{new}.yaml')
        paths += [f'techniques/{old}.yaml', f'techniques/{new}.yaml']
        _record_rename(settings, 'techniques', old, new)
        paths += _rewrite_refs(settings, 'techniques', old, new)
    _git(settings, 'add', '--', *[p for p in paths if os.path.exists(os.path.join(settings.data, p))])
    _git(settings, 'commit', '-q', '-m', f'Rename {KINDS[kind]["one"]}: {old} -> {new}', '--', *sorted(set(paths)))
    record_move(settings, f'{kind}/{old}.yaml', f'{kind}/{new}.yaml')
    if f'techniques/{new}.yaml' in paths and kind == 'datasources':
        record_move(settings, f'techniques/{old}.yaml', f'techniques/{new}.yaml')


def duplicate(settings: Settings, kind: str, name: str, new: str) -> None:
    """Copy an item under a new name."""
    if not KINDS[kind]['duplicate']:
        raise ValueError('This item cannot be duplicated.')
    if not NAME_RE.match(new or ''):
        raise ValueError('Name must be 2-63 characters: lower-case letters, digits, "-" or "_".')
    if exists(settings, kind, new):
        raise ValueError(f"'{new}' already exists.")
    st = Store(settings, kind)
    st.create(new, st.read(name), f'Duplicate {KINDS[kind]["one"]} {name} as {new}')


def free_name(settings: Settings, kind: str, base: str) -> str:
    """First unused '<base>-copy[-n]' name."""
    n, name = 1, f'{base}-copy'
    while exists(settings, kind, name):
        n += 1
        name = f'{base}-copy-{n}'
    return name[:63]
