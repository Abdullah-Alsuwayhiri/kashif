"""The same actions for every user-created item: delete (to Trash), restore, permanent delete, rename,
duplicate, and "what still uses it".

Kinds: log-source sets (datasources/), threat scenarios (threats/), technique files (techniques/), reports (reports/),
threat assessments (assessments/), the detection-rule sets (rules/) and runs (runs/<id>/, not in git).

Trash: a deleted file is moved (git mv, one commit) to trash/<kind>/<name>@<stamp>.yaml, so its history follows it;
a deleted run folder is moved to trash/runs/<id>@<stamp>/ (runs are not versioned). trash/index.yaml lists the
entries. Restore moves it back (under a new name if the old one is taken). Permanent delete removes the file from
the Trash (one commit); older versions stay in the data folder's git history – Kashif never rewrites history.

Finished runs keep a copy of their inputs, and reports read only their run, so both stay readable after a log-source
set, threat or technique file is deleted or renamed. Renames are kept in renames.yaml so old links still open.
"""

import contextlib
import datetime as dt
import io
import os
import re
import shutil
from collections.abc import Iterator

from ruamel.yaml import YAML

from ..config import Settings
from ..services import readable, words, yamltext
from .repo import all_or_nothing, locked
from .repo import git as _git
from .side_files import read_side, write_side
from .store import DISPLAY_TZ, Store, record_move

KINDS = {
    'datasources': {
        'label': 'Log sources',
        'one': 'set of log sources',
        'url': '/datasources/{n}',
        'list': '/datasources',
        'rename': True,
        'duplicate': True,
    },
    'threats': {
        'label': 'Threats',
        'one': 'threat',
        'url': '/threats/{n}',
        'list': '/threats',
        'rename': True,
        'duplicate': True,
    },
    'techniques': {
        'label': 'Score files',
        'one': 'score file',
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
        'label': 'Assessments',
        'one': 'assessment',
        'url': '/assess/{n}',
        'list': '/assessments',
        'rename': False,
        'duplicate': False,
    },
    'rules': {
        'label': 'Rules',
        'one': 'rule set',
        'url': '/rules?set={n}',
        'list': '/rules',
        'rename': True,
        'duplicate': True,
    },
    'runs': {'label': 'Runs', 'one': 'run', 'url': '/runs/{n}', 'list': '/runs', 'rename': False, 'duplicate': False},
    'results': {
        'label': 'Reports',
        'one': 'report',
        'url': '/other-reports/results/{n}',
        'list': '/reports',
        'rename': True,  # its title: services/ext/results.py
        'duplicate': False,
    },
}
FOLDERS = ('runs', 'results')  # kinds that are a folder and are not versioned
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_\-]{1,62}$')
# technique files are also named "<log sources>.<rule set>" (services/rulesets.py)
TECH_NAME = re.compile(r'[a-z0-9][a-z0-9_\-]{1,62}(\.[a-z0-9][a-z0-9_\-]{1,62})?')
RUN_RE = re.compile(r'^[0-9]{8}-[0-9]{6}-[a-z]+-[a-z0-9-]+$')
RESULT_RE = re.compile(r'([a-z0-9]+(?:-[a-z0-9]+)*)\.([0-9]{8}-[0-9]{6}-[0-9]{1,3}(?:-restored(?:-[0-9]+)?)?)')


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


# ------------------------------------------------------------------ index files
def _index_path(settings: Settings) -> str:
    return os.path.join(settings.data, 'trash', 'index.yaml')


def trash_list(settings: Settings) -> list[dict]:
    """Trash entries, newest first, with display time and label."""
    need = {'id', 'kind', 'name', 'path', 'deleted'}
    items = [
        x for x in read_side(_index_path(settings), list) if isinstance(x, dict) and need <= {*x} and x['kind'] in KINDS
    ]
    for it in items:
        it['when'] = dt.datetime.fromisoformat(it['deleted']).astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M')
        it['label'] = KINDS[it['kind']]['one']
    return sorted(items, key=lambda x: x['deleted'], reverse=True)


def _write_index(settings: Settings, items: list[dict]) -> None:
    os.makedirs(os.path.dirname(_index_path(settings)), exist_ok=True)
    clean = [{k: v for k, v in it.items() if k not in ('when', 'label')} for it in items]
    write_side(_index_path(settings), clean)


def renames(settings: Settings) -> dict[str, dict[str, str]]:
    """Recorded renames: {kind: {old name: new name}}."""
    found = read_side(os.path.join(settings.data, 'renames.yaml'), dict)
    return {k: v for k, v in found.items() if isinstance(v, dict)}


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
    for want in ('trash/runs/', 'trash/results/'):
        if want not in cur:
            with open(gi, 'a') as f:
                f.write(f'{want}\n')


def folder_of(settings: Settings, kind: str, name: str) -> str:
    """The folder of a run, or of a result of a plugin: "<plugin>.<result>" is plugin-results/<plugin>/<result>."""
    if kind == 'runs':
        return os.path.join(settings.data, 'runs', name)
    m = RESULT_RE.fullmatch(name)
    if not m:
        raise FileNotFoundError(name)
    return os.path.join(settings.plugin_results, *m.groups())


# ------------------------------------------------------------------ existence and users
def exists(settings: Settings, kind: str, name: str) -> bool:
    """True if an item of this kind and name exists."""
    if kind == 'runs':
        return bool(RUN_RE.match(name)) and os.path.isdir(folder_of(settings, kind, name))
    if kind == 'results':
        return bool(RESULT_RE.fullmatch(name)) and os.path.isdir(folder_of(settings, kind, name))
    if kind == 'techniques':
        return bool(TECH_NAME.fullmatch(name or '')) and os.path.exists(
            os.path.join(settings.data, kind, f'{name}.yaml')
        )
    if not NAME_RE.match(name or '') and not (kind == 'assessments' and re.match(r'^a-[\d-]+$', name or '')):
        return False
    return os.path.exists(os.path.join(settings.data, kind, f'{name}.yaml'))


def _load(path: str) -> dict:
    """The file as a dictionary; {} when it cannot be read."""
    if readable.problem(os.path.basename(os.path.dirname(path)), path):
        return {}
    try:
        with open(path, encoding='utf-8') as f:
            doc = yamltext.load(f.read())
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _own_copy(n: int) -> str:
    return f'{words.many(n, "run")}, with {"its" if n == 1 else "their"} own copy: {"it stays" if n == 1 else "they stay"} readable'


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
        rr = [r for r, m in runs.items() if (m.get('params') or {}).get('datasource_file') == name]
        if rr:
            out.append((_own_copy(len(rr)), '/runs'))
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
            out.append((_own_copy(len(rr)), '/runs'))
    elif kind == 'techniques':
        out += [
            (f"threat assessment “{d.get('title') or a}”", f'/assess/{a}')
            for a, d in assessments.items()
            if d.get('techniques') == name
        ]
        rr = [r for r, m in runs.items() if (m.get('params') or {}).get('technique_file') == name]
        if rr:
            out.append((_own_copy(len(rr)), '/runs'))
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
                f"threat assessment “{d.get('title') or a}” (saved scores stay)",
                f'/assess/{a}',
            )
            for a, d in assessments.items()
            if _uses_rules(d, name)
        ]
    return out


def _uses_rules(doc: dict, name: str) -> bool:
    """True when an assessment uses this rule set (none stored, scores saved = made before rule sets: "my-rules")."""
    return (doc.get('rules') or ('my-rules' if doc.get('detection_saved') else '')) == name


def _files_of(data: str, logs: str) -> list[str]:
    """Technique files made from these log sources, one per rule set."""
    d = os.path.join(data, 'techniques')
    names = sorted(f[:-5] for f in os.listdir(d) if f.endswith('.yaml')) if os.path.isdir(d) else []
    return [n for n in names if n == logs or n.startswith(f'{logs}.')]


def scores_of(settings: Settings, kind: str, name: str) -> list[tuple[str, str, str]]:
    """[(log sources, rule set, technique file)] with the detection scores that belong to this item."""
    from ..services import rulesets

    if kind == 'rules':
        return [(logs, name, file) for logs, file in rulesets.score_files(settings, name)]
    if kind == 'datasources':
        return [(name, f[len(name) + 1 :] or rulesets.FIRST, f) for f in _files_of(settings.data, name)]
    return []


# ------------------------------------------------------------------ delete / restore / purge
@contextlib.contextmanager
def _whole(settings: Settings, src: str = '', dst: str = '') -> Iterator[None]:
    """All of the block or nothing of it: when git refuses the save, every file is back where it was. src, dst = the run folder
    the block moves (runs are not versioned)."""
    try:
        with all_or_nothing(settings):
            yield
    except BaseException:
        if dst and os.path.isdir(dst) and not os.path.exists(src):
            shutil.move(dst, src)
        raise


def _stamp() -> str:
    return _now().astimezone(DISPLAY_TZ).strftime('%Y%m%d-%H%M%S')


def _make_known(settings: Settings, folder: str, name: str) -> None:
    """Commit a file that somebody put into the data folder: git has to know it before it can move it."""
    if not Store(settings, folder).head(name):
        rel = f'{folder}/{name}.yaml'
        _git(settings, 'add', '--', rel)
        _git(settings, 'commit', '-q', '-m', f'Found in the data folder: {rel}', '--', rel)


@locked
def delete(settings: Settings, kind: str, name: str, title: str = '') -> dict:
    """Move the item to the Trash. Returns the trash entry. A rule set and a set of log sources take the scores saved
    with them along: they belong to it, and a new item of the same name must start without them."""
    if not exists(settings, kind, name):
        raise FileNotFoundError(name)
    _gitignore(settings)
    stamp = _stamp()
    tid = f'{kind}-{name}@{stamp}'
    scores = [
        {'logs': logs, 'rules': rules, 'file': file, 'path': f'trash/techniques/{file}@{stamp}.yaml'}
        for logs, rules, file in scores_of(settings, kind, name)
    ]
    run_from = folder_of(settings, kind, name) if kind in FOLDERS else ''
    run_to = os.path.join(settings.data, 'trash', kind, f'{name}@{stamp}') if kind in FOLDERS else ''
    with _whole(settings, run_from, run_to):
        if kind in FOLDERS:
            os.makedirs(os.path.dirname(run_to), exist_ok=True)
            shutil.move(run_from, run_to)
            rel = f'trash/{kind}/{name}@{stamp}'
        else:
            for folder, n in [(kind, name), *(('techniques', s['file']) for s in scores)]:
                _make_known(settings, folder, n)
            rel = f'trash/{kind}/{name}@{stamp}.yaml'
            os.makedirs(os.path.join(settings.data, 'trash', kind), exist_ok=True)
            _git(settings, 'mv', f'{kind}/{name}.yaml', rel)
            for s in scores:
                os.makedirs(os.path.join(settings.data, 'trash', 'techniques'), exist_ok=True)
                _git(settings, 'mv', f'techniques/{s["file"]}.yaml', s['path'])
        items = trash_list(settings)
        entry = {
            'id': tid,
            'kind': kind,
            'name': name,
            'title': title or name,
            'path': rel,
            'deleted': _now().isoformat(),
        }
        if scores:
            entry['scores'] = scores
        items.append(entry)
        _write_index(settings, items)
        _git(settings, 'add', '--', 'trash/index.yaml', '.gitignore')
        paths = ['trash/index.yaml', '.gitignore'] + ([] if kind in FOLDERS else [f'{kind}/{name}.yaml', rel])
        paths += [p for s in scores for p in (f'techniques/{s["file"]}.yaml', s['path'])]
        _git(settings, 'commit', '-q', '-m', f'Move to Trash: {KINDS[kind]["one"]} {name}', '--', *paths)
    if kind not in FOLDERS:
        record_move(settings, f'{kind}/{name}.yaml', rel)
    for s in scores:
        record_move(settings, f'techniques/{s["file"]}.yaml', s['path'])
    return entry


def _scores_back(settings: Settings, entry: dict, name: str) -> tuple[list[tuple[str, str]], list[dict]] | None:
    """Where the scores of a rule set or log sources go when it is restored as `name`:
    ([(path in the Trash, technique file)], [scores that must stay in the Trash]). Scores belong to a pair of log sources
    and a rule set; when the other half was deleted too they stay, or a new item of that name would find them.
    None when scores somebody saved in the meantime are in the way."""
    from ..services import rulesets
    from ..services import techfiles as tf

    back, stay, fs = [], [], Store(settings, 'techniques')
    for s in entry.get('scores') or []:
        if entry['kind'] == 'rules':
            logs, rules = resolve(settings, 'datasources', s['logs']) or s['logs'], name
            there = exists(settings, 'datasources', logs)
        else:
            rules, logs = resolve(settings, 'rules', s['rules']) or s['rules'], name
            # "my-rules" may have scores set by hand without any rule: it only counts as gone when it was deleted
            there = exists(settings, 'rules', rules) or (
                rules == rulesets.FIRST and _in_trash(trash_list(settings), 'rules', rules) is None
            )
        file = rulesets.technique_file(logs, rules)
        if not there:
            stay.append({'logs': logs, 'rules': rules, 'file': file, 'path': s['path']})
            continue
        if fs.exists(file) and tf.saved_scores(fs.read(file)):
            return None
        back.append((s['path'], file))
    return back, stay


def _in_trash(items: list[dict], kind: str, name: str) -> dict | None:
    """The newest Trash entry of this kind and name."""
    return next((x for x in items if x['kind'] == kind and x['name'] == name), None)


def _keep_in_trash(items: list[dict], stay: list[dict], other: str) -> None:
    """Scores whose other half was deleted: they go with that half's Trash entry (restored together with it), or get an
    entry of their own when it was deleted for good."""
    for s in stay:
        name = s['logs'] if other == 'datasources' else s['rules']
        if entry := _in_trash(items, other, name):
            entry.setdefault('scores', []).append(s)
        else:
            tid = 'techniques-' + os.path.basename(s['path'])[: -len('.yaml')]
            now = _now().isoformat()
            items.append(
                {
                    'id': tid,
                    'kind': 'techniques',
                    'name': s['file'],
                    'title': s['file'],
                    'path': s['path'],
                    'deleted': now,
                }
            )


@locked
def restore(settings: Settings, tid: str) -> tuple[str, str]:
    """Move a Trash entry back (under a new name if taken); returns (kind, name)."""
    items = trash_list(settings)
    it = next((x for x in items if x['id'] == tid), None)
    if it is None:
        raise FileNotFoundError(tid)
    kind, name = it['kind'], it['name']
    target = name
    n = 1
    while (
        exists(settings, kind, target)
        or (kind not in FOLDERS and os.path.exists(os.path.join(settings.data, kind, f'{target}.yaml')))
        or _scores_back(settings, it, target) is None
    ):
        n += 1
        target = f'{name if kind == "results" else name[:50]}-restored' + (f'-{n - 1}' if n > 2 else '')
    scores, stay = _scores_back(settings, it, target) or ([], [])
    for _, file in scores:  # made again since, without a score of the user's: the restored one takes its place
        Store(settings, 'techniques').delete(file, f'Make room for the restored scores: {file}')
    run_from = os.path.join(settings.data, it['path']) if kind in FOLDERS else ''
    run_to = folder_of(settings, kind, target) if kind in FOLDERS else ''
    with _whole(settings, run_from, run_to):
        if kind in FOLDERS:
            os.makedirs(os.path.dirname(run_to), exist_ok=True)
            shutil.move(run_from, run_to)
            paths = ['trash/index.yaml']
        else:
            os.makedirs(os.path.join(settings.data, kind), exist_ok=True)
            _git(settings, 'mv', it['path'], f'{kind}/{target}.yaml')
            paths = ['trash/index.yaml', it['path'], f'{kind}/{target}.yaml']
            for path, file in scores:
                os.makedirs(os.path.join(settings.data, 'techniques'), exist_ok=True)
                _git(settings, 'mv', path, f'techniques/{file}.yaml')
                paths += [path, f'techniques/{file}.yaml']
        items = [x for x in items if x['id'] != tid]
        _keep_in_trash(items, stay, 'datasources' if kind == 'rules' else 'rules')
        _write_index(settings, items)
        _git(settings, 'add', '--', 'trash/index.yaml')
        _git(settings, 'commit', '-q', '-m', f'Restore from Trash: {KINDS[kind]["one"]} {target}', '--', *paths)
    if kind not in FOLDERS:
        record_move(settings, it['path'], f'{kind}/{target}.yaml')
    for path, file in scores:
        record_move(settings, path, f'techniques/{file}.yaml')
    return kind, target


@locked
def purge(settings: Settings, tid: str) -> dict:
    """Delete a Trash entry permanently; returns the entry."""
    items = trash_list(settings)
    it = next((x for x in items if x['id'] == tid), None)
    if it is None:
        raise FileNotFoundError(tid)
    files = [] if it['kind'] in FOLDERS else [it['path'], *(s['path'] for s in it.get('scores') or [])]
    with _whole(settings):
        if files:
            _git(settings, 'rm', '-q', '--', *files)
        _write_index(settings, [x for x in items if x['id'] != tid])
        _git(settings, 'add', '--', 'trash/index.yaml')
        message = f'Delete permanently: {KINDS[it["kind"]]["one"]} {it["name"]}'
        _git(settings, 'commit', '-q', '-m', message, '--', 'trash/index.yaml', *files)
    if it['kind'] in FOLDERS:
        p = os.path.join(settings.data, it['path'])
        for root, _dirs, _files in os.walk(p):
            os.chmod(root, 0o755)
        shutil.rmtree(p, ignore_errors=True)
    for p in files:
        record_move(settings, p, None)
    return it


# ------------------------------------------------------------------ rename / duplicate
def _record_rename(settings: Settings, kind: str, old: str, new: str) -> str:
    p = os.path.join(settings.data, 'renames.yaml')
    r = renames(settings)
    r.setdefault(kind, {})[old] = new
    write_side(p, r)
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
        if not f.endswith('.yaml') or not _load(p):
            continue  # one that cannot be read points at nothing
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
        # an assessment without a stored choice uses "my-rules"
        if kind == 'rules' and _uses_rules(doc, old):
            doc['rules'] = new
            hit = True
        if hit:
            buf = io.StringIO()
            y.dump(doc, buf)
            with open(p, 'w') as fh:
                fh.write(buf.getvalue())
            changed.append(f'assessments/{f}')
    return changed


@locked
def rename(settings: Settings, kind: str, old: str, new: str) -> None:
    """Rename a file (git mv, history follows). Old links keep working (renames.yaml); runs and reports are not
    touched (they keep their own copies / run ids). Log sources and rule sets: the technique files that belong to them
    are renamed too."""
    if not KINDS[kind]['rename']:
        raise ValueError('This item cannot be renamed.')
    if not NAME_RE.match(new or ''):
        raise ValueError('Name must be 2-63 characters: lower-case letters, digits, "-" or "_".')
    from ..services.datasources import RESERVED_NAMES

    if new in RESERVED_NAMES:
        raise ValueError(f"'{new}' is a reserved word in Kashif's web addresses; choose another name.")
    if exists(settings, kind, new):
        raise ValueError(f"'{new}' already exists.")
    # the technique files that belong to it: one per rule set of these log sources / one per log sources of this set
    files = []
    if kind == 'datasources':
        files = [(f, new + f[len(old) :]) for f in _files_of(settings.data, old)]
        files = [(a, b) for a, b in files if not exists(settings, 'techniques', b)]
    elif kind == 'rules':
        from ..services import rulesets

        if old == rulesets.samples.rule_set(settings):
            raise ValueError('The sample rule set keeps its name. Duplicate it for another name.')
        if problem := rulesets.name_error(settings, new):
            raise ValueError(problem)
        files = [(f, rulesets.technique_file(logs, new)) for logs, f in rulesets.score_files(settings, old)]
        if taken := [b for _, b in files if exists(settings, 'techniques', b)]:
            raise ValueError(f"Detection scores called '{taken[0]}' already exist. Choose another name.")
    paths = []
    with _whole(settings):
        _git(settings, 'mv', f'{kind}/{old}.yaml', f'{kind}/{new}.yaml')
        paths += [f'{kind}/{old}.yaml', f'{kind}/{new}.yaml']
        paths.append(_record_rename(settings, kind, old, new))
        paths += _rewrite_refs(settings, kind, old, new)
        for a, b in files:
            _git(settings, 'mv', f'techniques/{a}.yaml', f'techniques/{b}.yaml')
            paths += [f'techniques/{a}.yaml', f'techniques/{b}.yaml']
            _record_rename(settings, 'techniques', a, b)
            paths += _rewrite_refs(settings, 'techniques', a, b)
        _git(settings, 'add', '--', *[p for p in paths if os.path.exists(os.path.join(settings.data, p))])
        _git(settings, 'commit', '-q', '-m', f'Rename {KINDS[kind]["one"]}: {old} -> {new}', '--', *sorted(set(paths)))
    record_move(settings, f'{kind}/{old}.yaml', f'{kind}/{new}.yaml')
    for a, b in files:
        record_move(settings, f'techniques/{a}.yaml', f'techniques/{b}.yaml')


@locked
def duplicate(settings: Settings, kind: str, name: str, new: str) -> None:
    """Copy an item under a new name."""
    if not KINDS[kind]['duplicate']:
        raise ValueError('This item cannot be duplicated.')
    if not NAME_RE.match(new or ''):
        raise ValueError('Name must be 2-63 characters: lower-case letters, digits, "-" or "_".')
    if exists(settings, kind, new):
        raise ValueError(f"'{new}' already exists.")
    st = Store(settings, kind)
    text = st.read(name)
    if kind == 'rules':
        from ..services import asked, myrules, rulesets, ways

        if problem := rulesets.name_error(settings, new):
            raise ValueError(problem)
        # a copy of the sample is the user's own set
        doc = myrules.load(text)
        mine = [{k: v for k, v in r.items() if k != 'sample'} for r in doc['rules']]
        text = myrules.dump(
            {'rules': mine, 'ways': ways.clean(doc.get('ways')), 'asked': asked.clean(doc.get('asked'))}
        )
        rulesets.copy_scores(settings, name, new)  # scores set by hand go with their rule set
    st.create(new, text, f'Duplicate {KINDS[kind]["one"]} {name} as {new}')


def free_name(settings: Settings, kind: str, base: str) -> str:
    """First unused '<base>-copy[-n]' name."""
    from ..services import rulesets

    base = base[:55]  # room for "-copy-12" inside the 63 characters of a name
    n, name = 1, f'{base}-copy'
    while exists(settings, kind, name) or (kind == 'rules' and rulesets.name_error(settings, name)):
        n += 1
        name = f'{base}-copy-{n}'
    return name
