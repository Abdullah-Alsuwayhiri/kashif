"""Data-source files on disk, versioned with git in the data folder.

datasources/<name>.yaml holds the current version; every save is one git commit,
so earlier versions can be listed and downloaded.
"""

import builtins
import contextlib
import datetime as dt
import os
import secrets
import subprocess
import tempfile
from zoneinfo import ZoneInfo

from ..config import Settings

DISPLAY_TZ = ZoneInfo(os.environ.get('KASHIF_TZ', 'Asia/Riyadh'))
GIT_ID = ['-c', 'user.name=Kashif', '-c', 'user.email=kashif@localhost', '-c', 'safe.directory=*']


def load_moves(settings: Settings) -> list[dict]:
    """Moves recorded in moves.yaml (empty when none)."""
    p = os.path.join(settings.data, 'moves.yaml')
    if not os.path.exists(p):
        return []
    from ruamel.yaml import YAML

    with open(p) as f:
        return YAML(typ='safe').load(f) or []


def record_move(settings: Settings, src: str, dst: str | None) -> None:
    """Remember a move Kashif made (rename, to/from Trash, delete: dst None) with the commit that made it, so
    history follows the file and does not mix in other files. Call right after the commit."""
    from ruamel.yaml import YAML

    moves = load_moves(settings)
    commit = subprocess.run(
        ['git', *GIT_ID, '-C', settings.data, 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True
    ).stdout.strip()
    moves.append({'order': len(moves) + 1, 'from': src, 'to': dst, 'commit': commit})
    y = YAML()
    y.default_flow_style = False
    with open(os.path.join(settings.data, 'moves.yaml'), 'w') as f:
        y.dump(moves, f)
    for args in (
        ['add', '--', 'moves.yaml'],
        ['commit', '-q', '-m', f'Record move: {src} -> {dst or "(deleted)"}', '--', 'moves.yaml'],
    ):
        subprocess.run(['git', *GIT_ID, '-C', settings.data, *args], capture_output=True, text=True)


class StoreError(Exception):
    """A store operation failed (message is shown to the user)."""

    pass


class Store:
    """One folder of versioned YAML files in the data folder (datasources, threats, techniques, reports)."""

    def __init__(self, settings: Settings, folder: str = 'datasources') -> None:
        self.s = settings
        self.folder = folder
        self.dir = os.path.join(self.s.data, folder)
        os.makedirs(self.dir, exist_ok=True)
        os.makedirs(self.s.pending, exist_ok=True)
        self._ensure_repo()

    # ---- git -------------------------------------------------------------
    def _git(self, *args: str, check: bool = True) -> str:
        p = subprocess.run(['git', *GIT_ID, '-C', self.s.data, *args], capture_output=True, text=True)
        if check and p.returncode != 0:
            raise StoreError(f'git {" ".join(args)} failed: {p.stderr.strip()}')
        return p.stdout

    def _ensure_repo(self) -> None:
        if not os.path.isdir(os.path.join(self.s.data, '.git')):
            self._git('init', '-q', '-b', 'main')
        gi = os.path.join(self.s.data, '.gitignore')
        if not os.path.exists(gi):
            with open(gi, 'w') as f:
                f.write('.pending/\nruns/\nsample.yaml\ncache/\n')
        else:
            with open(gi) as f:
                cur = f.read().split()
            for line in (
                'runs/',
                'sample.yaml',
                'cache/',
            ):  # run folders are outputs (re-creatable); sample.yaml is a local list
                if line not in cur:
                    with open(gi, 'a') as f:
                        f.write(line + '\n')

    def _commit(self, rel: str, message: str) -> str:
        self._git('add', '--', rel, '.gitignore')
        self._git('commit', '-q', '-m', message, '--', rel, '.gitignore')
        return self._git('rev-parse', '--short', 'HEAD').strip()

    # ---- files -----------------------------------------------------------
    def rel(self, name: str) -> str:
        """Path of a file relative to the data folder."""
        return f'{self.folder}/{name}.yaml'

    def path(self, name: str) -> str:
        """Absolute path of a file."""
        return os.path.join(self.s.data, self.rel(name))

    def list(self) -> list[str]:
        """Names of all files in the folder, sorted."""
        return sorted(f[:-5] for f in os.listdir(self.dir) if f.endswith('.yaml'))

    def exists(self, name: str) -> bool:
        """True if the file exists."""
        return os.path.exists(self.path(name))

    def _paths(self, name: str) -> builtins.list[tuple[str, builtins.list[str]]]:
        """[(path, git log range args)] of this file: its path now, then the paths Kashif moved it from (rename,
        Trash, restore – recorded in moves.yaml), each limited to the time the file was there. NOT git --follow:
        that guesses renames by similarity and mixed the histories of different files."""
        moves = load_moves(self.s)
        out, path, hi, seen = [], self.rel(name), None, set()  # hi = order of the move that left `path`
        while path not in seen:
            seen.add(path)
            # the file only lives at `path` after the last move AWAY from it (a reused name starts fresh)
            away = [m for m in moves if m.get('from') == path and (hi is None or m['order'] < hi)]
            lo = max(away, key=lambda m: m['order']) if away else None
            upper = next((m['commit'] for m in moves if m['order'] == hi), None) if hi is not None else None
            rng = (f"{lo['commit']}..{upper + '^' if upper else 'HEAD'}",) if lo else ((f'{upper}^',) if upper else ())
            out.append((path, list(rng)))
            came = [
                m
                for m in moves
                if m.get('to') == path and (hi is None or m['order'] < hi) and (lo is None or m['order'] > lo['order'])
            ]
            if not came:
                break
            m = max(came, key=lambda x: x['order'])
            path, hi = m['from'], m['order']
        return out

    def read(self, name: str, rev: str | None = None) -> str:
        """Text of the file now, or of version `rev`."""
        if rev:
            if not all(c in '0123456789abcdef' for c in rev):
                raise StoreError('bad version id')
            for path, _ in self._paths(name):  # the file may have had another path in that version
                p = subprocess.run(
                    ['git', *GIT_ID, '-C', self.s.data, 'show', f'{rev}:{path}'], capture_output=True, text=True
                )
                if p.returncode == 0:
                    return p.stdout
            return self._git('show', f'{rev}:{self.rel(name)}')
        with open(self.path(name), encoding='utf-8') as f:
            return f.read()

    def _write_atomic(self, name: str, text: str) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix='.tmp')
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        os.replace(tmp, self.path(name))

    def create(self, name: str, text: str, message: str) -> str:
        """Write a NEW file. Never overwrites an existing one."""
        try:
            fd = os.open(self.path(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            raise StoreError(f"'{name}' already exists") from None
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        return self._commit(self.rel(name), message)

    def delete(self, name: str, message: str) -> str | None:
        """Remove a file; its versions stay in the git history."""
        if not self.exists(name):
            return None
        self._git('rm', '-q', '--', self.rel(name))
        self._git('commit', '-q', '-m', message, '--', self.rel(name))
        record_move(self.s, self.rel(name), None)
        return self._git('rev-parse', '--short', 'HEAD').strip()

    def save_version(self, name: str, text: str, message: str) -> str | None:
        """Overwrite an existing file and commit it; returns the version id, or None if nothing changed."""
        if not self.exists(name):
            raise StoreError(f"'{name}' does not exist")
        self._write_atomic(name, text)
        if not self._git('status', '--porcelain', '--', self.rel(name)).strip():
            return None  # identical bytes: nothing to commit
        return self._commit(self.rel(name), message)

    def history(self, name: str) -> builtins.list[dict]:
        """Versions, newest first. Git stores the commit time with its offset (UTC in the container);
        it is shown in DISPLAY_TZ (Asia/Riyadh)."""
        out = ''.join(
            self._git('log', '--format=%h%x1f%aI%x1f%s', *upto, '--', path) for path, upto in self._paths(name)
        )
        rows = []
        for line in out.splitlines():
            if not line:
                continue
            rev, iso, msg = line.split('\x1f')
            when = dt.datetime.fromisoformat(iso)
            rows.append(
                {
                    'rev': rev,
                    'utc': when.astimezone(dt.UTC).isoformat(),
                    'date': when.astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M'),
                    'message': msg,
                }
            )
        for i, r in enumerate(rows):
            r['number'] = len(rows) - i
        return rows

    def body(self, rev: str) -> str:
        """Commit message body of a version ('' for a bad id)."""
        if not all(c in '0123456789abcdef' for c in rev):
            return ''
        return self._git('show', '-s', '--format=%b', rev, check=False)

    def head(self, name: str) -> str:
        """Short id of the version currently on disk (used to refuse edits made on an old page)."""
        return self._git('log', '-1', '--format=%h', '--', self.rel(name)).strip()

    # ---- pending imports (uploaded, not yet confirmed) ---------------------
    def put_pending(self, name: str, text: str) -> str:
        """Keep an uploaded file until it is confirmed; returns its token."""
        token = secrets.token_hex(8)
        with open(os.path.join(self.s.pending, f'{token}.yaml'), 'w', encoding='utf-8') as f:
            f.write(text)
        with open(os.path.join(self.s.pending, f'{token}.target'), 'w') as f:
            f.write(name)
        return token

    def get_pending(self, token: str) -> tuple[str, str]:
        """(target name, text) of a pending upload."""
        if not all(c in '0123456789abcdef' for c in token) or len(token) != 16:
            raise StoreError('bad upload id')
        base = os.path.join(self.s.pending, token)
        try:
            with open(base + '.target') as f:
                name = f.read()
            with open(base + '.yaml', encoding='utf-8') as f:
                return name, f.read()
        except FileNotFoundError:
            raise StoreError('This upload has expired or was already saved. Upload the file again.') from None

    def drop_pending(self, token: str) -> None:
        """Remove a pending upload."""
        for ext in ('.yaml', '.target'):
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(self.s.pending, token + ext))
