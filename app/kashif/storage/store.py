"""Data-source files on disk, versioned with git in the data folder.

datasources/<name>.yaml holds the current version; every save is one git commit,
so earlier versions can be listed and downloaded.
"""

import builtins
import contextlib
import datetime as dt
import os
import re
import secrets
import tempfile
import time
from zoneinfo import ZoneInfo

from ..config import Settings
from .repo import (
    ChangedError,
    StoreError,
    TakenError,
    UnreadableError,
    _DataLock,
    all_or_nothing,
    data_lock,
    git,
    locked,
)
from .side_files import read_side, write_side

__all__ = [
    'DISPLAY_TZ',
    'ChangedError',
    'Store',
    'StoreError',
    'TakenError',
    'UnreadableError',
    'load_moves',
    'record_move',
]

DISPLAY_TZ = ZoneInfo(os.environ.get('KASHIF_TZ', 'Asia/Riyadh'))


def load_moves(settings: Settings) -> list[dict]:
    """Moves recorded in moves.yaml (empty when none)."""
    known = {'order', 'from', 'to', 'commit'}
    return [
        m for m in read_side(os.path.join(settings.data, 'moves.yaml'), list) if isinstance(m, dict) and known <= {*m}
    ]


@locked
def record_move(settings: Settings, src: str, dst: str | None) -> None:
    """Remember a move Kashif made (rename, to/from Trash, delete: dst None) with the commit that made it, so
    history follows the file and does not mix in other files. Call right after the commit."""
    moves = load_moves(settings)
    commit = git(settings, 'rev-parse', '--short', 'HEAD', check=False).strip()
    moves.append({'order': len(moves) + 1, 'from': src, 'to': dst, 'commit': commit})
    write_side(os.path.join(settings.data, 'moves.yaml'), moves)
    for args in (
        ['add', '--', 'moves.yaml'],
        ['commit', '-q', '-m', f'Record move: {src} -> {dst or "(deleted)"}', '--', 'moves.yaml'],
    ):
        git(settings, *args, check=False)


def write_text(path: str, text: str) -> None:
    """Write a file in one step: a reader sees the old file or the new one, never half of it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        os.chmod(tmp, 0o644)  # mkstemp makes files that only the owner may read
        os.replace(tmp, path)
    except BaseException:
        os.remove(tmp)
        raise


PENDING_HOURS = 24  # how long an upload that nobody confirmed, or the rows it left out, can still be used
_PENDING = re.compile(r'[0-9a-f]{16}\.(?:yaml|target)')


def drop_expired(settings: Settings) -> int:
    """Remove the uploads whose time is over: they can hold the search text of a rule. Returns how many files went."""
    gone, limit = 0, time.time() - PENDING_HOURS * 3600
    with contextlib.suppress(FileNotFoundError), os.scandir(settings.pending) as files:
        for f in files:
            with contextlib.suppress(FileNotFoundError):  # another request was first
                if _PENDING.fullmatch(f.name) and f.stat().st_mtime < limit:
                    os.remove(f.path)
                    gone += 1
    return gone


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
    def lock(self) -> _DataLock:
        """The lock of the data folder (repo.data_lock): hold it from the look at a file to the save."""
        return data_lock(self.s)

    def _git(self, *args: str, check: bool = True) -> str:
        return git(self.s, *args, check=check)

    def _ensure_repo(self) -> None:
        if not os.path.isdir(os.path.join(self.s.data, '.git')):
            with self.lock():
                self._git('init', '-q', '-b', 'main')  # does no harm when another thread was first
        # run folders and caches can be made again; sample.yaml is a local list. The leading "/" matters: without it an
        # item the user calls "sample" (threats/sample.yaml) is ignored too and cannot be saved
        want = ['/.pending/', '/runs/', '/sample.yaml', '/cache/']
        gi, cur = os.path.join(self.s.data, '.gitignore'), []
        if os.path.exists(gi):
            with open(gi) as f:
                cur = f.read().split()
        keep = [x for x in cur if f'/{x}' not in want]
        new = keep + [x for x in want if x not in keep]
        if new != cur:
            with self.lock():
                write_text(gi, '\n'.join(new) + '\n')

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

    def names(self) -> list[str]:
        """Names of all files in the folder, sorted, also of those that cannot be read."""
        return sorted(f[:-5] for f in os.listdir(self.dir) if f.endswith('.yaml'))

    def problem(self, name: str) -> str:
        """Why the file cannot be used ('' = it can)."""
        from ..services import readable

        return readable.problem(self.folder, self.path(name))

    def list(self) -> builtins.list[str]:
        """Names of the files in the folder that can be used, sorted."""
        return [n for n in self.names() if not self.problem(n)]

    def broken(self) -> builtins.list[dict]:
        """The files that are there and cannot be used: [{'name', 'why'}]."""
        return [{'name': n, 'why': why} for n in self.names() if (why := self.problem(n))]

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
        """Text of the file now, or of version `rev`. UnreadableError when the file as it is now cannot be used."""
        if rev:
            if not all(c in '0123456789abcdef' for c in rev):
                raise StoreError('bad version id')
            for path, _ in self._paths(name):  # the file may have had another path in that version
                with contextlib.suppress(StoreError):
                    return self._git('show', f'{rev}:{path}')
            return self._git('show', f'{rev}:{self.rel(name)}')
        if why := self.problem(name):
            raise UnreadableError(self.folder, name, why)
        with open(self.path(name), encoding='utf-8') as f:
            return f.read()

    def current(self, name: str) -> tuple[str, str]:
        """(version id, text) of the file as it is now, both of the same moment."""
        with self.lock():
            return self.head(name), self.read(name)

    def create(self, name: str, text: str, message: str) -> str:
        """Write a NEW file. Never overwrites an existing one."""
        with self.lock():
            if self.exists(name):
                raise TakenError(f"'{name}' already exists")
            with all_or_nothing(self.s, [self.rel(name)]):
                write_text(self.path(name), text)
                return self._commit(self.rel(name), message)

    def delete(self, name: str, message: str) -> str | None:
        """Remove a file; its versions stay in the git history."""
        with self.lock():
            if not self.exists(name):
                return None
            with all_or_nothing(self.s, [self.rel(name)]):
                self._git('rm', '-q', '--', self.rel(name))
                self._git('commit', '-q', '-m', message, '--', self.rel(name))
            record_move(self.s, self.rel(name), None)
            return self._git('rev-parse', '--short', 'HEAD').strip()

    def save_version(self, name: str, text: str, message: str, was: str | None = None) -> str | None:
        """Overwrite an existing file and commit it; returns the version id, or None if nothing changed.
        was = the text this save was worked out from: ChangedError, and nothing written, when the file is another one by
        now. Needed whenever the lock was not held since that text was read. When the commit fails the file stays as it was."""
        with self.lock():
            if not self.exists(name):
                raise StoreError(f"'{name}' does not exist")
            if was is not None and self.read(name) != was:
                raise ChangedError(name)
            with all_or_nothing(self.s, [self.rel(name)]):
                write_text(self.path(name), text)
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
        """Keep an uploaded file until it is confirmed or its time is over; returns its token."""
        drop_expired(self.s)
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
        drop_expired(self.s)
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
