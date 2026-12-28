"""The data folder as one git repository: the one lock for every save, git calls, and undoing a save that failed.

Git allows one writer per repository, and a save is "look at the file, write it, commit it". So every change of the data
folder holds data_lock() from the look to the commit. It is a lock between threads and, because more than one process can
work on a data folder (several workers, a second container), also a file lock. Nothing slow belongs inside: DeTT&CT's
checks run before, and save_version(was=...) then refuses to write over a file that is no longer the one that was checked.
"""

import contextlib
import fcntl
import functools
import os
import re
import subprocess
import threading
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from ..config import Settings

GIT_ID = ['-c', 'user.name=Kashif', '-c', 'user.email=kashif@localhost', '-c', 'safe.directory=*']
# A data folder can come from somebody else (a copy, a backup), and git can be told in the folder itself to run programs.
# So: no hooks, no file-system monitor, no signing; nothing from the settings of this machine; and see _harmless().
GIT_QUIET = ['core.hooksPath=/dev/null', 'core.fsmonitor=false', 'commit.gpgSign=false', 'log.showSignature=false']
GIT_SAFE = [x for setting in GIT_QUIET for x in ('-c', setting)]
GIT_ENV = {'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0'}
GIT_RUNS = re.compile(
    r'^filter\..*\.(clean|smudge|process)$|^diff\.external$|^diff\..*\.(textconv|command)$|^merge\..*\.driver$'
    r'|^include\.|^includeif\.|^core\.worktree$|^extensions\.worktreeconfig$'
)


class StoreError(Exception):
    """A store operation failed (message is shown to the user)."""


class UnreadableError(StoreError):
    """A file that is there and cannot be used (services/readable.py)."""

    def __init__(self, folder: str, name: str, why: str) -> None:
        super().__init__(f'{name} cannot be read: {why}')
        self.folder, self.name, self.why = folder, name, why


class TakenError(StoreError):
    """There is a file of this name already."""


class ChangedError(StoreError):
    """The stored file is no longer the one this save started from; nothing was written."""

    def __init__(self, name: str) -> None:
        super().__init__(f"'{name}' was changed in another window meanwhile. Nothing was saved.")


# ------------------------------------------------------------------ the lock
class _DataLock:
    """Lock of one data folder, for threads and processes; the thread that holds it may take it again."""

    def __init__(self, path: str) -> None:
        self.path, self.thread, self.depth, self.file = path, threading.RLock(), 0, None

    def __enter__(self) -> '_DataLock':
        self.thread.acquire()
        try:
            if not self.depth:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                self.file = open(self.path, 'a')
                fcntl.flock(self.file, fcntl.LOCK_EX)
            self.depth += 1
        except BaseException:
            self.thread.release()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.depth -= 1
        if not self.depth:
            self.file.close()  # gives the file lock back too
            self.file = None
        self.thread.release()


_locks: dict[str, _DataLock] = {}
_locks_guard = threading.Lock()


def data_lock(settings: Settings) -> _DataLock:
    """The lock to hold while the data folder is changed: `with data_lock(settings): ...`. Never `await` inside it."""
    path = os.path.join(os.path.realpath(settings.data), '.pending', 'data.lock')
    with _locks_guard:
        return _locks.setdefault(path, _DataLock(path))


def locked(fn: Callable) -> Callable:
    """For a function whose first argument is the settings: all of it is one change of the data folder."""

    @functools.wraps(fn)
    def inner(settings: Settings, *args: Any, **kw: Any) -> Any:
        with data_lock(settings):
            return fn(settings, *args, **kw)

    return inner


# ------------------------------------------------------------------ git
_checked: dict[str, tuple] = {}


def _git(folder: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')} | GIT_ENV
    return subprocess.run(['git', *GIT_ID, *GIT_SAFE, '-C', folder, *args], capture_output=True, text=True, env=env)


def _harmless(settings: Settings) -> None:
    """StoreError when the data folder's own git settings name a program to run. Kashif never writes such a setting. Looked at again
    whenever the file changes."""
    path = os.path.join(settings.data, '.git', 'config')
    try:
        st = os.stat(path)
    except OSError:
        return  # no repository yet
    now = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _checked.get(path) == now:
        return
    # from the root folder, so that git reads the file as a file and does not follow it yet
    p = _git('/', 'config', '--file', path, '--no-includes', '--name-only', '--list')
    if p.returncode != 0:
        raise StoreError(f'The git settings of the data folder ({path}) are damaged: {p.stderr.strip()}')
    names = p.stdout.splitlines()
    if bad := sorted({n for n in names if GIT_RUNS.search(n.lower())}):
        raise StoreError(
            f'The git settings of the data folder ({path}) contain {", ".join(bad)}. Such a setting can start a program on this '
            'machine, and Kashif does not write it, so the folder is not used. If you do not know where it comes from, do not trust '
            'this data folder. To go on, remove these lines from the file.'
        )
    _checked[path] = now


def git(settings: Settings, *args: str, check: bool = True) -> str:
    """Run git in the data folder; its output. StoreError when it fails (unless check is False)."""
    _harmless(settings)
    p = _git(settings.data, *args)
    if check and p.returncode != 0:
        raise StoreError(f'git {" ".join(args)} failed: {p.stderr.strip()}')
    return p.stdout


# ------------------------------------------------------------------ all or nothing
FOLDERS = ('datasources', 'threats', 'techniques', 'reports', 'rules', 'assessments', 'trash')


def _yaml_files(settings: Settings) -> set[str]:
    """Every versioned YAML file of the data folder (paths relative to it)."""
    out = {f for f in os.listdir(settings.data) if f.endswith('.yaml')}
    for top in FOLDERS:
        for root, dirs, names in os.walk(os.path.join(settings.data, top)):
            if root.endswith(os.path.join('trash', 'runs')):
                dirs.clear()  # runs are not versioned
                continue
            out |= {os.path.relpath(os.path.join(root, n), settings.data) for n in names if n.endswith('.yaml')}
    return out


def _read(settings: Settings, rel: str) -> bytes | None:
    try:
        with open(os.path.join(settings.data, rel), 'rb') as f:
            return f.read()
    except FileNotFoundError:
        return None


def write_back(settings: Settings, rel: str, old: bytes | None) -> None:
    """Put a file back as it was (None: it was not there)."""
    p = os.path.join(settings.data, rel)
    if old is None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(p)
        return
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = f'{p}.undo.tmp'
    with open(tmp, 'wb') as f:
        f.write(old)
    os.replace(tmp, p)


@contextlib.contextmanager
def all_or_nothing(settings: Settings, paths: Iterable[str] | None = None) -> Iterator[None]:
    """When the block fails, the files are as they were before it. paths = the files it touches; None = work it out
    (operations that move several files). Hold the lock around it."""
    before = {p: _read(settings, p) for p in (paths if paths is not None else _yaml_files(settings))}
    try:
        yield
    except BaseException:
        for p, old in before.items():
            if _read(settings, p) != old:
                write_back(settings, p, old)
        if paths is None:  # copies the block had made at new places; a file with other content is not ours
            contents = set(before.values())
            for p in _yaml_files(settings) - set(before):
                if _read(settings, p) in contents:
                    write_back(settings, p, None)
        git(settings, 'reset', '-q', check=False)  # nothing of the failed save stays staged
        raise
