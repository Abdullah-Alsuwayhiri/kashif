"""Runs a plugin: a private work folder with the data it may read, a process of its own with limits (child.py), and the answer it leaves.
Whatever the plugin does, Kashif goes on. What it prints is shown on its own error page only, never in the log."""

import contextlib
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from . import child, data, manifest
from .registry import Plugin

log = logging.getLogger('kashif')
MEGABYTES = 512
AT_ONCE = 2  # plugin processes for the whole of Kashif
WAIT = 60  # seconds a third one waits for its turn
PRINTED = 2000  # characters of what the plugin printed that its error page shows
PREFIX = 'kashif-plugin-'
SDK = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'plugin_sdk')
_turns = threading.BoundedSemaphore(AT_ONCE)


class Stopped(RuntimeError):
    """Why there is no answer: kind = the class of the error (docs/PLUGIN_INTERFACE.md), printed = the end of what the plugin printed."""

    def __init__(self, kind: str, words: str, printed: str = '') -> None:
        super().__init__(words)
        self.kind, self.printed = kind, printed


@dataclass(frozen=True)
class Answer:
    """What the plugin wrote, not checked yet (services/ext/response.py)."""

    doc: object
    seconds: float
    waited: float


def run(plugin: Plugin, params: Mapping, parts: Mapping[str, dict], data_folder: str = '') -> Answer:
    """The answer of the plugin to these parameters and this data. It waits until the plugin is done, so a page that calls it is a plain
    function: then the other pages go on."""
    start = time.monotonic()
    kind = 'ok'
    try:
        with _turn(plugin) as waited, _work_folder() as work:
            _fill(work, params, parts)
            begun = time.monotonic()
            code, printed = _process(plugin, work, data_folder)
            took = time.monotonic() - begun
            _explain(plugin, code, printed)
            return Answer(_read(plugin, os.path.join(work, 'out', 'response.json'), printed), took, waited)
    except Stopped as e:
        kind = e.kind
        raise
    finally:
        log.info('Plugin %s: %s, %.1f s', plugin.id, kind, time.monotonic() - start)


@contextlib.contextmanager
def _turn(plugin: Plugin) -> Iterator[float]:
    start = time.monotonic()
    if not _turns.acquire(timeout=WAIT):
        raise Stopped(
            'busy',
            f'{AT_ONCE} other reports are being made. “{plugin.manifest.name}” was not started. Try again in a minute.',
        )
    try:
        yield time.monotonic() - start
    finally:
        _turns.release()


@contextlib.contextmanager
def _work_folder() -> Iterator[str]:
    """A folder that only this user can open (mode 0700). It is gone afterwards, whatever happened."""
    work = tempfile.mkdtemp(prefix=PREFIX)
    try:
        yield work
    finally:
        shutil.rmtree(work, ignore_errors=True)


def sweep(older_than: float = 3600) -> None:
    """Remove work folders that a sudden stop left behind. A younger one can belong to another Kashif that is working now."""
    root = tempfile.gettempdir()
    for name in os.listdir(root):
        path = os.path.join(root, name)
        with contextlib.suppress(OSError):
            st = os.lstat(path)
            if name.startswith(PREFIX) and st.st_uid == os.getuid() and time.time() - st.st_mtime > older_than:
                shutil.rmtree(path, ignore_errors=True)


def _fill(work: str, params: Mapping, parts: Mapping[str, dict]) -> None:
    for name in ('in/data', 'in/files', 'out'):  # in/files is kept free for a later version
        os.makedirs(os.path.join(work, name))
    request = {'interface': manifest.INTERFACE, 'data': data.VERSION, 'params': dict(params)}
    for name, doc in {'request': request, **{f'data/{k}': v for k, v in parts.items()}}.items():
        with open(os.path.join(work, 'in', f'{name}.json'), 'w', encoding='utf-8') as f:
            json.dump(doc, f, ensure_ascii=False)


def _process(plugin: Plugin, work: str, data_folder: str) -> tuple[int | None, str]:
    """(exit code, or None when the time was over; the end of what it printed)"""
    seconds = plugin.manifest.seconds
    command = [
        sys.executable,
        '-I',
        '-S',
        '-B',
        child.__file__,
        plugin.folder,
        work,
        SDK,
        data_folder,
        str(seconds),
        str(MEGABYTES),
    ]
    env = {'PATH': os.environ.get('PATH', ''), 'LANG': 'C.UTF-8', 'TZ': 'UTC', 'PYTHONHASHSEED': '0'}
    said = os.path.join(work, 'printed')  # a file and not a pipe: it has the size limit of every other file
    with open(said, 'wb') as out:
        p = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=out, stderr=out, env=env, cwd=work, start_new_session=True
        )
        try:
            code: int | None = p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(p.pid, signal.SIGKILL)  # also what it may have started
            p.wait()
    with open(said, 'rb') as f:
        f.seek(max(0, os.path.getsize(said) - 4 * PRINTED))
        return code, f.read().decode('utf-8', 'replace')[-PRINTED:].strip()


def _explain(plugin: Plugin, code: int | None, printed: str) -> None:
    """Stopped, when the process did not end well."""
    name = f'“{plugin.manifest.name}”'
    tried = {
        child.NETWORK: 'open a network connection',
        child.PROCESS: 'start another program',
        child.WRITE: 'write or change a file outside its own folder for answers',
        child.READ: 'read in Kashif’s data folder',
    }
    if code in tried:
        words = f'{name} tried to {tried[code]}. Kashif does not allow that. It was stopped.'
        raise Stopped('blocked', words, printed)
    if code is None or code == -signal.SIGXCPU:
        seconds = plugin.manifest.seconds
        many = f'{seconds} second{"s" if seconds != 1 else ""}'
        raise Stopped('timeout', f'{name} did not finish in {many}. Kashif stopped it. Nothing was kept.', printed)
    if code == child.MEMORY:
        raise Stopped('too_much', f'{name} used more than {MEGABYTES} MB of memory. Nothing was kept.', printed)
    if code == child.SIZE:
        raise Stopped('too_much', _too_large(name), printed)
    if code != 0:
        raise Stopped('crashed', f'{name} stopped with an error. Nothing was kept.', printed)


def _too_large(name: str) -> str:
    return f'{name} wrote more than {child.MAX_ANSWER // 1024 // 1024} MB, the limit. Nothing was kept.'


def _read(plugin: Plugin, path: str, printed: str) -> object:
    name = f'“{plugin.manifest.name}”'
    if os.path.islink(path) or not os.path.isfile(path):
        raise Stopped('bad_response', f'{name} gave no answer: it wrote no file out/response.json.', printed)
    if os.path.getsize(path) > child.MAX_ANSWER:
        raise Stopped('too_much', _too_large(name), printed)
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
    except (ValueError, RecursionError) as e:
        raise Stopped('bad_response', f'{name} gave an answer Kashif cannot use: it is not valid JSON.', printed) from e
    if isinstance(doc, dict) and set(doc) == {'error'}:
        said = doc['error'] if isinstance(doc['error'], str) else ''
        raise Stopped('said_no', f'{name} says: {" ".join(said.split())[:500] or "it cannot do this."}')
    return doc
