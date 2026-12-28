"""Runs: every analysis runs in its own folder under <data>/runs/<id>/.

    run.yaml        kind, title, params, inputs (name, source, version, sha256), status, times, summary
    inputs/         copies of the input files exactly as used
    output/         files written by DeTT&CT (its own folder name) + output/navigator/ (Navigator copies)
    commands.json   every step: exact argv, working dir, environment, exit code, output, seconds
    commands.sh     the same DeTT&CT commands as a shell script (replay by hand)

DeTT&CT runs as a subprocess in a private working folder per command, see _work_folder (it writes output/ and cache/
there), always with --local-stix-path to ATT&CK 18.1 (without it DeTT&CT 2.2.0 fetches the current
ATT&CK online and fails on its new object types) and PYTHONHASHSEED=0 (DeTT&CT iterates Python sets,
so without a fixed seed the order inside its outputs changes between runs).

Speed: DeTT&CT runs through dettect_fast.py – the same dettect.py, with ATT&CK loaded once into a
cache instead of on every internal call (outputs identical, see that file). Independent steps run in parallel
(dettect_parallel) and are logged in their planned order. A step whose command and input files (by sha256) are
the same as in an earlier run reuses that run's outputs (marked "reused" in the log, with the run it came from).
Every step's time is kept in <data>/cache/timings.json for the waiting screen's estimate.
"""

import concurrent.futures as cf
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Iterable
from typing import IO, Self

from ruamel.yaml import YAML

from ..config import Settings
from ..services import yamltext
from ..storage.repo import data_lock
from ..storage.store import DISPLAY_TZ
from .dettect_fast import LOADER

# TZ: DeTT&CT stamps scores with the local clock; Kashif stamps its own in UTC (techfiles.now), so both must
# use the same clock or a manual score can look older than the automatic one it replaces
ENV_FIXED = {'PYTHONHASHSEED': '0', 'DeTTECT_DOCKER_CONTAINER': '1', 'TZ': 'UTC'}
FAST = os.path.join(os.path.dirname(__file__), 'dettect_fast.py')
# 2: every file argument is checksummed (1 hashed inputs/ only)
# 3: a step owns only its own files (2 could keep a file of a step that ran at the same time)
# 4: outputs made from the wrong ATT&CK data of loader 1 are not used again (dettect_fast.py)
REUSE_VERSION = 4


def record_timing(settings: Settings, label: str, seconds: float, keep: int = 20) -> None:
    """Measured step times for the waiting screen's estimate (<data>/cache/timings.json)."""
    p = os.path.join(settings.data, 'cache', 'timings.json')
    with _lock:
        try:
            with open(p) as f:
                t = json.load(f)
        except (OSError, ValueError):
            t = {}
        t[label] = (t.get(label, []) + [seconds])[-keep:]
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + '.tmp', 'w') as f:
            json.dump(t, f)
        os.replace(p + '.tmp', p)


def timings(settings: Settings) -> dict[str, list[float]]:
    """Measured step times by label (empty when none were recorded)."""
    try:
        with open(os.path.join(settings.data, 'cache', 'timings.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


_lock = threading.RLock()


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(microsecond=0)


def _sha(p: str) -> str:
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()


def _slug(s: str | None) -> str:
    return re.sub(r'[^a-z0-9]+', '-', (s or '').lower()).strip('-')[:40] or 'run'


WORKING = ('created', 'running')  # a run with one of these is not finished


def before_loader(meta: dict) -> bool:
    """Was the run made by a version of Kashif that could lose a data component (dettect_fast.py)?"""
    return int(meta.get('loader') or 1) < LOADER


def runs_root(settings: Settings) -> str:
    """Folder that holds every run."""
    return os.path.join(settings.data, 'runs')


class Run:
    """One analysis run and its folder."""

    def __init__(self, settings: Settings, run_id: str) -> None:
        self.s = settings
        self.id = run_id
        self.dir = os.path.join(runs_root(settings), run_id)
        if not re.fullmatch(r'[0-9]{8}-[0-9]{6}-[a-z]+-[a-z0-9-]+', run_id) or not os.path.isdir(self.dir):
            raise FileNotFoundError(run_id)

    # ---- creation ------------------------------------------------------------------------
    @staticmethod
    def next_id(settings: Settings, kind: str, title: str) -> str:
        """The ID a new run gets now. To save a file that names the run before the run exists, hold the data lock from here
        to create(run_id=...)."""
        base = _now().astimezone(DISPLAY_TZ).strftime('%Y%m%d-%H%M%S') + f'-{kind}-{_slug(title)}'
        rid, n = base, 1
        while os.path.exists(os.path.join(runs_root(settings), rid)):
            n += 1
            rid = f'{base}-{n}'
        return rid

    @classmethod
    def create(cls, settings: Settings, kind: str, title: str, params: dict, run_id: str = '') -> Self:
        """Make a new run folder and its run.yaml; returns the run."""
        root = runs_root(settings)
        os.makedirs(root, exist_ok=True)
        with data_lock(settings):
            rid = run_id or cls.next_id(settings, kind, title)
            d = os.path.join(root, rid)
            for sub in ('inputs', 'output', 'output/navigator', 'cache'):
                os.makedirs(os.path.join(d, sub))
        now = _now()
        meta = {
            'id': rid,
            'kind': kind,
            'title': title,
            'params': params,
            'inputs': [],
            'status': 'created',
            'created': now.isoformat(),
            'created_local': now.astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M'),
            'dettect': '2.2.0',
            'attack': '18.1',
            'loader': LOADER,
            'summary': {},
        }
        r = cls.__new__(cls)
        r.s, r.id, r.dir = settings, rid, d
        r._write_meta(meta)
        r._write_json('commands.json', [])
        return r

    # ---- metadata ------------------------------------------------------------------------
    def meta(self) -> dict:
        """Contents of run.yaml."""
        with open(os.path.join(self.dir, 'run.yaml'), encoding='utf-8') as f:
            doc = yamltext.load(f.read())
        if not isinstance(doc, dict) or not isinstance(doc.get('params') or {}, dict) or 'kind' not in doc:
            raise FileNotFoundError(f'run {self.id}: run.yaml is damaged')
        return doc

    def _write_meta(self, meta: dict) -> None:
        y = YAML()
        y.default_flow_style = False
        tmp = os.path.join(self.dir, f'run.yaml.tmp{threading.get_ident()}')
        with open(tmp, 'w') as f:
            y.dump(meta, f)
        os.replace(tmp, os.path.join(self.dir, 'run.yaml'))

    def update(self, **kw: object) -> None:
        """Set the given fields in run.yaml."""
        m = self.meta()
        m.update(kw)
        self._write_meta(m)

    def _write_json(self, name: str, obj: object) -> None:
        # atomic: the waiting page reads these files while the run writes them (no half-written JSON)
        p = os.path.join(self.dir, name)
        tmp = f'{p}.tmp{threading.get_ident()}'
        with open(tmp, 'w') as f:
            json.dump(obj, f, indent=1, default=str)
        os.replace(tmp, p)

    def commands(self) -> list[dict]:
        """Logged steps from commands.json."""
        with open(os.path.join(self.dir, 'commands.json')) as f:
            return json.load(f)

    def _log(self, entry: dict) -> None:
        c = self.commands()
        c.append(entry)
        self._write_json('commands.json', c)
        self._write_script(c)

    def _write_script(self, cmds: list[dict]) -> None:
        lines = [
            '#!/bin/bash',
            '# The commands of this Kashif run, to repeat them by hand:',
            '#',
            '#     DETTECT_HOME=/folder/of/DeTTECT bash commands.sh',
            '#',
            '# DeTT&CT 2.2.0 with its requirements must be installed there (in the Kashif container it is /opt/DeTTECT). The script',
            '# works in a new folder with a copy of the inputs, and says at the end where the files are. The run is not changed.',
            '#',
            '# Kashif starts each command through app/kashif/engine/dettect_fast.py (the same dettect.py with ATT&CK loaded',
            '# once); plain dettect.py, as below, writes the same files and needs more time. "reused" = outputs of an earlier run',
            '# with the same command and input checksums.',
            'set -e',
            f'RUN={shlex.quote(self.dir)}',
            '[ -d "$RUN/inputs" ] || RUN=$(cd "$(dirname "$0")" && pwd)  # the run folder was copied to another place',
            'DETTECT_HOME=${DETTECT_HOME:-/opt/DeTTECT}',
            '[ -f "$DETTECT_HOME/dettect.py" ] || { echo "Set DETTECT_HOME to the folder of DeTT&CT 2.2.0" >&2; exit 2; }',
            'command -v python > /dev/null || python() { python3 "$@"; }',
            'WORK=$(mktemp -d)',
            'cp -r "$RUN/inputs" "$WORK/inputs"',
            'mkdir "$WORK/output" "$WORK/cache"',
            'ln -s "$DETTECT_HOME/dettect.py" "$WORK/dettect.py"',
            'cd "$WORK"',
            ' '.join(f'export {k}={v}' for k, v in ENV_FIXED.items()),
        ]
        for c in cmds:
            lines.append(f"\n# {c['step']}. {c['label']}")
            if c['type'] == 'dettect':
                if c.get('reused_from'):
                    lines.append(f"# reused from run {c['reused_from']} (same command, same input checksums)")
                lines.append(c['command'])
            else:
                lines.append('# (Kashif step, no command) ' + c['description'])
        lines.append('\necho "Done. The files are in $WORK/output"')
        p = os.path.join(self.dir, 'commands.sh')
        with open(p + '.tmp', 'w') as f:
            f.write('\n'.join(lines) + '\n')
        os.replace(p + '.tmp', p)

    # ---- inputs --------------------------------------------------------------------------
    def add_input(self, name: str, text: str, source: str, version: str = '') -> str:
        """Save an input file and record it in run.yaml; returns its path relative to the run."""
        p = os.path.join(self.dir, 'inputs', name)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(text)
        m = self.meta()
        m['inputs'].append({'name': name, 'source': source, 'version': version, 'sha256': _sha(p)})
        self._write_meta(m)
        return f'inputs/{name}'

    # ---- steps ---------------------------------------------------------------------------
    def _reuse_key(self, args: list[str]) -> str | None:
        """Checksum of the command with every input file replaced by its sha256 (None = not reusable).
        `-y` is never reused: DeTT&CT stamps the current time on auto visibility, and an older stamp would change
        which score counts as the newest (DeTT&CT's latest-score rule)."""
        if '-y' in args or '--yaml' in args:
            return None
        parts = [f'dettect-2.2.0|stix-18.1|{REUSE_VERSION}']
        for a in args:
            # every file the command reads (inputs/ AND files made earlier in this run, e.g. output/techniques.yaml)
            p = a if os.path.isabs(a) else os.path.join(self.dir, a)
            if os.path.isfile(p):
                parts.append('file:' + _sha(p))
            elif a.startswith(('inputs/', 'output/')) or a.endswith(('.yaml', '.yml', '.json')):
                return None  # a file argument we cannot checksum: do not reuse
            else:
                parts.append(a)
        return hashlib.sha256('\x1f'.join(parts).encode()).hexdigest()

    def _execute(self, label: str, args: list[str]) -> dict:
        """Run one DeTT&CT command (or reuse its outputs). Returns the log entry; does not log it."""
        out_dir = os.path.join(self.dir, 'output')
        key = self._reuse_key(args)
        cache = os.path.join(self.s.output_cache, key or 'none')
        shown = ['python', 'dettect.py'] + list(args)
        entry = {
            'type': 'dettect',
            'label': label,
            'command': ' '.join(shlex.quote(a) for a in shown),
            'cwd': self.dir,
            'env': ENV_FIXED,
        }
        t0 = time.time()
        meta_p = os.path.join(cache, 'result.json')
        if key and os.path.exists(meta_p):
            with open(meta_p) as f:
                res = json.load(f)
            for rel in res['files']:
                shutil.copyfile(os.path.join(cache, 'files', rel), os.path.join(out_dir, rel))
            entry.update(
                argv=None,
                returncode=res['returncode'],
                output=res['output'],
                files=res['files'],
                reused_from=res['run'],
                seconds=round(time.time() - t0, 1),
            )
            return entry
        argv = [sys.executable, FAST, self.s.dettect_home, self.s.attack_cache] + list(args)
        work = self._work_folder(args)
        p = subprocess.run(
            argv, cwd=work, capture_output=True, text=True, timeout=1800, env={**os.environ, **ENV_FIXED}
        )
        out = (p.stdout or '') + (p.stderr or '')
        made = self._collect(work, out_dir, args, p.returncode == 0 and 'Traceback' not in out, out)
        entry.update(
            argv=argv, returncode=p.returncode, output=out[-20000:], files=made, seconds=round(time.time() - t0, 1)
        )
        if key and p.returncode == 0 and 'Traceback' not in out:
            try:
                tmp = cache + f'.tmp{os.getpid()}{threading.get_ident()}'
                os.makedirs(os.path.join(tmp, 'files'), exist_ok=True)
                for rel in made:
                    shutil.copyfile(os.path.join(out_dir, rel), os.path.join(tmp, 'files', rel))
                with open(os.path.join(tmp, 'result.json'), 'w') as f:
                    json.dump({'returncode': p.returncode, 'output': out[-20000:], 'files': made, 'run': self.id}, f)
                os.replace(tmp, cache)
            except OSError:
                shutil.rmtree(tmp, ignore_errors=True)
        record_timing(self.s, label, entry['seconds'])
        return entry

    def _work_folder(self, args: list[str]) -> str:
        """A private working folder for one command: the run's inputs, and an output/ and cache/ of its own.
        DeTT&CT names a file by looking at what is in output/ (file_output.py, get_non_existing_filename) and keeps
        the health state of its input files in cache/ (health.py), so commands that run at the same time must not
        share these folders."""
        work = tempfile.mkdtemp(prefix='step-', dir=os.path.join(self.dir, 'cache'))
        os.makedirs(os.path.join(work, 'output'))
        os.makedirs(os.path.join(work, 'cache'))
        os.symlink(os.path.join(self.dir, 'inputs'), os.path.join(work, 'inputs'))
        for a in args:  # a file made by an earlier step of this run
            if a.startswith('output/'):
                os.symlink(os.path.join(self.dir, a), os.path.join(work, a))
        return work

    def _collect(self, work: str, out_dir: str, args: list[str], ok: bool, out: str) -> list[str]:
        """Move what the command wrote to the run's output/. A successful command with `-of NAME` must have written
        exactly NAME.<ext>: DeTT&CT ends with exit code 0 even when it could not write its file."""
        src = os.path.join(work, 'output')
        made = sorted(f for f in os.listdir(src) if not os.path.islink(os.path.join(src, f)))
        if ok and '-of' in args:
            name = args[args.index('-of') + 1]
            if [os.path.splitext(f)[0] for f in made] != [name]:
                raise RuntimeError(f'DeTT&CT wrote {made or "no file"} instead of {name}: ' + out.strip()[-1500:])
        for f in made:
            if os.path.exists(os.path.join(out_dir, f)):
                raise RuntimeError(f'output/{f} was already written by another step of this run')
            os.replace(os.path.join(src, f), os.path.join(out_dir, f))
        shutil.rmtree(work, ignore_errors=True)
        return made

    def _log_dettect(self, entry: dict) -> None:
        with _lock:
            entry['step'] = len(self.commands()) + 1
            self._log(entry)

    def dettect(self, label: str, args: list[str]) -> tuple[int, str]:
        """Run `python dettect.py <args>` in the run folder; log it. Returns (returncode, output)."""
        self.update(current=label)
        e = self._execute(label, args)
        self._log_dettect(e)
        return e['returncode'], e['output']

    def dettect_parallel(self, steps: list[tuple[str, list[str]]]) -> list[tuple[int, str]]:
        """Independent steps [(label, args)] at the same time; logged in the given order.
        Returns [(returncode, output)] in that order."""
        self.update(current=' · '.join(label for label, _ in steps))
        with cf.ThreadPoolExecutor(max_workers=min(6, len(steps) or 1)) as ex:
            entries = list(ex.map(lambda st: self._execute(*st), steps))
        for e in entries:
            self._log_dettect(e)
        return [(e['returncode'], e['output']) for e in entries]

    def kashif_step(self, label: str, description: str, files: Iterable[str] = ()) -> None:
        """Log a step done by Kashif itself (no DeTT&CT command)."""
        self._log(
            {
                'step': len(self.commands()) + 1,
                'type': 'kashif',
                'label': label,
                'description': description,
                'files': list(files),
            }
        )

    def navigator_copy(self, src_rel: str, dst_name: str) -> str:
        """A copy of a DeTT&CT layer with versions.attack = '18',
        so Navigator (configured with ATT&CK 18.1 only) opens it without a version question."""
        with open(os.path.join(self.dir, src_rel)) as f:
            layer = json.load(f, strict=False)  # a "}, " inside a name has a line break after it (DeTT&CT 2.2.0)
        layer.setdefault('versions', {})['attack'] = '18'
        dst = f'output/navigator/{dst_name}'
        with open(os.path.join(self.dir, dst), 'w') as f:
            json.dump(layer, f)
        self.kashif_step(
            f'Navigator copy of {src_rel}',
            f"copy {src_rel} -> {dst} with versions.attack = '18' (for ATT&CK Navigator)",
            [dst],
        )
        return dst

    # ---- files ---------------------------------------------------------------------------
    def path(self, rel: str) -> str:
        """Absolute path of a file inside the run folder (FileNotFoundError if outside or missing)."""
        p = os.path.realpath(os.path.join(self.dir, rel))
        if not p.startswith(os.path.realpath(self.dir) + os.sep) or not os.path.isfile(p):
            raise FileNotFoundError(rel)
        return p

    def files(self) -> list[dict]:
        """Files of the run with their sizes, in display order. The run may still be writing: its temporary files are left out,
        and so is a file that goes away meanwhile."""
        out = []
        for root, _, names in os.walk(self.dir):
            if os.path.basename(root) == 'cache':
                continue
            for n in sorted(names):
                rel = os.path.relpath(os.path.join(root, n), self.dir)
                if re.search(r'\.tmp\d*$', rel) or rel.startswith('cache'):
                    continue
                with contextlib.suppress(FileNotFoundError):
                    out.append({'rel': rel, 'size': os.path.getsize(os.path.join(root, n))})
        order = {'run.yaml': 0, 'commands.sh': 1, 'commands.json': 2}
        return sorted(out, key=lambda f: (order.get(f['rel'], 5 if f['rel'].startswith('inputs') else 9), f['rel']))

    def finish(self, status: str, summary: dict | None = None, error: str | None = None) -> None:
        """Remove the run's cache and record the final status."""
        shutil.rmtree(os.path.join(self.dir, 'cache'), ignore_errors=True)
        now = _now()
        self.update(status=status, summary=summary or {}, error=error, finished=now.isoformat())


def list_runs(settings: Settings, kind: str | None = None) -> list[dict]:
    """Metadata of all runs that can be read (newest first), optionally of one kind."""
    root = runs_root(settings)
    out = []
    if os.path.isdir(root):
        for d in sorted(os.listdir(root), reverse=True):
            try:
                m = Run(settings, d).meta()
            except Exception:
                continue
            if kind is None or m.get('kind') == kind:
                out.append(m)
    return out


def broken_runs(settings: Settings) -> list[str]:
    """The run folders whose run.yaml cannot be read."""
    good, root = {m['id'] for m in list_runs(settings) if 'id' in m}, runs_root(settings)
    return sorted(set(os.listdir(root)) - good, reverse=True) if os.path.isdir(root) else []


ALIVE = 'alive.lock'  # in the run's cache folder; whoever works on the run holds a file lock on it


def _hold(run: Run) -> IO[str]:
    """Show that this process works on the run. The system gives the lock back when the process ends, however it ends."""
    os.makedirs(os.path.join(run.dir, 'cache'), exist_ok=True)
    f = open(os.path.join(run.dir, 'cache', ALIVE), 'w')  # noqa: SIM115 - held until the run ends
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return f


def _held(run: Run) -> bool:
    """True when a process, this one or another, works on the run."""
    try:
        with open(os.path.join(run.dir, 'cache', ALIVE)) as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


INTERRUPTED = 'Kashif was stopped or restarted while this was running, so it never finished. Nothing you saved is lost.'


def mark_interrupted(settings: Settings) -> list[str]:
    """For the start of the app: runs that nobody works on any more, though they say so, become "interrupted"."""
    out = []
    for m in list_runs(settings):
        if m.get('status') not in WORKING:
            continue
        run = Run(settings, m['id'])
        if not _held(run):
            run.finish('interrupted', error=INTERRUPTED)
            out.append(run.id)
    return out


def start(run: Run, work: Callable[[Run], dict | None], background: bool = True) -> Run:
    """Run `work(run)` (returns summary dict); status running -> done / failed. A run that cannot start is marked failed."""

    def go(alive: IO[str]) -> None:
        with alive:
            try:
                run.update(status='running')
                run.finish('done', work(run))
            except Exception as e:  # keep the trace in the run folder
                try:
                    run.kashif_step('error', ''.join(traceback.format_exception(e))[-4000:])
                finally:
                    run.finish('failed', error=str(e))

    try:
        alive = _hold(run)
        if background:
            threading.Thread(target=go, args=(alive,), daemon=True).start()
    except Exception as e:
        run.finish('failed', error=f'The run could not start: {e}')
        raise
    if not background:
        go(alive)
    return run


# ---- waiting screen ------------------------------------------------------------------------
PLAIN_STEPS = {
    'Health check of the data-source file': 'Checking your log sources',
    'Health check of the technique file': 'Checking your detection scores',
    'Health check of the threat file': 'Checking the threat file',
    'Threat profile (number of groups per technique)': 'Building the threat profile',
    'Threat profile overlaid with visibility': 'Matching the threat with what your logs see',
    'Threat profile overlaid with detection': 'Matching the threat with your detection',
    'Data-source layer': 'Mapping log sources to attack techniques',
    'Data-source layer (which log sources feed which technique)': 'Mapping log sources to attack techniques',
    'Visibility layer': 'Building the visibility map',
    'Detection layer': 'Building the detection map',
    'Technique file with auto visibility': 'Working out what your logs can see',
    'Technique file with auto visibility (all techniques of the platforms)': 'Working out what your logs can see',
}


def progress(run: Run) -> dict:
    """Steps of a running run for the waiting screen: plain names, state, measured seconds, elapsed time and an
    estimate of the time left from MEASURED step times (None when a step was never measured)."""
    meta = run.meta()
    done = {c['label']: c for c in run.commands() if c['type'] == 'dettect'}
    current = set((meta.get('current') or '').split(' · '))
    hist = timings(run.s)
    steps, left, known = [], 0.0, True
    for label in meta.get('plan') or []:
        c = done.get(label)
        state = 'done' if c else ('running' if label in current else 'waiting')
        steps.append(
            {
                'label': label,
                'plain': PLAIN_STEPS.get(label) or PLAIN_STEPS.get(label.split(' (')[0], label),
                'state': state,
                'seconds': c['seconds'] if c else None,
                'reused': bool(c and c.get('reused_from')),
            }
        )
        if not c:
            h = sorted(hist.get(label) or [])
            if h:
                left += h[len(h) // 2]
            else:
                known = False
    try:
        start = dt.datetime.fromisoformat(meta['created'])
        elapsed = int((_now() - start).total_seconds())
    except (KeyError, ValueError):
        elapsed = 0
    # sum of the measured medians: an upper bound, since some steps run at the same time
    return {
        'steps': steps,
        'elapsed': elapsed,
        'left': round(left) if known and steps else None,
        'status': meta.get('status'),
    }
