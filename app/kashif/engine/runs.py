"""Runs: every analysis runs in its own folder under <data>/runs/<id>/.

    run.yaml        kind, title, params, inputs (name, source, version, sha256), status, times, summary
    inputs/         copies of the input files exactly as used
    output/         files written by DeTT&CT (its own folder name) + output/navigator/ (Navigator copies)
    commands.json   every step: exact argv, working dir, environment, exit code, output, seconds
    commands.sh     the same DeTT&CT commands as a shell script (replay by hand)

DeTT&CT runs as a subprocess with the run folder as working directory (it writes output/ and cache/
there), always with --local-stix-path to ATT&CK 16.1 (without it DeTT&CT 2.0.0 fetches the current
ATT&CK online and fails on its new object types) and PYTHONHASHSEED=0 (DeTT&CT iterates Python sets,
so without a fixed seed the order inside its outputs changes between runs).

Speed: DeTT&CT runs through dettect_fast.py – the same dettect.py, with ATT&CK loaded once into a
cache instead of on every internal call (outputs identical, see that file). Independent steps run in parallel
(dettect_parallel) and are logged in their planned order. A step whose command and input files (by sha256) are
the same as in an earlier run reuses that run's outputs (marked "reused" in the log, with the run it came from).
Every step's time is kept in <data>/cache/timings.json for the waiting screen's estimate.
"""

import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterable
from typing import Self

from ruamel.yaml import YAML

from ..config import Settings
from ..storage.store import DISPLAY_TZ

ENV_FIXED = {'PYTHONHASHSEED': '0', 'DeTTECT_DOCKER_CONTAINER': '1'}
FAST = os.path.join(os.path.dirname(__file__), 'dettect_fast.py')
REUSE_VERSION = 2  # 2: every file argument is checksummed (1 hashed inputs/ only)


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
    @classmethod
    def create(cls, settings: Settings, kind: str, title: str, params: dict) -> Self:
        """Make a new run folder and its run.yaml; returns the run."""
        root = runs_root(settings)
        os.makedirs(root, exist_ok=True)
        with _lock:
            base = _now().astimezone(DISPLAY_TZ).strftime('%Y%m%d-%H%M%S') + f'-{kind}-{_slug(title)}'
            rid, n = base, 1
            while os.path.exists(os.path.join(root, rid)):
                n += 1
                rid = f'{base}-{n}'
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
            'dettect': '2.0.0',
            'attack': '16.1',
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
        with open(os.path.join(self.dir, 'run.yaml')) as f:
            return YAML(typ='safe').load(f)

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
            '# Commands of this Kashif run, as executed (working directory = the run folder).',
            '# Kashif starts each one through app/kashif/engine/dettect_fast.py (the same dettect.py with ATT&CK loaded',
            '# once); plain dettect.py, as below, writes the same files. "reused" = outputs of an earlier run with',
            '# the same command and input checksums.',
            'set -e',
            f'cd {shlex.quote(self.dir)}',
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
        parts = [f'dettect-2.0.0|stix-16.1|{REUSE_VERSION}']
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
        before = set(os.listdir(out_dir))
        argv = [sys.executable, FAST, self.s.dettect_home, self.s.attack_cache] + list(args)
        p = subprocess.run(
            argv, cwd=self.dir, capture_output=True, text=True, timeout=1800, env={**os.environ, **ENV_FIXED}
        )
        out = (p.stdout or '') + (p.stderr or '')
        made = sorted(f for f in set(os.listdir(out_dir)) - before if os.path.isfile(os.path.join(out_dir, f)))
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
        """A copy of a DeTT&CT layer with versions.attack = '16',
        so Navigator (configured with ATT&CK 16.1 only) opens it without a version question."""
        with open(os.path.join(self.dir, src_rel)) as f:
            layer = json.load(f)
        layer.setdefault('versions', {})['attack'] = '16'
        dst = f'output/navigator/{dst_name}'
        with open(os.path.join(self.dir, dst), 'w') as f:
            json.dump(layer, f)
        self.kashif_step(
            f'Navigator copy of {src_rel}',
            f"copy {src_rel} -> {dst} with versions.attack = '16' (for ATT&CK Navigator 4.9)",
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
        """Files of the run with their sizes, in display order."""
        out = []
        for root, _, names in os.walk(self.dir):
            if os.path.basename(root) == 'cache':
                continue
            for n in sorted(names):
                rel = os.path.relpath(os.path.join(root, n), self.dir)
                if rel.endswith('.tmp') or rel.startswith('cache'):
                    continue
                out.append({'rel': rel, 'size': os.path.getsize(os.path.join(root, n))})
        order = {'run.yaml': 0, 'commands.sh': 1, 'commands.json': 2}
        return sorted(out, key=lambda f: (order.get(f['rel'], 5 if f['rel'].startswith('inputs') else 9), f['rel']))

    def finish(self, status: str, summary: dict | None = None, error: str | None = None) -> None:
        """Remove the run's cache and record the final status."""
        shutil.rmtree(os.path.join(self.dir, 'cache'), ignore_errors=True)
        now = _now()
        self.update(status=status, summary=summary or {}, error=error, finished=now.isoformat())


def list_runs(settings: Settings, kind: str | None = None) -> list[dict]:
    """Metadata of all runs (newest first), optionally of one kind."""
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


def start(run: Run, work: Callable[[Run], dict | None], background: bool = True) -> Run:
    """Run `work(run)` (returns summary dict); status running -> done / failed."""

    def go() -> None:
        run.update(status='running')
        try:
            summary = work(run)
            run.finish('done', summary)
        except Exception as e:  # keep the trace in the run folder
            run.kashif_step('error', ''.join(traceback.format_exception(e))[-4000:])
            run.finish('failed', error=str(e))

    if background:
        threading.Thread(target=go, daemon=True).start()
    else:
        go()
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
