"""Wrapper around the official DeTT&CT v2.2.0 CLI (never modified, run as a subprocess).

DeTT&CT writes a cache/ folder relative to the working directory, so each run gets its own
temporary working directory; the DeTT&CT checkout itself stays read-only.
"""

import itertools
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from ..config import Settings


@dataclass
class HealthResult:
    """Outcome of a DeTT&CT health check."""

    ok: bool
    messages: list = field(default_factory=list)  # plain-word messages
    raw: str = ''  # DeTT&CT output as printed
    warnings: list = field(default_factory=list)  # remarks that stop nothing


# DeTT&CT message pattern -> plain words. Anything not matched is shown as DeTT&CT printed it.
_PLAIN = [
    (r'is MISSING a key-value pair: (\w+)', r"a required field is missing: '\1'"),
    (
        r"INVALID data quality score for the dimension '(\w+)': (\S+)\s+\(should be between 0 and 5\)",
        r"data quality '\1' is \2; it must be a whole number from 0 to 5",
    ),
    (
        r"INVALID data quality score for the dimension '(\w+)': (\S+)\s+\(should be an an integer\)",
        r"data quality '\1' is '\2'; it must be a whole number from 0 to 5",
    ),
    (r"INVALID data format for the key-value pair '(\w+)': (\S+)", r"the date in '\1' is '\2'; write it as YYYY-MM-DD"),
    (r"INVALID 'available_for_data_analytics' value", "'available for data analytics' must be true or false"),
    (r"EMPTY or INVALID value for 'platform'.*?: (\S+) \(", r"platform '\1' is not an ATT&CK platform"),
    (r"DUPLICATE 'applicable_to' value .*?: (.+)$", r"the machine group '\1' is there twice"),
    (
        r"'applicable_to' value: '([^']+)' .* without being specified within the 'systems'",
        r"the machine group '\1' is used by a data source but is not in the list of machine groups",
    ),
    (r'is NOT a list', 'a field that must be a list is not a list'),
]


ALIKE = 'which are very similar'  # DeTT&CT's line about names that look alike; the names are on the lines after it


def alike_text(names: Iterable[str]) -> str:
    """The warning about names that look alike, with the names."""
    return f'These names look very alike: {", ".join(names)}. If they are the same machines, use one name. If not, nothing needs to change.'


def alike(names: Iterable[str]) -> list[str]:
    """Names DeTT&CT will call very similar: the same comparison as its health.py (more than 0.8 alike, and not equal)."""
    names = list(dict.fromkeys(names))
    return [a for a in names if any(a != b and SequenceMatcher(None, a, b).ratio() > 0.8 for b in names)]


def findings(out: str) -> tuple[list[str], list[str]]:
    """(errors, warnings) in a health check's output, in plain words. That names look alike is a remark of DeTT&CT's: it goes on with
    the file, and so does Kashif."""
    errors, warnings, lines = [], [], out.splitlines()
    for i, ln in enumerate(lines):
        if ALIKE in ln and ln.strip().startswith('[!]'):
            names = [x.strip()[2:] for x in itertools.takewhile(lambda x: x.startswith('    - '), lines[i + 1 :])]
            warnings.append(alike_text(sorted(names)))
        elif ln.strip().startswith('[!]') or 'Traceback' in ln:
            errors.append(plain(ln))
    return errors, warnings


def failed(rc: int, out: str) -> bool:
    """True when a health check found something that must be repaired first."""
    return rc != 0 or bool(findings(out)[0])


def _result(p: subprocess.CompletedProcess) -> HealthResult:
    out = (p.stdout or '') + (p.stderr or '')
    errors, warnings = findings(out)
    if p.returncode not in (0, None) and not errors:
        errors = [f'DeTT&CT stopped with exit code {p.returncode}: {out.strip()[-400:]}']
    return HealthResult(ok=not errors, messages=errors, raw=out, warnings=warnings)


def plain(msg: str) -> str:
    """A DeTT&CT health message in plain words."""
    m = msg.strip()
    m = re.sub(r'^\[!\]\s*', '', m)
    ds = re.match(r"Data source: '([^']*)' (.*)", m)
    prefix = ''
    if ds:
        prefix, m = f"Data source '{ds.group(1)}': ", ds.group(2)
    for pat, rep in _PLAIN:
        if re.search(pat, m):
            return prefix + re.sub(r'.*' + pat + r'.*', rep, m, count=1)
    return prefix + m


def run(dettect_home: str, args: list[str], timeout: float = 600) -> subprocess.CompletedProcess[str]:
    """Run `python dettect.py <args>` in a fresh temp working dir. Returns CompletedProcess."""
    work = tempfile.mkdtemp(prefix='dettect-')
    try:
        os.makedirs(os.path.join(work, 'cache'))
        os.makedirs(os.path.join(work, 'output'))
        return subprocess.run(
            [sys.executable, os.path.join(dettect_home, 'dettect.py')] + args,
            cwd=work,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, 'DeTTECT_DOCKER_CONTAINER': '1', 'TZ': 'UTC'},
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)


def health_datasources(dettect_home: str, path: str) -> HealthResult:
    """`dettect.py ds -fd <file> --health`. Healthy = no '[!]' lines printed."""
    p = run(dettect_home, ['ds', '-fd', os.path.abspath(path), '--health'])
    return _result(p)


def version(dettect_home: str) -> str:
    """Version text printed by `dettect.py --version`."""
    p = run(dettect_home, ['--version'])
    return (p.stdout or p.stderr).strip()


def health_techniques(dettect_home: str, path: str) -> HealthResult:
    """`dettect.py d -ft <file> --health` (technique-administration health). Healthy = no '[!]' lines."""
    p = run(dettect_home, ['d', '-ft', os.path.abspath(path), '--health'])
    return _result(p)


def health_of_text(settings: Settings, text: str, kind: str) -> HealthResult:
    """Health check of file content not saved yet: kind 'datasources' (`ds --health`) or 'techniques'
    (`d --health`). The text is written to a temporary file in the pending folder."""
    os.makedirs(settings.pending, exist_ok=True)
    fd, p = tempfile.mkstemp(suffix='.yaml', dir=settings.pending)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        check = health_datasources if kind == 'datasources' else health_techniques
        return check(settings.dettect_home, p)
    finally:
        os.remove(p)
