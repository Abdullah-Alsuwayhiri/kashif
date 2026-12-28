"""Which edition is running, from what is actually installed (no dead buttons).

Lite (default): the Kashif app with its analysis engine. PDF = a print-ready page (browser "Save as PDF").
Full: Lite + a PDF service (headless Chromium) + ATT&CK Navigator + DeTT&CT Editor, each its own container
(docker compose --profile full). The app probes each optional service on the compose network, in the background:
a page uses the last answer and never waits for a slow name lookup. A service that is started or stopped later
is noticed without a restart.
"""

import os
import socket
import threading
import time
from urllib.parse import urlparse

from . import __version__

CHECK_EVERY = 30.0  # seconds between probes of the optional services
WAIT = 0.1  # the longest a page waits for a new answer; Docker's own names take a few milliseconds
_lock = threading.Lock()
_cache = {'at': None, 'value': None, 'busy': False}

# service -> (env var with its internal URL, default internal URL on the compose network)
SERVICES = {
    'pdf': ('KASHIF_PDF_URL', 'http://pdf:9000'),
    'navigator': ('KASHIF_NAVIGATOR_INTERNAL', 'http://navigator:4200'),
    'editor': ('KASHIF_EDITOR_INTERNAL', 'http://dettect:8080'),
}


def _reachable(url: str, timeout: float = 0.4) -> bool:
    u = urlparse(url)
    try:
        with socket.create_connection((u.hostname, u.port or 80), timeout=timeout):
            return True
    except OSError:
        return False


def features() -> dict[str, bool]:
    """{'pdf': bool, 'navigator': bool, 'editor': bool}. KASHIF_FEATURES=pdf,navigator,... overrides (tests)."""
    fixed = os.environ.get('KASHIF_FEATURES')
    if fixed is not None:
        on = {x.strip() for x in fixed.split(',') if x.strip()}
        return {k: k in on for k in SERVICES}
    with _lock:
        old = _cache['at'] is None or time.monotonic() - _cache['at'] >= CHECK_EVERY
        start = old and not _cache['busy']
        if start:
            _cache['busy'] = True
    if start:
        t = threading.Thread(target=_probe, name='edition', daemon=True)
        t.start()
        t.join(WAIT)
    return _cache['value'] or dict.fromkeys(SERVICES, False)


def _probe() -> None:
    value = None
    try:
        value = {k: _reachable(os.environ.get(env) or default) for k, (env, default) in SERVICES.items()}
    finally:
        with _lock:
            _cache.update(at=time.monotonic(), value=value or _cache['value'], busy=False)


def info() -> dict:
    """Edition name, key, version and features of the running app."""
    f = features()
    full = all(f.values())
    return {
        'name': 'Full' if full else 'Lite',
        'key': 'full' if full else 'lite',
        'version': __version__,
        'features': f,
        'partial': any(f.values()) and not full,
    }


def pdf_url() -> str:
    """Internal URL of the PDF service, without a trailing slash."""
    return (os.environ.get('KASHIF_PDF_URL') or SERVICES['pdf'][1]).rstrip('/')
