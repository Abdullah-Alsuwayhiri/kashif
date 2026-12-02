"""Start-up warm-up: load ATT&CK 16.1 into dettect_fast.py's cache once, in the background, so the first
analysis is fast."""

import contextlib
import os
import subprocess
import sys
import tempfile
import threading

from ..config import Settings
from . import runs as runsmod


def start(s: Settings) -> None:
    """Warm the cache in a daemon thread (skipped when KASHIF_NO_WARM is set)."""
    if os.environ.get('KASHIF_NO_WARM'):
        return

    def go() -> None:
        with contextlib.suppress(Exception):  # a failed warm-up only means the first run loads ATT&CK itself
            subprocess.run(
                [sys.executable, runsmod.FAST, s.dettect_home, s.attack_cache, '--kashif-warm', s.stix_path],
                cwd=tempfile.gettempdir(),
                capture_output=True,
                timeout=1800,
                env={**os.environ, **runsmod.ENV_FIXED},
            )

    threading.Thread(target=go, daemon=True).start()
