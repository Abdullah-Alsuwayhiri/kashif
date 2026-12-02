"""Plugin hook for optional local-AI drafting of report text (not built now).

A drafter is a function  draft(section_key: str, run_outputs: dict) -> str  that may ONLY use the run outputs it
is given (assessment.json content) – no other data, no network. Register it with register(name, fn), e.g. from a
module listed in the KASHIF_PLUGINS environment variable (comma-separated import paths).
Drafts are stored with source "ai-draft" and shown with an "AI draft" label until the analyst edits/accepts them.
No drafter is installed by default, so the "AI draft" button is not shown.
"""

import importlib
import os
from collections.abc import Callable

DRAFTERS = {}


def register(name: str, fn: Callable[[str, dict], str]) -> None:
    """Register a report-text drafter under `name`."""
    DRAFTERS[name] = fn


def load_from_env() -> None:
    """Import the plugin modules listed in KASHIF_PLUGINS (they register themselves)."""
    for mod in [m.strip() for m in os.environ.get('KASHIF_PLUGINS', '').split(',') if m.strip()]:
        importlib.import_module(mod)  # the module calls register(...)


def available() -> list[str]:
    """Names of the registered drafters."""
    return sorted(DRAFTERS)


def draft(name: str, section: str, run_outputs: dict) -> str:
    """Draft text for one report section with the named drafter."""
    return DRAFTERS[name](section, run_outputs)
