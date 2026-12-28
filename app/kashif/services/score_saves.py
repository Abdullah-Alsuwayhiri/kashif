"""Saving scores typed on a page into a technique file that may have changed since the page was loaded.

The file changes behind an open page when its log sources are used again: DeTT&CT makes the automatic visibility anew.
That must not cost the user their typing, and their typing must not bring the old visibility back. So the scores the user
changed are worked out against the version their page showed, and put into the newest version. This is only done when the
automatic visibility is all that changed; when somebody else's scores changed too, nothing is written and the page says
which. DeTT&CT's check of the new file takes seconds and runs outside the lock (storage/repo.py); the save itself is
refused, and worked out again, when the file changed during the check.
"""

import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import yaml

from ..storage.store import ChangedError, Store, StoreError
from . import coverage as cov
from . import techfiles as tf
from .files import LOADER

if TYPE_CHECKING:
    from ..config import Settings
    from ..engine.attack import Attack

TRIES = 4


@dataclass
class Saved:
    """What became of a save: rev = the new version (None: nothing to change); errors = why nothing was saved;
    clash = lines on scores that changed elsewhere, nothing was saved either."""

    rev: str | None = None
    changes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    clash: list[str] = field(default_factory=list)


def _load(text: str) -> dict[str, dict]:
    """{technique id: technique} of a file."""
    return {str(t.get('technique_id')): t for t in (yaml.load(text, LOADER) or {}).get('techniques') or []}


def _list(t: dict | None, kind: str) -> list[dict]:
    v = (t or {}).get(kind)
    return v if isinstance(v, list) else [v] if v else []


def _systems(o: dict) -> tuple:
    return tuple(sorted(str(x).lower() for x in o.get('applicable_to') or []))


# ------------------------------------------------------------------ the automatic visibility
def auto_visibility(text: str) -> dict[tuple, int]:
    """{(technique, systems): the automatic score} of a technique file."""
    out = {}
    for tid, t in _load(text).items():
        for o in _list(t, 'visibility'):
            if (score := tf.auto_score(o)) is not None:
                out[tid, _systems(o)] = score
    return out


def same_auto_visibility(text: str, made: str) -> bool:
    """True when the file holds the automatic visibility that DeTT&CT made (made = the file as it was made)."""
    now = auto_visibility(text)
    return all(now.get(k) == v for k, v in auto_visibility(made).items())


# ------------------------------------------------------------------ what a person set
def _detection(t: dict | None) -> list[tuple]:
    """The detection part of a technique; [] when nobody scored it."""
    out = [
        (
            _systems(o),
            tf.current(o).get('score', -1),
            str(tf.current(o).get('comment') or ''),
            tuple(str(x) for x in o.get('location') or [] if str(x).strip()),
            str(o.get('comment') or '').strip(),
        )
        for o in _list(t, 'detection')
    ]
    return [d for d in out if d[1:] != (-1, '', (), '')]


def _by_hand(t: dict | None) -> list[tuple]:
    """The visibility scores set by hand of a technique."""
    return [(_systems(o), tf.current(o).get('score')) for o in _list(t, 'visibility') if tf.is_manual(o)]


def _clash(was: dict[str, dict], now: dict[str, dict]) -> list[str]:
    """The techniques whose detection or manual visibility differs between two versions, in words."""
    out = []
    for tid in sorted({*was, *now}):
        a, b = _detection(was.get(tid)), _detection(now.get(tid))
        if a != b:
            score = lambda ds: max((d[1] for d in ds), default=-1)
            what = f'{score(a)} -> {score(b)}' if score(a) != score(b) else 'its note or rules changed'
            out.append(f'{tid}: detection {what}')
        if (a := _by_hand(was.get(tid))) != (b := _by_hand(now.get(tid))):
            show = lambda vs: ', '.join(str(v[1]) for v in vs) or 'automatic'
            out.append(f'{tid}: visibility set by hand {show(a)} -> {show(b)}')
    return out


def _rebase(was_text: str, now_text: str, edits: dict[str, dict]) -> tuple[dict[str, dict], list[str]]:
    """The edits of a page that showed `was_text`, for `now_text`: (edits, clashes). A visibility box the user left alone still
    shows the old automatic score; it is no edit."""
    was, now = _load(was_text), _load(now_text)
    clash, out = _clash(was, now), {}
    for tid, e in edits.items():
        old, new = _list(was.get(tid), 'visibility'), _list(now.get(tid), 'visibility')
        mine = {}
        for j, (score, reason) in e['v'].items():
            if j >= len(old) or score == tf.current(old[j]).get('score', 0):
                continue
            at = next((n for n, o in enumerate(new) if _systems(o) == _systems(old[j])), None)
            if at is None or tf.current(new[at]).get('score', 0) != tf.current(old[j]).get('score', 0):
                there = tf.current(new[at]).get('score', 0) if at is not None else 'gone'
                clash.append(f'{tid}: visibility {tf.current(old[j]).get("score", 0)} -> {there}')
            else:
                mine[at] = (score, reason)
        out[tid] = {**e, 'v': mine}
    return out, clash


def typed(form: Mapping[str, str], shown: str) -> dict[str, str]:
    """The fields of a posted score page to show again, by the technique they belong to: {'<id>/<field>': value}. The visibility
    boxes the user left alone (their value is that of `shown`, the version of the page) are left out."""
    was, out = _load(shown), {}
    for key, tid in form.items():
        if not (key.startswith('t-') and key.endswith('-id')):
            continue
        head = key[: -len('id')]
        old = _list(was.get(tid), 'visibility')
        same = {
            f'v-{j}-'
            for j, o in enumerate(old)
            if (form.get(f'{head}v-{j}-score') or '') == str(tf.current(o).get('score', 0))
        }
        for k, v in form.items():
            if k.startswith(head) and k != key and not any(k[len(head) :].startswith(s) for s in same):
                out[f'{tid}/{k[len(head) :]}'] = v
    return out


def version(st: Store, name: str, rev: str) -> str | None:
    """The file as it was in this version (None: no such version)."""
    try:
        return st.read(name, rev) if rev else None
    except StoreError:
        return None


# ------------------------------------------------------------------ the save
def save_edits(
    settings: 'Settings',
    name: str,
    base: str,
    edits: dict[str, dict],
    att: 'Attack',
    *,
    note_updates: bool = False,
    about: Iterable[str] = (),
    empty: str = tf.EMPTY,
    first: Callable[[], None] | None = None,
    then: Callable[[], None] | None = None,
) -> Saved:
    """Save the edits of a page that showed version `base`. about = lines for the version's description;
    empty = what to say of a file without techniques; first, then = called just before and after the write, under the same lock
    (first may raise ChangedError to refuse the save)."""
    st, checked = Store(settings, 'techniques'), None
    for _ in range(TRIES):
        head, now = st.current(name)
        mine, clash = edits, []
        if head != base:
            shown = version(st, name, base)
            if shown is None:
                return Saved(clash=['the version of your page is not known any more'])
            mine, clash = _rebase(shown, now, edits)
        if clash:
            return Saved(clash=clash)
        text, changes, errors = tf.apply(now, mine, att, note_updates=note_updates)
        if not errors and cov.no_techniques(text):
            errors = [empty]
        if not errors and changes and text != checked:
            h = tf.health(settings, text)
            errors, checked = [] if h.ok else ['File check: ' + m for m in h.messages], text
        if errors:
            return Saved(errors=errors)
        try:
            with st.lock():
                if first:
                    first()
                rev = None
                if changes:
                    more = f' (+{len(changes) - 1} more)' if len(changes) > 1 else ''
                    body = [*about, *('- ' + c for c in changes)]
                    message = f'Edit scores: {changes[0]}{more}'[:150] + '\n\n' + '\n'.join(body)
                    rev = st.save_version(name, text, message, was=now)
                if then:
                    then()
                return Saved(rev, changes)
        except ChangedError:
            if st.read(name) == now:
                raise  # not because of this file: first() refused
    raise ChangedError(name)


# ------------------------------------------------------------------ is the file up to date with its log sources?
def made_by_run(settings: 'Settings', run_id: str) -> str | None:
    """The technique file as DeTT&CT wrote it in this run (None: the run is gone)."""
    out = os.path.join(settings.data, 'runs', os.path.basename(run_id), 'output')
    files = [f for f in os.listdir(out) if f.endswith('.yaml')] if os.path.isdir(out) else []
    if len(files) != 1:
        return None
    with open(os.path.join(out, files[0]), encoding='utf-8') as f:
        return f.read()
