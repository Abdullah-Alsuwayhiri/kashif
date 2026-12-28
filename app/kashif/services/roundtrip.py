"""A technique file on its way to the DeTT&CT Editor and back.

Out (`for_download`): one score per day. DeTT&CT keeps only the DAY of every date it loads (generic.py:905-925,
_traverse_modify_date) and takes the first entry of the newest day (generic.py:553, a strict ">"). So of several
scores of one day only the first in the file ever counts. The Editor allows one entry per day
(ScoreLogbook.vue:176-187) and changes the order of entries that share one when their logbook is opened (:191-205),
which would change the score. The downloaded file therefore holds, per day, the entry DeTT&CT uses. Its layers are the
same as those of the stored file.

Back (`merge`): the returned file is laid over the stored one. Every stored entry stays; what is new or different in
the returned file is added in front of the entries of its day, so DeTT&CT takes it. The current score of everything
in the returned file is afterwards the one the returned file has.
"""

import copy
import datetime as dt
import io
from typing import Any

from ruamel.yaml.comments import CommentedMap, CommentedSeq

from .coverage import day, latest
from .techfiles import KINDS_OF_SCORE, _rt, now_naive_utc

NOTHING = {'detection': -1, 'visibility': 0}


def _log(obj: dict) -> list[dict]:
    log = obj.get('score_logbook') or []
    return [log] if isinstance(log, dict) else log


def one_per_day(log: list[dict]) -> list[dict]:
    """The entry DeTT&CT uses for each day, in file order. The empty entry of a technique without a score (no date) is
    left out as soon as there is a real one: the Editor would show it as the current score."""
    out, seen = [], set()
    for e in log:
        d = day(e.get('date'))
        if d not in seen:
            seen.add(d)
            out.append(e)
    return [e for e in out if day(e.get('date'))] or out


def for_download(text: str) -> str:
    """The stored file with one score per day; the very same text when there is nothing to leave out."""
    y = _rt()
    doc = y.load(text)
    changed = False
    for t in (doc or {}).get('techniques') or []:
        for kind in KINDS_OF_SCORE:
            for o in _objects(t, kind):
                keep = one_per_day(_log(o))
                if len(keep) != len(_log(o)):
                    o['score_logbook'] = CommentedSeq(keep)
                    changed = True
    return _dump(doc) if changed else text


def _dump(doc: Any) -> str:
    buf = io.StringIO()
    _rt().dump(doc, buf)
    return buf.getvalue()


def _objects(t: dict, kind: str) -> list[dict]:
    objs = t.get(kind) or []
    return [objs] if isinstance(objs, dict) else objs


# ------------------------------------------------------------------ back into Kashif
def _systems(o: dict) -> frozenset[str]:
    return frozenset(str(x).lower() for x in o.get('applicable_to') or ['all'])


def _overlap(a: frozenset[str], b: frozenset[str]) -> bool:
    return bool(a & b) or 'all' in a or 'all' in b


def _value(e: dict | None, kind: str) -> tuple:
    """What an entry says, without its date."""
    e = e or {}
    score = e.get('score')
    return (
        NOTHING[kind] if score is None else score,
        str(e.get('comment') or '').strip(),
        kind == 'visibility' and e.get('auto_generated') is True,
    )


def _entry(e: dict, kind: str, when: dt.date | None) -> CommentedMap:
    """A copy with the kind of date Kashif and `ds -y` write (the Editor's has a time zone)."""
    new = CommentedMap(copy.deepcopy(dict(e)))
    new['date'] = dt.datetime(when.year, when.month, when.day) if when else None
    new['score'], new['comment'] = _value(e, kind)[0], e.get('comment') or ''
    if kind == 'visibility':
        new.setdefault('auto_generated', False)
    return new


def _put(log: list[dict], e: CommentedMap) -> None:
    """In front of the entries of its day and of older days: the place where DeTT&CT finds it first."""
    d = day(e['date'])
    log.insert(next((i for i, x in enumerate(log) if not day(x.get('date')) or day(x['date']) <= d), len(log)), e)


def merge_log(stored: list[dict], returned: list[dict], kind: str, today: dt.date) -> CommentedSeq:
    """All stored entries plus what the returned logbook adds; the current score is the returned one's."""
    log = CommentedSeq(stored)
    known = {(day(e.get('date')), _value(e, kind)) for e in one_per_day(stored)}
    returned = one_per_day(returned)
    for e in reversed(returned):
        d = day(e.get('date'))
        if d and (d, _value(e, kind)) not in known:
            _put(log, _entry(e, kind, d))
    want, have = latest(returned), latest(log)
    if _value(want, kind) != _value(have, kind):  # the newest score was taken out in the Editor
        newest = max([day(e.get('date')) for e in log if day(e.get('date'))] + [today])
        _put(log, _entry(want or {}, kind, newest))
    return log


def _merge_object(old: CommentedMap, new: dict, kind: str, today: dt.date) -> CommentedMap:
    for k, v in new.items():
        if k == 'score_logbook':
            continue
        if k == 'location' and [x for x in v or [] if x != ''] == [x for x in old.get(k) or [] if x != '']:
            continue  # DeTT&CT writes "no location" as [''], its Editor as []
        if k == 'comment' and str(v or '').strip() == str(old.get(k) or '').strip():
            continue
        if old.get(k) != v:
            old[k] = (v or ['']) if k == 'location' else v
    for k in [k for k in old if k not in new and k not in ('location', 'comment', 'applicable_to', 'score_logbook')]:
        del old[k]  # a key-value pair of the user's own, taken out in the Editor
    old['score_logbook'] = merge_log(_log(old), _log(new), kind, today)
    return old


def _merge_kind(t: CommentedMap, r: dict, kind: str, today: dt.date) -> list[str]:
    """Merge the detection or visibility objects of one technique; returns the systems that are no longer in it."""
    olds, news = list(_objects(t, kind)), _objects(r, kind)
    if not news:
        return []
    left = [o for o in olds if _systems(o) not in {_systems(n) for n in news}]
    out, used = CommentedSeq(), []
    for n in news:
        old = next((o for o in olds if _systems(o) == _systems(n)), None)
        if old is None:  # the systems were split or joined in the Editor: their history goes with them
            from_ = [o for o in left if _overlap(_systems(o), _systems(n))]
            used += from_
            old = CommentedMap(copy.deepcopy(dict(n)))
            log = sorted((e for o in from_ for e in _log(o) if day(e.get('date'))), key=lambda e: day(e['date']))
            log.reverse()
            old['score_logbook'] = copy.deepcopy(log)
        out.append(_merge_object(old, n, kind, today))
    t[kind] = out
    return [', '.join(o.get('applicable_to') or []) for o in left if not any(o is u for u in used)]


def _shown(t: dict | None, kind: str) -> dict[str, tuple]:
    out = {}
    for o in _objects(t or {}, kind):
        based = [str(x) for x in o.get('location') or [] if str(x).strip()]
        out[', '.join(map(str, o.get('applicable_to') or ['all']))] = (
            *_value(latest(_log(o)), kind),
            based,
            str(o.get('comment') or '').strip(),
        )
    return out


def merge(stored: str, returned: str, now: dt.datetime | None = None) -> tuple[str, list[dict], list[str]]:
    """(new text of the stored file, changes, notes). changes = [{id, name, kind, systems, old, new, what}] for every
    current value that will be different; notes = what the user must know about techniques that are not in the file."""
    y = _rt()
    doc, back = y.load(stored), _rt().load(returned)
    before = _rt().load(stored)
    today = (now or now_naive_utc()).date()
    if doc.get('techniques') is None:
        doc['techniques'] = CommentedSeq()
    mine = {str(t['technique_id']): t for t in doc['techniques']}
    was = {str(t['technique_id']): t for t in before.get('techniques') or []}
    changes, notes, seen = [], [], set()
    for r in back.get('techniques') or []:
        tid = str(r['technique_id'])
        seen.add(tid)
        if tid not in mine:
            mine[tid] = CommentedMap([('technique_id', tid), ('technique_name', r.get('technique_name') or '')])
            for kind in KINDS_OF_SCORE:
                mine[tid][kind] = CommentedSeq()
            doc['techniques'].append(mine[tid])
        for kind in KINDS_OF_SCORE:
            for gone in _merge_kind(mine[tid], r, kind, today):
                notes.append(f'{tid}: the {kind} score for “{gone}” is not in the file you uploaded; it is taken out.')
            a, b = _shown(was.get(tid), kind), _shown(mine[tid], kind)
            for systems, new in b.items():
                old = a.get(systems)
                if new == old or (old is None and new[0] == NOTHING[kind] and not new[3]):
                    continue
                what = 'score' if old is None or old[0] != new[0] else 'based on' if old[3] != new[3] else 'note'
                changes.append(
                    {
                        'id': tid,
                        'name': mine[tid].get('technique_name') or '',
                        'kind': kind,
                        'systems': systems,
                        'old': old[0] if old else None,
                        'new': new[0],
                        'what': what,
                    }
                )
    if missing := sorted(set(was) - seen):
        notes.append(
            f'{len(missing)} technique{"s are" if len(missing) != 1 else " is"} not in the file you uploaded and '
            f'stay{"s" if len(missing) == 1 else ""} as in Kashif: {", ".join(missing[:10])}'
            + (' …' if len(missing) > 10 else '')
        )
    for k in ('name', 'platform'):
        new, old = back.get(k), doc.get(k)
        low = lambda v: sorted(str(x).lower() for x in v) if isinstance(v, list) else str(v)
        if new and low(new) != low(old):
            doc[k] = new
            notes.append(f'The {k} in the file is now: {", ".join(new) if isinstance(new, list) else new}.')
    text = _dump(doc)
    return (stored if _rt().load(text) == before else text), changes, notes
