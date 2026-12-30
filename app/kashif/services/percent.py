"""How a percentage is written. The numbers come from services/numbers.py and from the runs; nothing is calculated anew for a file.

A whole number can say more than is true: 471 of 472 is not "100%". So 100% stands only for everything and 0% only for nothing;
next to them one decimal is shown, or "more than 99%" and "less than 1%"."""

import functools
from collections.abc import Iterable, Mapping, Sequence

from .numbers import share, show

TOP = {'visibility': 4, 'detection': 5}


def text(percent: int | None, part: float, whole: float) -> str:
    """A stored whole percentage, with what it was made from."""
    if percent is None or not whole or percent not in (0, 100):
        return show(percent)
    exact = 100 * part / whole
    if percent == 100 and part < whole:
        return f'{exact:.1f}%' if 99.5 <= exact < 99.95 else 'more than 99%'
    if percent == 0 and part > 0:
        return f'{exact:.1f}%' if 0.05 <= exact <= 0.5 else 'less than 1%'
    return show(percent)


def of(part: float, whole: float) -> str:
    """Part of the whole, for example 99.8%."""
    return text(share(part, whole), part, whole)


def average(percent: int | None, scores: Sequence[int], top: int) -> str:
    """The stored average of these scores; a score of -1 counts as 0, as in numbers.average()."""
    return text(percent, sum(max(s, 0) for s in scores), top * len(scores))


def result(res: Mapping, tactic: str = '', stored: Mapping | None = None) -> dict[str, str]:
    """{'visibility', 'detection'}: the two averages of an assessment in words; with a tactic, those of its line `stored`."""
    from . import assessment as asm  # it uses this module

    techs = asm.counted(res.get('techniques') or [])
    if tactic:
        techs = [t for t in techs if tactic in asm.tactics_of(t)]
    keys = {'visibility': 'vis', 'detection': 'det'} if tactic else {k: f'{k}_pct' for k in TOP}
    kept = stored if stored is not None else res['totals']
    return {k: average(kept[keys[k]], [t[k] for t in techs], top) for k, top in TOP.items()}


@functools.lru_cache(maxsize=256)
def _of_run(run_dir: str, core: str) -> dict[str, str]:
    from . import assessment as asm

    return result(asm.load_result(run_dir, core))


def saved(run_dir: str, core: str, summary: Mapping) -> dict[str, str]:
    """The same for a list, which has only the summary of a run: its files are read only where the summary says 0 or 100."""
    out = {k: show(summary.get(f'{k}_pct')) for k in TOP}
    if not {summary.get(f'{k}_pct') for k in TOP} & {0, 100}:
        return out
    try:
        return _of_run(run_dir, core)
    except (OSError, ValueError, KeyError, TypeError):  # a damaged run has a page of its own
        return out


def coverage(totals: Mapping, legend: Iterable[Mapping]) -> str:
    """The average visibility of the parent techniques of a coverage run. legend = how many of them have each score."""
    legend = list(legend)
    part, n = sum(x['value'] * x['count'] for x in legend), sum(x['count'] for x in legend)
    return text(totals['avg_visibility_pct'], part, max(x['value'] for x in legend) * n if legend else 0)
