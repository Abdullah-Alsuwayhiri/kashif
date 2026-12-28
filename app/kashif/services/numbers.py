"""The numbers Kashif shows, each formula in one place.

A technique's score is always DeTT&CT's own. dettect_score() repeats DeTT&CT's rule for the pages that show a score before
there is a run (a test compares it with the layer DeTT&CT writes). The percentages are Kashif's: an average of those scores."""

from collections.abc import Iterable, Sequence


def dettect_score(scores: Iterable[int | None], nothing: int = 0) -> int:
    """The score of a technique that has one score per machine group, as DeTT&CT works it out (generic.py calculate_score): the
    rounded average of the scores that are 0 or more; `nothing` when there is none."""
    known = [s for s in scores if isinstance(s, int) and s >= 0]
    return int(round(sum(known) / len(known), 0)) if known else nothing


def share(part: float, whole: float) -> int | None:
    """Part of the whole in percent, as a whole number; None when there is nothing to take a part of."""
    return round(100 * part / whole) if whole else None


def average(scores: Sequence[int], top: int) -> int | None:
    """The average of these scores in percent of the highest possible one. A detection score of -1 counts as 0."""
    return share(sum(max(s, 0) for s in scores), top * len(scores))


def show(percent: int | None) -> str:
    """A percentage in words; without anything to count it is not 0%."""
    return 'nothing to count' if percent is None else f'{percent}%'
