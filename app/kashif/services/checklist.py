"""Use-case checklists made by earlier versions of Kashif: they still upload.

Such a workbook listed ATT&CK's analytics and the public rules per technique; the user marked what they have. A marked row
became a rule of the user, tied to its row by the first two words of its note ("SigmaHQ <id>", "ATT&CK AN1252"). An upload
updates those rules, and removes the ones whose mark was taken away. New workbooks list ways (services/ways_excel.py).
"""

from . import myrules, rule_sources

REF_AN = 'ATT&CK '  # the note of a rule that came from an analytic starts with this


def ref_of(rule: dict) -> str:
    """'ATT&CK AN1252' / 'SigmaHQ <uuid>' / 'Splunk <uuid>' when the rule came from a checklist row, else ''.
    Rules of a source that is not installed any more count as the user's own."""
    words = str(rule.get('note') or '').split()[:2]
    if len(words) == 2 and words[0] == REF_AN.strip():
        return ' '.join(words)
    return rule_sources.ref_of(rule.get('note'))


def removals(filename: str | None, data: bytes, rules: list[dict]) -> list[dict]:
    """The user's rules that an uploaded register lists but no longer marks "yes" (so: to remove).
    Only rules that came from a register row (they carry its reference in the note) can be removed this way."""
    table = myrules.raw_table(filename, data)
    if not table:
        return []
    head = [myrules._norm_head(h) for h in table[0]]
    if 'have' not in head or 'note' not in head:
        return []
    hv, nt = head.index('have'), head.index('note')
    cell = lambda line, i: str(line[i] if i < len(line) else '').strip()
    off = {' '.join(cell(line, nt).split()[:2]) for line in table[1:] if cell(line, hv).lower() not in myrules.HAVE_YES}
    on = {' '.join(cell(line, nt).split()[:2]) for line in table[1:] if cell(line, hv).lower() in myrules.HAVE_YES}
    return [r for r in rules if ref_of(r) and ref_of(r) in off and ref_of(r) not in on]


def sync(existing: list[dict], new: list[dict], remove: list[dict]) -> tuple[list[dict], int, int, int]:
    """Apply a register upload: add/replace like any upload, drop the rules no longer marked, and keep one
    rule per register row (marking the same row again with another "system" replaces the earlier rule).
    Returns (rules, added, replaced, removed)."""
    gone = {myrules.key(r) for r in remove}
    new_refs = {ref_of(r): myrules.key(r) for r in new if ref_of(r)}
    kept = []
    for r in existing:
        ref = ref_of(r)
        moved = ref in new_refs and new_refs[ref] != myrules.key(r)
        if myrules.key(r) in gone or moved:
            gone.add(myrules.key(r))
        else:
            kept.append(r)
    texts = {ref_of(r): r[myrules.LOOKS] for r in existing if ref_of(r) and r.get(myrules.LOOKS)}
    new = [{myrules.LOOKS: texts[ref_of(r)], **r} if ref_of(r) in texts else r for r in new]
    rules, added, replaced = myrules.merge(kept, new)
    return rules, added, replaced, len(existing) - len(kept)


def moved(existing: list[dict], new: list[dict]) -> dict[tuple, tuple]:
    """{old key: new key} of the rules that sync() replaces under another name or system: their ways follow them."""
    now = {ref_of(r): myrules.key(r) for r in new if ref_of(r)}
    return {myrules.key(r): now[ref_of(r)] for r in existing if ref_of(r) in now}
