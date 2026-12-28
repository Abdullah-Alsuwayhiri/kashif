"""ATT&CK-style matrix as SVG, in the report layout:
columns = tactics, cells 140 x 72, gap 6, header line at y = 100, side legend on the right with one swatch per
level of the scale (used or not), level name, percent, and "n of N techniques".
Colour: a stepped, colour-blind-safe sequential palette per kind, one hue family each (threat = purple,
visibility = blue, detection = orange); level 0 is neutral grey with a dashed outline. The fills written into the
SVG are the light (print) palette, so a report always prints on white; inside the app the same SVG carries
classes (k-v / l3 / ink) that style.css re-colours for the dark theme. The two palettes are kept equal by a test."""

import math
from html import escape

# light / print palette (same values as the light block of static/style.css)
PALETTE = {
    't': ['#EEF1F4', '#DDD2F0', '#C8B9E8', '#9B82D0', '#6A4FAE', '#422E80'],
    'v': ['#EEF1F4', '#C6DCF0', '#A5C8E7', '#5F9BD0', '#2C6BAD', '#123F75'],
    'd': ['#EEF1F4', '#F9D9B1', '#F7C17F', '#E58F3A', '#AE5810', '#6E3205'],
}
NONE_FILL = '#F7F8FA'  # detection -1 "None" (no data at all) – paler than level 0
INK, WHITE = '#141C24', '#ffffff'
TEXT, TEXT2, GRID = '#141C24', '#4A5560', '#C9D1D9'
FONT = "'IBM Plex Sans', system-ui, sans-serif"


def _lum(rgb: tuple[int, ...]) -> float:
    c = [v / 255 for v in rgb]
    c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def contrast(a: tuple[int, ...], b: tuple[int, ...]) -> float:
    """WCAG contrast ratio between two RGB colours."""
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _rgb(h: str) -> tuple[int, ...]:
    return tuple(int(h[i : i + 2], 16) for i in (1, 3, 5))


def ink_for(fill: str) -> str:
    """Dark or white text, whichever has more contrast on the fill (every palette step is >= 4.5:1)."""
    return INK if contrast(_rgb(INK), _rgb(fill)) >= contrast(_rgb(WHITE), _rgb(fill)) else WHITE


def level(kind: str, value: float | None, maximum: float) -> int | str:
    """Palette step for a value: 'n' = detection -1, 0 = none, 1..5 = stronger."""
    if value is None:
        return 0
    if kind == 'd' and value < 0:
        return 'n'
    if value <= 0:
        return 0
    if kind == 'v':  # visibility 0..4 -> steps 0,1,2,3,5 (the maximum gets the deepest step)
        return (0, 1, 2, 3, 5)[min(int(value), 4)]
    if kind == 'd':  # detection 0..5 -> steps 0..5
        return min(int(value), 5)
    return max(1, min(5, math.ceil(value / max(maximum, 1) * 5)))  # threat: share of the groups


def fill_of(kind: str, lv: int | str) -> str:
    """Fill colour of a palette step."""
    return NONE_FILL if lv == 'n' else PALETTE[kind][lv]


def cell_colours(kind: str, lv: int | str) -> tuple[str, str]:
    """Fill and text colour of a palette step."""
    f = fill_of(kind, lv)
    return f, ink_for(f)


MONO = "'IBM Plex Mono', ui-monospace, monospace"


def dash(lv: int | str) -> str:
    """SVG dash attribute for the 'none' steps, else empty."""
    return ' stroke-dasharray="4 3"' if lv in (0, 'n') else ''


def split_name(s: str, n: int = 19) -> list[str]:
    """A technique name on at most two lines of about n characters."""
    if len(s) <= n:
        return [s]
    i = s.rfind(' ', 0, n + 1)
    if i <= 0:
        return [s[:n], s[n:]]
    rest = s[i + 1 :]
    return [s[:i], rest if len(rest) <= n + 4 else rest[: n + 2] + '…']


def wrap(text: str, width_px: float, char_px: float) -> list[str]:
    """Greedy word wrap for SVG text lines."""
    n = max(int(width_px / char_px), 20)
    lines, cur = [], ''
    for w in text.split():
        if cur and len(cur) + 1 + len(w) > n:
            lines.append(cur)
            cur = w
        else:
            cur = f'{cur} {w}'.strip()
    return lines + ([cur] if cur else [])


# Two layouts. 'screen': one row of tactics with the legend on the right (app pages, full width).
# 'print': bands of at most PRINT_COLS tactics with the legend below, sized to fit an A4 page width without
# scaling down, so the smallest text stays at 13 px (about 10 pt) in the PDF and HTML report.
LAYOUTS = {
    'screen': {'cw': 140, 'ch': 72, 'font': 12, 'small': 11, 'name_chars': 19, 'cols': None},
    'print': {'cw': 162, 'ch': 84, 'font': 13, 'small': 13, 'name_chars': 20, 'cols': 4},
}


PAGE_PART = 700  # a print matrix taller than this is given in parts, so that a page never cuts a cell
PART_ROWS = 4  # rows of cells in a part


def svg(
    title: str,
    subtitle: str,
    rows: list[dict],
    scale: list[dict],
    kind: str,
    maximum: float,
    value_label: str,
    marker_note: str = '',
    layout: str = 'screen',
    plain: bool = False,
) -> str:
    """rows: [{'id','name','tactic','value' (None = not scored), 'marker' ('' or '▲'/'◆'), 'extra' (optional: a count to show too)}] in column order.
    scale: [{'value','name'}] all levels, high to low in the legend.
    plain = only the techniques in one light colour: no values and no legend (a threat of one group has nothing to count)."""
    L = LAYOUTS[layout]
    cw, ch, fs, sm = L['cw'], L['ch'], L['font'], L['small']
    x0, g, vg = 10, 6, 8
    ch = ch - sm - 6 if plain else ch
    tactics = []
    for r in rows:
        if r['tactic'] not in tactics:
            tactics.append(r['tactic'])
    cols = {t: [r for r in rows if r['tactic'] == t] for t in tactics}
    per_band = L['cols'] or max(len(tactics), 1)
    bands = [tactics[i : i + per_band] for i in range(0, len(tactics), per_band)] or [[]]
    grid_w = x0 + min(max(len(tactics), 1), per_band) * (cw + g)
    side = L['cols'] is None
    lw = 200  # legend width (long official names, e.g. "Forensics / context")
    if side:
        lx = grid_w + 6
        width = max(lx + lw, int(max(len(title) * 9, len(subtitle) * 6.4, len(marker_note) * 6.4)) + 20, 760)
        head = [subtitle] + ([marker_note] if marker_note else [])
    else:
        width = max(grid_w + 4, 2 * (lw + 130))
        head = wrap(subtitle, width - 20, fs * 0.56) + (wrap(marker_note, width - 20, fs * 0.56) if marker_note else [])
    line_h = fs + 8
    head_y = 48 if title else 22  # no title in the report: the section heading names the matrix
    y_top = 100 if side else head_y + (len(head) - 1) * line_h + 32  # first band's tactic line
    name_of = {s['value']: s['name'] for s in scale}
    counted = any(r.get('extra') for r in rows)
    out_cells, y = [], y_top
    n = len({r['id'] for r in rows})  # a technique can have a cell under several tactics
    on_level = lambda s: len({r['id'] for r in rows if r['value'] == s['value']})
    pct = lambda v: round(max(v, 0) / maximum * 100)
    deep = [max([len(cols[t]) for t in band] + [0]) for band in bands]
    tall = not side and y_top + sum(12 + d * (ch + vg) + 34 for d in deep) > PAGE_PART
    step = PART_ROWS if tall else max([*deep, 1])
    parts = []  # finished parts: (cells, height); the last one gets the legend
    for band, first in [(b, i) for b, d in zip(bands, deep, strict=True) for i in range(0, max(d, 1), step)]:
        if tall and out_cells:
            parts.append((out_cells, y - 24))
            out_cells, y = [], 22
        nrows = max([len(cols[t][first : first + step]) for t in band] + [0])
        for c, t in enumerate(band):
            if first and not cols[t][first:]:
                continue
            x = x0 + c * (cw + g)
            out_cells.append(
                f'<text class="tx2" x="{x}" y="{y - 6}" fill="{TEXT2}" font-weight="600">{escape(t)}</text>'
                f'<line class="rule" x1="{x}" x2="{x + cw}" y1="{y}" y2="{y}" stroke="{TEXT2}"/>'
            )
            for p, r in enumerate(cols[t][first : first + step]):
                cy = y + 12 + p * (ch + vg)
                v = r['value']
                lv = 1 if plain else level(kind, v, maximum)
                fill, text = cell_colours(kind, lv)
                lvl = name_of.get(v, 'not scored') if v is not None else 'not scored'
                tip = f"{r['id']} {r['name']}: {value_label} {v if v is not None else '–'} ({lvl}, {pct(v or 0)}%)"
                extra = r.get('extra') or ''
                tip = f"{r['id']} {r['name']}" if plain else f'{tip} – {extra} ways have a rule' if extra else tip
                out_cells.append(
                    f'<g class="mx-c" data-id="{r["id"]}" data-value="{v}"><rect x="{x}" y="{cy}" width="{cw}" height="{ch}" rx="6" '
                    f'class="l{lv}" fill="{fill}" stroke="{GRID}"{dash(lv)}><title>{escape(tip)}</title></rect>'
                    f'<text class="i{lv}" x="{x + 8}" y="{cy + sm + 5}" font-size="{sm}" font-family="{MONO}" fill="{text}">{escape(r["id"])}</text>'
                )
                for k, line in enumerate(split_name(r['name'], L['name_chars'])):
                    out_cells.append(
                        f'<text class="i{lv}" x="{x + 8}" y="{cy + sm + 5 + (fs + 4) * (k + 1)}" font-size="{fs}" fill="{text}">{escape(line)}</text>'
                    )
                val = (
                    (f'{v} · {lvl} · {pct(v)}%' if side and not counted else f'{v} · {lvl}')
                    if v is not None
                    else 'not scored'
                )
                full = f'{v} · {lvl} · {extra}'
                if extra and len(full) * sm * 0.52 <= cw - 12:  # 0.52 em: the measured average of these texts
                    val = full
                elif extra:  # too long for the line: at the top right of the cell
                    out_cells.append(
                        f'<text class="i{lv}" x="{x + cw - 8}" y="{cy + sm + 5}" text-anchor="end" font-size="{sm}" fill="{text}">{escape(extra)}</text>'
                    )
                if r.get('marker'):
                    val += '  ' + r['marker']
                out_cells.append(
                    '</g>'
                    if plain
                    else f'<text class="i{lv}" x="{x + 8}" y="{cy + ch - 8}" font-size="{sm}" fill="{text}">{escape(val)}</text></g>'
                )
        y += 12 + nrows * (ch + vg) + 34
    out_legend = []
    if plain:
        height = y - 34 + 10
    elif side:
        ly = y_top
        legend_h = ly + 12 + len(scale) * 36 + 10
        height = max(y - 34 + 10, legend_h, 160)
        out_legend.append(
            f'<text class="tx2" x="{lx}" y="{ly - 6}" fill="{TEXT2}">{escape(value_label.capitalize())} '
            f'({min(s["value"] for s in scale)}–{maximum})</text>'
            f'<line class="rule" x1="{lx}" x2="{width - 10}" y1="{ly}" y2="{ly}" stroke="{TEXT2}"/>'
        )
        for k, s in enumerate(scale):
            sy = ly + 12 + k * 36
            lv = level(kind, s['value'], maximum)
            fill, _ = cell_colours(kind, lv)
            cnt = on_level(s)
            out_legend.append(
                f'<rect class="l{lv}" x="{lx}" y="{sy}" width="24" height="24" rx="4" fill="{fill}" stroke="{GRID}"{dash(lv)}/>'
                f'<text class="tx" x="{lx + 32}" y="{sy + 12}" fill="{TEXT}">{escape(str(s["value"]) + " " + s["name"])}</text>'
                f'<text class="tx" x="{width - 10}" y="{sy + 12}" text-anchor="end" fill="{TEXT}">{pct(s["value"])}%</text>'
                f'<text class="tx2" x="{lx + 32}" y="{sy + 26}" font-size="11" fill="{TEXT2}">{cnt} of {n} techniques</text>'
            )
    else:  # legend below, two columns
        ly = y - 10
        out_legend.append(
            f'<text class="tx2" x="{x0}" y="{ly}" fill="{TEXT2}" font-weight="600">{escape(value_label.capitalize())} '
            f'({min(s["value"] for s in scale)}–{maximum})</text>'
            f'<line class="rule" x1="{x0}" x2="{width - 10}" y1="{ly + 6}" y2="{ly + 6}" stroke="{TEXT2}"/>'
        )
        half = (width - 2 * x0) / 2
        per_col = math.ceil(len(scale) / 2)
        for k, s in enumerate(scale):
            lx_, sy = x0 + (k // per_col) * half, ly + 18 + (k % per_col) * 30
            lv = level(kind, s['value'], maximum)
            fill, _ = cell_colours(kind, lv)
            cnt = on_level(s)
            out_legend.append(
                f'<rect class="l{lv}" x="{lx_}" y="{sy}" width="22" height="22" rx="4" fill="{fill}" stroke="{GRID}"{dash(lv)}/>'
                f'<text class="tx" x="{lx_ + 30}" y="{sy + 16}" font-size="{fs}" fill="{TEXT}">{escape(str(s["value"]) + " " + s["name"])}'
                f' · {pct(s["value"])}% · {cnt} of {n}</text>'
            )
        height = ly + 18 + per_col * 30 + 6
    label = escape(title or value_label.capitalize())
    head_text = []
    if title:
        head_text.append(
            f'<text class="tx" x="10" y="26" font-size="{fs + 4}" font-weight="600" fill="{TEXT}">{escape(title)}</text>'
        )
    for i, line in enumerate(head):
        head_text.append(f'<text class="tx2" x="10" y="{head_y + i * line_h}" fill="{TEXT2}">{escape(line)}</text>')
    out = []
    for i, (cells, h) in enumerate([*parts, (out_cells + out_legend, height)]):
        out += [
            f'<svg viewBox="0 0 {width} {h}" width="{width}" role="img" aria-label="{label}{", continued" if i else ""}" '
            f'font-size="{fs}" font-family="{FONT}" class="matrix-svg k-{kind}">',
            *([] if i else head_text),
            *cells,
            '</svg>',
        ]
    return '\n'.join(out)
