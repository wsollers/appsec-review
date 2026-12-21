"""Render the report document as ONE self-contained HTML file.

No external font, script, stylesheet or image is referenced; the stylesheet is inline and generated
from the same design tokens as the LaTeX palette. Long blocks are ``<details>``; a print stylesheet
opens them and avoids splitting boxes; the layout is a single column that reads at phone width.
Every string from the run is HTML-escaped; there is no raw HTML in the document model.
"""
from __future__ import annotations

import base64
import hashlib
import html as _stdlib_html
import json
import math

from .code_flow import role_box_kind, role_title
from .model import (
    BarChart, Block, Box, Bullets, Code, DfdDiagram, Document, Field, Fields, FlowDiagram, Heading,
    IdList, Item, Legend, Note, PageBreak, Para, PngFigure, RadarChart, Stats, Table, Timeline, Truncation,
)
from .text import clean, esc, esc_line, token
from .tokens import (
    BOX_STYLES, BoxKind, EXTRA_VERDICTS, NEUTRALS, STYLE_BY_KIND, UNKNOWN_VERDICT_COLOR,
    VERDICT_COLOR, VERDICTS, badge_text,
)

LONG_CODE_LINES = 40
LONG_TABLE_ROWS = 50
SVG_RADAR_SIZE = 420
SVG_RADAR_CENTER = 210.0
SVG_RADAR_RADIUS = 140.0
SVG_RADAR_LABEL_RADIUS = 170.0
SVG_RADAR_RINGS = (0.25, 0.5, 0.75, 1.0)
SVG_SERIES_DASH = ("", "6,3", "2,3", "8,3,2,3")


def css() -> str:
    neutral = dict(NEUTRALS)
    rules = [f":root{{--ink:#{neutral['ink']};--muted:#{neutral['muted']};--faint:#{neutral['faint']};--rule:#{neutral['rule']};"
             f"--panel:#{neutral['panel']};--brand:#{neutral['brand']};"
             "--sans:Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;"
             "--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace}"]
    for style in BOX_STYLES:
        dashed = ";--border-style:dashed" if style.dashed else ""
        rules.append(f".box[data-kind={style.kind.value}]{{--accent:#{style.accent};--fill:#{style.fill}{dashed}}}")
        rules.append(f".chip[data-kind={style.kind.value}]{{color:#{style.accent};border-color:#{style.accent}}}")
    for state, color in sorted(VERDICT_COLOR.items()):
        rules.append(f".badge[data-state={state}]{{color:#{color};border-color:#{color}}}")
    rules.append(f".badge{{color:#{UNKNOWN_VERDICT_COLOR};border-color:#{UNKNOWN_VERDICT_COLOR}}}")
    return "\n".join(rules) + "\n" + _STATIC_CSS


_STATIC_CSS = """
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#fff;color:var(--ink);font:13.5px/1.48 var(--sans);-webkit-font-smoothing:antialiased}
.page{max-width:68rem;margin:0 auto;padding:1.25rem 1.25rem 2.75rem}
a{color:inherit}
code,.mono{font-family:var(--mono);font-size:.84em;overflow-wrap:anywhere;word-break:break-word}
.muted{color:var(--muted)}
h1,h2,h3,h4{color:var(--brand);line-height:1.25;margin:0}
.cover{padding:.6rem 0 .85rem;border-bottom:1.5px solid var(--brand)}
.eyebrow{font:600 .68rem/1.2 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.cover h1{font-size:1.45rem;font-weight:700;margin:.2rem 0 .15rem;letter-spacing:-.01em}
.cover .sub{font-size:.9rem;color:var(--muted);font-family:var(--mono)}
.meta-grid{display:grid;grid-template-columns:7rem 1fr;gap:.18rem .8rem;margin-top:.65rem;padding:.45rem .6rem;
  background:var(--panel);border:1px solid var(--rule);font-size:.82rem}
.meta-grid dt{font:600 .68rem/1.35 var(--mono);letter-spacing:.05em;text-transform:uppercase;color:var(--muted);padding-top:.05rem}
.meta-grid dd{margin:0;overflow-wrap:anywhere}
.toc{margin:.8rem 0 0;padding-top:.55rem;border-top:1px solid var(--rule);font-size:.82rem}
.toc ol{list-style:none;margin:.3rem 0 0;padding:0;columns:2;column-gap:1.5rem}
.toc li{margin:.12rem 0;break-inside:avoid}
.toc li.l2{padding-left:.9rem;font-family:var(--mono);font-size:.78rem}
.toc a{text-decoration:none;color:var(--ink)}
.toc a:hover{color:var(--brand);text-decoration:underline}
h2.l1{font-size:1.15rem;font-weight:700;margin:1.65rem 0 .55rem;padding-bottom:.22rem;border-bottom:1px solid var(--brand);letter-spacing:-.01em}
h3.l2{font-size:1rem;font-weight:600;margin:1.15rem 0 .25rem}
h4.l3{font-size:.9rem;font-weight:600;margin:.85rem 0 .18rem}
h5.l4{font-size:.86rem;font-weight:600;margin:.75rem 0 .12rem;color:var(--brand)}
.hsub{color:var(--muted);font-size:.8rem;margin:0 0 .45rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr));gap:0;margin:.6rem 0;
  border-top:1px solid var(--rule);border-left:1px solid var(--rule);background:#fff}
.stat{min-width:0;background:#fff;border-right:1px solid var(--rule);border-bottom:1px solid var(--rule);
  border-left:2px solid var(--brand);border-radius:0;padding:.35rem .55rem}
.stat .k{font:600 .64rem/1.2 var(--mono);letter-spacing:.05em;text-transform:uppercase;color:var(--muted)}
.stat .v{font:700 .95rem/1.3 var(--mono);color:var(--ink);overflow-wrap:anywhere;margin-top:.1rem}
.note{color:var(--muted);font-size:.82rem;margin:.4rem 0}
.box{background:#fff;border:1px solid var(--rule);border-left:2.5px solid var(--accent);border-radius:0;
  padding:.48rem .68rem .52rem;margin:.5rem 0}
.box[data-kind=gap]{border:1px dashed var(--accent);border-left:2.5px solid var(--accent)}
.box>summary{cursor:pointer;list-style:none}
.box>summary::-webkit-details-marker{display:none}
.box>summary::after{content:"[expand]";float:right;font:500 .68rem/1.3 var(--mono);color:var(--muted)}
.box[open]>summary::after{content:"[collapse]"}
.bh{display:flex;flex-wrap:wrap;align-items:baseline;gap:.3rem .5rem;padding-bottom:.25rem;border-bottom:1px solid var(--rule)}
.bh h4{font-size:.88rem;font-weight:600;margin:0;color:var(--ink)}
.bm{width:100%;font:.74rem/1.3 var(--mono);color:var(--muted)}
.chip{display:inline-block;background:#fff;border:1px solid var(--muted);font:600 .62rem/1.2 var(--mono);
  letter-spacing:.04em;text-transform:uppercase;padding:.06rem .32rem;border-radius:1px}
.badge{display:inline-block;background:#fff;border:1px solid var(--muted);font:600 .64rem/1.2 var(--mono);
  letter-spacing:.04em;text-transform:uppercase;padding:.06rem .36rem;border-radius:1px}
.bb{margin-top:.4rem}
.bb>*:first-child{margin-top:0}
.kv{display:grid;grid-template-columns:10.5rem 1fr;gap:.1rem .75rem;font-size:.84rem;margin:.18rem 0}
.kv dt{color:var(--muted);font:500 .76rem/1.4 var(--mono)}
.kv dd{margin:0;overflow-wrap:anywhere}
.cut{color:var(--muted);font:.72rem/1.35 var(--mono)}
.cut code{font-style:normal;font-size:.72rem}
.sub-label{font:600 .68rem/1.3 var(--mono);color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin:.5rem 0 .15rem}
p.para{margin:.28rem 0;font-size:.86rem;overflow-wrap:anywhere}
ul.bl{margin:.2rem 0;padding-left:1.05rem;font-size:.84rem}
ul.bl li{margin:.1rem 0;overflow-wrap:anywhere}
ul.ids{list-style:none;margin:.1rem 0;padding:0;font-size:.78rem;font-family:var(--mono)}
ul.ids li{margin:.06rem 0}
.tw{overflow-x:auto;margin:.3rem 0}
table{border-collapse:collapse;width:100%;font-size:.8rem;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}
th{font:600 .66rem/1.3 var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--muted);background:var(--panel);
  text-align:left;padding:.24rem .45rem;border-bottom:1px solid var(--rule)}
td{padding:.22rem .45rem;vertical-align:top;border-bottom:1px solid var(--rule);overflow-wrap:anywhere}
pre.code{background:var(--panel);border:1px solid var(--rule);border-radius:0;margin:.3rem 0;padding:.45rem .6rem;overflow-x:auto;
  font:.75rem/1.42 var(--mono);white-space:pre;max-width:100%}
.code-cap{font:.7rem/1.3 var(--mono);color:var(--muted);margin-top:.3rem}
details.inner{margin:.3rem 0}
details.inner>summary{cursor:pointer;font:.75rem/1.3 var(--mono);color:var(--muted)}
.legend-row{display:grid;grid-template-columns:8rem 1fr;gap:.15rem .8rem;align-items:start;margin:.32rem 0;font-size:.84rem}
.legend-row .hexv{font:.7rem var(--mono);color:var(--muted);display:block;margin-top:.12rem}
.chart-card{background:#fff;border:1px solid var(--rule);border-radius:0;padding:.55rem .7rem;margin:.6rem 0}
.chart-head{display:flex;justify-content:space-between;align-items:baseline;gap:.5rem;margin-bottom:.45rem;
  padding-bottom:.2rem;border-bottom:1px solid var(--rule)}
.chart-head h4{font-size:.88rem;font-weight:600;margin:0;color:var(--brand)}
.chart-unit{font:.72rem var(--mono);color:var(--muted)}
.radar-wrap{display:flex;flex-wrap:wrap;gap:.8rem;align-items:flex-start}
.radar-svg-box{flex:0 0 auto;max-width:100%;margin:0 auto}
.radar-svg{display:block;max-width:100%;height:auto}
.radar-series-key{display:flex;flex-wrap:wrap;gap:.35rem .8rem;margin:.4rem 0;font-size:.78rem}
.radar-series-item{display:inline-flex;align-items:center;gap:.3rem}
.radar-swatch{display:inline-block;width:1rem;height:.18rem}
.radar-empty{padding:.55rem;border:1px dashed var(--rule);color:var(--muted);font:.8rem var(--mono);text-align:center}
.bar-row{display:grid;grid-template-columns:11rem 1fr 7rem;gap:.45rem;align-items:center;margin:.2rem 0;font-size:.78rem}
.bar-track{background:var(--panel);border:1px solid var(--rule);height:.55rem;overflow:hidden}
.bar-fill{height:100%}
.flow-card{margin:.6rem 0}
.flow-svg{display:block;width:100%;height:auto;overflow:visible}
.dfd-card{margin:.6rem 0}
.dfd-svg{display:block;max-width:100%;height:auto;margin:0 auto}
.flow-cap{margin:.35rem 0 0;font:.76rem var(--mono);color:var(--muted)}
@media (max-width:34rem){
  body{font-size:13px}.page{padding:.85rem .65rem 2rem}.cover h1{font-size:1.25rem}
  .toc ol{columns:1}
  .kv{grid-template-columns:1fr;gap:0}.kv dt{padding-top:.25rem}
  .meta-grid{grid-template-columns:1fr}.legend-row{grid-template-columns:1fr}.bar-row{grid-template-columns:1fr}
}
@media print{
  body{font-size:9.5pt}.page{max-width:none;padding:0}
  .toc a{color:inherit}
  .box,.stat,.chart-card{break-inside:avoid}
  h2.l1,h3.l2,h4.l3,h5.l4{break-after:avoid}
  h2.l1.np{break-before:page}
  .box>summary::after{display:none}
  details>*{display:block}
  details::details-content{content-visibility:visible;display:block}
  pre.code{white-space:pre-wrap;overflow:visible}
  .tw{overflow:visible}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
"""

_OPEN_ON_PRINT = ("window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach("
                  "function(d){d.setAttribute('open','')})});")


def csp_header_for_script(script_body: str) -> str:
    """Deterministic Content-Security-Policy header pinning ``script_body`` by SHA-256."""
    digest_b64 = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
    return (
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        "img-src data:; "
        f"script-src 'sha256-{digest_b64}'; "
        "form-action 'none'; "
        "base-uri 'none'"
    )


def _cut(cut: Truncation | None) -> str:
    if cut is None:
        return ""
    return f'<p class="cut">{cut.omitted} more {esc_line(cut.unit)}, sha256 <code>{esc_line(cut.sha256)}</code></p>'


def _inline_cut(cut: Truncation | None) -> str:
    if cut is None:
        return ""
    return f' <span class="cut">(+{cut.omitted} {esc_line(cut.unit)}, sha256 <code>{esc_line(cut.sha256[:16])}...</code>)</span>'


def _tone_hex(tone: str) -> str:
    neutral = dict(NEUTRALS)
    safe = token(tone)
    return neutral["brand"] if safe == "neutral" else VERDICT_COLOR.get(safe, UNKNOWN_VERDICT_COLOR)


def _badge(state: str, label: str | None = None) -> str:
    safe = token(state)
    state_attr = safe if safe in VERDICT_COLOR else "unknown"
    return f'<span class="badge" data-state="{state_attr}">{esc_line(label if label is not None else badge_text(safe))}</span>'


def _field(row: Field) -> str:
    if row.badge:
        value = _badge(row.badge, row.badge_label)
    elif row.mono:
        value = f"<code>{esc_line(row.value)}</code>"
    else:
        value = esc_line(row.value)
    return f"<dt>{esc_line(row.label)}</dt><dd>{value}{_inline_cut(row.truncation)}</dd>"


def _table(item: Table) -> str:
    head = "".join(f"<th>{esc_line(header)}</th>" for header in item.headers)
    rows = []
    for row in item.rows:
        cells = []
        for cell in row:
            if cell.badge:
                cells.append(f"<td>{_badge(cell.badge, cell.badge_label)}</td>")
            elif cell.mono:
                cells.append(f"<td><code>{esc_line(cell.text)}</code></td>")
            else:
                cells.append(f"<td>{esc_line(cell.text)}</td>")
        rows.append("<tr>" + "".join(cells) + "</tr>")
    html = f'<div class="tw"><table><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>{_cut(item.omitted)}'
    if len(item.rows) >= LONG_TABLE_ROWS:
        return f'<details class="inner"><summary>Show {len(item.rows)} rows</summary>{html}</details>'
    return html


def _item(item: Item) -> str:
    if isinstance(item, Para):
        cls = "para muted" if item.muted else "para"
        return f'<p class="{cls}">{esc(item.text)}</p>{_cut(item.truncation)}'
    if isinstance(item, Fields):
        return '<dl class="kv">' + "".join(_field(row) for row in item.rows) + "</dl>"
    if isinstance(item, Code):
        caption = f'<div class="code-cap">{esc_line(item.caption)}</div>' if item.caption else ""
        body = f'{caption}<pre class="code">{esc(item.text)}</pre>{_cut(item.truncation)}'
        if item.text.count("\n") + 1 > LONG_CODE_LINES:
            return f'<details class="inner"><summary>Show {item.text.count(chr(10)) + 1} lines</summary>{body}</details>'
        return body
    if isinstance(item, Table):
        return _table(item)
    if isinstance(item, IdList):
        ids = "".join(f"<li><code>{esc_line(identity)}</code></li>" for identity in item.ids)
        return f'<div class="sub-label">{esc_line(item.label)}</div><ul class="ids">{ids}</ul>{_cut(item.omitted)}'
    if isinstance(item, Bullets):
        entries = "".join(f"<li>{esc_line(text)}</li>" for text in item.items)
        return f'<ul class="bl">{entries}</ul>{_cut(item.omitted)}'
    raise TypeError(f"unknown item {type(item).__name__}")


def _box(box: Box) -> str:
    style = STYLE_BY_KIND[box.kind]
    chip = f'<span class="chip" data-kind="{box.kind.value}">{esc_line(box.chip or style.chip)}</span>'
    badges = " ".join(_badge(state) for state in box.badges)
    meta = f'<div class="bm">{esc_line(box.meta)}</div>' if box.meta else ""
    head = f'<div class="bh">{chip}<h4>{esc_line(box.title)}</h4>{badges}{meta}</div>'
    body = "".join(_item(item) for item in box.items)
    if box.collapsed:
        return f'<details class="box" data-kind="{box.kind.value}"><summary>{head}</summary><div class="bb">{body}</div></details>'
    return f'<section class="box" data-kind="{box.kind.value}">{head}<div class="bb">{body}</div></section>'


def _svg_point(index: int, count: int, radius: float) -> tuple[float, float]:
    angle = -math.pi / 2.0 + 2.0 * math.pi * index / count
    return SVG_RADAR_CENTER + radius * math.cos(angle), SVG_RADAR_CENTER + radius * math.sin(angle)


def _fmt_pts(points: list[tuple[float, float]]) -> str:
    return " ".join(f"{x:.2f},{y:.2f}" for x, y in points)


def _radar_chart(block: RadarChart) -> str:
    neutral = dict(NEUTRALS)
    gap_accent = STYLE_BY_KIND[BoxKind.GAP].accent
    count = len(block.axes)
    has_positive = any(val is not None and val > 0.0 for series in block.series for val in series.values)
    parts = [f'<section class="chart-card"><div class="chart-head"><h4>{esc_line(block.title)}</h4>'
             f'<span class="chart-unit">{count}-axis radar</span></div>']
    if not has_positive:
        parts.append('<div class="radar-empty">No bound radar series values &gt; 0 (Unverified Coverage Gap &mdash; never evidence of clean domains).</div>')
    if True:
        svg = [
            f'<svg class="radar-svg" width="{SVG_RADAR_SIZE}" height="{SVG_RADAR_SIZE}" '
            f'viewBox="0 0 {SVG_RADAR_SIZE} {SVG_RADAR_SIZE}" role="img" aria-label="{esc_line(block.title)}">',
            f"<title>{esc_line(block.title)}</title>",
            f"<desc>{esc_line(block.scale_note or block.caption or block.title)}</desc>",
        ]
        for ring in SVG_RADAR_RINGS:
            pts = [_svg_point(i, count, SVG_RADAR_RADIUS * ring) for i in range(count)]
            svg.append(f'<polygon points="{_fmt_pts(pts)}" fill="none" stroke="#{neutral["rule"]}" stroke-width="1"/>')
        for idx in range(count):
            sx, sy = _svg_point(idx, count, SVG_RADAR_RADIUS)
            svg.append(f'<line x1="{SVG_RADAR_CENTER:.2f}" y1="{SVG_RADAR_CENTER:.2f}" x2="{sx:.2f}" y2="{sy:.2f}" stroke="#{neutral["rule"]}" stroke-width="1"/>')
        for ring_val, ring_text in ((0.5, "0.5"), (1.0, "1.0")):
            ry = SVG_RADAR_CENTER - SVG_RADAR_RADIUS * ring_val - 3.0
            svg.append(f'<text x="{SVG_RADAR_CENTER + 4.0:.2f}" y="{ry:.2f}" fill="#{neutral["muted"]}" font-size="9" font-family="sans-serif">{ring_text}</text>')
        for s_idx, series in enumerate(block.series):
            color = _tone_hex(series.tone)
            dash = SVG_SERIES_DASH[s_idx % len(SVG_SERIES_DASH)]
            dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
            pts = [None if val is None else _svg_point(a_idx, count, SVG_RADAR_RADIUS * val)
                   for a_idx, val in enumerate(series.values)]
            if all(point is not None for point in pts):
                svg.append(f'<polygon data-series="{esc_line(series.label)}" points="{_fmt_pts(pts)}" fill="#{color}" fill-opacity="0.12" stroke="#{color}" stroke-width="2"{dash_attr}/>')
            else:
                for idx, point in enumerate(pts):
                    following = pts[(idx + 1) % count]
                    if point is not None and following is not None:
                        svg.append(f'<polyline data-series="{esc_line(series.label)}" points="{_fmt_pts([point, following])}" fill="none" stroke="#{color}" stroke-width="2"{dash_attr}/>')
            for point, val in zip(pts, series.values):
                if point is not None and val > 0.0:
                    px, py = point
                    svg.append(f'<circle cx="{px:.2f}" cy="{py:.2f}" r="3" fill="#{color}"/>')
        for a_idx, axis in enumerate(block.axes):
            is_gap_axis = any(
                ("coverage" in series.label.lower() and
                 (series.values[a_idx] is None or series.values[a_idx] < 1.0))
                or (series.displays and "gap" in series.displays[a_idx].lower())
                for series in block.series
            )
            lx, ly = _svg_point(a_idx, count, SVG_RADAR_LABEL_RADIUS)
            anchor = "end" if lx < SVG_RADAR_CENTER - 20.0 else ("start" if lx > SVG_RADAR_CENTER + 20.0 else "middle")
            label_color = gap_accent if is_gap_axis else neutral["brand"]
            suffix = " !" if is_gap_axis else ""
            svg.append(f'<text x="{lx:.2f}" y="{ly + 4.0:.2f}" text-anchor="{anchor}" fill="#{label_color}" font-size="11" font-weight="700" font-family="monospace">{esc_line(axis.key + suffix)}</text>')
        svg.append("</svg>")
        parts.append(f'<div class="radar-wrap"><div class="radar-svg-box">{"".join(svg)}</div></div>')
    swatches = [
        f'<span class="radar-series-item"><span class="radar-swatch" style="background:#{_tone_hex(s.tone)}"></span><strong>{esc_line(s.label)}</strong></span>'
        for s in block.series
    ]
    parts.append(f'<div class="radar-series-key">{"".join(swatches)}</div>')
    axis_meaning = {row.key: row.meaning for row in block.legend if row.kind == "axis"}
    headers = ["Key", "Domain"] + [series.label for series in block.series] + ["Notes"]
    head_html = "".join(f"<th>{esc_line(h)}</th>" for h in headers)
    body_rows = []
    for a_idx, axis in enumerate(block.axes):
        cells = [f"<td><code>{esc_line(axis.key)}</code></td>", f"<td>{esc_line(axis.label)}</td>"]
        for series in block.series:
            disp = ("N/A" if series.values[a_idx] is None else
                    series.displays[a_idx] if series.displays else f"{series.values[a_idx]:.2f}")
            cells.append(f"<td><code>{esc_line(disp)}</code></td>")
        note_txt = axis_meaning.get(axis.key, "")
        has_gap = "gap" in note_txt.lower() or any(series.displays and "gap" in series.displays[a_idx].lower() for series in block.series)
        cells.append(f"<td>{_badge('coverage_gap', 'Unverified Coverage Gap')} {esc_line(note_txt)}</td>" if has_gap else f"<td>{esc_line(note_txt)}</td>")
        body_rows.append("<tr>" + "".join(cells) + "</tr>")
    parts.append(f'<div class="tw"><table><thead><tr>{head_html}</tr></thead><tbody>{"".join(body_rows)}</tbody></table></div>')
    if clean(block.scale_note):
        parts.append(f'<p class="note">{esc_line(block.scale_note)}</p>')
    if block.clamped:
        parts.append(f'<p class="note">{block.clamped} value(s) fell outside 0 to 1 and were clamped.</p>')
    if clean(block.caption):
        parts.append(f'<p class="note">{esc_line(block.caption)}</p>')
    parts.append("</section>")
    return "".join(parts)


def _bar_chart(block: BarChart) -> str:
    largest = max((bar.value for bar in block.bars), default=0.0)
    parts = [f'<section class="chart-card"><div class="chart-head"><h4>{esc_line(block.title)}</h4><span class="chart-unit">{esc_line(block.unit)}</span></div>']
    if largest <= 0.0 or not block.bars:
        parts.append('<div class="radar-empty">No data</div>')
    else:
        for bar in block.bars:
            pct = min(100.0, max(0.0, 100.0 * bar.value / largest))
            parts.append(f'<div class="bar-row"><div>{esc_line(bar.label)}</div><div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:#{_tone_hex(bar.tone)}"></div></div><div><code>{esc_line(bar.display)}</code></div></div>')
    if clean(block.caption):
        parts.append(f'<p class="note">{esc_line(block.caption)}</p>')
    parts.append(_cut(block.omitted))
    parts.append("</section>")
    return "".join(parts)


def _timeline(block: Timeline) -> str:
    parts = [f'<section class="chart-card"><div class="chart-head"><h4>{esc_line(block.title)}</h4><span class="chart-unit">{block.total_ms} ms</span></div>']
    if block.total_ms <= 0 or not block.lanes:
        parts.append('<div class="radar-empty">No timing data</div>')
    else:
        rows = [
            f"<tr><td>{esc_line(lane.label)}</td><td><code>{esc_line(', '.join(f'{seg.start_ms}-{seg.end_ms}ms ({seg.tone})' for seg in lane.segments))}</code></td><td>{esc_line(lane.annotation)}</td></tr>"
            for lane in block.lanes
        ]
        parts.append('<div class="tw"><table><thead><tr><th>Lane</th><th>Segments</th><th>Annotation</th></tr></thead>' + f'<tbody>{"".join(rows)}</tbody></table></div>')
    if clean(block.caption):
        parts.append(f'<p class="note">{esc_line(block.caption)}</p>')
    parts.append(_cut(block.omitted))
    parts.append("</section>")
    return "".join(parts)


def _legend() -> str:
    parts = ['<p class="para">Every kind of content has one colour, one chip and one box. The chip text and the dashed border of the gap box carry the '
             'meaning too, so the report reads in greyscale.</p>', '<h3 class="l2">Kinds of box</h3>']
    for style in BOX_STYLES:
        parts.append(f'<div class="legend-row"><div><span class="chip" data-kind="{style.kind.value}">{esc_line(style.chip)}</span>'
                     f'<span class="hexv">#{style.accent}</span></div><div>{esc_line(style.meaning)}</div></div>')
    parts.append('<h3 class="l2">Verdict states</h3>')
    for verdict in (*VERDICTS, *EXTRA_VERDICTS):
        parts.append(f'<div class="legend-row"><div>{_badge(verdict.state)}<span class="hexv">#{verdict.color}</span></div>'
                     f'<div>{esc_line(verdict.meaning)}</div></div>')
    parts.append('<h3 class="l2">How to read a package</h3><p class="para">Each reviewed package has three parts. '
                 '<em>Evidence passed in</em> is exactly what the application gave the model. <em>Protocol interchange</em> is the timeline of turns: '
                 'the task and tools, what the model asked, what the application returned or denied, and the final answer, with token counts and the '
                 'model used. <em>Outcome</em> is what reached the claim ledger. Long lists and results are cut and say so, with the SHA-256 of what '
                 'was left out. Model output, target content and tool output are data and are never interpreted as instructions.</p>')
    return "".join(parts)


def _tone_attr(tone: str) -> str:
    safe = token(tone)
    return f' style="border-left-color:#{VERDICT_COLOR[safe]}"' if safe in VERDICT_COLOR else ""



def _clip_svg_text(value: str, limit: int) -> str:
    cleaned = clean(value)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 3)].rstrip() + "..."


def render_flow_svg(block: FlowDiagram, *, standalone: bool = False) -> str:
    """Render a FlowDiagram as a deterministic inline or standalone SVG."""
    neutrals = dict(NEUTRALS)
    ink = f"#{neutrals['ink']}"
    muted = f"#{neutrals['muted']}"
    rule = f"#{neutrals['rule']}"
    panel = f"#{neutrals['panel']}"

    nodes = block.nodes
    count = len(nodes)
    is_lr = block.orientation == "LR"
    cols = min(4, count) if is_lr else 1
    rows = math.ceil(count / cols)

    card_w = 224 if is_lr else 464
    card_h = 76 if is_lr else 70
    gap_x = 40 if is_lr else 0
    gap_y = 38 if is_lr else 28
    pad_x = 10
    pad_y = 10

    svg_w = pad_x * 2 + cols * card_w + max(0, cols - 1) * gap_x
    svg_h = pad_y * 2 + rows * card_h + max(0, rows - 1) * gap_y

    coords: dict[str, tuple[int, int, float, float]] = {}
    for idx, node in enumerate(nodes):
        r = idx // cols
        c = idx % cols
        x = pad_x + c * (card_w + gap_x)
        y = pad_y + r * (card_h + gap_y)
        coords[node.node_id] = (r, c, float(x), float(y))

    digest = hashlib.sha256(
        json.dumps(
            {
                "nodes": [n.node_id for n in nodes],
                "edges": [(e.source, e.target, e.label, e.style) for e in block.edges],
                "orientation": block.orientation,
            },
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()[:10]
    marker_prefix = f"flow-{digest}"
    aria = _clip_svg_text(block.caption or "Source-to-sink code flow diagram", 120)
    xmlns = ' xmlns="http://www.w3.org/2000/svg"'
    font_sans = "Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif"
    font_mono = "'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"

    parts: list[str] = []
    if standalone:
        parts.append('<?xml version="1.0" encoding="UTF-8"?>')
    parts.append(
        f'<svg{xmlns} role="img" aria-label="{esc_line(aria)}" '
        f'viewBox="0 0 {svg_w} {svg_h}" width="{svg_w}" height="{svg_h}" class="flow-svg">'
    )
    parts.append(f"<title>{esc_line(aria)}</title>")
    parts.append(
        "<defs>"
        f'<marker id="{marker_prefix}-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" '
        'markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">'
        f'<path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="{muted}"/>'
        "</marker>"
        "</defs>"
    )
    if standalone:
        parts.append(f'<rect x="0.5" y="0.5" width="{svg_w - 1}" height="{svg_h - 1}" fill="#FFFFFF" stroke="{rule}" stroke-width="1"/>')

    parts.append('<g class="flow-edges">')
    for edge in block.edges:
        src_r, src_c, sx, sy = coords[edge.source]
        dst_r, dst_c, dx, dy = coords[edge.target]
        dash_attr = ' stroke-dasharray="5,3"' if edge.style == "dashed" else ""
        if is_lr and src_r == dst_r and dst_c == src_c + 1:
            x1 = sx + card_w
            y1 = sy + card_h / 2
            x2 = dx - 2
            y2 = dy + card_h / 2
            d = f"M {x1:.1f} {y1:.1f} L {x2:.1f} {y2:.1f}"
            lx = (x1 + x2) / 2
            ly = y1 - 8
        elif not is_lr and dst_r == src_r + 1 and src_c == dst_c:
            x1 = sx + card_w / 2
            y1 = sy + card_h
            x2 = dx + card_w / 2
            y2 = dy - 2
            d = f"M {x1:.1f} {y1:.1f} L {x2:.1f} {y2:.1f}"
            lx = x1 + 8
            ly = (y1 + y2) / 2 + 3
        elif is_lr and dst_r == src_r + 1:
            x1 = sx + card_w / 2
            y1 = sy + card_h
            mid_y = sy + card_h + gap_y / 2
            x2 = dx + card_w / 2
            y2 = dy - 2
            d = f"M {x1:.1f} {y1:.1f} L {x1:.1f} {mid_y:.1f} L {x2:.1f} {mid_y:.1f} L {x2:.1f} {y2:.1f}"
            lx = (x1 + x2) / 2
            ly = mid_y - 5
        else:
            x1 = sx + (card_w if dx >= sx else 0)
            y1 = sy + card_h / 2
            x2 = dx + (0 if dx >= sx else card_w)
            y2 = dy + card_h / 2
            cx = (x1 + x2) / 2
            d = f"M {x1:.1f} {y1:.1f} C {cx:.1f} {y1:.1f}, {cx:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}"
            lx = cx
            ly = (y1 + y2) / 2 - 6

        parts.append(
            f'<path d="{d}" fill="none" stroke="{muted}" stroke-width="1.6"{dash_attr} '
            f'marker-end="url(#{marker_prefix}-arrow)"/>'
        )
        if edge.label:
            lbl = _clip_svg_text(edge.label, 24 if is_lr else 38)
            anchor = "start" if (not is_lr and dst_r == src_r + 1) else "middle"
            parts.append(
                f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="{anchor}" '
                f'font-family="{font_sans}" font-size="9.5" fill="{muted}">{esc_line(lbl)}</text>'
            )
    parts.append("</g>")

    label_limit = 22 if is_lr else 52
    loc_limit = 30 if is_lr else 62
    detail_limit = 31 if is_lr else 66

    parts.append('<g class="flow-nodes">')
    for node in nodes:
        _, _, x, y = coords[node.node_id]
        style = STYLE_BY_KIND[role_box_kind(node.role)]
        accent = f"#{style.accent}"
        border_dash = ' stroke-dasharray="4,2"' if node.role == "guard" else ""
        chip_txt = role_title(node.role)
        chip_w = max(38, len(chip_txt) * 5.8 + 10)

        parts.append(f'<g class="flow-node" data-role="{esc_line(node.role)}">')
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{card_w}" height="{card_h}" rx="1.5" '
            f'fill="#FFFFFF" stroke="{rule}" stroke-width="1"{border_dash}/>'
        )
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="3" height="{card_h}" fill="{accent}"/>'
        )
        parts.append(
            f'<rect x="{x + 8:.1f}" y="{y + 6:.1f}" width="{chip_w:.1f}" height="14" rx="1" '
            f'fill="#FFFFFF" stroke="{accent}" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x + 8 + chip_w / 2:.1f}" y="{y + 15.8:.1f}" text-anchor="middle" '
            f'font-family="{font_mono}" font-size="8" font-weight="700" letter-spacing="0.4" fill="{accent}">'
            f"{esc_line(chip_txt)}</text>"
        )
        title_txt = _clip_svg_text(node.label, label_limit)
        parts.append(
            f'<text x="{x + 13 + chip_w:.1f}" y="{y + 16.2:.1f}" '
            f'font-family="{font_sans}" font-size="10.2" font-weight="600" fill="{ink}">'
            f"{esc_line(title_txt)}</text>"
        )
        if node.location:
            loc_txt = _clip_svg_text(node.location, loc_limit)
            parts.append(
                f'<line x1="{x + 8:.1f}" y1="{y + 24.5:.1f}" x2="{x + card_w - 8:.1f}" y2="{y + 24.5:.1f}" '
                f'stroke="{rule}" stroke-width="0.8"/>'
            )
            parts.append(
                f'<text x="{x + 8:.1f}" y="{y + 36.5:.1f}" '
                f'font-family="{font_mono}" font-size="9" fill="{muted}">{esc_line(loc_txt)}</text>'
            )
        if node.detail:
            det_txt = _clip_svg_text(node.detail, detail_limit)
            det_y = y + (56.0 if node.location else 42.0)
            parts.append(
                f'<text x="{x + 8:.1f}" y="{det_y:.1f}" '
                f'font-family="{font_mono}" font-size="9" fill="{ink}">{esc_line(det_txt)}</text>'
            )
        parts.append("</g>")
    parts.append("</g>")
    parts.append("</svg>")
    return "\n".join(parts)


def _flow_diagram(block: FlowDiagram) -> str:
    if block.lane_badge:
        badge_lower = block.lane_badge.lower()
        badge_state = (
            "insufficient_evidence"
            if ("fallback" in badge_lower or "invariant" in badge_lower)
            else "confirmed"
        )
        badge_html = f'<span class="badge" data-state="{badge_state}">{esc_line(block.lane_badge)}</span>'
    else:
        badge_html = ""
    cap_html = (
        f'<figcaption class="flow-cap">{esc_line(block.caption)}</figcaption>'
        if block.caption
        else ""
    )
    svg = render_flow_svg(block, standalone=False)
    return (
        '<figure class="chart-card flow-card">'
        f'<div class="chart-head"><h4>Code-Flow Diagram</h4>{badge_html}</div>'
        f"{svg}{cap_html}</figure>"
    )


def _dfd_diagram(block: DfdDiagram) -> str:
    unit_html = f'<span class="chart-unit">{esc_line(block.unit)}</span>' if block.unit else ""
    cap_html = (
        f'<figcaption class="flow-cap">{esc_line(block.caption)}</figcaption>'
        if block.caption
        else ""
    )
    svg_text = block.svg.strip()
    if svg_text:
        b64 = base64.b64encode(svg_text.encode("utf-8")).decode("ascii")
        body = f'<img class="dfd-svg" src="data:image/svg+xml;base64,{b64}" alt="{esc_line(block.title)}"/>'
    else:
        body = '<div class="radar-empty">No DFD elements</div>'
    return (
        '<figure class="chart-card dfd-card">'
        f'<div class="chart-head"><h4>{esc_line(block.title)}</h4>{unit_html}</div>'
        f"{body}{cap_html}</figure>"
    )


def _block(block: Block) -> str:
    if isinstance(block, Heading):
        level = min(max(block.level, 1), 4)
        tag = {1: "h2", 2: "h3", 3: "h4", 4: "h5"}[level]
        np = " np" if block.new_page and level == 1 else ""
        sub = f'<p class="hsub">{esc_line(block.subtitle)}</p>' if block.subtitle else ""
        return f'<{tag} class="l{level}{np}" id="{esc_line(block.anchor)}">{esc_line(block.text)}</{tag}>{sub}'
    if isinstance(block, Box):
        return _box(block)
    if isinstance(block, Stats):
        cards = "".join(f'<div class="stat"{_tone_attr(stat.tone)}><div class="k">{esc_line(stat.label)}</div>'
                        f'<div class="v">{esc_line(stat.value)}</div></div>' for stat in block.items)
        return f'<div class="stats">{cards}</div>'
    if isinstance(block, Note):
        return f'<p class="note">{esc_line(block.text)}</p>'
    if isinstance(block, Legend):
        return _legend()
    if isinstance(block, RadarChart):
        return _radar_chart(block)
    if isinstance(block, BarChart):
        return _bar_chart(block)
    if isinstance(block, Timeline):
        return _timeline(block)
    if isinstance(block, FlowDiagram):
        return _flow_diagram(block)
    if isinstance(block, DfdDiagram):
        return _dfd_diagram(block)
    if isinstance(block, PageBreak):
        return ""
    if isinstance(block, PngFigure):
        return f'<figure><img src="{block.filename}" alt="{esc_line(block.title)}"></figure>'
    raise TypeError(f"unknown block {type(block).__name__}")


def render_html(document: Document) -> str:
    toc = []
    for block in document.blocks:
        if isinstance(block, Heading) and block.level <= 2:
            toc.append(f'<li class="l{block.level}"><a href="#{esc_line(block.anchor)}">{esc_line(block.text)}</a></li>')
    has_gap_section = any(
        isinstance(b, Box)
        and b.kind is BoxKind.GAP
        and any(tok in b.title.lower() for tok in ("gap", "limitation", "could not read", "quality"))
        for b in document.blocks
    )
    rendered_blocks: list[str] = []
    if document.named_gaps and not has_gap_section:
        gap_cut = (
            Truncation(
                omitted=len(document.named_gaps) - 32,
                unit="gaps",
                sha256=hashlib.sha256("\n".join(document.named_gaps).encode("utf-8")).hexdigest(),
            )
            if len(document.named_gaps) > 32
            else None
        )
        rendered_blocks.append(
            _box(
                Box(
                    kind=BoxKind.GAP,
                    title="Named coverage gaps",
                    meta=f"{len(document.named_gaps)} named gap(s)",
                    badges=("coverage_gap",),
                    items=(Bullets(items=tuple(document.named_gaps[:32]), omitted=gap_cut),),
                )
            )
        )
    rendered_blocks.extend(filter(None, (_block(block) for block in document.blocks)))
    body = "\n".join(rendered_blocks)
    title = f"{document.title} {document.run_id}"
    head_label = (
        esc_line(document.head_label.strip().capitalize())
        if document.head_label and document.head_label.strip()
        else "Ledger head"
    )
    csp_attr = _stdlib_html.escape(clean(csp_header_for_script(_OPEN_ON_PRINT)), quote=False).replace('"', "&quot;")
    return "\n".join([
        "<!doctype html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{csp_attr}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="generator" content="' + esc_line(document.renderer) + '">',
        f"<title>{esc_line(title)}</title>", f"<style>{css()}</style>", "</head>",
        '<body><div class="page">', '<header class="cover">', '<div class="eyebrow">appsec-review</div>',
        f"<h1>{esc_line(document.title)}</h1>", f'<div class="sub">{esc_line(document.subtitle)}</div>',
        '<dl class="meta-grid">', f"<dt>Run</dt><dd><code>{esc_line(document.run_id)}</code></dd>",
        f"<dt>Status</dt><dd>{_badge(document.status_tone, document.status_badge.replace('_', ' '))}</dd>",
        f"<dt>{head_label}</dt><dd><code>{esc_line(document.ledger_head)}</code></dd>",
        f"<dt>Renderer</dt><dd><code>{esc_line(document.renderer)}</code></dd>", "</dl>",
        '<nav class="toc" aria-label="Contents"><div class="eyebrow">Contents</div><ol>' + "".join(toc) + "</ol></nav>",
        "</header>", "<main>", body, "</main>", "</div>", f"<script>{_OPEN_ON_PRINT}</script>", "</body>", "</html>", "",
    ])
