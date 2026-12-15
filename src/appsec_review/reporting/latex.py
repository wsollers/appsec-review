"""Fill the LaTeX template from a report document: ``report.tex`` plus the source-date file.

The renderer writes only the *content* (escaped text inside the macros that
``containers/report/latex/template/appsec-report.cls`` defines); layout and colour live in the
template. Every string is escaped by ``text.tex``/``text.tex_mono``; no run text can open a TeX
command, and the engine runs without shell escape. Charts (``BarChart``, ``Timeline``,
``RadarChart``) are laid out here in Python; the template receives only TikZ primitives with fixed-precision coordinates.
"""
from __future__ import annotations

import math
from pathlib import Path
import re
from typing import Iterable, Sequence

from .code_flow import role_box_kind, role_title
from .model import (Bar, BarChart, Block, Box, Bullets, Code, DfdDiagram, Document, Fields, Field, FlowDiagram,
                    Heading, IdList, Item, Lane, Legend, Note, PageBreak, Para, PngFigure, RadarChart, Segment, Stats, Table,
                    Timeline, Truncation)
from .text import clean, tex, tex_code_line, tex_mono, token

escape_latex = tex
from .tokens import badge_text, BOX_STYLES, STYLE_BY_KIND, VERDICT_COLOR, VERDICTS, EXTRA_VERDICTS, BoxKind

SKELETON = "report-skeleton.tex"
PALETTE = "appsec-palette.tex"
DEFAULT_HEAD_LABEL = "ledger head"
_ASCII = re.compile(r"[^A-Za-z0-9 ._:,/-]+")


def default_template_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "containers" / "report" / "latex" / "template"


def verdict_color_name(state: str) -> str:
    return state.replace("_", "-") if state in VERDICT_COLOR else "unknown"


def badge(state: str, label: str | None = None) -> str:
    safe = token(state)
    label = label if label is not None else badge_text(safe).upper()
    return rf"\badge{{{verdict_color_name(safe)}}}{{{tex(label)}}}"


def _trunc(cut: Truncation) -> str:
    return rf"\truncnote{{{cut.omitted}}}{{{tex(cut.unit)}}}{{{cut.sha256}}}"


def _inline_cut(cut: Truncation) -> str:
    return rf"\ {{\scriptsize\itshape\muted{{(+{cut.omitted} {tex(cut.unit)}, sha256 {cut.sha256[:16]})}}}}"


def _field(row: Field) -> str:
    if row.badge:
        value = badge(row.badge, row.badge_label)
    elif row.mono:
        value = rf"\mono{{{tex_mono(row.value)}}}"
    else:
        value = tex(row.value)
    if row.truncation:
        value += _inline_cut(row.truncation)
    return rf"\kv{{{tex(row.label)}}}{{{value}}}"


def _table(item: Table) -> list[str]:
    columns = []
    for index, width in enumerate(item.widths):
        mono = any(row[index].mono for row in item.rows if index < len(row))
        columns.append(rf"{'M' if mono else 'Y'}{{\dimexpr {width:.3f}\linewidth-2\tabcolsep\relax}}")
    lines = [r"\tablestart\noindent\begin{tabular}{@{}" + "".join(columns) + r"@{}}",
             " & ".join(rf"\thead{{{tex(header)}}}" for header in item.headers) + r" \\ \midrule"]
    for row in item.rows:
        cells = []
        for cell in row:
            cells.append(rf"\cellbadge{{{badge(cell.badge, cell.badge_label)}}}" if cell.badge
                         else (tex_mono(cell.text) if cell.mono else tex(cell.text)))
        lines.append(" & ".join(cells) + r" \\")
    lines.append(r"\end{tabular}\par")
    if item.omitted:
        lines.append(_trunc(item.omitted))
    return lines


def _item(item: Item) -> list[str]:
    if isinstance(item, Para):
        text = tex(item.text)
        lines = [rf"\boxmuted{{{text}}}" if item.muted else rf"\boxpara{{{text}}}"]
        if item.truncation:
            lines.append(_trunc(item.truncation))
        return lines
    if isinstance(item, Fields):
        return [_field(row) for row in item.rows]
    if isinstance(item, Code):
        lines = [r"\begin{codebox}"]
        if item.caption:
            lines.append(rf"\codecaption{{{tex(item.caption)}}}")
        lines += [rf"\codeline{{{tex_code_line(line)}}}" for line in item.text.split("\n")] if item.text else [r"\codeline{}"]
        if item.truncation:
            lines.append(_trunc(item.truncation))
        lines.append(r"\end{codebox}")
        return lines
    if isinstance(item, Table):
        return _table(item)
    if isinstance(item, IdList):
        lines = [rf"\sublabel{{{tex(item.label)}}}"] + [rf"\idrow{{{tex_mono(identity)}}}" for identity in item.ids]
        if item.omitted:
            lines.append(_trunc(item.omitted))
        return lines
    if isinstance(item, Bullets):
        lines = [rf"\bulletitem{{{tex(text)}}}" for text in item.items]
        if item.omitted:
            lines.append(_trunc(item.omitted))
        return lines
    raise TypeError(f"unknown item {type(item).__name__}")


def _box(box: Box) -> list[str]:
    style = STYLE_BY_KIND[box.kind]
    env = "gapbox" if style.dashed else "abox"
    badges = " ".join(badge(state) for state in box.badges)
    lines = []
    first = box.items[0] if box.items else None
    if isinstance(first, Table) and len(first.rows) + TABLE_HEAD_LINES > BOX_NEEDSPACE_LINES:
        # A tabular cannot break, so keep the box title on the page that holds the table.
        lines.append(rf"\needspace{{{min(len(first.rows) + TABLE_HEAD_LINES, TABLE_NEEDSPACE_CAP)}\baselineskip}}")
    lines.append(rf"\begin{{{env}}}{{{box.kind.value}}}{{{tex(box.chip or style.chip)}}}{{{tex(box.title)}}}{{{tex(box.meta)}}}{{{badges}}}")
    for item in box.items:
        lines.extend(_item(item))
    lines.append(rf"\end{{{env}}}")
    return lines


BOX_NEEDSPACE_LINES = 8  # the abox style's own \needspace
TABLE_HEAD_LINES = 4
TABLE_NEEDSPACE_CAP = 30


def _tone_color(tone: str) -> str:
    return f"verdict-{verdict_color_name(token(tone))}" if token(tone) in VERDICT_COLOR else "brand"


def _stats(block: Stats) -> list[str]:
    lines: list[str] = []
    cards = [rf"\statcard{{{tex(stat.label)}}}{{{tex(stat.value)}}}{{{_tone_color(stat.tone)}}}" for stat in block.items]
    for start in range(0, len(cards), 4):
        row = cards[start:start + 4]
        lines.append(r"\statrow{" + r"\hfill ".join(row) + "}")
    return lines


# Chart geometry. x is a fraction of \linewidth, y is in millimetres downwards; TeX only draws.
BAR_LABEL_END = 0.255
BAR_X0 = 0.27
BAR_W = 0.58
BAR_ROW = 5.0
BAR_H = 3.2
BAR_LABEL_CHARS = 32
VALUE_CHARS = 24
MIN_BAR_W = 0.003

TL_LABEL_END = 0.195
TL_X0 = 0.205
TL_W = 0.645
TL_AXIS = 4.5
TL_ROW = 6.0
TL_H = 3.6
TL_LABEL_CHARS = 25
MIN_SEG_W = 0.004
SEG_TEXT_MIN_W = 0.06
SEG_CHAR_W = 0.0072
TICK_TARGET = 6
_TICK_STEPS_MS = (1, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 15_000, 30_000, 60_000, 120_000,
                  300_000, 600_000, 900_000, 1_800_000, 3_600_000, 7_200_000, 10_800_000, 21_600_000, 43_200_000, 86_400_000)


def _n(value: float) -> str:
    text = f"{value:.3f}"
    return "0.000" if text == "-0.000" else text


def _pt(x: float, y: float) -> str:
    return f"({_n(x)},{_n(y)})"


def _fit(text: str, limit: int) -> str:
    """Cleaned text cut to ``limit`` characters with an ellipsis, so a label fits its column.

    A short trailing ``(...)`` qualifier, such as an attempt marker, survives the cut so that
    otherwise identical labels stay distinguishable.
    """
    cleaned = clean(text)
    if len(cleaned) <= limit:
        return cleaned
    head, sep, tail = cleaned.rpartition(" (")
    if sep and head and tail.endswith(")") and len(tail) + 3 <= limit // 2:
        suffix = sep + tail
        return head[:max(limit - len(suffix) - 1, 0)].rstrip() + "\u2026" + suffix
    return cleaned[:max(limit - 1, 0)].rstrip() + "\u2026"


def _magnitude(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    number = float(value)
    return number if math.isfinite(number) and number > 0 else 0.0


def _chart_open(title: str, unit: str) -> list[str]:
    return [rf"\begin{{reportchart}}{{{tex(title)}}}{{{tex(unit)}}}"]


def _chart_close(caption: str, omitted: Truncation | None) -> list[str]:
    lines = [rf"\chartcaption{{{tex(caption)}}}"] if clean(caption) else []
    if omitted:
        lines.append(_trunc(omitted))
    lines.append(r"\end{reportchart}")
    return lines


def bar_geometry(bars: Sequence[Bar]) -> list[tuple[float, float]] | None:
    """(x0, x1) of each bar, scaled to the largest value; ``None`` when there is nothing to draw."""
    values = [_magnitude(bar.value) for bar in bars]
    largest = max(values, default=0.0)
    if largest <= 0:
        return None
    spans = []
    for value in values:
        width = value / largest * BAR_W
        if value > 0:
            width = max(width, MIN_BAR_W)
        spans.append((BAR_X0, BAR_X0 + width))
    return spans


def _bar_chart(block: BarChart) -> list[str]:
    lines = _chart_open(block.title, block.unit)
    spans = bar_geometry(block.bars)
    if spans is None:
        lines.append(r"\chartempty{No data}")
        return lines + _chart_close(block.caption, block.omitted)
    bottom = -BAR_ROW * len(block.bars)
    lines += [r"\noindent\begin{tikzpicture}[x=\linewidth,y=1mm]",
              rf"\useasboundingbox {_pt(0, 0)} rectangle {_pt(1, bottom)};"]
    labels, values = [], []
    for index, (bar, (x0, x1)) in enumerate(zip(block.bars, spans)):
        middle = -BAR_ROW * index - BAR_ROW / 2
        top, low = middle + BAR_H / 2, middle - BAR_H / 2
        lines.append(rf"\fill[charttrack] {_pt(BAR_X0, top)} rectangle {_pt(BAR_X0 + BAR_W, low)};")
        if x1 > x0:
            lines.append(rf"\fill[chartbar,fill={_tone_color(bar.tone)}] {_pt(x0, top)} rectangle {_pt(x1, low)};")
        labels.append(rf"\node[chartlabel] at {_pt(0, middle)} {{{tex(_fit(bar.label, BAR_LABEL_CHARS))}}};")
        values.append(rf"\node[chartvalue] at {_pt(x1 + 0.008, middle)} {{{tex(_fit(bar.display, VALUE_CHARS))}}};")
    lines += [r"\begin{scope}", rf"\clip {_pt(0, 0)} rectangle {_pt(BAR_LABEL_END, bottom)};", *labels, r"\end{scope}",
              r"\begin{scope}", rf"\clip {_pt(BAR_X0, 0)} rectangle {_pt(1, bottom)};", *values, r"\end{scope}",
              r"\end{tikzpicture}"]
    return lines + _chart_close(block.caption, block.omitted)


def timeline_ticks(total_ms: int) -> list[int]:
    """Round tick positions from 0 to at most ``total_ms``, at most ``TICK_TARGET`` intervals."""
    if total_ms <= 0:
        return []
    step = next((step for step in _TICK_STEPS_MS if total_ms / step <= TICK_TARGET), None)
    if step is None:
        day = _TICK_STEPS_MS[-1]
        step = day * math.ceil(total_ms / TICK_TARGET / day)
    return [index * step for index in range(int(total_ms // step) + 1)]


def tick_label(ms: int) -> str:
    from .telemetry.format import duration  # deferred: the telemetry package imports the reporting model
    return "0" if ms == 0 else duration(ms)


def segment_span(segment: Segment, total_ms: int) -> tuple[float, float]:
    """(x0, x1) of a segment clamped to the axis; a zero-width segment becomes a minimum-width marker."""
    start = max(0, min(segment.start_ms, total_ms))
    end = max(start, min(segment.end_ms, total_ms))
    x0 = TL_X0 + start / total_ms * TL_W
    x1 = TL_X0 + end / total_ms * TL_W
    if x1 - x0 < MIN_SEG_W:
        centre = (x0 + x1) / 2
        x0 = min(max(centre - MIN_SEG_W / 2, TL_X0), TL_X0 + TL_W - MIN_SEG_W)
        x1 = x0 + MIN_SEG_W
    return x0, x1


def _timeline(block: Timeline) -> list[str]:
    lines = _chart_open(block.title, duration_label(block.total_ms))
    if block.total_ms <= 0 or not block.lanes:
        lines.append(r"\chartempty{No timing data}")
        return lines + _chart_close(block.caption, block.omitted)
    total = block.total_ms
    bottom = -TL_AXIS - TL_ROW * len(block.lanes)
    lines += [r"\noindent\begin{tikzpicture}[x=\linewidth,y=1mm]",
              rf"\useasboundingbox {_pt(0, 0)} rectangle {_pt(1, bottom)};"]
    rows = [(-TL_AXIS - TL_ROW * index - TL_ROW / 2, lane) for index, lane in enumerate(block.lanes)]
    for middle, _ in rows:
        lines.append(rf"\fill[charttrack] {_pt(TL_X0, middle + TL_H / 2)} rectangle {_pt(TL_X0 + TL_W, middle - TL_H / 2)};")
    for tick in timeline_ticks(total):
        x = TL_X0 + tick / total * TL_W
        lines.append(rf"\draw[chartgrid] {_pt(x, -TL_AXIS + 0.6)} -- {_pt(x, bottom)};")
        lines.append(rf"\node[charttick] at {_pt(x, -TL_AXIS + 1.2)} {{{tex(tick_label(tick))}}};")
    labels, notes = [], []
    for middle, lane in rows:
        top, low = middle + TL_H / 2, middle - TL_H / 2
        for segment in lane.segments:
            x0, x1 = segment_span(segment, total)
            lines.append(rf"\fill[chartbar,fill={_tone_color(segment.tone)}] {_pt(x0, top)} rectangle {_pt(x1, low)};")
            chars = int((x1 - x0 - 0.008) / SEG_CHAR_W)
            if x1 - x0 >= SEG_TEXT_MIN_W and chars >= 3 and clean(segment.label):
                lines += [r"\begin{scope}", rf"\clip {_pt(x0, top)} rectangle {_pt(x1, low)};",
                          rf"\node[chartseg] at {_pt(x0 + 0.004, middle)} {{{tex(_fit(segment.label, chars))}}};",
                          r"\end{scope}"]
        labels.append(rf"\node[chartlabel] at {_pt(0, middle)} {{{tex(_fit(lane.label, TL_LABEL_CHARS))}}};")
        notes.append(rf"\node[chartnote] at {_pt(TL_X0 + TL_W + 0.012, middle)} {{{tex(_fit(lane.annotation, VALUE_CHARS))}}};")
    lines += [r"\begin{scope}", rf"\clip {_pt(0, 0)} rectangle {_pt(TL_LABEL_END, bottom)};", *labels, r"\end{scope}",
              r"\begin{scope}", rf"\clip {_pt(TL_X0 + TL_W, 0)} rectangle {_pt(1, bottom)};", *notes, r"\end{scope}",
              r"\end{tikzpicture}"]
    return lines + _chart_close(block.caption, block.omitted)


# Radar chart geometry: an isotropic millimetre frame centred on the origin; axis 0 points up and the
# axes follow clockwise. Rings are polygons through the axes, not circles, so the grid reads as a web.
RADAR_R = 30.0
RADAR_KEY_R = RADAR_R + 4.0
RADAR_MARGIN = 9.0
RADAR_RINGS = (0.25, 0.5, 0.75, 1.0)
RADAR_RING_LABELS = ((0.5, "0.5"), (1.0, "1.0"))
RADAR_LINE_STYLES = ("solid", "dashed", "dotted", "densely dashdotted")   # one per series, so greyscale reads
RADAR_MARKER_R = 0.7
RADAR_KEY_CHARS = 4
RADAR_LABEL_CHARS = 36
RADAR_MEANING_CHARS = 160
RADAR_DISPLAY_CHARS = 24


def radar_point(index: int, count: int, radius: float) -> tuple[float, float]:
    """Cartesian point of axis ``index`` of ``count`` at ``radius`` millimetres from the centre."""
    angle = math.pi / 2 - 2 * math.pi * index / count
    return radius * math.cos(angle), radius * math.sin(angle)


def radar_ring_label_point(count: int, radius: float) -> tuple[float, float]:
    """A point on the bisector between the last and the first axis (upper left), where no spoke runs."""
    angle = math.pi / 2 + math.pi / count
    return radius * math.cos(angle), radius * math.sin(angle)


def _radar_polygon(points: Iterable[tuple[float, float]]) -> str:
    return " -- ".join(_pt(x, y) for x, y in points) + " -- cycle"


def radar_line_style(index: int) -> str:
    return RADAR_LINE_STYLES[index % len(RADAR_LINE_STYLES)]


def _radar_legend(block: RadarChart) -> list[str]:
    series_index = {row.label: index for index, row in enumerate(block.series)}
    axis_index = {axis.key: index for index, axis in enumerate(block.axes)}
    lines: list[str] = []
    for row in block.legend:
        label = tex(_fit(row.label, RADAR_LABEL_CHARS))
        meaning = tex(_fit(row.meaning, RADAR_MEANING_CHARS))
        index = series_index.get(row.key) if row.kind == "series" else None
        if index is not None:
            lines.append(rf"\radarseriesrow{{{_tone_color(block.series[index].tone)}}}{{{radar_line_style(index)}}}"
                         rf"{{{label}}}{{{meaning}}}")
            continue
        values = ""
        position = axis_index.get(row.key) if row.kind == "axis" else None
        if position is not None:
            shown = []
            for series in block.series:
                display = ("N/A" if series.values[position] is None else
                           series.displays[position] if series.displays else f"{series.values[position]:g}")
                shown.append(f"{_fit(series.label, RADAR_LABEL_CHARS)} {_fit(display, RADAR_DISPLAY_CHARS)}")
            values = tex("; ".join(shown))
        lines.append(rf"\radarkeyrow{{{tex(_fit(row.key, RADAR_KEY_CHARS))}}}{{{label}}}{{{meaning}}}{{{values}}}")
    return lines


def _radar_chart(block: RadarChart) -> list[str]:
    lines = _chart_open(block.title, "")
    count = len(block.axes)
    if not any(value is not None and value > 0 for row in block.series for value in row.values):
        unknown = any(value is None for row in block.series for value in row.values)
        lines.append(r"\chartempty{N/A: unknown metrics; known values are zero}" if unknown else
                     r"\chartempty{All measured values are zero}")
        lines += _radar_legend(block)
        if clean(block.scale_note):
            lines.append(rf"\chartcaption{{{tex(block.scale_note)}}}")
        return lines + _chart_close(block.caption, None)
    extent = RADAR_KEY_R + RADAR_MARGIN
    lines += [r"\noindent\makebox[\linewidth]{\begin{tikzpicture}[x=1mm,y=1mm]",
              rf"\useasboundingbox {_pt(-extent, -extent)} rectangle {_pt(extent, extent)};"]
    for ring in RADAR_RINGS:
        lines.append(rf"\draw[chartring] {_radar_polygon(radar_point(i, count, RADAR_R * ring) for i in range(count))};")
    for index in range(count):
        lines.append(rf"\draw[chartspoke] {_pt(0, 0)} -- {_pt(*radar_point(index, count, RADAR_R))};")
    for ring, label in RADAR_RING_LABELS:
        lines.append(rf"\node[chartnote,anchor=east] at {_pt(*radar_ring_label_point(count, RADAR_R * ring))} {{{label}}};")
    for index, row in enumerate(block.series):
        color = _tone_color(row.tone)
        points = [None if value is None else radar_point(axis, count, RADAR_R * value)
                  for axis, value in enumerate(row.values)]
        if all(point is not None for point in points):
            polygon = _radar_polygon(points)
            lines.append(rf"\fill[{color},radarfill] {polygon};")
            lines.append(rf"\draw[{color},radarline,{radar_line_style(index)}] {polygon};")
        else:
            for axis, point in enumerate(points):
                following = points[(axis + 1) % count]
                if point is not None and following is not None:
                    lines.append(rf"\draw[{color},radarline,{radar_line_style(index)}] "
                                 rf"{_pt(*point)} -- {_pt(*following)};")
        lines += [rf"\fill[{color}] {_pt(*point)} circle ({_n(RADAR_MARKER_R)});"
                  for point, value in zip(points, row.values) if point is not None and value > 0]
    for index, axis in enumerate(block.axes):
        lines.append(rf"\node[chartkey] at {_pt(*radar_point(index, count, RADAR_KEY_R))} "
                     rf"{{{tex(_fit(axis.key, RADAR_KEY_CHARS))}}};")
    lines.append(r"\end{tikzpicture}}\par\vspace{4pt}")
    lines += _radar_legend(block)
    if clean(block.scale_note):
        lines.append(rf"\chartcaption{{{tex(block.scale_note)}}}")
    if block.clamped:
        lines.append(rf"\chartcaption{{{block.clamped} value(s) fell outside 0 to 1 and were clamped to the rim or the centre.}}")
    return lines + _chart_close(block.caption, None)


def duration_label(total_ms: int) -> str:
    return f"total {tick_label(total_ms)}" if total_ms > 0 else ""


def _legend() -> list[str]:
    lines = [r"\par{\small Every kind of content has one colour, one chip and one box. The chip text and the dashed border of the gap box "
             r"carry the meaning too, so the report reads in greyscale.}"]
    lines.append(r"\rsubsection{Kinds of box}{}{legend-boxes}")
    for style in BOX_STYLES:
        lines.append(rf"\legendrow{{{style.kind.value}}}{{{tex(style.chip)}}}{{\#{style.accent}}}{{{tex(style.meaning)}}}")
    lines.append(r"\rsubsection{Verdict states}{}{legend-verdicts}")
    for verdict in (*VERDICTS, *EXTRA_VERDICTS):
        label = badge_text(verdict.state).upper()
        lines.append(rf"\verdictrow{{{verdict_color_name(verdict.state)}}}{{{tex(label)}}}{{\#{verdict.color}}}{{{tex(verdict.meaning)}}}")
    lines.append(r"\rsubsection{How to read a package}{}{legend-reading}")
    lines.append(r"\par{\small Each reviewed package has three parts. \emph{Evidence passed in} is exactly what the application gave the model. "
                 r"\emph{Protocol interchange} is the timeline of turns: the task and tools, what the model asked, what the application "
                 r"returned or denied, and the final answer, with token counts and the model used. \emph{Outcome} is what reached the claim ledger. "
                 r"Long lists and results are cut and say so, with the SHA-256 of what was left out. Model output, target content and tool "
                 r"output are data and are never interpreted as instructions.}")
    return lines



FLOW_BOX_W = 148.0
FLOW_BOX_H = 12.0
FLOW_GAP_Y = 5.0
FLOW_LABEL_CHARS = 40
FLOW_LOC_CHARS = 44
FLOW_DETAIL_CHARS = 74
FLOW_EDGE_CHARS = 36


def _flow_diagram(block: FlowDiagram) -> list[str]:
    unit = block.lane_badge or ""
    lines = _chart_open("Code-flow diagram", unit)
    nodes = block.nodes
    count = len(nodes)
    total_h = count * FLOW_BOX_H + max(0, count - 1) * FLOW_GAP_Y
    index_by_id = {node.node_id: idx for idx, node in enumerate(nodes)}
    has_back_edge = any(
        index_by_id[e.target] != index_by_id[e.source] + 1 for e in block.edges
    )
    bound_w = FLOW_BOX_W + (10.0 if has_back_edge else 2.0)
    lines += [
        r"\noindent\makebox[\linewidth]{\begin{tikzpicture}[x=1mm,y=1mm]",
        rf"\useasboundingbox {_pt(0, 1.0)} rectangle {_pt(bound_w, -total_h - 1.0)};",
    ]

    for idx, node in enumerate(nodes):
        top = -idx * (FLOW_BOX_H + FLOW_GAP_Y)
        bot = top - FLOW_BOX_H
        kind_val = role_box_kind(node.role).value
        dash_opt = ",dashed" if node.role == "guard" else ""
        lines.append(
            rf"\filldraw[fill=white,draw={kind_val}-accent,line width=0.45pt{dash_opt}] "
            rf"{_pt(0, top)} rectangle {_pt(FLOW_BOX_W, bot)};"
        )
        lines.append(
            rf"\fill[{kind_val}-accent] "
            rf"{_pt(0, top)} rectangle {_pt(1.1, bot)};"
        )
        lines.append(
            rf"\draw[draw={kind_val}-accent,line width=0.4pt] "
            rf"{_pt(2.4, top - 1.3)} rectangle {_pt(20.4, top - 4.7)};"
        )
        chip = tex(role_title(node.role))
        lines.append(
            rf"\node[anchor=center,text={kind_val}-accent,font=\ttfamily\bfseries\fontsize{{5.8}}{{6.8}}\selectfont] "
            rf"at {_pt(11.4, top - 3.0)} {{{chip}}};"
        )
        lbl = tex(_fit(node.label, FLOW_LABEL_CHARS))
        lines.append(
            rf"\node[anchor=west,text=ink,font=\sffamily\bfseries\fontsize{{7.3}}{{8.6}}\selectfont] "
            rf"at {_pt(22.2, top - 3.0)} {{{lbl}}};"
        )
        if node.location:
            loc = tex_mono(_fit(node.location, FLOW_LOC_CHARS))
            lines.append(
                rf"\node[anchor=east,text=muted,font=\ttfamily\fontsize{{6.4}}{{7.8}}\selectfont] "
                rf"at {_pt(FLOW_BOX_W - 2.2, top - 3.0)} {{{loc}}};"
            )
        if node.detail:
            det = tex_mono(_fit(node.detail, FLOW_DETAIL_CHARS))
            lines.append(
                rf"\node[anchor=west,text=ink,font=\ttfamily\fontsize{{6.6}}{{7.8}}\selectfont] "
                rf"at {_pt(2.6, top - 8.5)} {{{det}}};"
            )

    mid_x = FLOW_BOX_W / 2.0
    for edge in block.edges:
        s_idx = index_by_id[edge.source]
        t_idx = index_by_id[edge.target]
        dash_opt = ",dashed" if edge.style == "dashed" else ""
        if t_idx == s_idx + 1:
            y1 = -s_idx * (FLOW_BOX_H + FLOW_GAP_Y) - FLOW_BOX_H
            y2 = -t_idx * (FLOW_BOX_H + FLOW_GAP_Y)
            lines.append(
                rf"\draw[-stealth,line width=0.65pt,draw=muted{dash_opt}] {_pt(mid_x, y1)} -- {_pt(mid_x, y2)};"
            )
            if edge.label:
                elbl = tex(_fit(edge.label, FLOW_EDGE_CHARS))
                lines.append(
                    rf"\node[anchor=west,text=muted,font=\sffamily\fontsize{{6.4}}{{8}}\selectfont] "
                    rf"at {_pt(mid_x + 2.0, (y1 + y2) / 2.0)} {{{elbl}}};"
                )
        else:
            sy = -s_idx * (FLOW_BOX_H + FLOW_GAP_Y) - FLOW_BOX_H / 2.0
            ty = -t_idx * (FLOW_BOX_H + FLOW_GAP_Y) - FLOW_BOX_H / 2.0
            rx = FLOW_BOX_W + 5.5
            lines.append(
                rf"\draw[-stealth,line width=0.6pt,draw=muted{dash_opt}] "
                rf"{_pt(FLOW_BOX_W, sy)} -- {_pt(rx, sy)} -- {_pt(rx, ty)} -- {_pt(FLOW_BOX_W, ty)};"
            )

    lines.append(r"\end{tikzpicture}}\par")
    return lines + _chart_close(block.caption or "", None)


_DFD_STRUCTURAL_KINDS = frozenset({"process", "subsystem"})


def _dfd_diagram(block: DfdDiagram) -> list[str]:
    lines = _chart_open(block.title, block.unit)
    if not block.nodes:
        lines.append(r"\chartempty{No DFD elements}")
        return lines + _chart_close(block.caption, None)

    width = max(120.0, float(block.width))
    height = max(80.0, float(block.height))
    # A4 portrait text area is 168mm wide; keep rendered chart <= 185mm tall so it never overflows a page.
    if height / width > 185.0 / 168.0:
        open_box = r"\noindent\makebox[\linewidth][c]{\resizebox{!}{185mm}{\begin{tikzpicture}[x=1pt,y=-1pt]"
        close_box = r"\end{tikzpicture}}}\par"
    else:
        open_box = r"\noindent\resizebox{\linewidth}{!}{\begin{tikzpicture}[x=1pt,y=-1pt]"
        close_box = r"\end{tikzpicture}}\par"

    lines += [
        open_box,
        rf"\useasboundingbox {_pt(0.0, 0.0)} rectangle {_pt(width, height)};",
        rf"\fill[white] {_pt(0.0, 0.0)} rectangle {_pt(width, height)};",
    ]

    for bnd in block.boundaries:
        is_structural = bnd.kind in _DFD_STRUCTURAL_KINDS
        fill_col = "provenance-fill" if is_structural else "gap-fill"
        draw_col = "provenance-accent" if is_structural else "gap-accent"
        lines.append(
            rf"\filldraw[fill={fill_col},fill opacity=0.35,draw={draw_col},line width=0.9pt,dashed,rounded corners=5pt] "
            rf"{_pt(bnd.x, bnd.y)} rectangle {_pt(bnd.x + bnd.width, bnd.y + bnd.height)};"
        )
        hdr_lines = bnd.header_lines or (f"[{bnd.kind.upper()}] {bnd.label}",)
        max_chars = max(16, int((bnd.width - 16.0) / 5.2))
        for idx, hdr in enumerate(hdr_lines[:2]):
            hy = bnd.y + 11.0 + idx * 11.0
            lines.append(
                rf"\node[anchor=west,inner sep=0pt,text={draw_col},font=\sffamily\bfseries\fontsize{{8}}{{9.5}}\selectfont] "
                rf"at {_pt(bnd.x + 8.0, hy)} {{{tex(_fit(hdr, max_chars))}}};"
            )

    for edge in block.edges:
        if len(edge.points) < 2:
            continue
        stroke_col = "gap-accent" if edge.crosses_boundary else "muted"
        dash_opt = ",dashed" if edge.crosses_boundary else ""
        pts_tex = " -- ".join(_pt(px, py) for px, py in edge.points)
        lines.append(
            rf"\draw[-stealth,draw={stroke_col},line width=0.95pt{dash_opt}] {pts_tex};"
        )
        raw_lbl = edge.label.strip()
        if edge.stride_letters:
            stride_tag = "/".join(edge.stride_letters)
            raw_lbl = f"{raw_lbl} [{stride_tag}]" if raw_lbl else f"[{stride_tag}]"
        if raw_lbl:
            cw = edge.callout_width if edge.callout_width > 12.0 else min(168.0, max(42.0, len(raw_lbl) * 5.0 + 12.0))
            ch = edge.callout_height if edge.callout_height > 10.0 else 16.0
            max_lbl_chars = max(10, int((cw - 8.0) / 4.8))
            lx0 = edge.label_x - cw / 2.0
            ly0 = edge.label_y - ch / 2.0
            lines.append(
                rf"\filldraw[fill=white,fill opacity=0.94,draw={stroke_col},line width=0.45pt,rounded corners=2.5pt] "
                rf"{_pt(lx0, ly0)} rectangle {_pt(lx0 + cw, ly0 + ch)};"
            )
            lines.append(
                rf"\node[anchor=center,inner sep=0pt,text=ink,font=\sffamily\fontsize{{7.2}}{{8.6}}\selectfont] "
                rf"at {_pt(edge.label_x, edge.label_y)} {{{tex(_fit(raw_lbl, max_lbl_chars))}}};"
            )

    for node in block.nodes:
        x, y, w, h = node.x, node.y, node.width, node.height
        if node.kind == "external_entity":
            lines.append(
                rf"\filldraw[fill=evidence-fill,draw=evidence-accent,line width=1.1pt] "
                rf"{_pt(x, y)} rectangle {_pt(x + w, y + h)};"
            )
            sub_txt = "EXTERNAL ENTITY"
            accent = "evidence-accent"
        elif node.kind == "data_store":
            lines.append(
                rf"\fill[feedback-fill] {_pt(x, y)} rectangle {_pt(x + w, y + h)};"
            )
            lines.append(
                rf"\draw[draw=feedback-accent,line width=1.35pt] {_pt(x, y)} -- {_pt(x + w, y)};"
            )
            lines.append(
                rf"\draw[draw=feedback-accent,line width=1.35pt] {_pt(x, y + h)} -- {_pt(x + w, y + h)};"
            )
            sub_txt = "DATA STORE"
            accent = "feedback-accent"
        else:
            lines.append(
                rf"\filldraw[fill=result-fill,draw=result-accent,line width=1.1pt,rounded corners=7pt] "
                rf"{_pt(x, y)} rectangle {_pt(x + w, y + h)};"
            )
            sub_txt = "PROCESS"
            accent = "result-accent"

        cx = x + w / 2.0
        cy = y + h / 2.0
        max_node_chars = max(10, int((w - 14.0) / 5.4))
        title_y = cy - 6.0 if node.stride_letters else cy - 3.5
        sub_y = cy + 6.5 if node.stride_letters else cy + 8.5
        lines.append(
            rf"\node[anchor=center,inner sep=0pt,text=ink,font=\sffamily\bfseries\fontsize{{8.8}}{{10.5}}\selectfont] "
            rf"at {_pt(cx, title_y)} {{{tex(_fit(node.label, max_node_chars))}}};"
        )
        if h >= 34.0:
            lines.append(
                rf"\node[anchor=center,inner sep=0pt,text={accent},font=\sffamily\bfseries\fontsize{{6.4}}{{7.6}}\selectfont] "
                rf"at {_pt(cx, sub_y)} {{{tex(sub_txt)}}};"
            )
        if node.stride_letters and h >= 48.0:
            stride_str = " ".join(node.stride_letters)
            count_sfx = f" ({node.threat_count})" if node.threat_count > 0 else ""
            lines.append(
                rf"\node[anchor=center,inner sep=1.2pt,fill=claim-fill,draw=claim-accent,line width=0.4pt,"
                rf"rounded corners=1.8pt,text=claim-accent,font=\ttfamily\bfseries\fontsize{{6.2}}{{7.2}}\selectfont] "
                rf"at {_pt(cx, y + h - 8.5)} {{{tex_mono(stride_str + count_sfx)}}};"
            )

    lines.append(close_box)
    return lines + _chart_close(block.caption, None)


def _block(block: Block) -> list[str]:
    if isinstance(block, Heading):
        command = {1: r"\rsection", 2: r"\rsubsection", 3: r"\rsubsubsection", 4: r"\rminor"}.get(block.level, r"\rminor")
        lines = [r"\clearpage"] if block.new_page else []
        lines.append(rf"{command}{{{tex(block.text)}}}{{{tex(block.subtitle)}}}{{{clean(block.anchor)}}}")
        return lines
    if isinstance(block, Box):
        return _box(block)
    if isinstance(block, Stats):
        return _stats(block)
    if isinstance(block, Note):
        return [rf"\par{{\small\muted{{{tex(block.text)}}}}}"]
    if isinstance(block, Legend):
        return _legend()
    if isinstance(block, PageBreak):
        return [r"\clearpage"]
    if isinstance(block, PngFigure):
        return [rf"\noindent\includegraphics[width=\linewidth,height=0.78\textheight,keepaspectratio]{{{block.filename}}}\par"]
    if isinstance(block, BarChart):
        return _bar_chart(block)
    if isinstance(block, Timeline):
        return _timeline(block)
    if isinstance(block, RadarChart):
        return _radar_chart(block)
    if isinstance(block, FlowDiagram):
        return _flow_diagram(block)
    if isinstance(block, DfdDiagram):
        return _dfd_diagram(block)
    raise TypeError(f"unknown block {type(block).__name__}")


_TECHNICAL_PREAMBLE = r"""%% High-density technical engineering typography overrides
\linespread{1.05}
\setlength{\parskip}{3pt plus 0.5pt}
\titlespacing*{\section}{0pt}{14pt}{4pt}
\titlespacing*{\subsection}{0pt}{10pt}{2pt}
\titlespacing*{\subsubsection}{0pt}{8pt}{1.5pt}
\renewcommand{\chip}[2]{\tcbox[on line,nobeforeafter,size=fbox,arc=0.5pt,boxrule=0.45pt,boxsep=0pt,
  left=2.6pt,right=2.6pt,top=1.3pt,bottom=1.3pt,colback=white,colframe=#1-accent,colupper=#1-accent,
  fontupper=\ttfamily\fontsize{6.2}{7}\selectfont\bfseries]{#2}}
\renewcommand{\badge}[2]{\tcbox[on line,nobeforeafter,size=fbox,arc=0.5pt,boxrule=0.45pt,boxsep=0pt,
  left=2.8pt,right=2.8pt,top=1.3pt,bottom=1.3pt,colback=white,colframe=verdict-#1,colupper=verdict-#1,
  fontupper=\ttfamily\fontsize{6.2}{7}\selectfont\bfseries]{#2}}
\renewcommand{\statcard}[3]{\begin{minipage}[t]{0.238\linewidth}\begin{tcolorbox}[enhanced,colback=white,colframe=rule,
  boxrule=0.4pt,arc=0pt,outer arc=0pt,left=5pt,right=4pt,top=3.5pt,bottom=3.5pt,before skip=0pt,after skip=0pt,
  borderline west={1.6pt}{0pt}{#3}]{\ttfamily\fontsize{6.2}{7.5}\selectfont\bfseries\color{muted}\MakeUppercase{#1}}\par\vspace{0.5pt}%
  {\ttfamily\fontsize{9.2}{11}\selectfont\bfseries\color{ink}#2}\end{tcolorbox}\end{minipage}}
\RenewDocumentEnvironment{abox}{m m m m m}{\par\needspace{6\baselineskip}\begin{tcolorbox}[enhanced jigsaw,breakable,
  colback=white,colframe=rule,boxrule=0.4pt,arc=0pt,outer arc=0pt,borderline west={1.8pt}{0pt}{#1-accent},
  left=7pt,right=6pt,top=4.5pt,bottom=4.5pt,before skip=4.5pt,after skip=4.5pt,fontupper=\small,parskip=1.5pt,
  before upper={\setlength{\parskip}{1.5pt}\raggedright\boxhead{#1}{#2}{#3}{#4}{#5}}]}{\end{tcolorbox}}
\RenewDocumentEnvironment{gapbox}{m m m m m}{\par\needspace{6\baselineskip}\begin{tcolorbox}[enhanced jigsaw,breakable,
  colback=white,colframe=#1-accent,boxrule=0.5pt,frame style={dashed},arc=0pt,outer arc=0pt,
  borderline west={1.8pt}{0pt}{#1-accent},left=7pt,right=6pt,top=4.5pt,bottom=4.5pt,before skip=4.5pt,after skip=4.5pt,
  fontupper=\small,parskip=1.5pt,before upper={\setlength{\parskip}{1.5pt}\raggedright\boxhead{#1}{#2}{#3}{#4}{#5}}]}{\end{tcolorbox}}
\makeatletter
\renewcommand{\reportcover}{%
  \thispagestyle{plain}
  {\ttfamily\scriptsize\bfseries\color{muted}APPSEC-REVIEW TECHNICAL SPECIFICATION}\par
  \vspace{2pt}
  {\fontsize{16}{20}\selectfont\bfseries\color{brand}\report@title\par}
  \ifstrempty{\report@subtitle}{}{\vspace{1.5pt}{\small\color{muted}\report@subtitle\par}}
  \vspace{6pt}
  {\color{brand}\rule{\linewidth}{0.8pt}}\par
  \vspace{4pt}
  \noindent\begin{tabular}{@{}l@{\hspace{6mm}}l@{}}
    {\ttfamily\scriptsize\color{muted}RUN} & {\ttfamily\footnotesize \report@run}\\[2pt]
    {\ttfamily\scriptsize\color{muted}STATUS} & \report@status\\[2pt]
    {\ttfamily\scriptsize\color{muted}\expandafter\MakeUppercase\csname report@head%
label\endcsname} & \hex{\report@head}\\[2pt]
    {\ttfamily\scriptsize\color{muted}RENDERER} & \hex{\report@renderer}
  \end{tabular}\par
  \vspace{4pt}
  {\color{rule}\rule{\linewidth}{0.4pt}}\par
  \vspace{4pt}}
\makeatother"""


def render_latex(document: Document, template_dir: Path | None = None) -> str:
    directory = Path(template_dir) if template_dir else default_template_dir()
    try:
        skeleton = (directory / SKELETON).read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(f"LaTeX template skeleton not found at {directory / SKELETON}; pass --template-dir") from exc
    pdftitle = _ASCII.sub("", f"{document.title} {document.run_id}").strip() or "Security review report"
    status = badge(document.status_tone, document.status_badge.replace("_", " "))
    setup = [
        r"\reportsetup{",
        rf"  title={{{tex(document.title)}}},",
        rf"  subtitle={{{tex(document.subtitle)}}},",
        rf"  run={{{tex_mono(document.run_id)}}},",
        rf"  status={{{status}}},",
        rf"  head={{{tex_mono(document.ledger_head)}}},"]
    if document.head_label != DEFAULT_HEAD_LABEL:
        setup.append(rf"  headlabel={{{tex(document.head_label)}}},")
    setup += [
        rf"  renderer={{{tex(document.renderer)}}},",
        rf"  pdftitle={{{pdftitle}}}}}"]
    has_png = any(isinstance(block, PngFigure) for block in document.blocks)
    geom_line = (
        "\\usepackage{graphicx}\n\\geometry{landscape,margin=15mm}"
        if has_png
        else "\\geometry{left=18mm,right=18mm,top=19mm,bottom=19mm,headheight=13pt,headsep=6mm,footskip=9mm}"
    )
    preamble = "\n".join([geom_line, _TECHNICAL_PREAMBLE, *setup])
    body: list[str] = []
    for block in document.blocks:
        body.extend(_block(block))
        body.append("")
    text = skeleton.replace("%%PREAMBLE%%", preamble).replace("%%BODY%%", "\n".join(body))
    return text if text.endswith("\n") else text + "\n"
