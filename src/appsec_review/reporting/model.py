"""Renderer-neutral report document.

The loader builds a :class:`Document` of blocks; the LaTeX and HTML renderers walk it. All strings
in it are already cleaned and bounded (see ``text.py``), but not escaped: each renderer escapes for
its own language. Frozen dataclasses only, so the same run always yields an equal document.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Literal, Union

from .tokens import BoxKind


@dataclass(frozen=True, slots=True)
class Truncation:
    """A visible note that a field was cut: how much, and the SHA-256 of the whole."""

    omitted: int
    unit: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Para:
    text: str
    truncation: Truncation | None = None
    muted: bool = False


@dataclass(frozen=True, slots=True)
class Field:
    label: str
    value: str
    mono: bool = False
    badge: str | None = None          # a verdict/state token shown as a badge instead of text
    badge_label: str | None = None    # words on that badge when they differ from the token's own text
    truncation: Truncation | None = None


@dataclass(frozen=True, slots=True)
class Fields:
    rows: tuple[Field, ...]


@dataclass(frozen=True, slots=True)
class Code:
    text: str
    truncation: Truncation | None = None
    caption: str = ""


@dataclass(frozen=True, slots=True)
class Cell:
    text: str
    mono: bool = False
    badge: str | None = None
    badge_label: str | None = None


@dataclass(frozen=True, slots=True)
class Table:
    headers: tuple[str, ...]
    rows: tuple[tuple[Cell, ...], ...]
    widths: tuple[float, ...]                   # fractions of the width, summing to at most 1
    omitted: Truncation | None = None            # rows not shown


@dataclass(frozen=True, slots=True)
class IdList:
    label: str
    ids: tuple[str, ...]
    omitted: Truncation | None = None


@dataclass(frozen=True, slots=True)
class Bullets:
    items: tuple[str, ...]
    omitted: Truncation | None = None


Item = Union[Para, Fields, Code, Table, IdList, Bullets]


@dataclass(frozen=True, slots=True)
class Box:
    kind: BoxKind
    title: str
    meta: str = ""
    badges: tuple[str, ...] = ()
    items: tuple[Item, ...] = ()
    collapsed: bool = False           # HTML: a <details> that starts closed; LaTeX ignores it
    chip: str | None = None           # overrides the kind's chip text


@dataclass(frozen=True, slots=True)
class Heading:
    level: int                         # 1 chapter-like, 2 section, 3 sub-section
    text: str
    anchor: str
    subtitle: str = ""
    new_page: bool = False


@dataclass(frozen=True, slots=True)
class Stat:
    label: str
    value: str
    tone: str = "neutral"              # a verdict token or "neutral"


@dataclass(frozen=True, slots=True)
class Stats:
    items: tuple[Stat, ...]


@dataclass(frozen=True, slots=True)
class Note:
    text: str


@dataclass(frozen=True, slots=True)
class Legend:
    """Expanded by each renderer from the design tokens."""


@dataclass(frozen=True, slots=True)
class PageBreak:
    pass


@dataclass(frozen=True, slots=True)
class PngFigure:
    filename: str
    title: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}\.png", self.filename):
            raise ValueError("chart image must use a safe PNG basename")


@dataclass(frozen=True, slots=True)
class Bar:
    label: str
    value: float                       # non-negative magnitude; the renderer scales to the largest bar
    display: str                       # preformatted value text shown beside the bar
    tone: str = "neutral"              # a verdict token or "neutral"


@dataclass(frozen=True, slots=True)
class BarChart:
    """Horizontal bars, one per row, in the given order."""

    title: str
    unit: str
    bars: tuple[Bar, ...]
    caption: str = ""
    omitted: Truncation | None = None  # bars not shown


@dataclass(frozen=True, slots=True)
class Segment:
    start_ms: int                      # offset from the timeline origin
    end_ms: int                        # >= start_ms
    tone: str = "neutral"              # a verdict token or "neutral"
    label: str = ""


@dataclass(frozen=True, slots=True)
class Lane:
    label: str
    segments: tuple[Segment, ...]
    annotation: str = ""               # preformatted text shown at the right of the lane


@dataclass(frozen=True, slots=True)
class Timeline:
    """A Gantt-style chart: one lane per row, segments positioned on a shared 0..total_ms axis."""

    title: str
    total_ms: int
    lanes: tuple[Lane, ...]
    caption: str = ""
    omitted: Truncation | None = None  # lanes not shown


RADAR_MIN_AXES, RADAR_MAX_AXES = 3, 12
RADAR_MAX_SERIES = 4


@dataclass(frozen=True, slots=True)
class RadarAxis:
    label: str
    key: str                           # short code shown at the rim; the legend maps it to the label


@dataclass(frozen=True, slots=True)
class RadarSeries:
    label: str
    tone: str                          # a verdict token or "neutral"
    values: tuple[float | None, ...]   # null is unknown, never plotted at the centre
    displays: tuple[str, ...] = ()     # optional preformatted value text per axis, shown in the key table


@dataclass(frozen=True, slots=True)
class RadarLegendRow:
    kind: str                          # "series": key is the series label; "axis": key is the axis key
    key: str
    label: str
    meaning: str


@dataclass(frozen=True, slots=True)
class RadarChart:
    """A radar (spider) chart: one polygon per series over 3 to 12 axes, with a legend and key below.

    Values are fractions of the rim. Construction clamps every value into [0, 1] (a non-finite value
    becomes 0) and records how many were moved in ``clamped``, so a renderer can say so.
    ``None`` remains unknown and is not clamped, plotted, or joined across.
    """

    title: str
    axes: tuple[RadarAxis, ...]
    series: tuple[RadarSeries, ...]
    scale_note: str = ""               # what 1.0 means on every spoke, and what a short spoke does not mean
    caption: str = ""
    legend: tuple[RadarLegendRow, ...] = ()
    clamped: int = 0                   # set on construction; a passed value is ignored

    def __post_init__(self) -> None:
        if not RADAR_MIN_AXES <= len(self.axes) <= RADAR_MAX_AXES:
            raise ValueError(f"radar chart needs {RADAR_MIN_AXES} to {RADAR_MAX_AXES} axes, got {len(self.axes)}")
        if not 1 <= len(self.series) <= RADAR_MAX_SERIES:
            raise ValueError(f"radar chart needs 1 to {RADAR_MAX_SERIES} series, got {len(self.series)}")
        if len({axis.key for axis in self.axes}) != len(self.axes):
            raise ValueError("radar axis keys must be distinct")
        clamped = 0
        series = []
        for row in self.series:
            if len(row.values) != len(self.axes):
                raise ValueError(f"series {row.label!r} has {len(row.values)} values for {len(self.axes)} axes")
            if row.displays and len(row.displays) != len(self.axes):
                raise ValueError(f"series {row.label!r} has {len(row.displays)} displays for {len(self.axes)} axes")
            values = []
            for value in row.values:
                if value is None:
                    values.append(None)
                    continue
                number = float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else math.nan
                safe = 0.0 if math.isnan(number) else min(max(number, 0.0), 1.0)
                clamped += safe != number
                values.append(safe)
            series.append(RadarSeries(row.label, row.tone, tuple(values), tuple(row.displays)))
        for row in self.legend:
            if row.kind not in ("series", "axis"):
                raise ValueError(f"radar legend row kind must be 'series' or 'axis', got {row.kind!r}")
        object.__setattr__(self, "series", tuple(series))
        object.__setattr__(self, "clamped", clamped)


FlowNodeRole = Literal["entry", "source", "hop", "guard", "sink", "callee"]
FlowEdgeStyle = Literal["solid", "dashed"]
FlowOrientation = Literal["LR", "TD"]
FLOW_NODE_ROLES: tuple[FlowNodeRole, ...] = ("entry", "source", "hop", "guard", "sink", "callee")
FLOW_EDGE_STYLES: tuple[FlowEdgeStyle, ...] = ("solid", "dashed")
FLOW_ORIENTATIONS: tuple[FlowOrientation, ...] = ("LR", "TD")


@dataclass(frozen=True, slots=True)
class FlowNode:
    node_id: str
    label: str
    role: FlowNodeRole = "hop"
    location: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("flow node_id must be a non-empty string")
        if self.role not in FLOW_NODE_ROLES:
            raise ValueError(f"flow node role must be one of {FLOW_NODE_ROLES}, got {self.role!r}")


@dataclass(frozen=True, slots=True)
class FlowEdge:
    source: str
    target: str
    label: str = ""
    style: FlowEdgeStyle = "solid"

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("flow edge source must be a non-empty string")
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("flow edge target must be a non-empty string")
        if self.style not in FLOW_EDGE_STYLES:
            raise ValueError(f"flow edge style must be one of {FLOW_EDGE_STYLES}, got {self.style!r}")


@dataclass(frozen=True, slots=True)
class FlowDiagram:
    """Deterministic code-flow or call/CFG diagram block."""

    nodes: tuple[FlowNode, ...]
    edges: tuple[FlowEdge, ...] = ()
    caption: str | None = None
    lane_badge: str | None = None
    orientation: FlowOrientation = "LR"

    def __post_init__(self) -> None:
        nodes = tuple(self.nodes)
        edges = tuple(self.edges)
        if not nodes:
            raise ValueError("flow diagram requires at least one node")
        node_ids = [node.node_id for node in nodes]
        if len(set(node_ids)) != len(node_ids):
            raise ValueError("flow diagram node_ids must be distinct")
        known = set(node_ids)
        for edge in edges:
            if edge.source not in known:
                raise ValueError(f"flow edge source {edge.source!r} does not reference a node_id")
            if edge.target not in known:
                raise ValueError(f"flow edge target {edge.target!r} does not reference a node_id")
        if self.orientation not in FLOW_ORIENTATIONS:
            raise ValueError(f"flow diagram orientation must be 'LR' or 'TD', got {self.orientation!r}")
        object.__setattr__(self, "nodes", nodes)
        object.__setattr__(self, "edges", edges)


@dataclass(frozen=True, slots=True)
class DfdNode:
    node_id: str
    kind: str
    label: str
    x: float
    y: float
    width: float
    height: float
    stride_letters: tuple[str, ...] = ()
    threat_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("DFD node_id must be a non-empty string")
        object.__setattr__(self, "stride_letters", tuple(self.stride_letters))


@dataclass(frozen=True, slots=True)
class DfdBoundary:
    boundary_id: str
    kind: str
    label: str
    x: float
    y: float
    width: float
    height: float
    header_lines: tuple[str, ...] = ()
    header_height: float = 22.0

    def __post_init__(self) -> None:
        if not isinstance(self.boundary_id, str) or not self.boundary_id.strip():
            raise ValueError("DFD boundary_id must be a non-empty string")
        object.__setattr__(self, "header_lines", tuple(self.header_lines))


@dataclass(frozen=True, slots=True)
class DfdEdge:
    edge_id: str
    source: str
    sink: str
    label: str
    crosses_boundary: bool
    points: tuple[tuple[float, float], ...]
    label_x: float
    label_y: float
    stride_letters: tuple[str, ...] = ()
    threat_count: int = 0
    callout_width: float = 0.0
    callout_height: float = 0.0

    def __post_init__(self) -> None:
        pts = tuple((float(px), float(py)) for px, py in self.points)
        object.__setattr__(self, "points", pts)
        object.__setattr__(self, "stride_letters", tuple(self.stride_letters))


@dataclass(frozen=True, slots=True)
class DfdDiagram:
    """Deterministic Data-Flow Diagram block backed by Sugiyama LayoutGraph geometry and SVG."""

    title: str
    nodes: tuple[DfdNode, ...] = ()
    boundaries: tuple[DfdBoundary, ...] = ()
    edges: tuple[DfdEdge, ...] = ()
    width: int = 640
    height: int = 320
    svg: str = ""
    caption: str = ""
    unit: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "nodes", tuple(self.nodes))
        object.__setattr__(self, "boundaries", tuple(self.boundaries))
        object.__setattr__(self, "edges", tuple(self.edges))


Block = Union[Heading, Box, Stats, Note, Legend, PageBreak, PngFigure, BarChart, Timeline, RadarChart, FlowDiagram, DfdDiagram]


@dataclass(frozen=True, slots=True)
class Document:
    title: str
    run_id: str
    subtitle: str
    status_badge: str                 # review status token (COMPLETE, DEGRADED, EMPTY, UNKNOWN)
    status_tone: str                  # a verdict token whose colour the status badge takes
    source_date_epoch: int
    ledger_head: str
    blocks: tuple[Block, ...]
    named_gaps: tuple[str, ...] = ()  # artifacts the loader could not read, by name
    renderer: str = "appsec-review-report/1"
    head_label: str = "ledger head"   # what ``ledger_head`` identifies, shown on the cover and footer
