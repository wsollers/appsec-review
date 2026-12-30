"""Deterministic Detailed Finding Report builder and multi-format renderers.

Pairs each gate-certified defect from ``job_final_publication_gate`` with three
deterministic ``FlowDiagram`` projections:
- ``3a``: Source-Level Taint & Invariant Flow (gate-bound dossier flow + invariant fallback)
- ``3b``: Call-Fanout Slice (streaming ``job_code_graph_index`` ``alternate_cpg`` + ``exe_viewer`` + structural fallback)
- ``3c``: Function Control-Flow Graph (streaming intra-procedural ``cfg_block`` slice + ``exe_viewer`` + CFG fallback)
"""
from __future__ import annotations

from dataclasses import dataclass, field
import difflib
import hashlib
import html
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Literal, Mapping, Sequence

from appsec_review.jobs.engineering_contracts import DETAILED_FINDING_REPORT_SCHEMA
from appsec_review.process_launch import PROCESS_LAUNCHES
from appsec_review.reporting.code_flow import (
    _SourceIndex,
    build_dossier_flow_diagram,
    role_title,
    to_dot,
    to_mermaid,
    to_standalone_svg,
)
from appsec_review.reporting.html import render_html
from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.lean_marks import (
    LABEL,
    NONE_LEFT,
    NOTICE,
    NOTICE_TITLE,
    SECTION,
    SEE_PAGE,
    main_list,
    mark_cells,
    mark_fields,
    mark_heads,
    notice_lines,
    set_apart,
)
from appsec_review.reporting.model import (
    FLOW_NODE_ROLES,
    Block,
    Box,
    Bullets,
    Cell,
    Code,
    Document,
    Field,
    Fields,
    FlowDiagram,
    FlowEdge,
    FlowEdgeStyle,
    FlowNode,
    FlowNodeRole,
    FlowOrientation,
    Heading,
    Item,
    PageBreak,
    Para,
    Stat,
    Stats,
    Table,
    Truncation,
)
from appsec_review.reporting.review_scope import issue_box, issue_markdown, rating_fields, rating_label
from appsec_review.reporting.tokens import BoxKind
from appsec_review.review.models import IntegrityError
from appsec_review.review.secret_redaction import (
    redact_code_for_people,
    redact_keeping_technology_names,
    redact_path_field,
    redact_prose_for_people,
)
from appsec_review.storage import atomic_bytes

RENDERER_ID = "appsec-review-detailed-finding-report/1"
PEELF_GRAPH_BATCH_SCHEMA = "peelf_graph_batch/1"
SOURCE_DATE_EPOCH = 0

render_svg_flow_diagram = to_standalone_svg
render_mermaid_flowchart = to_mermaid
render_graphviz_dot = to_dot
render_html_report = render_html
render_latex_report = render_latex

DIAGRAM_FILE_STEMS: dict[str, str] = {
    "3a": "3a-source-taint-flow",
    "3b": "3b-call-fanout-slice",
    "3c": "3c-control-flow-graph",
}
DIAGRAM_TITLES: dict[str, str] = {
    "3a": "3a — Source-Level Taint & Invariant Flow",
    "3b": "3b — Call-Fanout Slice",
    "3c": "3c — Function Control-Flow Graph",
}

_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNSPECIFIED": 5,
}
_REDACT_MARKER_RE = re.compile(
    r"(?:<redacted:(?:\d+\s*chars?>|[^>\n\"']*?(?:>|\.{3}|$))|&lt;redacted:(?:\d+\s*chars?&gt;|[^&\n\"']*?(?:&gt;|\.{3}|$)))",
    re.IGNORECASE,
)
_OWASP_GAP_RE = re.compile(r"\bowasp-gap:[0-9a-f]{16,64}\b", re.IGNORECASE)
_EXPLICIT_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])("
    r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.[A-Za-z0-9_+-]+"
    r"|(?:(?:[A-Za-z0-9_.-]+/)*(?:CMakeLists\.txt|Makefile|Dockerfile|Cargo\.toml|go\.mod|package\.json|pyproject\.toml|pom\.xml))"
    r"|[A-Za-z0-9_.-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|py|rs|go|java|js|jsx|ts|tsx|cs|rb|swift|kt|php|scala|sh)"
    r")(?::(\d+)(?:-(\d+))?)?"
)
_SLUG_INVALID_RE = re.compile(r"[^a-z0-9._-]+")
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_INTER_EDGE_KINDS = frozenset({"CALLS", "REFERENCES", "FN_TO_SINK", "ENTRYPOINT_TO_FN"})
_INTRA_EDGE_KINDS = frozenset({"CFG", "FLOWS_TO", "GUARDS", "DEF_USE", "TAINT_STEP"})
_SINK_CALLEE_HINTS = frozenset({
    "memcpy", "memmove", "strcpy", "strncpy", "strcat", "sprintf", "vsprintf",
    *(name.lower() for name in PROCESS_LAUNCHES), "fopen", "open", "eval",
    "query", "execute", "raw", "deserialize", "loads", "unmarshal", "free",
})
_GUARD_CALLEE_HINTS = frozenset({
    "validate", "sanitize", "check", "verify", "authorize", "authenticate", "assert", "assertd",
})


def _norm_path(raw: Any) -> str:
    text = str(raw or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if not text:
        return ""
    return PurePosixPath(text).as_posix()


def sanitize_report_text(value: Any, *, code: bool = False, single_line: bool = True, max_len: int = 512) -> str:
    """Redact credential literals and normalize any ``<redacted:N chars>`` markers to ``[REDACTED]``."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    saved_gaps: list[str] = []

    def _stash_gap(match: re.Match[str]) -> str:
        idx = len(saved_gaps)
        saved_gaps.append(match.group(0))
        return f"__OWASP_GAP_TOK_{idx}__"

    text = _OWASP_GAP_RE.sub(_stash_gap, text)
    text = redact_keeping_technology_names(
        text, redact_code_for_people if code else redact_prose_for_people
    )
    for idx, tok in enumerate(saved_gaps):
        text = text.replace(f"__OWASP_GAP_TOK_{idx}__", tok)
    text = _REDACT_MARKER_RE.sub("[REDACTED]", text)
    if single_line:
        text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    else:
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(text) > max_len:
        if max_len <= 3:
            return text[:max_len]
        return text[: max_len - 3].rstrip() + "..."
    return text


_PATH_VALUE_RE = re.compile(
    r"(?=[^:]*(?::[\\/])?[^:]*(?:[\\/]|\.[A-Za-z0-9]+(?::|$)))(?:[A-Za-z]:)?[^\s:=\"'`<>]+(?::\d+){0,2}(?:-\d+)?"
)


def sanitize_report_path(value: Any, *, max_len: int = 512) -> str:
    """A field that holds a file path with an optional line; anything else in it is treated as report text."""
    text = "" if value is None else str(value).strip()
    if len(text) > max_len or _PATH_VALUE_RE.fullmatch(text) is None:
        return sanitize_report_text(value, code=True, max_len=max_len)
    return _REDACT_MARKER_RE.sub("[REDACTED]", redact_keeping_technology_names(text, redact_path_field))


def assert_no_redaction_markers(text: str, *, artifact_name: str) -> None:
    """Fail closed if any internal ``<redacted:...>`` placeholder survived sanitization."""
    lowered = text.lower()
    if "<redacted:" in lowered or "&lt;redacted:" in lowered:
        raise IntegrityError(f"unnormalized <redacted:> marker leaked into {artifact_name}")


_MAX_DIAGRAM_NODES = 64
_MAX_DIAGRAM_EDGES = 128


def sanitize_flow_diagram(diagram: FlowDiagram) -> FlowDiagram:
    """Return a copy of ``diagram`` with every label, location, detail, edge and caption sanitized."""
    nodes = tuple(
        FlowNode(
            node_id=sanitize_report_text(node.node_id, max_len=96) or f"n{idx}",
            label=sanitize_report_text(node.label, code=True, max_len=240) or f"Step {idx + 1}",
            role=node.role,
            location=sanitize_report_path(node.location, max_len=240),
            detail=sanitize_report_text(node.detail, code=True, max_len=240),
        )
        for idx, node in enumerate(diagram.nodes[:_MAX_DIAGRAM_NODES])
    )
    valid_node_ids = {node.node_id for node in nodes}
    sanitized_edges = [
        FlowEdge(
            source=sanitize_report_text(edge.source, max_len=96),
            target=sanitize_report_text(edge.target, max_len=96),
            label=sanitize_report_text(edge.label, code=True, max_len=160),
            style=edge.style,
        )
        for edge in diagram.edges
    ]
    sanitized_edges = [
        edge for edge in sanitized_edges
        if edge.source in valid_node_ids and edge.target in valid_node_ids
    ]
    if len(sanitized_edges) > _MAX_DIAGRAM_EDGES:
        solid = [edge for edge in sanitized_edges if edge.style == "solid"]
        other = [edge for edge in sanitized_edges if edge.style != "solid"]
        sanitized_edges = (solid + other)[:_MAX_DIAGRAM_EDGES]
    edges = tuple(sanitized_edges)
    caption = sanitize_report_text(diagram.caption, max_len=512) if diagram.caption else None
    lane_badge = sanitize_report_text(diagram.lane_badge, max_len=96) if diagram.lane_badge else None
    return FlowDiagram(
        nodes=nodes,
        edges=edges,
        caption=caption,
        lane_badge=lane_badge,
        orientation=diagram.orientation,
    )


def _diagram_to_bundle(
    kind: Literal["3a", "3b", "3c"],
    diagram: FlowDiagram,
    *,
    provenance: str,
    defect_slug: str,
) -> dict[str, Any]:
    stem = DIAGRAM_FILE_STEMS[kind]
    base = f"diagrams/{defect_slug}/{stem}"
    return {
        "kind": kind,
        "title": DIAGRAM_TITLES[kind],
        "provenance": provenance,
        "orientation": diagram.orientation,
        "caption": diagram.caption or "",
        "lane_badge": diagram.lane_badge,
        "nodes": [
            {
                "node_id": node.node_id,
                "label": node.label,
                "role": node.role,
                "location": node.location,
                "detail": node.detail,
            }
            for node in diagram.nodes
        ],
        "edges": [
            {
                "source": edge.source,
                "target": edge.target,
                "label": edge.label,
                "style": edge.style,
            }
            for edge in diagram.edges
        ],
        "relative_paths": {
            "svg": f"{base}.svg",
            "mermaid": f"{base}.mmd",
            "dot": f"{base}.dot",
        },
    }


def diagram_from_bundle(bundle: Mapping[str, Any]) -> FlowDiagram:
    """Rehydrate a deterministic :class:`FlowDiagram` from a validated ``detailed-finding-report.json`` bundle."""
    nodes = tuple(
        FlowNode(
            node_id=str(row["node_id"]),
            label=str(row["label"]),
            role=row["role"],
            location=str(row.get("location") or ""),
            detail=str(row.get("detail") or ""),
        )
        for row in bundle["nodes"]
    )
    edges = tuple(
        FlowEdge(
            source=str(row["source"]),
            target=str(row["target"]),
            label=str(row.get("label") or ""),
            style=row.get("style", "solid"),
        )
        for row in bundle.get("edges", ())
    )
    return sanitize_flow_diagram(
        FlowDiagram(
            nodes=nodes,
            edges=edges,
            caption=str(bundle.get("caption") or "") or None,
            lane_badge=bundle.get("lane_badge"),
            orientation=bundle.get("orientation", "LR"),
        )
    )


_EXE_PROLOGUE_MNEMONICS = frozenset({"endbr64", "endbr32", "push", "pop", "nop", "leave"})
_EXE_CALL_MNEMONICS = frozenset({"call", "callq", "bl", "blr", "jal", "jalr"})
_EXE_CMP_MNEMONICS = frozenset({"cmp", "test", "subs", "cmn", "tst", "ucmp", "fcmp", "icmp"})


def _pos_int(raw: Any) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw if raw > 0 else 0
    if isinstance(raw, str) and raw.strip().isdigit():
        return int(raw.strip())
    return 0


def _clean_exe_source_path(raw: Any) -> str:
    text = str(raw or "").strip().replace("\\", "/")
    if text.startswith("/workspace/"):
        text = text[len("/workspace/"):]
    while text.startswith("./"):
        text = text[2:]
    return text.strip()


def _exe_node_location(raw_node: Mapping[str, Any]) -> str:
    explicit = str(raw_node.get("location") or "").strip()
    if explicit:
        return explicit

    src_file = _clean_exe_source_path(raw_node.get("source_file"))
    src_line = _pos_int(raw_node.get("source_line"))
    raw_insns = raw_node.get("instructions")
    if not src_file and isinstance(raw_insns, Sequence) and not isinstance(raw_insns, (str, bytes)):
        for insn in raw_insns:
            if isinstance(insn, Mapping) and insn.get("source_file"):
                src_file = _clean_exe_source_path(insn.get("source_file"))
                src_line = _pos_int(insn.get("source_line"))
                if src_file:
                    break

    va = str(raw_node.get("virtual_address") or raw_node.get("address") or raw_node.get("addr") or "").strip()
    foff = str(raw_node.get("file_offset") or raw_node.get("offset") or "").strip()

    if src_file:
        src_disp = f"{src_file}:{src_line}" if src_line > 0 else src_file
        if va and foff and foff != va:
            return f"{src_disp} @ {va} (offset {foff})"
        if va:
            return f"{src_disp} @ {va}"
        if foff:
            return f"{src_disp} @ offset {foff}"
        return src_disp

    if va and foff and foff != va:
        return f"{va} (offset {foff})"
    return va or foff


def _is_salient_exe_mnemonic(mnem: str) -> bool:
    low = mnem.lower()
    if low in _EXE_CALL_MNEMONICS or low in _EXE_CMP_MNEMONICS or low in {"ret", "retn"}:
        return True
    if low.startswith("j") and low not in {"jmp", "jmpq"}:
        return True
    if low.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "blt", "bge", "bgt", "ble")):
        return True
    return False


def _format_exe_insn(insn: Mapping[str, Any]) -> str:
    mnem = str(insn.get("mnemonic") or "").strip()
    ops = str(insn.get("operands") or "").strip()
    if ";" in ops:
        addr_part, comment_part = ops.split(";", 1)
        comment_clean = comment_part.strip()
        if comment_clean and mnem.lower() in _EXE_CALL_MNEMONICS:
            ops = comment_clean
        else:
            ops = addr_part.strip()
    text = f"{mnem} {ops}".strip() if ops else mnem
    return sanitize_report_text(text, code=True, max_len=56)


def _exe_node_detail(raw_node: Mapping[str, Any]) -> str:
    explicit = str(
        raw_node.get("detail")
        or raw_node.get("guard")
        or raw_node.get("summary")
        or raw_node.get("instruction")
        or ""
    ).strip()
    if explicit:
        return explicit

    raw_insns = raw_node.get("instructions")
    insns = (
        [item for item in raw_insns if isinstance(item, Mapping) and item.get("mnemonic")]
        if isinstance(raw_insns, Sequence) and not isinstance(raw_insns, (str, bytes))
        else []
    )
    insn_count = _pos_int(raw_node.get("instruction_count")) or len(insns)
    byte_size = _pos_int(raw_node.get("size"))

    meta_parts: list[str] = []
    if insn_count > 0:
        meta_parts.append(f"{insn_count} insns")
    if byte_size > 0:
        meta_parts.append(f"{byte_size}B")
    meta = f"({', '.join(meta_parts)})" if len(meta_parts) > 1 else (meta_parts[0] if meta_parts else "")

    if not insns:
        return meta

    salient = [_format_exe_insn(i) for i in insns if _is_salient_exe_mnemonic(str(i.get("mnemonic") or ""))]
    picked = [s for s in salient if s][:3]
    if not picked:
        non_prologue = [
            _format_exe_insn(i)
            for i in insns
            if str(i.get("mnemonic") or "").strip().lower() not in _EXE_PROLOGUE_MNEMONICS
        ]
        picked = [s for s in non_prologue if s][:2] or [_format_exe_insn(insns[0])]

    joined = "; ".join(picked)
    return f"{meta}: {joined}" if meta else joined


def parse_exe_viewer_graph_batch(
    payload: Mapping[str, Any],
) -> dict[str, dict[str, dict[str, Any]]]:
    """Unwrap a ``peelf_graph_batch/1`` (or single-graph) JSON payload into ``{symbol: {kind: graph}}``."""
    if not isinstance(payload, Mapping):
        raise ValueError("exe_viewer graph batch payload must be a mapping")

    if payload.get("schema") == PEELF_GRAPH_BATCH_SCHEMA or "graphs" in payload:
        raw_graphs = payload.get("graphs")
        if not isinstance(raw_graphs, Sequence) or isinstance(raw_graphs, (str, bytes)):
            raise ValueError("peelf_graph_batch/1 payload requires a 'graphs' sequence")
        by_symbol: dict[str, dict[str, dict[str, Any]]] = {}
        for item in raw_graphs:
            if not isinstance(item, Mapping):
                continue
            gkind = str(item.get("kind") or "").strip().lower()
            if gkind not in {"fanout", "cfg", "entry"}:
                continue
            root = str(item.get("root") or item.get("symbol") or ("entry" if gkind == "entry" else "")).strip()
            if not root:
                continue
            graph_copy = dict(item)
            by_symbol.setdefault(root, {})[gkind] = graph_copy
            nodes = item.get("nodes")
            if isinstance(nodes, Sequence) and not isinstance(nodes, (str, bytes)):
                for node in nodes:
                    if isinstance(node, Mapping) and str(node.get("id") or "") == "root":
                        for alias_key in ("symbol", "label"):
                            alias = str(node.get(alias_key) or "").strip()
                            if alias and alias != root:
                                by_symbol.setdefault(alias, {}).setdefault(gkind, graph_copy)
                        break
        return by_symbol

    single_kind = str(payload.get("kind") or "").strip().lower()
    if single_kind in {"fanout", "cfg", "entry"} and isinstance(payload.get("nodes"), Sequence):
        root = str(payload.get("root") or payload.get("symbol") or single_kind).strip()
        return {root: {single_kind: dict(payload)}}

    raise ValueError("unrecognized exe_viewer graph payload; expected peelf_graph_batch/1 or single graph")


def _exe_node_role(
    raw_node: Mapping[str, Any],
    *,
    raw_id: str,
    index: int,
    kind: str,
    graph_root: str = "",
    has_conditional_branch: bool = False,
) -> FlowNodeRole:
    explicit_role = str(raw_node.get("role") or "").strip().lower()
    if explicit_role in FLOW_NODE_ROLES:
        return explicit_role  # type: ignore[return-value]
    if explicit_role in {"caller", "incoming", "input"}:
        return "source"
    if explicit_role in {"start", "entrypoint", "entry_block"}:
        return "entry"
    if explicit_role in {"branch", "cond", "condition", "loop", "loop_header", "check"}:
        return "guard"
    if explicit_role in {"focal", "target", "vulnerable", "vuln", "defect", "crash"}:
        return "sink"
    if explicit_role in {"outgoing", "call", "import", "plt"}:
        return "callee"

    if raw_node.get("is_focal") or raw_node.get("focal") or raw_node.get("is_sink"):
        return "sink"

    node_kind = str(raw_node.get("kind") or raw_node.get("type") or "").strip().lower()
    if kind == "fanout":
        node_sym = str(raw_node.get("symbol") or raw_node.get("label") or "").strip()
        if (
            raw_id == "root"
            or node_kind == "root"
            or (graph_root and (raw_id == graph_root or (index == 0 and node_sym == graph_root)))
        ):
            return "sink"
    if node_kind in {"outgoing", "call", "import", "plt"}:
        return "callee"
    if kind == "cfg" and has_conditional_branch and node_kind not in {"entry", "start", "entrypoint", "entry_block"}:
        return "guard"
    if node_kind in FLOW_NODE_ROLES:
        return node_kind  # type: ignore[return-value]
    if node_kind in {"caller", "incoming", "input"}:
        return "source"
    if node_kind in {"start", "entrypoint", "entry_block", "root"}:
        return "entry"
    if node_kind in {"branch", "cond", "condition", "loop", "loop_header", "check"}:
        return "guard"
    if node_kind in {"focal", "target", "vulnerable", "vuln", "defect", "crash"}:
        return "sink"
    if index == 0 and kind == "cfg":
        return "entry"
    return "hop"


def flow_diagram_from_exe_viewer_json(
    payload: Mapping[str, Any],
    kind: Literal["fanout", "cfg"] = "fanout",
    *,
    max_nodes: int = 14,
) -> FlowDiagram:
    """Convert ``peelf_viewer --headless <bin> --graph fanout|cfg --graph-format json`` into a ``FlowDiagram``."""
    if kind not in {"fanout", "cfg"}:
        raise ValueError(f"exe_viewer graph kind must be 'fanout' or 'cfg', got {kind!r}")
    if not isinstance(payload, Mapping):
        raise ValueError("exe_viewer graph payload must be a mapping")
    if payload.get("schema") == PEELF_GRAPH_BATCH_SCHEMA or (
        "graphs" in payload and "nodes" not in payload
    ):
        batch = parse_exe_viewer_graph_batch(payload)
        unwrapped: Mapping[str, Any] | None = None
        for sym_graphs in batch.values():
            if kind in sym_graphs:
                unwrapped = sym_graphs[kind]
                break
        if unwrapped is None:
            raise ValueError(f"peelf_graph_batch/1 payload contains no {kind!r} graph")
        payload = unwrapped

    raw_nodes = payload.get("nodes")
    raw_edges = payload.get("edges", ())
    if not isinstance(raw_nodes, Sequence) or isinstance(raw_nodes, (str, bytes)) or not raw_nodes:
        raise ValueError("exe_viewer graph payload requires a non-empty 'nodes' list")
    if not isinstance(raw_edges, Sequence) or isinstance(raw_edges, (str, bytes)):
        raise ValueError("exe_viewer graph 'edges' must be a sequence")

    cond_branch_sources: set[str] = set()
    for edge_item in raw_edges:
        if not isinstance(edge_item, Mapping):
            continue
        ekind = str(edge_item.get("kind") or edge_item.get("branch") or "").strip().lower()
        if ekind == "conditional_branch":
            src_raw = str(edge_item.get("source") or edge_item.get("src") or edge_item.get("from") or "").strip()
            if src_raw:
                cond_branch_sources.add(src_raw)

    graph_root = str(payload.get("root") or payload.get("symbol") or "").strip()
    limit = max(1, int(max_nodes))
    parsed_nodes: list[tuple[int, int, FlowNode]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_nodes):
        if not isinstance(item, Mapping):
            continue
        raw_id = str(item.get("node_id") or item.get("id") or item.get("virtual_address") or item.get("address") or item.get("addr") or f"n{idx}").strip()
        node_id = re.sub(r"[^A-Za-z0-9_.:-]+", "_", raw_id) or f"n{idx}"
        if node_id in seen_ids:
            node_id = f"{node_id}_{idx}"
        seen_ids.add(node_id)
        role = _exe_node_role(
            item,
            raw_id=raw_id,
            index=idx,
            kind=kind,
            graph_root=graph_root,
            has_conditional_branch=(raw_id in cond_branch_sources),
        )
        label = str(
            item.get("label")
            or item.get("symbol")
            or item.get("name")
            or item.get("disasm")
            or raw_id
        )
        location = _exe_node_location(item)
        detail = _exe_node_detail(item)
        priority = 0 if role == "sink" else (1 if role in {"entry", "guard"} else 2)
        parsed_nodes.append((priority, idx, FlowNode(node_id=node_id, label=label, role=role, location=location, detail=detail)))

    if not parsed_nodes:
        raise ValueError("exe_viewer graph contained no valid node objects")

    if len(parsed_nodes) > limit:
        chosen = sorted(parsed_nodes, key=lambda row: (row[0], row[1]))[:limit]
        chosen.sort(key=lambda row: row[1])
    else:
        chosen = parsed_nodes

    nodes = tuple(row[2] for row in chosen)
    allowed_ids = {node.node_id for node in nodes}
    edges: list[FlowEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for item in raw_edges:
        if not isinstance(item, Mapping):
            continue
        raw_src = str(item.get("source") or item.get("src") or item.get("from") or "").strip()
        raw_dst = str(item.get("target") or item.get("dst") or item.get("to") or "").strip()
        src = re.sub(r"[^A-Za-z0-9_.:-]+", "_", raw_src)
        dst = re.sub(r"[^A-Za-z0-9_.:-]+", "_", raw_dst)
        if src not in allowed_ids or dst not in allowed_ids or src == dst:
            continue
        edge_label = str(item.get("label") or item.get("branch") or item.get("kind") or "")
        raw_style = str(item.get("style") or "").lower()
        style: FlowEdgeStyle = (
            "dashed"
            if raw_style == "dashed" or any(tok in edge_label.lower() for tok in ("false", "indirect", "back"))
            else "solid"
        )
        key = (src, dst, edge_label)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(FlowEdge(source=src, target=dst, label=edge_label, style=style))

    orientation: FlowOrientation = "LR" if kind == "fanout" else "TD"
    caption = str(
        payload.get("caption")
        or (
            "Binary call-fanout neighborhood extracted from exe_viewer JSON."
            if kind == "fanout"
            else "Intra-procedural binary basic-block CFG extracted from exe_viewer JSON."
        )
    )
    return sanitize_flow_diagram(
        FlowDiagram(
            nodes=nodes,
            edges=tuple(edges),
            caption=caption,
            lane_badge="exe_viewer",
            orientation=orientation,
        )
    )


@dataclass(slots=True)
class _FunctionRecord:
    function_id: str
    name: str
    qualified_name: str
    path: str
    start_line: int
    end_line: int
    eff_start_line: int
    eff_end_line: int
    is_entrypoint: bool = False
    sink_class: str = ""
    node_kind: str = "function"


@dataclass(slots=True)
class CpgSliceIndex:
    """Bounded in-memory neighborhood extracted from ``cpg-nodes.jsonl`` and ``cpg-edges.jsonl``."""

    functions: dict[str, _FunctionRecord] = field(default_factory=dict)
    blocks_by_fn: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    incoming_fn_edges: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    outgoing_fn_edges: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    intra_block_edges: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    defect_to_fn: dict[str, str] = field(default_factory=dict)


def _node_display_name(node: Mapping[str, Any]) -> str:
    qname = str(node.get("qualified_name") or "").strip()
    name = str(node.get("name") or "").strip()
    if qname and "::" in qname and node.get("node_kind") == "cfg_block":
        return qname.split("::", 1)[0]
    return qname or name or str(node.get("node_id") or "anonymous")


def stream_cpg_slice_index(
    nodes_path: Path,
    edges_path: Path,
    defect_queries: Sequence[Mapping[str, Any]],
) -> CpgSliceIndex:
    """Stream ``cpg-nodes.jsonl`` and ``cpg-edges.jsonl`` in bounded memory for ``defect_queries``."""
    index = CpgSliceIndex()
    target_paths = {_norm_path(q.get("path")) for q in defect_queries if _norm_path(q.get("path"))}
    if not target_paths or not nodes_path.is_file():
        return index

    fn_candidates_by_path: dict[str, list[str]] = {}
    with nodes_path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            row = json.loads(line)
            if not isinstance(row, Mapping):
                continue
            path = _norm_path(row.get("path") or (row.get("location") or {}).get("path"))
            if path not in target_paths:
                continue
            kind = str(row.get("node_kind") or "")
            start_line = int(row.get("start_line") or 0)
            end_line = int(row.get("end_line") or start_line)
            if kind == "function":
                fn_id = str(row.get("function_id") or row.get("node_id") or row.get("id") or "")
                if not fn_id:
                    continue
                existing = index.functions.get(fn_id)
                name = str(row.get("name") or row.get("symbol_name") or row.get("qualified_name") or fn_id)
                qname = str(row.get("qualified_name") or row.get("symbol_name") or name)
                if existing is None:
                    index.functions[fn_id] = _FunctionRecord(
                        function_id=fn_id,
                        name=name,
                        qualified_name=qname,
                        path=path,
                        start_line=start_line,
                        end_line=end_line,
                        eff_start_line=start_line,
                        eff_end_line=end_line,
                        is_entrypoint=bool(row.get("is_entrypoint")),
                        sink_class=str(row.get("sink_class") or ""),
                        node_kind="function",
                    )
                    fn_candidates_by_path.setdefault(path, []).append(fn_id)
                else:
                    existing.name = existing.name or name
                    existing.qualified_name = existing.qualified_name or qname
                    if start_line > 0:
                        existing.eff_start_line = min(existing.eff_start_line or start_line, start_line)
                    if end_line > 0:
                        existing.eff_end_line = max(existing.eff_end_line, end_line)
            elif kind == "cfg_block":
                fn_id = str(row.get("function_id") or "")
                if not fn_id:
                    continue
                blk = {
                    "node_id": str(row.get("node_id") or row.get("id") or ""),
                    "function_id": fn_id,
                    "path": path,
                    "start_line": start_line,
                    "end_line": end_line,
                    "block_kind": str(row.get("block_kind") or row.get("kind") or "statement"),
                    "name": str(row.get("name") or "statement"),
                    "qualified_name": str(row.get("qualified_name") or ""),
                    "calls": [str(c) for c in (row.get("calls") or ()) if c],
                    "defs": [str(d) for d in (row.get("defs") or ()) if d],
                    "uses": [str(u) for u in (row.get("uses") or ()) if u],
                    "guard_expression": str(row.get("guard_expression") or ""),
                    "guard_polarity": str(row.get("guard_polarity") or ""),
                    "guard_dominators": list(row.get("guard_dominators") or ()),
                    "sink_class": str(row.get("sink_class") or ""),
                    "is_entrypoint": bool(row.get("is_entrypoint")),
                }
                index.blocks_by_fn.setdefault(fn_id, []).append(blk)
                rec = index.functions.get(fn_id)
                if rec is None:
                    inferred_name = _node_display_name(row)
                    index.functions[fn_id] = _FunctionRecord(
                        function_id=fn_id,
                        name=inferred_name,
                        qualified_name=inferred_name,
                        path=path,
                        start_line=start_line,
                        end_line=end_line,
                        eff_start_line=start_line,
                        eff_end_line=end_line,
                        is_entrypoint=bool(row.get("is_entrypoint")),
                        node_kind="function",
                    )
                    fn_candidates_by_path.setdefault(path, []).append(fn_id)
                else:
                    if start_line > 0:
                        rec.eff_start_line = min(rec.eff_start_line or start_line, start_line)
                    if end_line > 0:
                        rec.eff_end_line = max(rec.eff_end_line, end_line)

    focal_fn_ids: set[str] = set()
    for query in defect_queries:
        key = str(query["key"])
        qpath = _norm_path(query.get("path"))
        qstart = int(query.get("start_line") or 0)
        qend = int(query.get("end_line") or qstart)
        hint = str(query.get("symbol_hint") or "").strip()
        fn_ids = fn_candidates_by_path.get(qpath, [])
        if not fn_ids:
            continue
        chosen_fn: str | None = None
        if qstart > 0:
            spanning: list[tuple[int, int, str]] = []
            for fn_id in fn_ids:
                rec = index.functions[fn_id]
                if rec.eff_start_line <= qend and qstart <= rec.eff_end_line:
                    span = max(0, rec.eff_end_line - rec.eff_start_line)
                    exact_hit = 0 if (rec.eff_start_line <= qstart <= rec.eff_end_line) else 1
                    spanning.append((exact_hit, span, fn_id))
            if spanning:
                spanning.sort()
                chosen_fn = spanning[0][2]
        if chosen_fn is None and hint:
            hint_base = hint.split("(")[0].split("::")[-1].strip()
            for fn_id in sorted(fn_ids):
                rec = index.functions[fn_id]
                if rec.name == hint or rec.qualified_name == hint or rec.name == hint_base:
                    chosen_fn = fn_id
                    break
        if chosen_fn is not None:
            index.defect_to_fn[key] = chosen_fn
            focal_fn_ids.add(chosen_fn)

    index.blocks_by_fn = {
        fn_id: sorted(
            index.blocks_by_fn.get(fn_id, ()),
            key=lambda b: (int(b["start_line"]), int(b["end_line"]), str(b["node_id"])),
        )
        for fn_id in focal_fn_ids
    }
    blk_to_fn: dict[str, str] = {
        blk["node_id"]: fn_id
        for fn_id, blks in index.blocks_by_fn.items()
        for blk in blks
        if blk["node_id"]
    }

    if not focal_fn_ids or not edges_path.is_file():
        return index

    neighbor_ids: set[str] = set()
    with edges_path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            row = json.loads(line)
            if not isinstance(row, Mapping):
                continue
            src = str(row.get("source_id") or row.get("source") or "")
            dst = str(row.get("target_id") or row.get("target") or "")
            edge_kind = str(row.get("edge_kind") or "")
            if not src or not dst:
                continue
            if edge_kind in _INTER_EDGE_KINDS:
                if dst in focal_fn_ids and src != dst:
                    compact = {
                        "source_id": src,
                        "target_id": dst,
                        "edge_kind": edge_kind,
                        "edge_subtype": str(row.get("edge_subtype") or ""),
                        "callee_name": str(row.get("callee_name") or ""),
                        "line": int(row.get("line") or 0),
                        "path": _norm_path(row.get("path")),
                    }
                    index.incoming_fn_edges.setdefault(dst, []).append(compact)
                    if src not in index.functions:
                        neighbor_ids.add(src)
                if src in focal_fn_ids and src != dst:
                    compact = {
                        "source_id": src,
                        "target_id": dst,
                        "edge_kind": edge_kind,
                        "edge_subtype": str(row.get("edge_subtype") or ""),
                        "callee_name": str(row.get("callee_name") or ""),
                        "line": int(row.get("line") or 0),
                        "path": _norm_path(row.get("path")),
                    }
                    index.outgoing_fn_edges.setdefault(src, []).append(compact)
                    if dst not in index.functions:
                        neighbor_ids.add(dst)
            elif edge_kind in _INTRA_EDGE_KINDS:
                fn_src = blk_to_fn.get(src)
                fn_dst = blk_to_fn.get(dst)
                if fn_src is not None and fn_src == fn_dst and src != dst:
                    index.intra_block_edges.setdefault(fn_src, []).append({
                        "source_id": src,
                        "target_id": dst,
                        "edge_kind": edge_kind,
                        "edge_subtype": str(row.get("edge_subtype") or ""),
                        "variable": str(row.get("variable") or ""),
                        "line": int(row.get("line") or 0),
                    })

    if neighbor_ids:
        with nodes_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                row = json.loads(line)
                if not isinstance(row, Mapping):
                    continue
                nid = str(row.get("node_id") or row.get("function_id") or "")
                if nid not in neighbor_ids or nid in index.functions:
                    continue
                path = _norm_path(row.get("path") or (row.get("location") or {}).get("path"))
                sline = int(row.get("start_line") or 0)
                eline = int(row.get("end_line") or sline)
                name = str(row.get("name") or row.get("qualified_name") or nid)
                qname = str(row.get("qualified_name") or name)
                index.functions[nid] = _FunctionRecord(
                    function_id=nid,
                    name=name,
                    qualified_name=qname,
                    path=path,
                    start_line=sline,
                    end_line=eline,
                    eff_start_line=sline,
                    eff_end_line=eline,
                    is_entrypoint=bool(row.get("is_entrypoint")),
                    sink_class=str(row.get("sink_class") or ""),
                    node_kind=str(row.get("node_kind") or "function"),
                )
                if neighbor_ids.issubset(index.functions.keys()):
                    break

    return index

def _extract_severity(package: Mapping[str, Any], dossier: Mapping[str, Any]) -> tuple[str, int]:
    sb = package.get("ship_block") if isinstance(package.get("ship_block"), Mapping) else {}
    sb_in = sb.get("inputs") if isinstance(sb.get("inputs"), Mapping) else {}
    sb_ts = sb_in.get("technical_severity") if isinstance(sb_in.get("technical_severity"), Mapping) else {}
    candidates: list[Any] = [
        sb.get("technical_severity"),
        sb_ts.get("rating"),
        package.get("technical_severity"),
        package.get("severity"),
        (dossier.get("classification_badge") or {}).get("severity")
        if isinstance(dossier.get("classification_badge"), Mapping) else None,
        dossier.get("severity"),
    ]
    scores = package.get("scores")
    if isinstance(scores, Sequence) and not isinstance(scores, (str, bytes)) and scores:
        first = scores[0]
        if isinstance(first, Mapping):
            tech = first.get("technical_severity")
            if isinstance(tech, Mapping):
                candidates.append(tech.get("rating"))
    candidates.extend((sb.get("technical_severity_floor"), sb_ts.get("severity_floor")))
    for raw in candidates:
        if isinstance(raw, str) and raw.strip():
            norm = raw.strip().upper()
            if norm in _SEVERITY_ORDER:
                return norm, _SEVERITY_ORDER[norm]
    return "UNSPECIFIED", _SEVERITY_ORDER["UNSPECIFIED"]


def _extract_cwe(package: Mapping[str, Any], dossier: Mapping[str, Any], title: str) -> str:
    claim = dossier.get("claim") if isinstance(dossier.get("claim"), Mapping) else {}
    badge = dossier.get("classification_badge") if isinstance(dossier.get("classification_badge"), Mapping) else {}
    cls = dossier.get("classification") if isinstance(dossier.get("classification"), Mapping) else {}
    for candidate in (
        dossier.get("weakness_cwe"),
        claim.get("weakness_cwe"),
        badge.get("weakness_cwe"),
        cls.get("cwe"),
        dossier.get("cwe"),
        package.get("weakness_cwe"),
        package.get("cwe"),
        title,
    ):
        if isinstance(candidate, str) and candidate.strip():
            match = _CWE_RE.search(candidate)
            if match:
                return match.group(0).upper()
    return "UNSPECIFIED"


def _extract_domain(package: Mapping[str, Any], dossier: Mapping[str, Any]) -> str:
    badge = dossier.get("classification_badge")
    if isinstance(badge, Mapping):
        for key in ("radar_domain_label", "radar_domain_id"):
            val = badge.get(key)
            if isinstance(val, str) and val.strip():
                return sanitize_report_text(val, max_len=120)
    for key in ("domain", "security_predicate", "lane"):
        val = dossier.get(key) or package.get(key)
        if isinstance(val, str) and val.strip():
            return sanitize_report_text(val, max_len=120)
    return "application_security"


def _infer_enclosing_symbol(dossier: Mapping[str, Any], path: str, start_line: int) -> str:
    if path and path != "unspecified" and start_line > 0:
        raw_sources = dossier.get("sources")
        if isinstance(raw_sources, Sequence) and not isinstance(raw_sources, (str, bytes)):
            fn_name = _SourceIndex([s for s in raw_sources if isinstance(s, Mapping)]).function_at(path, start_line)
            if fn_name:
                return fn_name
    rows = dossier.get("finding_path_rows")
    if isinstance(rows, Sequence) and not isinstance(rows, (str, bytes)):
        for row in reversed(list(rows)):
            if not isinstance(row, Mapping):
                continue
            assessment = str(row.get("assessment") or "").strip()
            m_in = re.search(r"\bin\s+([A-Za-z_~][A-Za-z0-9_:]*)\s*:", assessment)
            if m_in:
                return m_in.group(1)
            m_at = re.match(r"^([A-Za-z_~][A-Za-z0-9_:]*)\s+at\s+\S+:\d+", assessment)
            if m_at:
                return m_at.group(1)
    return ""


def _is_valid_source_path(raw: str) -> bool:
    if not raw or raw in {"-", "unspecified", "unknown", "none", "null"}:
        return False
    low = raw.lower()
    if (
        "<redacted:" in low
        or "[redacted]" in low
        or ":asr:" in low
        or low.startswith(("asr:", "evrel-", "claim-", "finding-", "gap-", "owasp-gap:", "http://", "https://"))
    ):
        return False
    if re.fullmatch(r"[0-9a-f]{32,64}", low):
        return False
    if any(ch.isspace() for ch in raw):
        return False
    return "/" in raw or "." in raw or raw in {"Makefile", "Dockerfile", "CMakeLists.txt"}


def _parse_locator_string(raw_loc: str) -> tuple[str, int, int] | None:
    txt = raw_loc.strip()
    if not txt:
        return None
    low = txt.lower()
    if "<redacted:" in low or "[redacted]" in low or ":asr:" in low or low.startswith(("asr:", "owasp-gap:")):
        return None
    head = txt.split("@", 1)[0].split("#", 1)[0].strip()
    if not head:
        return None
    m = re.match(r"^(?P<path>.+?):(?P<sline>\d+)(?:-(?P<eline>\d+)|:\d+(?:-\d+)?)?$", head)
    if m:
        path = _norm_path(m.group("path"))
        sline = max(0, int(m.group("sline")))
        eline = max(sline, int(m.group("eline") or sline))
    else:
        path = _norm_path(head)
        sline, eline = 0, 0
    if not _is_valid_source_path(path):
        return None
    return path, sline, eline


def _extract_primary_location(dossier: Mapping[str, Any]) -> tuple[str, int, int, str]:
    primary = dossier.get("primary_location")
    if isinstance(primary, Mapping) and primary.get("path"):
        path = _norm_path(primary.get("path"))
        if _is_valid_source_path(path):
            sline = max(0, int(primary.get("start_line") or primary.get("line") or 0))
            eline = max(sline, int(primary.get("end_line") or sline))
            sym = str(primary.get("symbol") or primary.get("function") or "")
            if not sym:
                sym = _infer_enclosing_symbol(dossier, path, sline)
            return path, sline, eline, sym

    for list_key in ("finding_path_rows", "taint_path_timeline", "sources", "excerpts", "locations"):
        rows = dossier.get(list_key)
        if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)) or not rows:
            continue
        selected_row: Mapping[str, Any] | None = None
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            r_path = row.get("path") or ((row.get("location") or {}).get("path") if isinstance(row.get("location"), Mapping) else None)
            if str(row.get("role") or "").lower() == "sink" and r_path and _is_valid_source_path(_norm_path(r_path)):
                selected_row = row
                break
        if selected_row is None:
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                r_path = row.get("path") or ((row.get("location") or {}).get("path") if isinstance(row.get("location"), Mapping) else None)
                if r_path and _is_valid_source_path(_norm_path(r_path)):
                    selected_row = row
                    break
        if selected_row is not None:
            loc_map = selected_row.get("location") if isinstance(selected_row.get("location"), Mapping) else {}
            path = _norm_path(selected_row.get("path") or loc_map.get("path"))
            sline = max(
                0,
                int(
                    selected_row.get("start_line")
                    or selected_row.get("excerpt_start_line")
                    or selected_row.get("line")
                    or loc_map.get("start_line")
                    or 0
                ),
            )
            eline = max(
                sline,
                int(
                    selected_row.get("end_line")
                    or selected_row.get("excerpt_end_line")
                    or loc_map.get("end_line")
                    or sline
                ),
            )
            sym = str(selected_row.get("symbol") or selected_row.get("function") or selected_row.get("operation") or "")
            if _is_valid_source_path(path):
                if not sym:
                    sym = _infer_enclosing_symbol(dossier, path, sline)
                return path, sline, eline, sym

    evidence = dossier.get("evidence")
    if isinstance(evidence, Sequence) and not isinstance(evidence, (str, bytes)):
        ordered_ev = sorted(
            (r for r in evidence if isinstance(r, Mapping)),
            key=lambda r: 0 if str(r.get("admissibility") or "").lower() == "direct" else 1,
        )
        for row in ordered_ev:
            raw_loc = row.get("locator")
            if isinstance(raw_loc, str):
                parsed = _parse_locator_string(raw_loc)
                if parsed is not None:
                    path, sline, eline = parsed
                    sym = str(row.get("symbol") or "") or _infer_enclosing_symbol(dossier, path, sline)
                    return path, sline, eline, sym
            loc = raw_loc if isinstance(raw_loc, Mapping) else row
            if isinstance(loc, Mapping) and loc.get("path"):
                path = _norm_path(loc.get("path"))
                if _is_valid_source_path(path):
                    sline = max(0, int(loc.get("start_line") or loc.get("line") or 0))
                    eline = max(sline, int(loc.get("end_line") or sline))
                    sym = str(loc.get("symbol") or "") or _infer_enclosing_symbol(dossier, path, sline)
                    return path, sline, eline, sym

    rem = dossier.get("remediation")
    rem_rows = (
        [rem]
        if isinstance(rem, Mapping)
        else ([r for r in rem if isinstance(r, Mapping)] if isinstance(rem, Sequence) and not isinstance(rem, (str, bytes)) else [])
    )
    for r in rem_rows:
        patch = r.get("patch")
        if isinstance(patch, Mapping):
            for f_entry in (patch.get("files") or ()):
                if isinstance(f_entry, Mapping) and f_entry.get("path"):
                    path = _norm_path(f_entry.get("path"))
                    if _is_valid_source_path(path):
                        sym = _infer_enclosing_symbol(dossier, path, 0)
                        return path, 0, 0, sym

    guide = dossier.get("remediation_guide") if isinstance(dossier.get("remediation_guide"), Mapping) else {}
    diff_txt = str(guide.get("proposed_diff") or "")
    for dline in diff_txt.splitlines():
        if dline.startswith("+++ b/"):
            cand_path = _norm_path(dline.removeprefix("+++ b/"))
            if _is_valid_source_path(cand_path):
                return cand_path, 0, 0, _infer_enclosing_symbol(dossier, cand_path, 0)

    finding_map = dossier.get("finding") if isinstance(dossier.get("finding"), Mapping) else {}
    claim_map = dossier.get("claim") if isinstance(dossier.get("claim"), Mapping) else {}
    for direct_path in (finding_map.get("path"), dossier.get("path")):
        if isinstance(direct_path, str):
            parsed = _parse_locator_string(direct_path)
            if parsed is not None:
                p, sl, el = parsed
                return p, sl, el, _infer_enclosing_symbol(dossier, p, sl)

    prose_candidates: list[str] = []
    for r in rem_rows:
        for iface in (r.get("affected_interfaces") or ()):
            if isinstance(iface, str):
                prose_candidates.append(iface)
    for field_val in (
        claim_map.get("statement"),
        dossier.get("statement"),
        dossier.get("violated_invariant"),
        guide.get("violated_invariant"),
        dossier.get("title"),
        finding_map.get("title"),
    ):
        if isinstance(field_val, str) and field_val:
            prose_candidates.append(field_val)
    for text_blob in prose_candidates:
        m = _EXPLICIT_PATH_RE.search(text_blob)
        if m:
            cand_path = _norm_path(m.group(1))
            if _is_valid_source_path(cand_path):
                sl = int(m.group(2)) if m.group(2) else 0
                el = max(sl, int(m.group(3)) if m.group(3) else sl)
                return cand_path, sl, el, _infer_enclosing_symbol(dossier, cand_path, sl)

    return "unspecified", 0, 0, ""


def _format_location_display(path: str, start_line: int, end_line: int) -> str:
    if start_line <= 0:
        return path
    return f"{path}:{start_line}-{end_line}" if end_line > start_line else f"{path}:{start_line}"


def _extract_violated_invariant(dossier: Mapping[str, Any]) -> str:
    claim = dossier.get("claim") if isinstance(dossier.get("claim"), Mapping) else {}
    guide = dossier.get("remediation_guide") if isinstance(dossier.get("remediation_guide"), Mapping) else {}
    for candidate in (
        dossier.get("violated_invariant"),
        dossier.get("statement"),
        claim.get("statement"),
        guide.get("violated_invariant")
        if guide.get("violated_invariant") != "Not recorded in upstream remediation plan."
        else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return sanitize_report_text(candidate, code=True, max_len=600)
    if guide:
        steps = guide.get("concrete_fix_steps")
        if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes)) and steps:
            first = str(steps[0] or "").strip()
            if first:
                return sanitize_report_text(first, code=True, max_len=600)
    pred = dossier.get("security_predicate") or claim.get("security_predicate")
    if isinstance(pred, str) and pred.strip():
        return sanitize_report_text(f"Security predicate violated: {pred}", max_len=300)
    return "Unspecified security invariant violation"


def _extract_remediation_status(
    finding_package_id: str,
    dossier: Mapping[str, Any],
    rem_val_by_pkg: Mapping[str, Mapping[str, Any]],
    rem_plan_by_pkg: Mapping[str, Mapping[str, Any]],
) -> tuple[str, str]:
    val_row = rem_val_by_pkg.get(finding_package_id)
    if isinstance(val_row, Mapping) and val_row.get("status"):
        status = sanitize_report_text(val_row["status"], max_len=80)
    else:
        rem = dossier.get("remediation")
        if isinstance(rem, Mapping) and rem.get("status"):
            status = sanitize_report_text(rem["status"], max_len=80)
        elif isinstance(rem, Sequence) and not isinstance(rem, (str, bytes)) and rem:
            first = rem[0]
            status = sanitize_report_text(
                (first.get("validation_status") or first.get("status") or "proposal_recorded")
                if isinstance(first, Mapping) else "proposal_recorded",
                max_len=80,
            )
        elif finding_package_id in rem_plan_by_pkg:
            status = sanitize_report_text(rem_plan_by_pkg[finding_package_id].get("status") or "proposal_generated", max_len=80)
        else:
            status = "not_validated"

    summary = ""
    guide = dossier.get("remediation_guide")
    if isinstance(guide, Mapping):
        steps = guide.get("concrete_fix_steps")
        if isinstance(steps, Sequence) and not isinstance(steps, (str, bytes)) and steps:
            summary = sanitize_report_text(steps[0], code=True, max_len=160)
    return status, summary


def _extract_poc_status(
    finding_package_id: str,
    claim_id: str,
    package: Mapping[str, Any],
    dossier: Mapping[str, Any],
    poc_by_pkg: Mapping[str, Mapping[str, Any]],
    poc_by_claim: Mapping[str, Mapping[str, Any]],
) -> str:
    row = poc_by_pkg.get(finding_package_id) or poc_by_claim.get(claim_id)
    if isinstance(row, Mapping) and row.get("status"):
        return sanitize_report_text(row["status"], max_len=80)
    if isinstance(package.get("poc"), Mapping) and package["poc"].get("status"):
        return sanitize_report_text(package["poc"]["status"], max_len=80)
    poc = dossier.get("poc")
    if isinstance(poc, Mapping) and poc.get("status"):
        return sanitize_report_text(poc["status"], max_len=80)
    harness = dossier.get("poc_harness_summary")
    if isinstance(harness, Mapping) and harness.get("compile_status"):
        return sanitize_report_text(harness["compile_status"], max_len=80)
    return "not_available"


def _make_defect_slug(finding_id: str, title: str, used: set[str]) -> str:
    short_id = finding_id
    for prefix in ("finding-", "claim-", "pkg-"):
        if short_id.startswith(prefix) and len(short_id) > len(prefix) + 12:
            short_id = f"{prefix}{short_id[len(prefix):len(prefix) + 12]}"
            break
    title_part = _SLUG_INVALID_RE.sub("-", title.lower()).strip("-._")[:36].strip("-._")
    id_part = _SLUG_INVALID_RE.sub("-", short_id.lower()).strip("-._")[:44].strip("-._")
    candidate = f"{id_part}-{title_part}".strip("-._") if title_part else id_part
    if not candidate or not candidate[0].isalnum():
        candidate = "defect-" + hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:12]
    candidate = candidate[:88].rstrip("-._")
    slug = candidate
    suffix = 2
    while slug in used:
        slug = f"{candidate[:80]}-{suffix}"
        suffix += 1
    used.add(slug)
    return slug


def build_diagram_3a(
    dossier: Mapping[str, Any],
    *,
    title: str,
    cwe: str,
    enclosing_symbol: str,
    primary_display: str,
    violated_invariant: str,
    remediation_status: str,
    remediation_summary: str,
) -> tuple[FlowDiagram, str]:
    built = build_dossier_flow_diagram(dossier)
    if built is not None and len(built.nodes) >= 2:
        sanitized = sanitize_flow_diagram(built)
        caption = sanitized.caption or (
            f"Source-level taint and invariant propagation for {title} ({cwe}) at {primary_display}."
        )
        return (
            sanitize_flow_diagram(
                FlowDiagram(
                    nodes=sanitized.nodes,
                    edges=sanitized.edges,
                    caption=caption,
                    lane_badge=sanitized.lane_badge or "dossier_taint_flow",
                    orientation=sanitized.orientation,
                )
            ),
            "dossier_flow_diagram",
        )

    sources = dossier.get("sources")
    secondary_loc = primary_display
    if isinstance(sources, Sequence) and not isinstance(sources, (str, bytes)) and len(sources) >= 2:
        first_src = sources[0]
        if isinstance(first_src, Mapping) and first_src.get("path"):
            sp = _norm_path(first_src.get("path"))
            sl = int(first_src.get("start_line") or 0)
            el = int(first_src.get("end_line") or sl)
            cand = _format_location_display(sp, sl, el)
            if cand != primary_display:
                secondary_loc = cand

    preconds = dossier.get("preconditions")
    precond_detail = "Reachable execution path enters enclosing scope"
    if isinstance(preconds, Sequence) and not isinstance(preconds, (str, bytes)) and preconds:
        precond_detail = sanitize_report_text(preconds[0], code=True, max_len=140) or precond_detail

    nodes: list[FlowNode] = [
        FlowNode("n_entry", f"Scope Entry: {enclosing_symbol}", "entry", secondary_loc, precond_detail),
        FlowNode("n_sink", f"Vulnerable Operation ({cwe})", "sink", primary_display, title),
        FlowNode("n_invariant", "Violated Security Invariant", "guard", primary_display, violated_invariant),
    ]
    edges: list[FlowEdge] = [
        FlowEdge("n_entry", "n_sink", "reaches", "solid"),
        FlowEdge("n_sink", "n_invariant", "violates", "dashed"),
    ]
    if remediation_summary or remediation_status not in {"not_validated", "not_available", "none"}:
        nodes.append(
            FlowNode(
                "n_remediation",
                f"Remediation ({remediation_status})",
                "callee",
                primary_display,
                remediation_summary or f"Validation status: {remediation_status}",
            )
        )
        edges.append(FlowEdge("n_invariant", "n_remediation", "remediated by", "solid"))

    return (
        sanitize_flow_diagram(
            FlowDiagram(
                nodes=tuple(nodes),
                edges=tuple(edges),
                caption=f"Source-level invariant and defect context synthesized from gate-bound dossier ({primary_display}).",
                lane_badge="dossier_invariant",
                orientation="LR",
            )
        ),
        "dossier_invariant_fallback",
    )

def _callee_role(name: str, edge_kind: str, sink_class: str) -> FlowNodeRole:
    if edge_kind == "FN_TO_SINK" or sink_class:
        return "sink"
    low = name.lower().split("::")[-1]
    if low in _SINK_CALLEE_HINTS or any(low.endswith("_" + s) for s in _SINK_CALLEE_HINTS):
        return "sink"
    if low in _GUARD_CALLEE_HINTS or any(tok in low for tok in ("check", "valid", "verify", "sanitize", "guard")):
        return "guard"
    return "callee"


def build_diagram_3b(
    *,
    finding_key: str,
    cpg_index: CpgSliceIndex,
    cpg_status: str,
    exe_fanout_payload: Mapping[str, Any] | None,
    domain: str,
    primary_path: str,
    primary_start_line: int,
    primary_display: str,
    enclosing_symbol: str,
    cwe: str,
    title: str,
    max_nodes: int = 12,
) -> tuple[FlowDiagram, str, str | None, str]:
    limit = max(3, int(max_nodes))
    if exe_fanout_payload is not None:
        return (
            flow_diagram_from_exe_viewer_json(exe_fanout_payload, kind="fanout", max_nodes=limit),
            "exe_viewer_fanout",
            None,
            enclosing_symbol,
        )

    fn_id = cpg_index.defect_to_fn.get(finding_key)
    if fn_id is not None and fn_id in cpg_index.functions:
        focal_fn = cpg_index.functions[fn_id]
        resolved_sym = focal_fn.qualified_name or focal_fn.name or enclosing_symbol
        focal_loc = _format_location_display(focal_fn.path, focal_fn.eff_start_line, focal_fn.eff_end_line)
        focal_node = FlowNode("fn_focal", resolved_sym, "sink", focal_loc, f"Defect @ {primary_display} ({cwe})")

        caller_entries: dict[str, tuple[str, FlowNodeRole, str, str]] = {}
        for edge in cpg_index.incoming_fn_edges.get(fn_id, ()):
            src_id = edge["source_id"]
            rec = cpg_index.functions.get(src_id)
            label = (rec.qualified_name or rec.name) if rec else src_id
            loc = _format_location_display(rec.path, rec.eff_start_line, rec.eff_end_line) if rec and rec.path else (
                _format_location_display(edge["path"], edge["line"], edge["line"]) if edge["path"] else ""
            )
            role: FlowNodeRole = (
                "entry"
                if edge["edge_kind"] == "ENTRYPOINT_TO_FN" or (rec and rec.is_entrypoint)
                else "source"
            )
            edge_lbl = "entry" if role == "entry" else ("calls" if edge["edge_kind"] == "CALLS" else "refs")
            caller_entries.setdefault(label, (label, role, loc, edge_lbl))

        callee_entries: dict[str, tuple[str, FlowNodeRole, str, str]] = {}
        for edge in cpg_index.outgoing_fn_edges.get(fn_id, ()):
            dst_id = edge["target_id"]
            rec = cpg_index.functions.get(dst_id)
            label = edge["callee_name"] or ((rec.qualified_name or rec.name) if rec else dst_id)
            loc = _format_location_display(rec.path, rec.eff_start_line, rec.eff_end_line) if rec and rec.path else (
                _format_location_display(focal_fn.path, edge["line"], edge["line"]) if edge["line"] > 0 else ""
            )
            role = _callee_role(label, edge["edge_kind"], rec.sink_class if rec else "")
            edge_lbl = "sink" if edge["edge_kind"] == "FN_TO_SINK" else (
                "calls" if edge["edge_kind"] == "CALLS" else "refs"
            )
            if label != resolved_sym:
                callee_entries.setdefault(label, (label, role, loc, edge_lbl))

        for blk in cpg_index.blocks_by_fn.get(fn_id, ()):
            blk_loc = _format_location_display(blk["path"], int(blk["start_line"]), int(blk["end_line"]))
            for callee_name in blk.get("calls", ()):
                if callee_name and callee_name != resolved_sym and callee_name not in callee_entries:
                    role = _callee_role(callee_name, "CALLS", str(blk.get("sink_class") or ""))
                    callee_entries[callee_name] = (callee_name, role, blk_loc, "calls")

        sorted_callers = [caller_entries[k] for k in sorted(caller_entries)]
        sorted_callees = [callee_entries[k] for k in sorted(callee_entries)]

        budget = limit - 1
        half = budget // 2
        if len(sorted_callers) <= half:
            take_callers = len(sorted_callers)
            take_callees = min(len(sorted_callees), budget - take_callers)
        elif len(sorted_callees) <= budget - half:
            take_callees = len(sorted_callees)
            take_callers = min(len(sorted_callers), budget - take_callees)
        else:
            take_callers = half
            take_callees = budget - half

        nodes: list[FlowNode] = []
        edges: list[FlowEdge] = []
        for idx, (lbl, role, loc, edge_lbl) in enumerate(sorted_callers[:take_callers]):
            nid = f"caller_{idx}"
            nodes.append(FlowNode(nid, lbl, role, loc, "Incoming caller"))
            edges.append(FlowEdge(nid, "fn_focal", edge_lbl, "solid"))

        if not sorted_callers and not sorted_callees:
            mod_name = PurePosixPath(focal_fn.path).name or focal_fn.path
            nodes.append(
                FlowNode(
                    "module_scope",
                    f"Module: {mod_name}",
                    "entry" if focal_fn.is_entrypoint else "source",
                    focal_fn.path,
                    "Enclosing translation unit",
                )
            )
            edges.append(FlowEdge("module_scope", "fn_focal", "defines", "solid"))

        nodes.append(focal_node)
        for idx, (lbl, role, loc, edge_lbl) in enumerate(sorted_callees[:take_callees]):
            nid = f"callee_{idx}"
            nodes.append(FlowNode(nid, lbl, role, loc, "Outgoing callee"))
            edges.append(FlowEdge("fn_focal", nid, edge_lbl, "solid"))

        caption = (
            f"Call-fanout neighborhood around {resolved_sym} ({focal_loc}) from accepted alternate_cpg "
            f"({take_callers} caller(s), {take_callees} callee(s))."
        )
        return (
            sanitize_flow_diagram(FlowDiagram(tuple(nodes), tuple(edges), caption, "alternate_cpg", "LR")),
            "alternate_cpg_call_fanout",
            None,
            resolved_sym,
        )

    file_name = PurePosixPath(primary_path).name if primary_path and primary_path != "unspecified" else primary_path
    parent_mod = str(PurePosixPath(primary_path).parent) if "/" in primary_path else domain
    reason_note = (
        f"3b fallback (dossier_structural_fallback): job_code_graph_index alternate_cpg was {cpg_status}."
        if cpg_status == "UNAVAILABLE"
        else f"3b fallback (dossier_structural_fallback): no CPG function node spanned {primary_display}."
    )
    fallback = sanitize_flow_diagram(
        FlowDiagram(
            nodes=(
                FlowNode("ctx_component", f"Domain: {domain}", "entry", parent_mod, "Component / review domain"),
                FlowNode("ctx_file", f"File: {file_name}", "hop", primary_path, f"Scope: {enclosing_symbol}"),
                FlowNode("ctx_sink", f"{enclosing_symbol} ({cwe})", "sink", primary_display, title),
            ),
            edges=(
                FlowEdge("ctx_component", "ctx_file", "contains", "solid"),
                FlowEdge("ctx_file", "ctx_sink", "defect site", "solid"),
            ),
            caption=f"Structural call-context fallback from gate-bound dossier ({reason_note})",
            lane_badge="dossier_structural_fallback",
            orientation="LR",
        )
    )
    return fallback, "dossier_structural_fallback", reason_note, enclosing_symbol


def _block_label_and_detail(blk: Mapping[str, Any], *, is_entry: bool, is_focal: bool, cwe: str) -> tuple[str, FlowNodeRole, str]:
    bkind = str(blk.get("block_kind") or "statement")
    guard = str(blk.get("guard_expression") or "").strip()
    calls = list(blk.get("calls") or ())
    defs = list(blk.get("defs") or ())
    sline = int(blk.get("start_line") or 0)
    if is_focal:
        call_txt = f"calls {', '.join(calls[:2])}" if calls else str(blk.get("name") or bkind)
        detail = f"{call_txt} ({cwe})" if not guard else f"if {guard} | {call_txt} ({cwe})"
        return f"Vulnerable {bkind} @ L{sline}", "sink", detail
    if bkind in {"branch", "loop_header"} or guard:
        prefix = "loop" if bkind == "loop_header" else "branch"
        label = f"{prefix}: {guard}" if guard else f"{prefix} @ L{sline}"
        return label, "guard", str(blk.get("guard_polarity") or "branch guard")
    if is_entry:
        detail = f"calls {', '.join(calls[:2])}" if calls else (f"defs {', '.join(defs[:2])}" if defs else bkind)
        return f"Function Entry @ L{sline}", "entry", detail
    if calls:
        label = f"call {', '.join(calls[:2])}"
    elif defs:
        label = f"def {', '.join(defs[:2])}"
    else:
        label = f"{blk.get('name') or bkind} @ L{sline}"
    return label, "hop", bkind


def build_diagram_3c(
    *,
    finding_key: str,
    cpg_index: CpgSliceIndex,
    cpg_status: str,
    exe_cfg_payload: Mapping[str, Any] | None,
    primary_path: str,
    primary_start_line: int,
    primary_end_line: int,
    primary_display: str,
    enclosing_symbol: str,
    cwe: str,
    violated_invariant: str,
    dossier: Mapping[str, Any],
    max_nodes: int = 14,
) -> tuple[FlowDiagram, str, str | None]:
    limit = max(3, int(max_nodes))
    if exe_cfg_payload is not None:
        return (
            flow_diagram_from_exe_viewer_json(exe_cfg_payload, kind="cfg", max_nodes=limit),
            "exe_viewer_cfg",
            None,
        )

    fn_id = cpg_index.defect_to_fn.get(finding_key)
    blocks = cpg_index.blocks_by_fn.get(fn_id, []) if fn_id else []
    if fn_id is not None and blocks:
        blk_by_id = {b["node_id"]: (idx, b) for idx, b in enumerate(blocks)}
        target_line = primary_start_line if primary_start_line > 0 else int(blocks[-1]["start_line"])

        focal_idx = min(
            range(len(blocks)),
            key=lambda i: (
                0 if int(blocks[i]["start_line"]) <= max(target_line, primary_end_line)
                and target_line <= int(blocks[i]["end_line"]) else 1,
                abs(int(blocks[i]["start_line"]) - target_line),
                int(blocks[i]["end_line"]) - int(blocks[i]["start_line"]),
                i,
            ),
        )
        focal_blk = blocks[focal_idx]

        must_keep: list[int] = [0, focal_idx]
        for dom in focal_blk.get("guard_dominators", ()):
            if isinstance(dom, Mapping):
                dom_id = str(dom.get("node_id") or "")
                if dom_id in blk_by_id:
                    must_keep.append(blk_by_id[dom_id][0])
        if focal_idx + 1 < len(blocks):
            must_keep.append(focal_idx + 1)
        if len(blocks) - 1 not in must_keep and len(set(must_keep)) < limit:
            if str(blocks[-1].get("block_kind") or "") == "return" or focal_idx + 2 == len(blocks):
                must_keep.append(len(blocks) - 1)

        selected_indices: set[int] = set()
        for idx in must_keep:
            if len(selected_indices) < limit:
                selected_indices.add(idx)

        radius = 1
        while len(selected_indices) < min(limit, len(blocks)) and (focal_idx - radius >= 0 or focal_idx + radius < len(blocks)):
            if focal_idx - radius >= 0 and len(selected_indices) < limit:
                selected_indices.add(focal_idx - radius)
            if focal_idx + radius < len(blocks) and len(selected_indices) < limit:
                selected_indices.add(focal_idx + radius)
            radius += 1

        ordered_indices = sorted(selected_indices)
        id_map = {blocks[idx]["node_id"]: f"bb_{pos}" for pos, idx in enumerate(ordered_indices)}

        nodes: list[FlowNode] = []
        for pos, idx in enumerate(ordered_indices):
            blk = blocks[idx]
            label, role, detail = _block_label_and_detail(
                blk,
                is_entry=(idx == 0 and idx != focal_idx),
                is_focal=(idx == focal_idx),
                cwe=cwe,
            )
            loc = _format_location_display(blk["path"], int(blk["start_line"]), int(blk["end_line"]))
            nodes.append(FlowNode(f"bb_{pos}", label, role, loc, detail))

        edges: list[FlowEdge] = []
        seen_pairs: set[tuple[str, str]] = set()
        outgoing_has_cfg: set[str] = set()

        for raw_edge in cpg_index.intra_block_edges.get(fn_id, ()):
            src_bb = id_map.get(raw_edge["source_id"])
            dst_bb = id_map.get(raw_edge["target_id"])
            if not src_bb or not dst_bb or src_bb == dst_bb:
                continue
            ekind = raw_edge["edge_kind"]
            esub = raw_edge["edge_subtype"]
            if ekind == "GUARDS":
                lbl = "false" if "false" in esub else ("true" if "true" in esub else "guards")
                style: FlowEdgeStyle = "dashed" if "false" in esub else "solid"
                outgoing_has_cfg.add(src_bb)
            elif ekind in {"CFG", "FLOWS_TO"}:
                lbl = esub if esub and esub not in {"cfg", "next"} else ""
                style = "dashed" if "false" in esub else "solid"
                outgoing_has_cfg.add(src_bb)
            elif ekind == "DEF_USE":
                var = raw_edge["variable"]
                lbl = f"def-use: {var}" if var else "def-use"
                style = "dashed"
            else:
                lbl = ekind.lower()
                style = "solid"
            if (src_bb, dst_bb) not in seen_pairs:
                seen_pairs.add((src_bb, dst_bb))
                edges.append(FlowEdge(src_bb, dst_bb, lbl, style))

        for pos in range(len(ordered_indices) - 1):
            src_bb = f"bb_{pos}"
            dst_bb = f"bb_{pos + 1}"
            if (src_bb, dst_bb) in seen_pairs or (dst_bb, src_bb) in seen_pairs:
                continue
            gap_blocks = ordered_indices[pos + 1] - ordered_indices[pos] - 1
            src_blk = blocks[ordered_indices[pos]]
            if src_bb in outgoing_has_cfg and str(src_blk.get("block_kind") or "") == "return":
                continue
            lbl = f"... +{gap_blocks} blk" if gap_blocks > 0 else "fallthrough"
            style = "dashed" if gap_blocks > 0 else "solid"
            seen_pairs.add((src_bb, dst_bb))
            edges.append(FlowEdge(src_bb, dst_bb, lbl, style))

        fn_rec = cpg_index.functions[fn_id]
        fn_name = fn_rec.qualified_name or fn_rec.name or enclosing_symbol
        caption = (
            f"Intra-procedural CFG slice for {fn_name} centered on {primary_display} "
            f"({len(nodes)} of {len(blocks)} basic blocks)."
        )
        return (
            sanitize_flow_diagram(FlowDiagram(tuple(nodes), tuple(edges), caption, "alternate_cpg_cfg", "TD")),
            "alternate_cpg_cfg",
            None,
        )

    preconds = dossier.get("preconditions")
    guard_detail = "Guard state not shown: no control-flow blocks were available"
    if isinstance(preconds, Sequence) and not isinstance(preconds, (str, bytes)) and preconds:
        guard_detail = sanitize_report_text(preconds[0], code=True, max_len=140) or guard_detail
    reason_note = (
        f"3c fallback (dossier_cfg_fallback): job_code_graph_index alternate_cpg was {cpg_status}."
        if cpg_status == "UNAVAILABLE"
        else f"3c fallback (dossier_cfg_fallback): no intra-procedural CPG basic blocks for {primary_display}."
    )
    fallback = sanitize_flow_diagram(
        FlowDiagram(
            nodes=(
                FlowNode("cfg_entry", f"Entry: {enclosing_symbol}", "entry", primary_path, "Function / file entry state"),
                FlowNode("cfg_guard", "Precondition / Guard State", "guard", primary_display, guard_detail),
                FlowNode("cfg_sink", f"Vulnerable Statement ({cwe})", "sink", primary_display, violated_invariant),
            ),
            edges=(
                FlowEdge("cfg_entry", "cfg_guard", "enters", "solid"),
                FlowEdge("cfg_guard", "cfg_sink", "guard not verified", "dashed"),
            ),
            caption=f"Intra-location control summary fallback from gate-bound dossier ({reason_note})",
            lane_badge="dossier_cfg_fallback",
            orientation="TD",
        )
    )
    return fallback, "dossier_cfg_fallback", reason_note

def _load_ledger_and_club_fallbacks(
    gate: Mapping[str, Any],
    run_root: Path | None,
) -> tuple[dict[str, Mapping[str, Any]], dict[str, list[Mapping[str, Any]]], dict[str, Mapping[str, Any]], dict[str, list[Mapping[str, Any]]]]:
    claims_by_id: dict[str, Mapping[str, Any]] = {}
    rels_by_claim: dict[str, list[Mapping[str, Any]]] = {}
    promoted_findings: dict[str, Mapping[str, Any]] = {}
    promoted_rels: dict[str, list[Mapping[str, Any]]] = {}
    if run_root is None:
        return claims_by_id, rels_by_claim, promoted_findings, promoted_rels

    from appsec_review.jobs.bound_artifacts import read_bound_json

    bindings_by_path = {
        str(b["path"]): {"path": str(b["path"]), "sha256": str(b["sha256"])}
        for b in (gate.get("bindings") or ())
        if isinstance(b, Mapping) and b.get("path") and b.get("sha256")
    }

    def _safe_bound_or_file_json(rel_path: str, ref: Mapping[str, Any] | None = None) -> Mapping[str, Any] | None:
        eff_ref = ref if (isinstance(ref, Mapping) and ref.get("path") and ref.get("sha256")) else bindings_by_path.get(rel_path)
        if eff_ref is None:
            return None
        try:
            loaded = read_bound_json(run_root, {"path": str(eff_ref["path"]), "sha256": str(eff_ref["sha256"])})
            return loaded if isinstance(loaded, Mapping) else None
        except Exception:
            return None

    proj_doc: Mapping[str, Any] | None = None
    gate_inputs = gate.get("inputs") if isinstance(gate.get("inputs"), Mapping) else {}
    proj_ref = gate_inputs.get("projection")
    if isinstance(proj_ref, Mapping) and isinstance(proj_ref.get("path"), str):
        proj_doc = _safe_bound_or_file_json(str(proj_ref["path"]), proj_ref)
    if proj_doc is None:
        for b_path in sorted(bindings_by_path):
            if b_path.endswith("/projection.json"):
                proj_doc = _safe_bound_or_file_json(b_path)
                if proj_doc is not None:
                    break

    if isinstance(proj_doc, Mapping):
        for cl in (proj_doc.get("claims") or ()):
            if isinstance(cl, Mapping) and cl.get("claim_id"):
                claims_by_id[str(cl["claim_id"])] = cl
        if isinstance(proj_doc.get("relations"), Mapping):
            for cid, rlist in proj_doc["relations"].items():
                if isinstance(rlist, Sequence) and not isinstance(rlist, (str, bytes)):
                    rels_by_claim.setdefault(str(cid), []).extend(r for r in rlist if isinstance(r, Mapping))
        for rel in (proj_doc.get("evidence_relations") or ()):
            if isinstance(rel, Mapping) and rel.get("claim_id"):
                rels_by_claim.setdefault(str(rel["claim_id"]), []).append(rel)

    promoted_f_paths = sorted(p for p in bindings_by_path if "/independent_club_verification/promoted/findings/" in p and p.endswith(".json"))
    promoted_r_paths = sorted(p for p in bindings_by_path if "/independent_club_verification/promoted/relations/" in p and p.endswith(".json"))

    for rel_p in promoted_f_paths:
        fdoc = _safe_bound_or_file_json(rel_p)
        if isinstance(fdoc, Mapping):
            pid = str(fdoc.get("finding_package_id") or "")
            cid = str(fdoc.get("claim_id") or "")
            if pid:
                promoted_findings[pid] = fdoc
            if cid and cid not in promoted_findings:
                promoted_findings[cid] = fdoc

    for rel_p in promoted_r_paths:
        rdoc = _safe_bound_or_file_json(rel_p)
        if isinstance(rdoc, Mapping) and isinstance(rdoc.get("relations"), Sequence) and not isinstance(rdoc.get("relations"), (str, bytes)):
            rlist = [r for r in rdoc["relations"] if isinstance(r, Mapping)]
            pid = str(rdoc.get("finding_package_id") or "")
            cid = str(rdoc.get("claim_id") or "")
            if pid:
                promoted_rels[pid] = rlist
            if cid and cid not in promoted_rels:
                promoted_rels[cid] = rlist

    return claims_by_id, rels_by_claim, promoted_findings, promoted_rels


def _with_primary_location(dossier: Mapping[str, Any], places: Mapping[str, Any]) -> Mapping[str, Any]:
    """The dossier with the place that the publication gate certified for its claim, if there is one."""
    shown = places.get(str((dossier.get("finding") or {}).get("claim_id") or ""))
    return {**dossier, "primary_location": shown.places[0].location} if shown and shown.places else dossier


def _certified_places(gate: Mapping[str, Any], run_root: Path | None) -> Mapping[str, Any]:
    from appsec_review.jobs.review_scope_view import certified_places

    return certified_places(run_root, gate) if run_root is not None else {}


def _synthesize_fallback_dossier(
    pkg_id: str,
    pkg_row: Mapping[str, Any],
    *,
    section: str,
    claims_by_id: Mapping[str, Mapping[str, Any]],
    rels_by_claim: Mapping[str, Sequence[Mapping[str, Any]]],
    promoted_findings: Mapping[str, Mapping[str, Any]],
    promoted_rels: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, Any]:
    raw_cid = str(pkg_row.get("claim_id") or "")
    prom_f = promoted_findings.get(pkg_id) or (promoted_findings.get(raw_cid) if raw_cid else None) or {}
    merged_pkg = {**prom_f, **pkg_row}
    cid = str(merged_pkg.get("claim_id") or pkg_id)
    claim_doc = claims_by_id.get(cid) or {}
    ev_rows = list(
        promoted_rels.get(pkg_id)
        or (promoted_rels.get(cid) if cid else None)
        or (rels_by_claim.get(cid) if cid else None)
        or merged_pkg.get("evidence")
        or ()
    )
    default_state = "confirmed" if section == "publishable" else "supported"
    state_val = merged_pkg.get("state") or claim_doc.get("state") or default_state
    stmt_val = (
        claim_doc.get("statement")
        or merged_pkg.get("summary")
        or merged_pkg.get("title")
        or "Gate-certified defect without bound dossier."
    )
    cwe_val = merged_pkg.get("weakness_cwe") or merged_pkg.get("cwe") or claim_doc.get("weakness_cwe")
    pred_val = (
        merged_pkg.get("security_predicate")
        or claim_doc.get("security_predicate")
        or merged_pkg.get("domain")
        or "security_defect"
    )
    return {
        "dossier_id": "dossier-00000000" + hashlib.sha256(pkg_id.encode("utf-8")).hexdigest()[:56],
        "title": merged_pkg.get("title") or cwe_val or cid,
        "state": state_val,
        "lane": merged_pkg.get("lane") or claim_doc.get("lane"),
        "weakness_cwe": cwe_val,
        "security_predicate": pred_val,
        "statement": stmt_val,
        "finding": dict(merged_pkg),
        "claim": {
            "claim_id": cid,
            "state": state_val,
            "statement": stmt_val,
            "weakness_cwe": cwe_val,
            "security_predicate": pred_val,
            "preconditions": list(claim_doc.get("preconditions") or ()),
        },
        "evidence": ev_rows,
        "scores": list(merged_pkg.get("scores") or ()),
        "ship_block": merged_pkg.get("ship_block"),
        "excerpts": list(merged_pkg.get("excerpts") or ()),
    }


def collect_report_dossiers(
    gate: Mapping[str, Any],
    bound_dossiers: Mapping[str, tuple[Mapping[str, Any], Mapping[str, str]]],
    *,
    include_backlog: bool = True,
    run_root: Path | None = None,
) -> dict[str, Mapping[str, Any]]:
    """Build a complete ``finding_package_id -> dossier`` mapping including synthesized ledger/Club fallbacks."""
    out: dict[str, Mapping[str, Any]] = {
        str(pid): (val[0] if isinstance(val, tuple) else val)
        for pid, val in bound_dossiers.items()
    }
    packages_by_id = {
        str(pkg["finding_package_id"]): pkg
        for pkg in gate.get("packages", ())
        if isinstance(pkg, Mapping) and pkg.get("finding_package_id")
    }
    buckets = gate.get("buckets") or {}
    pub_ids = [
        str(pid) for pid in (buckets.get("publishable") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "publishable"
        ])
        if str(pid) in packages_by_id
    ]
    bkl_ids = [
        str(pid) for pid in (buckets.get("verification_backlog") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "verification_backlog"
        ])
        if include_backlog and str(pid) in packages_by_id
    ]
    missing = [(sec, pid) for sec, ids in (("publishable", pub_ids), ("backlog", bkl_ids)) for pid in ids if pid not in out]
    if missing:
        claims_by_id, rels_by_claim, prom_f, prom_r = _load_ledger_and_club_fallbacks(gate, run_root)
        for sec, pid in missing:
            out[pid] = _synthesize_fallback_dossier(
                pid,
                packages_by_id[pid],
                section=sec,
                claims_by_id=claims_by_id,
                rels_by_claim=rels_by_claim,
                promoted_findings=prom_f,
                promoted_rels=prom_r,
            )
    places = _certified_places(gate, run_root)
    return {pid: _with_primary_location(doc, places) for pid, doc in out.items()} if places else out


def build_detailed_finding_report(
    gate: Mapping[str, Any],
    bound_dossiers: Mapping[str, tuple[Mapping[str, Any], Mapping[str, str]]],
    *,
    gate_handoff: Mapping[str, str],
    gate_document: Mapping[str, str],
    configuration_profile: Mapping[str, Any],
    code_graph_handoff: Mapping[str, str] | None = None,
    alternate_cpg_summary: Mapping[str, str] | None = None,
    code_graph_status: str = "UNAVAILABLE",
    cpg_nodes_path: Path | None = None,
    cpg_edges_path: Path | None = None,
    include_backlog: bool = False,
    max_fanout_nodes: int = 12,
    max_cfg_nodes: int = 14,
    exe_viewer_graphs: Mapping[str, Mapping[str, Any]] | None = None,
    extra_limitations: Sequence[Mapping[str, str]] = (),
    run_root: Path | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, FlowDiagram]]]:
    packages_by_id = {
        str(pkg["finding_package_id"]): pkg
        for pkg in gate.get("packages", ())
        if isinstance(pkg, Mapping) and pkg.get("finding_package_id")
    }
    buckets = gate.get("buckets") or {}
    publishable_ids = [
        str(pid) for pid in (buckets.get("publishable") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "publishable"
        ])
        if str(pid) in packages_by_id
    ]
    backlog_ids = [
        str(pid) for pid in (buckets.get("verification_backlog") or [
            p["finding_package_id"] for p in gate.get("packages", ())
            if isinstance(p, Mapping) and p.get("bucket") == "verification_backlog"
        ])
        if include_backlog and str(pid) in packages_by_id
    ]

    attachments = gate.get("attachments") or {}
    rem_val_by_pkg = {
        str((row.get("finding") or {}).get("finding_package_id") or row.get("finding_package_id") or ""): row
        for row in (attachments.get("remediation_validation") or ())
        if isinstance(row, Mapping)
    }
    rem_plan_by_pkg = {
        str((row.get("finding") or {}).get("finding_package_id") or row.get("finding_package_id") or ""): row
        for row in (attachments.get("remediation_planning") or ())
        if isinstance(row, Mapping)
    }
    poc_by_pkg: dict[str, Mapping[str, Any]] = {}
    poc_by_claim: dict[str, Mapping[str, Any]] = {}
    for row in (attachments.get("poc_generation") or ()):
        if not isinstance(row, Mapping):
            continue
        row_finding = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
        pid_key = str(row_finding.get("finding_package_id") or row.get("finding_package_id") or "")
        cid_key = str(row_finding.get("claim_id") or row.get("claim_id") or "")
        if pid_key:
            poc_by_pkg[pid_key] = row
        if cid_key:
            poc_by_claim[cid_key] = row

    needs_synth = any(pid not in bound_dossiers for pid in (*publishable_ids, *backlog_ids))
    claims_by_id, rels_by_claim, prom_findings, prom_rels = (
        _load_ledger_and_club_fallbacks(gate, run_root) if needs_synth else ({}, {}, {}, {})
    )

    synthesized_limitations: list[dict[str, str]] = []
    selected_rows: list[tuple[str, str, Mapping[str, Any], Mapping[str, Any], Mapping[str, str]]] = []
    for section, id_list in (("publishable", publishable_ids), ("backlog", backlog_ids)):
        for pkg_id in id_list:
            if pkg_id not in bound_dossiers:
                pkg_row = packages_by_id[pkg_id]
                dossier_doc = _synthesize_fallback_dossier(
                    pkg_id,
                    pkg_row,
                    section=section,
                    claims_by_id=claims_by_id,
                    rels_by_claim=rels_by_claim,
                    promoted_findings=prom_findings,
                    promoted_rels=prom_rels,
                )
                eff_pkg = dossier_doc["finding"]
                dossier_ref = {"path": str(gate_document["path"]), "sha256": str(gate_document["sha256"])}
                if section == "publishable":
                    synthesized_limitations.append({
                        "code": "dossier_unavailable_for_publishable_defect",
                        "reason": f"Publishable package {pkg_id} has no bound dossier in gate attachments; rendered from certified gate package metadata.",
                    })
                else:
                    synthesized_limitations.append({
                        "code": "dossier_unavailable_for_backlog_defect",
                        "reason": f"Backlog package {pkg_id} has no bound dossier in gate attachments; rendered from certified gate package and claim-ledger metadata.",
                    })
                selected_rows.append((section, pkg_id, eff_pkg, dossier_doc, dossier_ref))
                continue
            dossier_doc, dossier_ref = bound_dossiers[pkg_id]
            selected_rows.append((section, pkg_id, packages_by_id[pkg_id], dossier_doc, dossier_ref))

    places = _certified_places(gate, run_root)
    selected_rows = [(section, pkg_id, pkg, _with_primary_location(doc, places), ref)
                     for section, pkg_id, pkg, doc, ref in selected_rows]

    cpg_queries: list[dict[str, Any]] = []
    prelim_locs: dict[str, tuple[str, int, int, str]] = {}
    for _section, pkg_id, _pkg, dossier_doc, _ref in selected_rows:
        loc_tuple = _extract_primary_location(dossier_doc)
        prelim_locs[pkg_id] = loc_tuple
        cpg_queries.append({
            "key": pkg_id,
            "path": loc_tuple[0],
            "start_line": loc_tuple[1],
            "end_line": loc_tuple[2],
            "symbol_hint": loc_tuple[3],
        })

    if cpg_nodes_path is not None and cpg_edges_path is not None:
        cpg_index = stream_cpg_slice_index(cpg_nodes_path, cpg_edges_path, cpg_queries)
    else:
        cpg_index = CpgSliceIndex()

    used_slugs: set[str] = set()
    diagrams_by_slug: dict[str, dict[str, FlowDiagram]] = {}
    publishable_entries: list[dict[str, Any]] = []
    backlog_entries: list[dict[str, Any]] = []

    cpg_fanout_ok = 0
    cpg_cfg_ok = 0
    fallback_fanout = 0
    fallback_cfg = 0

    def _sort_key(item: tuple[str, str, Mapping[str, Any], Mapping[str, Any], Mapping[str, str]]) -> tuple[int, str, str]:
        _sec, pkg_id, pkg, dossier_doc, _ref = item
        _sev, sev_rank = _extract_severity(pkg, dossier_doc)
        finding_id = str(pkg.get("claim_id") or (dossier_doc.get("finding") or {}).get("claim_id") or pkg_id)
        return (sev_rank, finding_id, pkg_id)

    for section in ("publishable", "backlog"):
        section_items = sorted([r for r in selected_rows if r[0] == section], key=_sort_key)
        for _sec, pkg_id, pkg, dossier_doc, dossier_ref in section_items:
            finding_id = sanitize_report_text(
                pkg.get("claim_id") or (dossier_doc.get("finding") or {}).get("claim_id") or pkg_id,
                max_len=128,
            )
            title = sanitize_report_text(
                dossier_doc.get("title") or pkg.get("title") or finding_id,
                code=True,
                max_len=256,
            )
            severity, severity_rank = _extract_severity(pkg, dossier_doc)
            raw_state = str(pkg.get("state") or dossier_doc.get("state") or ("confirmed" if section == "publishable" else "supported")).lower()
            disposition = "confirmed" if raw_state == "confirmed" else "supported"
            cwe = _extract_cwe(pkg, dossier_doc, title)
            domain = _extract_domain(pkg, dossier_doc)
            p_path, p_start, p_end, sym_hint = prelim_locs[pkg_id]
            p_path_clean = sanitize_report_path(p_path, max_len=512) or "unspecified"
            p_display = _format_location_display(p_path_clean, p_start, p_end)
            enclosing_sym = sanitize_report_text(sym_hint or "<file-scope>", code=True, max_len=180) or "<file-scope>"
            violated_invariant = _extract_violated_invariant(dossier_doc)
            rem_status, rem_summary = _extract_remediation_status(pkg_id, dossier_doc, rem_val_by_pkg, rem_plan_by_pkg)
            poc_status = _extract_poc_status(pkg_id, finding_id, pkg, dossier_doc, poc_by_pkg, poc_by_claim)

            slug = _make_defect_slug(finding_id, title, used_slugs)
            exe_entry: Mapping[str, Any] = {}
            if exe_viewer_graphs:
                resolved_exe_map: Mapping[str, Any] = (
                    parse_exe_viewer_graph_batch(exe_viewer_graphs)
                    if exe_viewer_graphs.get("schema") == PEELF_GRAPH_BATCH_SCHEMA
                    else exe_viewer_graphs
                )
                sym_unqual = enclosing_sym.split("(")[0].split("::")[-1].strip() if enclosing_sym != "<file-scope>" else ""
                exe_entry = (
                    resolved_exe_map.get(pkg_id)
                    or resolved_exe_map.get(finding_id)
                    or resolved_exe_map.get(slug)
                    or (resolved_exe_map.get(enclosing_sym) if enclosing_sym != "<file-scope>" else None)
                    or (resolved_exe_map.get(sym_unqual) if sym_unqual else None)
                    or {}
                )
            exe_fanout = exe_entry.get("fanout") if isinstance(exe_entry, Mapping) else None
            exe_cfg = exe_entry.get("cfg") if isinstance(exe_entry, Mapping) else None

            diag_3b, prov_3b, note_3b, resolved_sym = build_diagram_3b(
                finding_key=pkg_id,
                cpg_index=cpg_index,
                cpg_status=code_graph_status,
                exe_fanout_payload=exe_fanout if isinstance(exe_fanout, Mapping) else None,
                domain=domain,
                primary_path=p_path_clean,
                primary_start_line=p_start,
                primary_display=p_display,
                enclosing_symbol=enclosing_sym,
                cwe=cwe,
                title=title,
                max_nodes=max_fanout_nodes,
            )
            enclosing_sym = sanitize_report_text(resolved_sym, code=True, max_len=180) or enclosing_sym

            diag_3a, prov_3a = build_diagram_3a(
                dossier_doc,
                title=title,
                cwe=cwe,
                enclosing_symbol=enclosing_sym,
                primary_display=p_display,
                violated_invariant=violated_invariant,
                remediation_status=rem_status,
                remediation_summary=rem_summary,
            )

            diag_3c, prov_3c, note_3c = build_diagram_3c(
                finding_key=pkg_id,
                cpg_index=cpg_index,
                cpg_status=code_graph_status,
                exe_cfg_payload=exe_cfg if isinstance(exe_cfg, Mapping) else None,
                primary_path=p_path_clean,
                primary_start_line=p_start,
                primary_end_line=p_end,
                primary_display=p_display,
                enclosing_symbol=enclosing_sym,
                cwe=cwe,
                violated_invariant=violated_invariant,
                dossier=dossier_doc,
                max_nodes=max_cfg_nodes,
            )

            if prov_3b in {"alternate_cpg_call_fanout", "exe_viewer_fanout"}:
                cpg_fanout_ok += 1
            else:
                fallback_fanout += 1
            if prov_3c in {"alternate_cpg_cfg", "exe_viewer_cfg"}:
                cpg_cfg_ok += 1
            else:
                fallback_cfg += 1

            shown = places.get(str((dossier_doc.get("finding") or {}).get("claim_id") or ""))
            notes: list[str] = [sanitize_report_text(remark, max_len=400) for remark in (shown.remarks() if shown else ())]
            if prov_3a == "dossier_invariant_fallback":
                notes.append("3a synthesized from gate-bound dossier location and violated invariant (sparse taint hops).")
            if note_3b:
                notes.append(sanitize_report_text(note_3b, max_len=400))
            if note_3c:
                notes.append(sanitize_report_text(note_3c, max_len=400))

            diagrams_by_slug[slug] = {"3a": diag_3a, "3b": diag_3b, "3c": diag_3c}
            entry = {
                "finding_package_id": sanitize_report_text(pkg_id, max_len=128),
                "finding_id": finding_id,
                "defect_slug": slug,
                "section": section,
                "title": title,
                "severity": severity,
                "severity_rank": severity_rank,
                "disposition": disposition,
                "cwe": cwe,
                "domain": domain,
                "primary_location": {
                    "path": p_path_clean,
                    "start_line": p_start,
                    "end_line": p_end,
                    "display": p_display,
                },
                "enclosing_symbol": enclosing_sym,
                "violated_invariant": violated_invariant,
                "remediation_validation_status": rem_status,
                "poc_status": poc_status,
                "dossier": {
                    "dossier_id": sanitize_report_text(dossier_doc.get("dossier_id") or slug, max_len=128),
                    "artifact": {"path": str(dossier_ref["path"]), "sha256": str(dossier_ref["sha256"])},
                },
                "diagram_provenance": {"3a": prov_3a, "3b": prov_3b, "3c": prov_3c, "notes": notes},
                "diagrams": {
                    "3a": _diagram_to_bundle("3a", diag_3a, provenance=prov_3a, defect_slug=slug),
                    "3b": _diagram_to_bundle("3b", diag_3b, provenance=prov_3b, defect_slug=slug),
                    "3c": _diagram_to_bundle("3c", diag_3c, provenance=prov_3c, defect_slug=slug),
                },
            }
            if section == "publishable":
                publishable_entries.append(entry)
            else:
                backlog_entries.append(entry)

    limitations: list[dict[str, str]] = []
    seen_lim: set[tuple[str, str]] = set()
    for item in (*synthesized_limitations, *extra_limitations, *(gate.get("limitations") or ())):
        if not isinstance(item, Mapping):
            continue
        code = sanitize_report_text(
            item.get("code") or item.get("limitation_id") or item.get("kind") or "limitation",
            max_len=96,
        ) or "limitation"
        reason = sanitize_report_text(
            item.get("reason")
            or item.get("statement")
            or item.get("summary")
            or item.get("description")
            or code,
            max_len=800,
        )
        if reason and (code, reason) not in seen_lim:
            seen_lim.add((code, reason))
            limitations.append({"code": code, "reason": reason})

    total_defects = len(publishable_entries) + len(backlog_entries)
    report = {
        "schema": DETAILED_FINDING_REPORT_SCHEMA,
        "run_id": str(gate["run_id"]),
        "provenance": {
            "gate_handoff": {"path": str(gate_handoff["path"]), "sha256": str(gate_handoff["sha256"])},
            "gate_document": {"path": str(gate_document["path"]), "sha256": str(gate_document["sha256"])},
            "code_graph_handoff": (
                {"path": str(code_graph_handoff["path"]), "sha256": str(code_graph_handoff["sha256"])}
                if code_graph_handoff is not None else None
            ),
            "alternate_cpg_summary": (
                {"path": str(alternate_cpg_summary["path"]), "sha256": str(alternate_cpg_summary["sha256"])}
                if alternate_cpg_summary is not None else None
            ),
            "configuration_profile": {
                "name": str(configuration_profile.get("name") or "dev"),
                "sha256": configuration_profile.get("sha256"),
            },
            "renderer": RENDERER_ID,
        },
        "status": {
            "gate_status": str(gate.get("status") or "UNKNOWN"),
            "review_status": str((gate.get("review") or {}).get("status") or "UNKNOWN"),
            "code_graph_status": str(code_graph_status),
            "include_backlog": bool(include_backlog),
        },
        "summary": {
            "publishable_defect_count": len(publishable_entries),
            "backlog_defect_count": len(backlog_entries),
            "total_defect_count": total_defects,
            "diagram_count": total_defects * 3,
            "cpg_fanout_resolved_count": cpg_fanout_ok,
            "cpg_cfg_resolved_count": cpg_cfg_ok,
            "fallback_fanout_count": fallback_fanout,
            "fallback_cfg_count": fallback_cfg,
        },
        "defects": publishable_entries,
        "backlog_defects": backlog_entries,
        "limitations": limitations,
    }
    assert_no_redaction_markers(json.dumps(report, sort_keys=True), artifact_name="detailed-finding-report.json")
    return report, diagrams_by_slug

def diagrams_from_report(report: Mapping[str, Any]) -> dict[str, dict[str, FlowDiagram]]:
    """Rehydrate all ``(3a, 3b, 3c)`` ``FlowDiagram`` instances directly from ``detailed-finding-report.json``."""
    out: dict[str, dict[str, FlowDiagram]] = {}
    for row in (*(report.get("defects") or ()), *(report.get("backlog_defects") or ())):
        slug = str(row["defect_slug"])
        bundles = row["diagrams"]
        out[slug] = {
            "3a": diagram_from_bundle(bundles["3a"]),
            "3b": diagram_from_bundle(bundles["3b"]),
            "3c": diagram_from_bundle(bundles["3c"]),
        }
    return out


def write_defect_diagram_files(
    report: Mapping[str, Any],
    output_dir: Path,
    *,
    diagrams_by_slug: Mapping[str, Mapping[str, FlowDiagram]] | None = None,
) -> list[dict[str, Any]]:
    """Write standalone ``.svg``, ``.mmd``, and ``.dot`` files under ``output_dir/diagrams/<defect_slug>/``."""
    resolved_diagrams = diagrams_by_slug if diagrams_by_slug is not None else diagrams_from_report(report)
    written: list[dict[str, Any]] = []
    for row in (*(report.get("defects") or ()), *(report.get("backlog_defects") or ())):
        slug = str(row["defect_slug"])
        for kind in ("3a", "3b", "3c"):
            bundle = row["diagrams"][kind]
            diagram = resolved_diagrams[slug][kind]
            rel_paths = bundle["relative_paths"]
            svg_text = render_svg_flow_diagram(diagram)
            mmd_text = render_mermaid_flowchart(diagram)
            dot_text = render_graphviz_dot(diagram)
            for ext_name, content in (("svg", svg_text), ("mermaid", mmd_text), ("dot", dot_text)):
                rel = str(rel_paths[ext_name])
                assert_no_redaction_markers(content, artifact_name=rel)
                dest = output_dir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                atomic_bytes(dest, content.encode("utf-8"))
            written.append({
                "defect_slug": slug,
                "diagram": kind,
                "svg_path": output_dir / str(rel_paths["svg"]),
                "mermaid_path": output_dir / str(rel_paths["mermaid"]),
                "dot_path": output_dir / str(rel_paths["dot"]),
            })
    return written


def _md_escape(value: Any) -> str:
    text = sanitize_report_text(value, max_len=600)
    return html.escape(text, quote=False).replace("|", "\\|")


def render_detailed_markdown(report: Mapping[str, Any]) -> str:
    """Render ``detailed-finding-report.md`` with relative Markdown image embeds to standalone SVGs."""
    summary = report["summary"]
    status = report["status"]
    prov = report["provenance"]
    lines: list[str] = [
        f"# Detailed Finding Report — `{report['run_id']}`",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| **Schema** | `{report['schema']}` |",
        f"| **Gate Status** | `{status['gate_status']}` (review: `{status['review_status']}`, code graph: `{status['code_graph_status']}`) |",
        f"| **Gate Handoff** | `{prov['gate_handoff']['sha256']}` |",
        f"| **Publishable Confirmed Defects** | `{summary['publishable_defect_count']}` |",
        f"| **Backlog Supported Defects** | `{summary['backlog_defect_count']}` (`include_backlog={str(status['include_backlog']).lower()}`) |",
        f"| **Diagrams Rendered (`3a` + `3b` + `3c`)** | `{summary['diagram_count']}` |",
        "",
    ]

    if NOTICE in report:
        lines.extend([f"**{NOTICE_TITLE}**", "", *(f"- {_md_escape(text)}" for text in (*notice_lines(report), SEE_PAGE)), ""])

    all_defects = [*(report.get("defects") or ()), *(report.get("backlog_defects") or ())]
    indexed = main_list(all_defects)
    if all_defects and not indexed:
        lines.extend(["## 1. Certified Defect Index", "", _md_escape(NONE_LEFT), ""])
    elif all_defects:
        more = mark_heads(report)
        lines.extend([
            "## 1. Certified Defect Index",
            "",
            "| # | Section | Severity | Disposition | CWE | Title | Primary Location | Enclosing Symbol |"
            + (f" {LABEL} |" if more else ""),
            "| --- | --- | --- | --- | --- | --- | --- | --- |" + (" --- |" if more else ""),
        ])
        for idx, defect in enumerate(indexed, start=1):
            lines.append(
                f"| {idx} | `{defect['section']}` | **{rating_label(defect) or defect['severity']}** | `{defect['disposition']}` | "
                f"`{_md_escape(defect['cwe'])}` | {_md_escape(defect['title'])} | "
                f"`{_md_escape(defect['primary_location']['display'])}` | `{_md_escape(defect['enclosing_symbol'])}` |"
                + "".join(f" {_md_escape(label)} |" for label in mark_cells(defect))
            )
        lines.append("")
    else:
        lines.extend([
            "## 1. Certified Defect Index",
            "",
            "_No gate-certified defects matched the configured publication scope._",
            "",
        ])

    limitations = report.get("limitations") or ()
    sec_num = 2
    if limitations:
        lines.extend([f"## {sec_num}. Coverage Gaps and Limitations", ""])
        for lim in limitations:
            lines.append(f"- **`{_md_escape(lim['code'])}`**: {_md_escape(lim['reason'])}")
        lines.append("")
        sec_num += 1
    if unexamined := issue_markdown(report, _md_escape, number=f"{sec_num}. "):
        lines.extend(unexamined)
        sec_num += 1

    def _emit_section(heading: str, items: Sequence[Mapping[str, Any]]) -> None:
        nonlocal sec_num
        if not items:
            return
        lines.extend([f"## {sec_num}. {heading}", ""])
        sec_num += 1
        for idx, defect in enumerate(items, start=1):
            dprov = defect["diagram_provenance"]
            lines.extend([
                f"### {idx}. [{rating_label(defect) or defect['severity']}] {_md_escape(defect['title'])}",
                "",
                "| Field | Value |",
                "| --- | --- |",
                f"| **Finding ID** | `{_md_escape(defect['finding_id'])}` |",
                f"| **Finding Package ID** | `{_md_escape(defect['finding_package_id'])}` |",
                f"| **Disposition** | `{defect['disposition']}` |",
                f"| **Severity** | `{defect['severity']}` |",
                f"| **CWE** | `{_md_escape(defect['cwe'])}` |",
                f"| **Domain** | {_md_escape(defect['domain'])} |",
                f"| **Primary Location** | `{_md_escape(defect['primary_location']['display'])}` |",
                f"| **Enclosing Symbol** | `{_md_escape(defect['enclosing_symbol'])}` |",
                f"| **Remediation Validation** | `{_md_escape(defect['remediation_validation_status'])}` |",
                f"| **PoC Status** | `{_md_escape(defect['poc_status'])}` |",
                *(f"| **{label}** | {_md_escape(text)} |" for label, text in (*rating_fields(defect), *mark_fields(defect))),
                f"| **Diagram Provenance (`3a` / `3b` / `3c`)** | `{dprov['3a']}` / `{dprov['3b']}` / `{dprov['3c']}` |",
                "",
                f"**Violated Invariant**: {_md_escape(defect['violated_invariant'])}",
                "",
            ])
            if dprov.get("notes"):
                for note in dprov["notes"]:
                    lines.append(f"> **Provenance Note**: {_md_escape(note)}")
                lines.append("")

            for kind in ("3a", "3b", "3c"):
                bundle = defect["diagrams"][kind]
                svg_rel = bundle["relative_paths"]["svg"]
                mmd_rel = bundle["relative_paths"]["mermaid"]
                dot_rel = bundle["relative_paths"]["dot"]
                lines.extend([
                    f"#### {bundle['title']}",
                    "",
                    f"![{bundle['title']}]({svg_rel})",
                    "",
                    f"*{_md_escape(bundle['caption'])}*  ",
                    f"Provenance: `{bundle['provenance']}` | Graph sources: [`{mmd_rel}`]({mmd_rel}), [`{dot_rel}`]({dot_rel})",
                    "",
                    "| Node | Role | Location | Detail |",
                    "| --- | --- | --- | --- |",
                ])
                for node in bundle["nodes"]:
                    lines.append(
                        f"| {_md_escape(node['label'])} | `{role_title(node['role'])}` | "
                        f"`{_md_escape(node['location'] or '-')}` | {_md_escape(node['detail'] or '-')} |"
                    )
                lines.append("")

    _emit_section("Publishable Confirmed Defects", main_list(report.get("defects") or ()))
    _emit_section("Verification Backlog Supported Defects", main_list(report.get("backlog_defects") or ()))
    _emit_section(SECTION, set_apart(all_defects))

    markdown = "\n".join(lines).rstrip() + "\n"
    assert_no_redaction_markers(markdown, artifact_name="detailed-finding-report.md")
    return markdown


def _severity_badge_tone(severity: str) -> str:
    norm = severity.strip().upper()
    if norm in {"CRITICAL", "HIGH"}:
        return "contradicted"
    if norm == "MEDIUM":
        return "insufficient_evidence"
    if norm in {"LOW", "INFO"}:
        return "not_exploitable_in_observed_configuration"
    return "unresolved"


def _sanitize_code_block(
    raw: Any,
    *,
    max_lines: int = 80,
    max_chars: int = 8000,
) -> tuple[str, Truncation | None]:
    text = "" if raw is None else str(raw)
    if not text:
        return "", None
    saved_gaps: list[str] = []

    def _stash_gap(match: re.Match[str]) -> str:
        idx = len(saved_gaps)
        saved_gaps.append(match.group(0))
        return f"__OWASP_GAP_TOK_{idx}__"

    text = _OWASP_GAP_RE.sub(_stash_gap, text)
    text = redact_code_for_people(text)
    for idx, tok in enumerate(saved_gaps):
        text = text.replace(f"__OWASP_GAP_TOK_{idx}__", tok)
    text = _REDACT_MARKER_RE.sub("[REDACTED]", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    all_lines = text.split("\n") if text else []
    kept_lines = [ln[:320] for ln in all_lines[:max_lines]]
    kept = "\n".join(kept_lines)
    if len(kept) > max_chars:
        kept = kept[:max_chars]
    if kept == text:
        return kept, None
    omitted_lines = max(len(all_lines) - len(kept.split("\n")), 0)
    if omitted_lines > 0:
        return kept, Truncation(omitted=omitted_lines, unit="lines", sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
    return kept, Truncation(
        omitted=max(len(text) - len(kept), 1),
        unit="chars",
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )


def _rebuild_unified_patch_diff(
    patch_obj: Mapping[str, Any] | None,
    sources: Sequence[Mapping[str, Any]],
) -> str | None:
    if not isinstance(patch_obj, Mapping):
        return None
    files = patch_obj.get("files")
    if not isinstance(files, Sequence) or isinstance(files, (str, bytes)) or not files:
        return None

    line_maps: dict[str, dict[int, str]] = {}
    for src in sources:
        if not isinstance(src, Mapping):
            continue
        loc = src.get("location") if isinstance(src.get("location"), Mapping) else {}
        src_path = _norm_path(src.get("path") or loc.get("path") or "")
        sline = src.get("start_line") or src.get("excerpt_start_line") or loc.get("start_line")
        excerpt = str(src.get("excerpt") or "")
        if not src_path or not isinstance(sline, int) or isinstance(sline, bool) or sline < 1 or not excerpt:
            continue
        bucket = line_maps.setdefault(src_path, {})
        for offset, ltxt in enumerate(excerpt.splitlines()):
            bucket.setdefault(sline + offset, ltxt)

    diff_lines: list[str] = []
    for file_entry in files:
        if not isinstance(file_entry, Mapping):
            continue
        rel_path = _norm_path(file_entry.get("path") or "unspecified") or "unspecified"
        edits = file_entry.get("edits")
        if not isinstance(edits, Sequence) or isinstance(edits, (str, bytes)) or not edits:
            continue
        is_new_file = bool(file_entry.get("absence_proof")) and not file_entry.get("before_sha256")
        from_hdr = "/dev/null" if is_new_file else f"a/{rel_path}"
        to_hdr = f"b/{rel_path}"
        file_hunks: list[str] = []
        known_lines = line_maps.get(rel_path, {})
        sorted_line_nos = sorted(known_lines)

        for edit in edits:
            if not isinstance(edit, Mapping):
                continue
            old_raw = str(edit.get("old") or "")
            new_raw = str(edit.get("new") or "")
            if not old_raw and not new_raw:
                continue
            old_seq = old_raw.splitlines()
            new_seq = new_raw.splitlines()
            start_byte = edit.get("start")
            end_byte = edit.get("end")
            byte_tag = (
                f"bytes [{start_byte}, {end_byte})"
                if isinstance(start_byte, int) and isinstance(end_byte, int)
                else ""
            )

            matched_start: int | None = None
            if old_seq and sorted_line_nos:
                n_old = len(old_seq)
                for candidate_ln in sorted_line_nos:
                    if all((candidate_ln + k) in known_lines for k in range(n_old)):
                        if [known_lines[candidate_ln + k] for k in range(n_old)] == old_seq:
                            matched_start = candidate_ln
                            break

            if matched_start is not None:
                ctx_before: list[str] = []
                ln = matched_start - 1
                while len(ctx_before) < 3 and ln in known_lines:
                    ctx_before.insert(0, known_lines[ln])
                    ln -= 1
                ctx_after: list[str] = []
                ln = matched_start + len(old_seq)
                while len(ctx_after) < 3 and ln in known_lines:
                    ctx_after.append(known_lines[ln])
                    ln += 1
                win_start = matched_start - len(ctx_before)
                before_win = [*ctx_before, *old_seq, *ctx_after]
                after_win = [*ctx_before, *new_seq, *ctx_after]
                raw_hunk = list(difflib.unified_diff(before_win, after_win, n=3, lineterm=""))
                for hline in raw_hunk[2:]:
                    if hline.startswith("@@ ") and win_start > 1:
                        parts = hline.split(" ")
                        if len(parts) >= 4 and parts[1].startswith("-") and parts[2].startswith("+"):
                            def _shift_spec(spec: str, prefix: str) -> str:
                                body = spec[1:]
                                if "," in body:
                                    s_ln, s_cnt = body.split(",", 1)
                                    shifted = int(s_ln) + win_start - 1 if int(s_ln) > 0 else 0
                                    return f"{prefix}{shifted},{s_cnt}"
                                shifted = int(body) + win_start - 1 if int(body) > 0 else 0
                                return f"{prefix}{shifted}"
                            shifted_hdr = f"@@ {_shift_spec(parts[1], '-')} {_shift_spec(parts[2], '+')} @@"
                            if byte_tag:
                                shifted_hdr = f"{shifted_hdr} {byte_tag}"
                            file_hunks.append(shifted_hdr)
                            continue
                    file_hunks.append(hline)
            else:
                raw_hunk = list(difflib.unified_diff(old_seq, new_seq, n=3, lineterm=""))
                for hline in raw_hunk[2:]:
                    if hline.startswith("@@ ") and byte_tag:
                        file_hunks.append(f"{hline} {byte_tag}")
                    else:
                        file_hunks.append(hline)

        if file_hunks:
            diff_lines.append(f"--- {from_hdr}")
            diff_lines.append(f"+++ {to_hdr}")
            diff_lines.extend(file_hunks)

    return "\n".join(diff_lines) if diff_lines else None


def _resolve_dossier_lookup(
    report: Mapping[str, Any],
    dossiers_by_pkg: Mapping[str, Any] | None,
    run_root: Path | None,
) -> dict[str, Mapping[str, Any]]:
    lookup: dict[str, Mapping[str, Any]] = {}
    if dossiers_by_pkg:
        for key, val in dossiers_by_pkg.items():
            doc = val[0] if isinstance(val, tuple) and val else val
            if isinstance(doc, Mapping):
                lookup[str(key)] = doc
                f_map = doc.get("finding") if isinstance(doc.get("finding"), Mapping) else {}
                for alias in (
                    f_map.get("finding_package_id"),
                    doc.get("finding_package_id"),
                    f_map.get("claim_id"),
                    doc.get("claim_id"),
                    doc.get("dossier_id"),
                ):
                    if alias:
                        lookup.setdefault(str(alias), doc)

    if run_root is not None:
        from appsec_review.jobs.bound_artifacts import read_bound_json
        from appsec_review.storage.shared import safe_path

        for row in (*(report.get("defects") or ()), *(report.get("backlog_defects") or ())):
            if not isinstance(row, Mapping):
                continue
            pkg_id = str(row.get("finding_package_id") or "")
            if pkg_id in lookup:
                continue
            art = ((row.get("dossier") or {}).get("artifact")) if isinstance(row.get("dossier"), Mapping) else None
            if not isinstance(art, Mapping) or not art.get("path"):
                continue
            rel_path = str(art["path"])
            try:
                if art.get("sha256"):
                    doc = read_bound_json(run_root, {"path": rel_path, "sha256": str(art["sha256"])})
                else:
                    cand = safe_path(run_root, rel_path)
                    doc = json.loads(cand.read_text(encoding="utf-8")) if cand.is_file() else None
                if isinstance(doc, Mapping) and (doc.get("dossier_id") or doc.get("schema") == "appsec-review/dossier/1"):
                    lookup[pkg_id] = doc
            except Exception:
                continue
    return lookup


def _dossier_enrichment_boxes(defect: Mapping[str, Any], dossier: Mapping[str, Any]) -> list[Box]:
    boxes: list[Box] = []
    raw_sources = dossier.get("sources") or dossier.get("excerpts") or ()
    valid_sources: list[Mapping[str, Any]] = [
        s for s in raw_sources
        if isinstance(s, Mapping) and isinstance(s.get("excerpt"), str) and s["excerpt"].strip()
    ]
    if valid_sources:
        src_items: list[Item] = []
        for src in valid_sources[:3]:
            loc = src.get("location") if isinstance(src.get("location"), Mapping) else {}
            s_path = sanitize_report_path(src.get("path") or loc.get("path") or "source", max_len=240)
            s_start = src.get("start_line") or src.get("excerpt_start_line") or loc.get("start_line")
            s_end = src.get("end_line") or src.get("excerpt_end_line") or loc.get("end_line")
            line_sfx = (
                f":{s_start}-{s_end}"
                if s_start is not None and s_end is not None
                else (f":{s_start}" if s_start is not None else "")
            )
            code_txt, code_cut = _sanitize_code_block(src["excerpt"], max_lines=40, max_chars=4000)
            if code_txt:
                src_items.append(Code(text=code_txt, truncation=code_cut, caption=f"{s_path}{line_sfx}"))
        if len(valid_sources) > 3:
            omitted_srcs = valid_sources[3:]
            src_items.append(
                Para(
                    f"{len(omitted_srcs)} additional source excerpt(s) omitted.",
                    truncation=Truncation(
                        omitted=len(omitted_srcs),
                        unit="excerpts",
                        sha256=hashlib.sha256(json.dumps(omitted_srcs, sort_keys=True, default=str).encode("utf-8")).hexdigest(),
                    ),
                    muted=True,
                )
            )
        if src_items:
            boxes.append(
                Box(
                    kind=BoxKind.EVIDENCE,
                    chip="SOURCE",
                    title="Resolving Source Code Excerpts",
                    meta=f"{min(len(valid_sources), 3)} of {len(valid_sources)} excerpt(s)",
                    items=tuple(src_items),
                )
            )

    poc = dossier.get("poc") if isinstance(dossier.get("poc"), Mapping) else {}
    poc_status = sanitize_report_text(poc.get("status") or defect.get("poc_status") or "", max_len=80)
    if poc:
        if poc_status.lower() == "policy_denied":
            reason_txt = sanitize_report_text(
                poc.get("reason")
                or poc.get("notice")
                or poc.get("description")
                or "PoC generation or harness retention denied by security policy; nothing was executed.",
                max_len=480,
            )
            boxes.append(
                Box(
                    kind=BoxKind.FEEDBACK,
                    chip="POC DENIED",
                    title="Proof-of-Concept Reproducer (policy_denied)",
                    badges=("not_reachable",),
                    items=(Para(f"PoC Status: policy_denied — {reason_txt}"),),
                )
            )
        else:
            poc_items: list[Item] = []
            slim = poc.get("slim_reproducer") if isinstance(poc.get("slim_reproducer"), Mapping) else {}
            one_liner = slim.get("one_line_command")
            if isinstance(one_liner, str) and one_liner.strip():
                cmd_txt, cmd_cut = _sanitize_code_block(one_liner, max_lines=12, max_chars=1600)
                if cmd_txt:
                    poc_items.append(
                        Code(
                            text=cmd_txt,
                            truncation=cmd_cut,
                            caption="One-line reproducer command (compile-only policy; never executed)",
                        )
                    )
            poc_src = poc.get("source")
            if isinstance(poc_src, str) and poc_src.strip():
                psrc_txt, psrc_cut = _sanitize_code_block(poc_src, max_lines=80, max_chars=8000)
                if psrc_txt:
                    poc_items.append(
                        Code(
                            text=psrc_txt,
                            truncation=psrc_cut,
                            caption=f"PoC harness source ({poc_status or 'static'}; never executed)",
                        )
                    )
            if poc_items:
                boxes.append(
                    Box(
                        kind=BoxKind.VERIFICATION,
                        chip="POC",
                        title=f"Proof-of-Concept Reproducer ({poc_status or 'recorded'})",
                        items=tuple(poc_items),
                    )
                )

    rem_guide = dossier.get("remediation_guide") if isinstance(dossier.get("remediation_guide"), Mapping) else {}
    raw_rem = dossier.get("remediation")
    rem_rows = (
        [raw_rem]
        if isinstance(raw_rem, Mapping)
        else ([r for r in raw_rem if isinstance(r, Mapping)] if isinstance(raw_rem, Sequence) and not isinstance(raw_rem, (str, bytes)) else [])
    )
    canonical_patch: Mapping[str, Any] | None = None
    for r in rem_rows:
        if isinstance(r.get("patch"), Mapping):
            canonical_patch = r["patch"]
            if str(r.get("stage") or "") == "Validation":
                break

    raw_steps = [
        sanitize_report_text(step, code=True, max_len=360)
        for step in (rem_guide.get("concrete_fix_steps") or ())
        if isinstance(step, str) and step.strip()
    ]
    rebuilt_diff = _rebuild_unified_patch_diff(
        canonical_patch,
        [s for s in (dossier.get("sources") or ()) if isinstance(s, Mapping)],
    )
    raw_diff = rebuilt_diff or (str(rem_guide.get("proposed_diff") or "") if rem_guide.get("proposed_diff") else "")

    rem_items: list[Item] = []
    if raw_steps:
        steps_cut = (
            Truncation(
                omitted=len(raw_steps) - 12,
                unit="steps",
                sha256=hashlib.sha256("\n".join(raw_steps).encode("utf-8")).hexdigest(),
            )
            if len(raw_steps) > 12
            else None
        )
        rem_items.append(Bullets(items=tuple(raw_steps[:12]), omitted=steps_cut))
    if raw_diff.strip():
        diff_txt, diff_cut = _sanitize_code_block(raw_diff, max_lines=200, max_chars=16000)
        if diff_txt:
            rem_items.append(
                Code(
                    text=diff_txt,
                    truncation=diff_cut,
                    caption="Proposed unified diff (inert, secret-redacted)",
                )
            )
    if rem_items:
        boxes.append(
            Box(
                kind=BoxKind.VERIFICATION,
                chip="REMEDIATION",
                title=f"Remediation Guidance & Proposed Diff ({defect['remediation_validation_status']})",
                items=tuple(rem_items),
            )
        )
    return boxes


def build_report_document(
    report: Mapping[str, Any],
    *,
    diagrams_by_slug: Mapping[str, Mapping[str, FlowDiagram]] | None = None,
    dossiers_by_pkg: Mapping[str, Any] | None = None,
    run_root: Path | None = None,
) -> Document:
    """Build a renderer-neutral :class:`Document` for HTML (inline SVG) and LaTeX/PDF (vector TikZ)."""
    resolved = diagrams_by_slug if diagrams_by_slug is not None else diagrams_from_report(report)
    dossier_lookup = _resolve_dossier_lookup(report, dossiers_by_pkg, run_root)
    summary = report["summary"]
    status = report["status"]
    prov = report["provenance"]

    gate_status = str(status["gate_status"])
    status_badge = "COMPLETE" if gate_status == "PASS" and not report.get("limitations") else "DEGRADED"
    status_tone = "confirmed" if status_badge == "COMPLETE" else "insufficient_evidence"

    blocks: list[Block] = [
        Heading(
            level=1,
            text="1. Defect Index and Graph Coverage",
            anchor="summary",
            subtitle="Gate-certified findings paired with static taint/invariant (3a), call-fanout (3b), and CFG (3c) slices.",
        ),
        Stats(
            items=(
                Stat("Publishable Defects", str(summary["publishable_defect_count"]), "confirmed"),
                Stat("Backlog Defects", str(summary["backlog_defect_count"]), "supported"),
                Stat("Diagrams (3a/3b/3c)", str(summary["diagram_count"]), "neutral"),
                Stat("CPG Fanout Slices", str(summary["cpg_fanout_resolved_count"]), "neutral"),
                Stat("CPG CFGs", str(summary["cpg_cfg_resolved_count"]), "neutral"),
            )
        ),
    ]

    more = mark_heads(report)
    if NOTICE in report:
        blocks.append(Box(kind=BoxKind.PROVENANCE, title=NOTICE_TITLE, items=(Bullets(items=(*notice_lines(report), SEE_PAGE)),)))

    all_defects = [*(report.get("defects") or ()), *(report.get("backlog_defects") or ())]
    indexed = main_list(all_defects)
    if all_defects and not indexed:
        blocks.append(Box(kind=BoxKind.PROVENANCE, title="Certified Defect Index", items=(Para(NONE_LEFT),)))
    elif all_defects:
        table_rows = tuple(
            (
                # A badge would hide the text of its cell.
                Cell(label) if (label := rating_label(defect)) else Cell(
                    str(defect["severity"]),
                    badge=_severity_badge_tone(str(defect["severity"])),
                    badge_label=str(defect["severity"]),
                ),
                Cell(str(defect["cwe"]), mono=True),
                Cell(str(defect["title"])),
                Cell(str(defect["primary_location"]["display"]), mono=True),
                Cell(str(defect["enclosing_symbol"]), mono=True),
                *(Cell(label) for label in mark_cells(defect)),
            )
            for defect in indexed
        )
        blocks.append(
            Box(
                kind=BoxKind.EVIDENCE,
                title="Certified Defect Index",
                meta=f"{len(indexed)} defect(s)",
                items=(
                    Table(
                        headers=("Severity", "CWE", "Defect", "Primary Location", "Symbol", *((LABEL,) if more else ())),
                        rows=table_rows,
                        widths=(0.12, 0.10, 0.27, 0.22, 0.17, 0.12) if more else (0.14, 0.12, 0.30, 0.24, 0.20),
                    ),
                ),
            )
        )
    else:
        blocks.append(
            Box(
                kind=BoxKind.PROVENANCE,
                title="Certified Defect Index",
                items=(Para("No gate-certified defects matched the configured publication scope."),),
            )
        )

    limitations = list(report.get("limitations") or ())
    if limitations:
        all_lim_lines = [f"[{lim['code']}] {lim['reason']}" for lim in limitations]
        lim_cut = (
            Truncation(
                omitted=len(all_lim_lines) - 32,
                unit="limitations",
                sha256=hashlib.sha256("\n".join(all_lim_lines).encode("utf-8")).hexdigest(),
            )
            if len(all_lim_lines) > 32
            else None
        )
        blocks.append(
            Box(
                kind=BoxKind.GAP,
                title="Coverage Gaps & Provenance Limitations",
                meta=f"{len(limitations)} item(s)",
                items=(Bullets(items=tuple(all_lim_lines[:32]), omitted=lim_cut),),
            )
        )

    blocks.extend(issue_box(report))

    doc_sec = 2

    def _append_defect_blocks(section_title: str, anchor_prefix: str, items: Sequence[Mapping[str, Any]]) -> None:
        nonlocal doc_sec
        if not items:
            return
        blocks.append(Heading(level=1, text=f"{doc_sec}. {section_title}", anchor=anchor_prefix, new_page=True))
        doc_sec += 1
        for idx, defect in enumerate(items, start=1):
            slug = str(defect["defect_slug"])
            pkg_id = str(defect["finding_package_id"])
            finding_id = str(defect["finding_id"])
            dossier_id = str((defect.get("dossier") or {}).get("dossier_id") or "")
            dossier_doc = (
                dossier_lookup.get(pkg_id)
                or dossier_lookup.get(finding_id)
                or (dossier_lookup.get(dossier_id) if dossier_id else None)
            )
            dprov = defect["diagram_provenance"]
            if idx > 1:
                blocks.append(PageBreak())
            blocks.append(
                Heading(
                    level=2,
                    text=f"{idx}. [{rating_label(defect) or defect['severity']}] {defect['title']}",
                    anchor=f"{anchor_prefix}-{slug}",
                    subtitle=f"{defect['cwe']} — {defect['primary_location']['display']} ({defect['enclosing_symbol']})",
                )
            )
            field_rows: list[Field] = [
                Field("Finding ID", finding_id, mono=True),
                Field("Package ID", pkg_id, mono=True),
                Field("Disposition", str(defect["disposition"]), badge=str(defect["disposition"])),
                Field(
                    "Severity",
                    str(defect["severity"]),
                    badge=_severity_badge_tone(str(defect["severity"])),
                    badge_label=str(defect["severity"]),
                ),
                Field("CWE", str(defect["cwe"]), mono=True),
                Field("Domain", str(defect["domain"])),
                Field("Primary Location", str(defect["primary_location"]["display"]), mono=True),
                Field("Enclosing Symbol", str(defect["enclosing_symbol"]), mono=True),
                Field("Remediation Validation", str(defect["remediation_validation_status"]), mono=True),
                Field("PoC Status", str(defect["poc_status"]), mono=True),
                *(Field(label, text) for label, text in (*rating_fields(defect), *mark_fields(defect))),
                Field("Diagram Provenance", f"3a={dprov['3a']}, 3b={dprov['3b']}, 3c={dprov['3c']}", mono=True),
            ]
            if isinstance(dossier_doc, Mapping):
                ev_seq = dossier_doc.get("evidence")
                f_inner = dossier_doc.get("finding") if isinstance(dossier_doc.get("finding"), Mapping) else {}
                if isinstance(ev_seq, Sequence) and not isinstance(ev_seq, (str, bytes)) and ev_seq:
                    direct_cnt = sum(
                        1 for r in ev_seq if isinstance(r, Mapping) and str(r.get("admissibility") or "").lower() == "direct"
                    )
                    analyst_cnt = sum(
                        1
                        for r in ev_seq
                        if isinstance(r, Mapping) and str(r.get("admissibility") or "").lower() == "analyst_assessed"
                    )
                else:
                    direct_cnt = len(f_inner.get("direct_evidence") or dossier_doc.get("direct_evidence") or ())
                    analyst_cnt = len(
                        f_inner.get("analyst_assessed_evidence") or dossier_doc.get("analyst_assessed_evidence") or ()
                    )
                field_rows.append(Field("Direct Evidence", str(direct_cnt), mono=True))
                field_rows.append(Field("Analyst-Assessed Evidence", str(analyst_cnt), mono=True))

            meta_items: list[Item] = [
                Fields(rows=tuple(field_rows)),
                Para(f"Violated Invariant: {defect['violated_invariant']}"),
            ]
            if dprov.get("notes"):
                meta_items.append(Bullets(items=tuple(str(n) for n in dprov["notes"])))
            blocks.append(
                Box(
                    kind=BoxKind.CLAIM if defect["section"] == "publishable" else BoxKind.EVIDENCE,
                    title="Defect Metadata & Invariant Summary",
                    meta=str(defect["dossier"]["dossier_id"]),
                    items=tuple(meta_items),
                )
            )
            if isinstance(dossier_doc, Mapping):
                blocks.extend(_dossier_enrichment_boxes(defect, dossier_doc))
            for kind in ("3a", "3b", "3c"):
                bundle = defect["diagrams"][kind]
                blocks.append(
                    Heading(
                        level=3,
                        text=str(bundle["title"]),
                        anchor=f"{anchor_prefix}-{slug}-{kind}",
                        subtitle=f"Provenance: {bundle['provenance']}",
                    )
                )
                blocks.append(resolved[slug][kind])
                node_rows = tuple(
                    (
                        Cell(sanitize_report_text(node.get("label"), max_len=240)),
                        Cell(role_title(str(node.get("role") or "hop")), mono=True),
                        Cell(sanitize_report_path(node.get("location") or "-", max_len=240), mono=True),
                        Cell(sanitize_report_text(node.get("detail") or "-", max_len=320)),
                    )
                    for node in (bundle.get("nodes") or ())
                    if isinstance(node, Mapping)
                )
                if node_rows:
                    blocks.append(
                        Box(
                            kind=BoxKind.PROVENANCE,
                            chip="NODES",
                            title=f"{kind.upper()} Diagram Node Table",
                            meta=f"{len(node_rows)} node(s)",
                            items=(
                                Table(
                                    headers=("Node", "Role", "Location", "Detail"),
                                    rows=node_rows,
                                    widths=(0.24, 0.14, 0.28, 0.34),
                                ),
                            ),
                        )
                    )

    _append_defect_blocks("Publishable Confirmed Defects", "publishable", main_list(report.get("defects") or ()))
    _append_defect_blocks("Verification Backlog Supported Defects", "backlog", main_list(report.get("backlog_defects") or ()))
    _append_defect_blocks(SECTION, "lean-refuted", set_apart(all_defects))

    return Document(
        title="Detailed Finding Report",
        run_id=str(report["run_id"]),
        subtitle="Gate-certified defects with 3a source taint/invariant, 3b call-fanout, and 3c CFG visual diagrams",
        status_badge=status_badge,
        status_tone=status_tone,
        source_date_epoch=SOURCE_DATE_EPOCH,
        ledger_head=str(prov["gate_handoff"]["sha256"]),
        blocks=tuple(blocks),
        named_gaps=tuple(f"{lim['code']}: {lim['reason']}" for lim in limitations),
        renderer=RENDERER_ID,
        head_label="gate handoff",
    )


def render_detailed_html(
    report: Mapping[str, Any],
    *,
    diagrams_by_slug: Mapping[str, Mapping[str, FlowDiagram]] | None = None,
    dossiers_by_pkg: Mapping[str, Any] | None = None,
    run_root: Path | None = None,
) -> str:
    """Render self-contained ``detailed-finding-report.html`` with inline ``<svg>`` diagrams."""
    html_text = render_html(
        build_report_document(
            report,
            diagrams_by_slug=diagrams_by_slug,
            dossiers_by_pkg=dossiers_by_pkg,
            run_root=run_root,
        )
    )
    assert_no_redaction_markers(html_text, artifact_name="detailed-finding-report.html")
    return html_text


def render_detailed_latex(
    report: Mapping[str, Any],
    template_dir: Path | None = None,
    *,
    diagrams_by_slug: Mapping[str, Mapping[str, FlowDiagram]] | None = None,
) -> bytes:
    """Render ``detailed-finding-report.tex`` with crisp vector TikZ diagrams."""
    tex_text = render_latex(build_report_document(report, diagrams_by_slug=diagrams_by_slug), template_dir=template_dir)
    assert_no_redaction_markers(tex_text, artifact_name="detailed-finding-report.tex")
    return tex_text.encode("utf-8")


__all__ = [
    "CpgSliceIndex",
    "DIAGRAM_FILE_STEMS",
    "DIAGRAM_TITLES",
    "RENDERER_ID",
    "SOURCE_DATE_EPOCH",
    "assert_no_redaction_markers",
    "build_detailed_finding_report",
    "build_diagram_3a",
    "build_diagram_3b",
    "build_diagram_3c",
    "build_report_document",
    "collect_report_dossiers",
    "diagram_from_bundle",
    "diagrams_from_report",
    "flow_diagram_from_exe_viewer_json",
    "render_detailed_html",
    "render_detailed_latex",
    "render_detailed_markdown",
    "render_graphviz_dot",
    "render_html_report",
    "render_latex_report",
    "render_mermaid_flowchart",
    "render_svg_flow_diagram",
    "sanitize_flow_diagram",
    "sanitize_report_path",
    "sanitize_report_text",
    "stream_cpg_slice_index",
    "write_defect_diagram_files",
]