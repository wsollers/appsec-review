"""Deterministic Yourdon-DeMarco / STRIDE SVG diagram generation (stdlib only)."""
from __future__ import annotations

import re
from typing import Any, Mapping
from xml.sax.saxutils import escape as _sax_escape

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.contract import Limits, canonical_sha256
from appsec_review.threat_model.layout import BoundaryBox, EdgeRoute, LayoutGraph, NodeBox, layout_dfd

_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_SLUG_UNSAFE_RE = re.compile(r"[^a-z0-9-]+")
_XML_ENTITIES = {'"': "&quot;", "'": "&apos;"}
SVG_NS = "http://www.w3.org/2000/svg"

PRIORITY_STYLE: Mapping[str, tuple[str, str]] = {
    "priority_1_immediate": ("P1", "#dc2626"),
    "priority_1_critical": ("P1", "#dc2626"),
    "priority_2_elevated": ("P2", "#ea580c"),
    "priority_3_standard": ("P3", "#ca8a04"),
    "priority_4_background": ("P4", "#2563eb"),
}

STRIDE_COLORS: Mapping[str, str] = {
    "S": "#7c3aed",
    "T": "#dc2626",
    "R": "#0891b2",
    "I": "#d97706",
    "D": "#4f46e5",
    "E": "#be123c",
}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _strip_xml_illegal(value: str) -> str:
    return _XML_ILLEGAL_RE.sub("", value)


def _esc(value: Any, *, max_len: int | None = None) -> str:
    cleaned = " ".join(_strip_xml_illegal(_text(value)).split())
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[: max(1, max_len - 1)].rstrip() + "…"
    return _sax_escape(cleaned, _XML_ENTITIES)


def _comment_safe(value: Any) -> str:
    cleaned = " ".join(_strip_xml_illegal(_text(value)).split())
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "- -")
    return cleaned.strip("- ")


def _piece_slug(piece: Mapping[str, Any]) -> str:
    raw = _text(piece.get("slug")).strip().lower() or _text(piece.get("id")).strip().lower()
    slug = _SLUG_UNSAFE_RE.sub("-", raw).strip("-")
    return slug or "piece"


def _fmt(num: float) -> str:
    text = f"{num:.2f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _sorted_records(doc: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    items = [item for item in (doc.get(key) or ()) if isinstance(item, Mapping) and _text(item.get("id"))]
    return sorted(items, key=lambda item: _text(item.get("id")))


def _rounded_orthogonal_path(points: tuple[tuple[float, float], ...], radius: float = 7.0) -> str:
    if not points:
        return ""
    if len(points) == 1:
        x, y = points[0]
        return f"M {_fmt(x)} {_fmt(y)}"
    if len(points) == 2:
        (x0, y0), (x1, y1) = points
        return f"M {_fmt(x0)} {_fmt(y0)} L {_fmt(x1)} {_fmt(y1)}"

    cmds: list[str] = [f"M {_fmt(points[0][0])} {_fmt(points[0][1])}"]
    for i in range(1, len(points) - 1):
        px, py = points[i - 1]
        cx, cy = points[i]
        nx, ny = points[i + 1]
        dx1, dy1 = cx - px, cy - py
        dx2, dy2 = nx - cx, ny - cy
        len1 = (dx1 * dx1 + dy1 * dy1) ** 0.5
        len2 = (dx2 * dx2 + dy2 * dy2) ** 0.5
        if len1 < 1.0 or len2 < 1.0:
            cmds.append(f"L {_fmt(cx)} {_fmt(cy)}")
            continue
        r = min(radius, len1 * 0.42, len2 * 0.42)
        in_x = cx - (dx1 / len1) * r
        in_y = cy - (dy1 / len1) * r
        out_x = cx + (dx2 / len2) * r
        out_y = cy + (dy2 / len2) * r
        cmds.append(f"L {_fmt(in_x)} {_fmt(in_y)}")
        cmds.append(f"Q {_fmt(cx)} {_fmt(cy)} {_fmt(out_x)} {_fmt(out_y)}")
    cmds.append(f"L {_fmt(points[-1][0])} {_fmt(points[-1][1])}")
    return " ".join(cmds)


def _render_boundary(box: BoundaryBox, *, scale: float = 1.0) -> list[str]:
    s = max(0.15, min(1.0, float(scale)))
    bid = _esc(box.id, max_len=64)
    h_lines = box.header_lines if box.header_lines else (f"{box.label} [{box.kind}]",)
    max_chars = max(12, int((box.width - 16.0 * s) / max(2.2, 6.4 * s)))
    tx = box.x + 10.0 * s
    line_step = min(13.5 * s, max(9.5 * s, box.header_height * 0.42))
    base_y = box.y + min(14.5 * s, max(9.5 * s, box.header_height * (0.66 if len(h_lines) == 1 else 0.40)))
    rx = _fmt(8.0 * s)

    out = [
        f'  <g class="trust-boundary" data-boundary-id="{bid}">',
        f'    <rect x="{_fmt(box.x)}" y="{_fmt(box.y)}" width="{_fmt(box.width)}" height="{_fmt(box.height)}" '
        f'rx="{rx}" ry="{rx}" class="boundary-rect" stroke-dasharray="8,5" />',
    ]
    for idx, raw_line in enumerate(h_lines):
        ly = base_y + idx * line_step
        out.append(
            f'    <text x="{_fmt(tx)}" y="{_fmt(ly)}" class="boundary-label">'
            f"{_esc(raw_line, max_len=max_chars)}</text>"
        )
    out.append("  </g>")
    return out


def _render_edge_path(edge: EdgeRoute, *, scale: float = 1.0) -> list[str]:
    s = max(0.15, min(1.0, float(scale)))
    eid = _esc(edge.id, max_len=64)
    cls = "edge-cross" if edge.crosses_boundary else "edge-flow"
    marker = "url(#arrow-cross)" if edge.crosses_boundary else "url(#arrow-flow)"
    path_d = _rounded_orthogonal_path(edge.points, radius=8.0 * s)
    return [
        f'  <g class="data-flow" data-flow-id="{eid}">',
        f'    <path d="{path_d}" class="{cls}" marker-end="{marker}" />',
        "  </g>",
    ]


def _render_edge_callout(edge: EdgeRoute, *, show_threats: bool, scale: float = 1.0) -> list[str]:
    s = max(0.15, min(1.0, float(scale)))
    eid = _esc(edge.id, max_len=64)
    has_pill = show_threats and edge.threat_count > 0
    label_txt = _esc(edge.label, max_len=46)
    raw_label_len = len(" ".join(_strip_xml_illegal(_text(edge.label)).split())[:46])
    txt_w = (raw_label_len * 5.9 + 14.0) * s

    if has_pill:
        letters = "".join(edge.stride_letters)
        pill_raw = f"{edge.threat_count}T {letters}".strip()[:20]
        pill_txt = _esc(pill_raw, max_len=20)
        pill_w = max(36.0, len(pill_raw) * 6.0 + 10.0) * s
        natural_w = txt_w + pill_w + 10.0 * s
    else:
        pill_txt = ""
        pill_w = 0.0
        natural_w = txt_w + 6.0 * s

    cw = edge.callout_width if (has_pill and edge.callout_width > 0.0) else min(
        edge.callout_width if edge.callout_width > 0.0 else natural_w,
        natural_w,
    )
    ch = edge.callout_height if edge.callout_height > 0.0 else 22.0 * s
    cx0 = edge.label_x - cw / 2.0
    cy0 = edge.label_y - ch / 2.0
    card_cls = "edge-callout-cross" if edge.crosses_boundary else "edge-callout-box"
    crx = _fmt(6.0 * s)

    lines = [
        f'  <g class="edge-callout" data-flow-id="{eid}">',
        f'    <rect x="{_fmt(cx0)}" y="{_fmt(cy0)}" width="{_fmt(cw)}" height="{_fmt(ch)}" rx="{crx}" ry="{crx}" class="{card_cls}" />',
    ]
    if has_pill:
        tx = cx0 + 8.0 * s
        ty = edge.label_y + 3.5 * s
        lines.append(f'    <text x="{_fmt(tx)}" y="{_fmt(ty)}" class="edge-label">{label_txt}</text>')
        ph = min(16.0 * s, max(10.0 * s, ch - 5.0 * s))
        pw = min(pill_w, max(24.0 * s, cw * 0.46))
        px = cx0 + cw - pw - 5.0 * s
        py = edge.label_y - ph / 2.0
        prx = _fmt(5.0 * s)
        lines.append(
            f'    <rect x="{_fmt(px)}" y="{_fmt(py)}" width="{_fmt(pw)}" height="{_fmt(ph)}" rx="{prx}" ry="{prx}" class="flow-threat-pill" />'
        )
        lines.append(
            f'    <text x="{_fmt(px + pw / 2.0)}" y="{_fmt(edge.label_y + 3.0 * s)}" text-anchor="middle" class="flow-threat-text">{pill_txt}</text>'
        )
    else:
        lines.append(
            f'    <text x="{_fmt(edge.label_x)}" y="{_fmt(edge.label_y + 3.5 * s)}" text-anchor="middle" class="edge-label">{label_txt}</text>'
        )
    lines.append("  </g>")
    return lines


def _render_node(node: NodeBox, *, show_threats: bool, scale: float = 1.0) -> list[str]:
    s = max(0.15, min(1.0, float(scale)))
    nid = _esc(node.id, max_len=64)
    short_id = _esc(node.id.split(":", 1)[-1][:8], max_len=16)
    max_chars = max(10, int((node.width - 24.0 * s) / max(2.4, 7.0 * s)))
    title = _esc(node.label, max_len=max_chars)
    kind_caption = _esc(f"{node.kind} · {short_id}", max_len=max_chars + 6)

    prio_tag, prio_color = PRIORITY_STYLE.get(node.max_priority or "", ("", ""))
    stroke_attr = f' style="stroke:{prio_color};stroke-width:{_fmt(2.4 * s)}"' if (show_threats and prio_color) else ""

    lines = [f'  <g class="dfd-node" data-element-id="{nid}" data-kind="{_esc(node.kind, max_len=24)}">']
    x, y, w, h = node.x, node.y, node.width, node.height

    if node.kind == "external_entity":
        erx = _fmt(4.0 * s)
        lines.append(
            f'    <rect x="{_fmt(x)}" y="{_fmt(y)}" width="{_fmt(w)}" height="{_fmt(h)}" rx="{erx}" ry="{erx}" class="node-ext"{stroke_attr} />'
        )
    elif node.kind == "data_store":
        lines.append(
            f'    <rect x="{_fmt(x)}" y="{_fmt(y)}" width="{_fmt(w)}" height="{_fmt(h)}" class="node-store-fill" />'
        )
        line_style = f' style="stroke:{prio_color};stroke-width:{_fmt(2.4 * s)}"' if (show_threats and prio_color) else ""
        lines.append(
            f'    <line x1="{_fmt(x)}" y1="{_fmt(y)}" x2="{_fmt(x + w)}" y2="{_fmt(y)}" class="node-store-line"{line_style} />'
        )
        lines.append(
            f'    <line x1="{_fmt(x)}" y1="{_fmt(y + h)}" x2="{_fmt(x + w)}" y2="{_fmt(y + h)}" class="node-store-line"{line_style} />'
        )
    else:
        rx = min(18.0 * s, h * 0.35, w * 0.25)
        lines.append(
            f'    <rect x="{_fmt(x)}" y="{_fmt(y)}" width="{_fmt(w)}" height="{_fmt(h)}" '
            f'rx="{_fmt(rx)}" ry="{_fmt(rx)}" class="node-proc"{stroke_attr} />'
        )
        if w >= 24.0 * s and h >= 18.0 * s:
            inset = min(3.5 * s, h * 0.08)
            irx = max(2.0 * s, rx - inset)
            lines.append(
                f'    <rect x="{_fmt(x + inset)}" y="{_fmt(y + inset)}" '
                f'width="{_fmt(w - 2 * inset)}" height="{_fmt(h - 2 * inset)}" '
                f'rx="{_fmt(irx)}" ry="{_fmt(irx)}" class="node-proc-inner" />'
            )

    cx = x + w / 2.0
    mid_y = y + h / 2.0
    if show_threats and node.threat_count > 0:
        title_y = mid_y - 3.0 * s
        sub_y = mid_y + 13.0 * s
    else:
        title_y = mid_y - 4.0 * s
        sub_y = mid_y + 13.0 * s

    if h >= 16.0 * s:
        lines.append(f'    <text x="{_fmt(cx)}" y="{_fmt(title_y)}" text-anchor="middle" class="node-title">{title}</text>')
    if h >= 36.0 * s:
        lines.append(f'    <text x="{_fmt(cx)}" y="{_fmt(sub_y)}" text-anchor="middle" class="node-subtitle">{kind_caption}</text>')

    if show_threats and node.threat_count > 0 and h >= 44.0 * s and w >= 56.0 * s:
        pill_label = f"{prio_tag} · {node.threat_count}" if prio_tag else str(node.threat_count)
        pill_fill = prio_color or "#475569"
        pw = min(w * 0.46, max(30.0 * s, (len(pill_label) * 6.2 + 12.0) * s))
        ph = 15.0 * s
        px = x + w - pw - 6.0 * s
        py = y + 5.0 * s
        prx = _fmt(ph / 2.0)
        lines.append(
            f'    <rect x="{_fmt(px)}" y="{_fmt(py)}" width="{_fmt(pw)}" height="{_fmt(ph)}" rx="{prx}" ry="{prx}" fill="{pill_fill}" />'
        )
        lines.append(
            f'    <text x="{_fmt(px + pw / 2.0)}" y="{_fmt(py + 10.5 * s)}" text-anchor="middle" class="pill-text">{_esc(pill_label)}</text>'
        )

        if node.stride_letters and h >= 58.0 * s:
            badge_size = min(13.5 * s, (w - 16.0 * s) / max(1, len(node.stride_letters)) - 3.0 * s)
            if badge_size >= 6.0 * s:
                gap_b = 3.0 * s
                total_bw = len(node.stride_letters) * badge_size + (len(node.stride_letters) - 1) * gap_b
                bx_start = cx - total_bw / 2.0
                by = y + h - badge_size - 6.0 * s
                brx = _fmt(3.0 * s)
                for idx, letter in enumerate(node.stride_letters):
                    bx = bx_start + idx * (badge_size + gap_b)
                    bcolor = STRIDE_COLORS.get(letter, "#334155")
                    lines.append(
                        f'    <rect x="{_fmt(bx)}" y="{_fmt(by)}" width="{_fmt(badge_size)}" height="{_fmt(badge_size)}" '
                        f'rx="{brx}" ry="{brx}" fill="{bcolor}" class="stride-badge" />'
                    )
                    lines.append(
                        f'    <text x="{_fmt(bx + badge_size / 2.0)}" y="{_fmt(by + badge_size * 0.75)}" '
                        f'text-anchor="middle" class="stride-badge-text">{_esc(letter)}</text>'
                    )

    lines.append("  </g>")
    return lines


def _render_legend(width: int, height: int) -> list[str]:
    lw = min(560.0, max(220.0, float(width) - 24.0))
    lh = 36.0
    lx = max(12.0, float(width) - lw - 12.0)
    ly = max(4.0, float(height) - lh - 8.0)
    return [
        '  <g class="legend-panel">',
        f'    <rect x="{_fmt(lx)}" y="{_fmt(ly)}" width="{_fmt(lw)}" height="{_fmt(lh)}" rx="5" ry="5" class="legend-box" />',
        f'    <text x="{_fmt(lx + 10.0)}" y="{_fmt(ly + 14.5)}" class="legend-title">'
        "STRIDE: S=Spoofing T=Tampering R=Repudiation I=InfoDisclosure D=DoS E=ElevOfPrivilege</text>",
        f'    <text x="{_fmt(lx + 10.0)}" y="{_fmt(ly + 28.5)}" class="legend-sub">'
        "Priority accents: P1=Immediate (#dc2626) | P2=Elevated (#ea580c) | P3=Standard (#ca8a04) | P4=Background (#2563eb)</text>",
        "  </g>",
    ]


def _build_svg(
    *,
    view_name: str,
    subtitle_title: str,
    layout: LayoutGraph,
    dfd_sha: str,
    tm_sha: str,
    origin: Mapping[str, Any],
    threat_total: int,
    show_threats: bool,
) -> str:
    w, h = layout.width, layout.height
    s = max(0.15, min(1.0, float(layout.scale)))
    run_id = _esc(origin.get("run_id") or "unknown", max_len=48)
    snapshot = _esc((_text(origin.get("target_snapshot")) or "unknown")[:28], max_len=32)
    truncated = layout.truncated_nodes > 0 or layout.truncated_edges > 0
    banner_h = min(68.0 if truncated else 50.0, float(h) * 0.22)

    comment = (
        f"appsec-review generated view | view: {_comment_safe(view_name)} | "
        f"source_dfd_sha256: {_comment_safe(dfd_sha)} | source_tm_sha256: {_comment_safe(tm_sha)}"
    )

    lines: list[str] = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f"<!-- {comment} -->",
        f'<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        "  <defs>",
        '    <marker id="arrow-flow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155" />',
        "    </marker>",
        '    <marker id="arrow-cross" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#b91c1c" />',
        "    </marker>",
        '    <style type="text/css">',
        "      .canvas-bg { fill: #f8fafc; }",
        "      .gov-banner { fill: #0f172a; }",
        "      .gov-title { fill: #f8fafc; font-family: sans-serif; font-size: 12px; font-weight: bold; }",
        "      .gov-meta { fill: #cbd5e1; font-family: monospace; font-size: 10px; }",
        "      .trunc-banner { fill: #fef2f2; stroke: #dc2626; stroke-width: 1.2; }",
        "      .trunc-text { fill: #991b1b; font-family: sans-serif; font-size: 10.5px; font-weight: bold; }",
        f"      .boundary-rect {{ fill: rgba(254, 226, 226, 0.22); stroke: #b91c1c; stroke-width: {_fmt(1.5 * s)}; }}",
        f"      .boundary-label {{ fill: #991b1b; font-family: sans-serif; font-size: {_fmt(11.0 * s)}px; font-weight: bold; }}",
        f"      .node-ext {{ fill: #fffbeb; stroke: #b45309; stroke-width: {_fmt(1.8 * s)}; }}",
        f"      .node-proc {{ fill: #eff6ff; stroke: #1d4ed8; stroke-width: {_fmt(1.8 * s)}; }}",
        f"      .node-proc-inner {{ fill: none; stroke: #93c5fd; stroke-width: {_fmt(1.0 * s)}; }}",
        "      .node-store-fill { fill: #f0fdf4; stroke: none; }",
        f"      .node-store-line {{ stroke: #15803d; stroke-width: {_fmt(2.0 * s)}; }}",
        f"      .node-title {{ fill: #0f172a; font-family: sans-serif; font-size: {_fmt(11.5 * s)}px; font-weight: bold; }}",
        f"      .node-subtitle {{ fill: #475569; font-family: monospace; font-size: {_fmt(9.5 * s)}px; }}",
        f"      .edge-flow {{ fill: none; stroke: #334155; stroke-width: {_fmt(1.5 * s)}; }}",
        f"      .edge-cross {{ fill: none; stroke: #b91c1c; stroke-width: {_fmt(1.7 * s)}; stroke-dasharray: 5,3; }}",
        f"      .edge-callout-box {{ fill: #ffffff; stroke: #cbd5e1; stroke-width: {_fmt(1.1 * s)}; }}",
        f"      .edge-callout-cross {{ fill: #ffffff; stroke: #fca5a5; stroke-width: {_fmt(1.2 * s)}; }}",
        f"      .edge-label {{ fill: #1e293b; font-family: sans-serif; font-size: {_fmt(9.5 * s)}px; }}",
        f"      .flow-threat-pill {{ fill: #fee2e2; stroke: #dc2626; stroke-width: {_fmt(1.0 * s)}; }}",
        f"      .flow-threat-text {{ fill: #991b1b; font-family: monospace; font-size: {_fmt(8.5 * s)}px; font-weight: bold; }}",
        f"      .pill-text {{ fill: #ffffff; font-family: monospace; font-size: {_fmt(8.5 * s)}px; font-weight: bold; }}",
        f"      .stride-badge-text {{ fill: #ffffff; font-family: monospace; font-size: {_fmt(8.0 * s)}px; font-weight: bold; }}",
        "      .legend-box { fill: #ffffff; stroke: #cbd5e1; stroke-width: 1.0; }",
        "      .legend-title { fill: #0f172a; font-family: sans-serif; font-size: 9.5px; font-weight: bold; }",
        "      .legend-sub { fill: #475569; font-family: monospace; font-size: 8.5px; }",
        "      .empty-notice { fill: #64748b; font-family: sans-serif; font-size: 13px; }",
        "    </style>",
        "  </defs>",
        f'  <rect x="0" y="0" width="{w}" height="{h}" class="canvas-bg" />',
        '  <g class="governance-header">',
        f'    <rect x="0" y="0" width="{w}" height="{_fmt(min(46.0, banner_h))}" class="gov-banner" />',
        f'    <text x="14" y="18" class="gov-title">'
        f'GENERATED UNTRUSTED VIEW — NOT TARGET-SUPPLIED ({_esc(subtitle_title, max_len=64)})</text>',
        f'    <text x="14" y="34" class="gov-meta">'
        f"run_id={run_id} | snapshot={snapshot} | nodes={len(layout.nodes)} | flows={len(layout.edges)} | "
        f"boundaries={len(layout.boundaries)} | threats={threat_total}</text>",
    ]
    if truncated:
        ty = min(48.0, banner_h * 0.72)
        lines.append(
            f'    <rect x="10" y="{_fmt(ty)}" width="{max(40, w - 20)}" height="18" rx="3" ry="3" class="trunc-banner" />'
        )
        lines.append(
            f'    <text x="18" y="{_fmt(ty + 12.5)}" class="trunc-text">'
            f"TRUNCATED VIEW: omitted {layout.truncated_nodes} node(s) and {layout.truncated_edges} flow(s) "
            "due to configured SVG limits</text>"
        )
    lines.append("  </g>")

    if not layout.nodes:
        lines.append(
            f'  <text x="{_fmt(w / 2.0)}" y="{_fmt(h / 2.0)}" text-anchor="middle" class="empty-notice">'
            "No architecture elements established in scope.</text>"
        )
    else:
        ordered_boundaries = sorted(
            layout.boundaries,
            key=lambda b: (-b.width * b.height, b.id),
        )
        for boundary in ordered_boundaries:
            lines.extend(_render_boundary(boundary, scale=s))
        for edge in layout.edges:
            lines.extend(_render_edge_path(edge, scale=s))
        for node in layout.nodes:
            lines.extend(_render_node(node, show_threats=show_threats, scale=s))
        for edge in layout.edges:
            lines.extend(_render_edge_callout(edge, show_threats=show_threats, scale=s))

    if show_threats and h >= 220:
        lines.extend(_render_legend(w, h))

    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_svg_views(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    limits: Limits,
    *,
    unit_id: str = "publication.render",
) -> tuple[dict[str, str], tuple[Mapping[str, Any], ...]]:
    """Render ``dfd.svg``, ``threat-model.svg``, and ``pieces/<slug>.svg`` plus any truncation gaps."""
    dfd_sha = canonical_sha256(dfd)
    tm_sha = canonical_sha256(threat_model)
    origin = dfd.get("origin") if isinstance(dfd.get("origin"), Mapping) else (
        threat_model.get("origin") if isinstance(threat_model.get("origin"), Mapping) else {}
    )
    all_threats = _sorted_records(threat_model, "threats")

    sys_layout = layout_dfd(dfd, threat_model, limits)
    views: dict[str, str] = {}
    gaps_by_id: dict[str, Mapping[str, Any]] = {}

    def _record_truncation(scope_prefix: str, graph: LayoutGraph) -> None:
        if graph.truncated_nodes > 0:
            gap = producer_gap(
                GapCode.TRUNCATED,
                f"SVG view {scope_prefix} omitted {graph.truncated_nodes} node(s) exceeding max_svg_nodes={limits.max_svg_nodes}",
                unit_id=unit_id,
                scope_id=f"{scope_prefix}.max_svg_nodes",
            )
            gaps_by_id[str(gap["gap_id"])] = gap
        if graph.truncated_edges > 0:
            gap = producer_gap(
                GapCode.TRUNCATED,
                f"SVG view {scope_prefix} omitted {graph.truncated_edges} flow(s) exceeding max_svg_edges={limits.max_svg_edges} or truncated endpoints",
                unit_id=unit_id,
                scope_id=f"{scope_prefix}.max_svg_edges",
            )
            gaps_by_id[str(gap["gap_id"])] = gap

    _record_truncation("publication.svg", sys_layout)

    views["dfd.svg"] = _build_svg(
        view_name="dfd.svg",
        subtitle_title="System Data Flow Diagram",
        layout=sys_layout,
        dfd_sha=dfd_sha,
        tm_sha=tm_sha,
        origin=origin,
        threat_total=len(all_threats),
        show_threats=False,
    )
    views["threat-model.svg"] = _build_svg(
        view_name="threat-model.svg",
        subtitle_title="System STRIDE Threat Model",
        layout=sys_layout,
        dfd_sha=dfd_sha,
        tm_sha=tm_sha,
        origin=origin,
        threat_total=len(all_threats),
        show_threats=True,
    )

    used_slugs: set[str] = set()
    for piece in _sorted_records(threat_model, "pieces"):
        pid = _text(piece.get("id"))
        base_slug = _piece_slug(piece)
        slug = base_slug
        if slug in used_slugs:
            slug = f"{base_slug}-{pid.split(':', 1)[-1][:8]}"
        used_slugs.add(slug)

        piece_layout = layout_dfd(dfd, threat_model, limits, piece_id=pid)
        _record_truncation(f"publication.svg.piece.{slug}", piece_layout)
        piece_threat_ids = {_text(tid) for tid in (piece.get("threat_ids") or ()) if _text(tid)}
        piece_threats = [
            t for t in all_threats
            if _text(t.get("id")) in piece_threat_ids
            or pid in {_text(x) for x in (t.get("piece_ids") or ())}
        ]
        piece_name = _text(piece.get("name")) or slug
        file_key = f"pieces/{slug}.svg"
        views[file_key] = _build_svg(
            view_name=file_key,
            subtitle_title=f"Piece: {piece_name}",
            layout=piece_layout,
            dfd_sha=dfd_sha,
            tm_sha=tm_sha,
            origin=origin,
            threat_total=len(piece_threats),
            show_threats=True,
        )

    ordered_gaps = tuple(gaps_by_id[gid] for gid in sorted(gaps_by_id))
    return dict(sorted(views.items())), ordered_gaps
