"""Deterministic Sugiyama-style layered graph layout for DFD and STRIDE SVG/TM7/OTM exports."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from appsec_review.threat_model.contract import Limits

STRIDE_LETTER_BY_CATEGORY: Mapping[str, str] = {
    "spoofing": "S",
    "tampering": "T",
    "repudiation": "R",
    "information_disclosure": "I",
    "denial_of_service": "D",
    "elevation_of_privilege": "E",
}
STRIDE_CANONICAL_ORDER: tuple[str, ...] = ("S", "T", "R", "I", "D", "E")

PRIORITY_RANK: Mapping[str, int] = {
    "priority_1_immediate": 1,
    "priority_1_critical": 1,
    "priority_2_elevated": 2,
    "priority_3_standard": 3,
    "priority_4_background": 4,
}


@dataclass(frozen=True, slots=True)
class NodeBox:
    id: str
    kind: str
    label: str
    x: float
    y: float
    width: float
    height: float
    rank: int
    order: int
    boundary_id: str | None
    stride_letters: tuple[str, ...]
    max_priority: str | None
    threat_count: int


@dataclass(frozen=True, slots=True)
class BoundaryBox:
    id: str
    kind: str
    label: str
    x: float
    y: float
    width: float
    height: float
    member_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class EdgeRoute:
    id: str
    source: str
    sink: str
    label: str
    interaction: str
    crosses_boundary: bool
    points: tuple[tuple[float, float], ...]
    label_x: float
    label_y: float
    stride_letters: tuple[str, ...]
    threat_count: int


@dataclass(frozen=True, slots=True)
class LayoutGraph:
    nodes: tuple[NodeBox, ...]
    boundaries: tuple[BoundaryBox, ...]
    edges: tuple[EdgeRoute, ...]
    width: int
    height: int
    truncated_nodes: int
    truncated_edges: int


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _sorted_records(doc: Mapping[str, Any] | None, key: str) -> list[Mapping[str, Any]]:
    if not isinstance(doc, Mapping):
        return []
    items = [item for item in (doc.get(key) or ()) if isinstance(item, Mapping) and _text(item.get("id"))]
    return sorted(items, key=lambda item: _text(item.get("id")))


def _clean_line(text: str, max_len: int = 72) -> str:
    collapsed = " ".join(_text(text).split())
    if not collapsed:
        return "unnamed"
    return collapsed[:max_len].rstrip()


def _ordered_stride_letters(categories: set[str]) -> tuple[str, ...]:
    letters = {STRIDE_LETTER_BY_CATEGORY[c] for c in categories if c in STRIDE_LETTER_BY_CATEGORY}
    return tuple(letter for letter in STRIDE_CANONICAL_ORDER if letter in letters)


def _best_priority(priorities: list[str]) -> str | None:
    best: str | None = None
    best_rank = 999
    for prio in sorted(set(priorities)):
        rank = PRIORITY_RANK.get(prio, 50)
        if rank < best_rank:
            best_rank = rank
            best = prio
    return best


def _find_piece(threat_model: Mapping[str, Any] | None, piece_id: str) -> Mapping[str, Any] | None:
    for piece in _sorted_records(threat_model, "pieces"):
        if _text(piece.get("id")) == piece_id or _text(piece.get("slug")) == piece_id:
            return piece
    return None


def _select_scope(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any] | None,
    piece_id: str | None,
) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    all_elements = _sorted_records(dfd, "elements")
    all_flows = _sorted_records(dfd, "flows")
    all_boundaries = _sorted_records(dfd, "boundaries")
    all_threats = _sorted_records(threat_model, "threats")

    if piece_id is None:
        return all_elements, all_flows, all_boundaries, all_threats

    piece = _find_piece(threat_model, piece_id)
    if piece is None:
        return [], [], [], []

    canonical_pid = _text(piece.get("id"))
    primary_el_ids = {_text(eid) for eid in (piece.get("element_ids") or ()) if _text(eid)}
    piece_flow_ids = {_text(fid) for fid in (piece.get("flow_ids") or ()) if _text(fid)}
    piece_boundary_ids = {_text(bid) for bid in (piece.get("boundary_ids") or ()) if _text(bid)}
    piece_threat_ids = {_text(tid) for tid in (piece.get("threat_ids") or ()) if _text(tid)}

    # Also match records that explicitly carry canonical_pid in piece_ids when piece lists are sparse.
    scoped_flows = [
        flow for flow in all_flows
        if _text(flow.get("id")) in piece_flow_ids
        or canonical_pid in {_text(pid) for pid in (flow.get("piece_ids") or ())}
    ]
    peer_el_ids = {
        endpoint
        for flow in scoped_flows
        for endpoint in (_text(flow.get("source")), _text(flow.get("target")))
        if endpoint
    }
    el_by_id = {_text(el.get("id")): el for el in all_elements}
    ordered_elements: list[Mapping[str, Any]] = []
    seen_el: set[str] = set()
    for eid in sorted(primary_el_ids):
        if eid in el_by_id:
            ordered_elements.append(el_by_id[eid])
            seen_el.add(eid)
    for eid in sorted(peer_el_ids):
        if eid in el_by_id and eid not in seen_el:
            ordered_elements.append(el_by_id[eid])
            seen_el.add(eid)
    for el in all_elements:
        eid = _text(el.get("id"))
        if eid not in seen_el and canonical_pid in {_text(pid) for pid in (el.get("piece_ids") or ())}:
            ordered_elements.append(el)
            seen_el.add(eid)

    crossed_by_flows = {
        _text(bid)
        for flow in scoped_flows
        for bid in (flow.get("crosses") or ())
        if _text(bid)
    }
    wanted_boundaries = piece_boundary_ids | crossed_by_flows
    scoped_boundaries = [
        boundary for boundary in all_boundaries
        if _text(boundary.get("id")) in wanted_boundaries
    ]

    scoped_threats = [
        threat for threat in all_threats
        if _text(threat.get("id")) in piece_threat_ids
        or canonical_pid in {_text(pid) for pid in (threat.get("piece_ids") or ())}
    ]
    return ordered_elements, scoped_flows, scoped_boundaries, scoped_threats


def layout_dfd(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any] | None = None,
    limits: Limits = Limits(),
    *,
    piece_id: str | None = None,
) -> LayoutGraph:
    """Compute a deterministic 4-rank Sugiyama layout bounded by ``limits``."""
    max_w = max(200, int(limits.svg_canvas_max_width))
    max_h = max(180, int(limits.svg_canvas_max_height))

    scoped_elements, scoped_flows, scoped_boundaries, scoped_threats = _select_scope(dfd, threat_model, piece_id)
    if not scoped_elements:
        return LayoutGraph(
            nodes=(),
            boundaries=(),
            edges=(),
            width=min(max_w, 720),
            height=min(max_h, 360),
            truncated_nodes=0,
            truncated_edges=0,
        )

    all_scoped_ids = {_text(el.get("id")) for el in scoped_elements}
    valid_scoped_flows = [
        flow for flow in scoped_flows
        if _text(flow.get("source")) in all_scoped_ids and _text(flow.get("target")) in all_scoped_ids
    ]

    node_cap = max(1, int(limits.max_svg_nodes))
    edge_cap = max(1, int(limits.max_svg_edges))

    kept_elements = scoped_elements[:node_cap]
    truncated_nodes = max(0, len(scoped_elements) - len(kept_elements))
    kept_ids = {_text(el.get("id")) for el in kept_elements}

    visible_flows = [
        flow for flow in valid_scoped_flows
        if _text(flow.get("source")) in kept_ids and _text(flow.get("target")) in kept_ids
    ]
    kept_flows = visible_flows[:edge_cap]
    truncated_edges = max(0, len(valid_scoped_flows) - len(kept_flows))

    # Determine primary boundary per kept element (deterministic first boundary in sorted ID order).
    primary_boundary: dict[str, str | None] = {eid: None for eid in kept_ids}
    for boundary in scoped_boundaries:
        bid = _text(boundary.get("id"))
        for member in sorted({_text(m) for m in (boundary.get("inside") or ())} & kept_ids):
            if primary_boundary[member] is None:
                primary_boundary[member] = bid

    # Aggregate threat metrics per element and per flow.
    node_strides: dict[str, set[str]] = {eid: set() for eid in kept_ids}
    node_priorities: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    node_threat_counts: dict[str, int] = {eid: 0 for eid in kept_ids}

    kept_flow_ids = {_text(f.get("id")) for f in kept_flows}
    edge_strides: dict[str, set[str]] = {fid: set() for fid in kept_flow_ids}
    edge_threat_counts: dict[str, int] = {fid: 0 for fid in kept_flow_ids}

    for threat in scoped_threats:
        stride = _text(threat.get("stride"))
        prio = _text(threat.get("priority"))
        for eid in {_text(x) for x in (threat.get("element_ids") or ())} & kept_ids:
            node_threat_counts[eid] += 1
            if stride:
                node_strides[eid].add(stride)
            if prio:
                node_priorities[eid].append(prio)
        for fid in {_text(x) for x in (threat.get("flow_ids") or ())} & kept_flow_ids:
            edge_threat_counts[fid] += 1
            if stride:
                edge_strides[fid].add(stride)

    # Layering:
    # Rank 0: external_entities
    # Rank 1: ingress processes (targets of entry_points or flows from external_entities)
    # Rank 2: internal processes
    # Rank 3: data_stores
    ext_ids = {_text(el.get("id")) for el in scoped_elements if _text(el.get("kind")) == "external_entity"}
    entry_processes = {
        _text(ep.get("process"))
        for ep in _sorted_records(threat_model, "entry_points")
        if _text(ep.get("process"))
    }
    ext_target_processes = {
        _text(flow.get("target"))
        for flow in valid_scoped_flows
        if _text(flow.get("source")) in ext_ids
    }
    ingress_Ids = entry_processes | ext_target_processes

    el_by_id = {_text(el.get("id")): el for el in kept_elements}
    node_rank: dict[str, int] = {}
    ranks: dict[int, list[str]] = {0: [], 1: [], 2: [], 3: []}
    for eid in sorted(kept_ids):
        kind = _text(el_by_id[eid].get("kind"))
        if kind == "external_entity":
            r = 0
        elif kind == "data_store":
            r = 3
        elif kind == "process":
            r = 1 if eid in ingress_Ids else 2
        else:
            r = 2
        node_rank[eid] = r
        ranks[r].append(eid)

    # Initial deterministic order per rank grouped by primary boundary then canonical ID.
    for r in (0, 1, 2, 3):
        ranks[r].sort(key=lambda eid: (primary_boundary[eid] or "~", eid))

    # Build neighbor maps across ranks for barycentric ordering sweeps.
    preds: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    succs: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    for flow in kept_flows:
        u, v = _text(flow.get("source")), _text(flow.get("target"))
        if u == v:
            continue
        ru, rv = node_rank[u], node_rank[v]
        if ru < rv:
            preds[v].append(u)
            succs[u].append(v)
        elif rv < ru:
            preds[u].append(v)
            succs[v].append(u)

    def _order_map() -> dict[str, int]:
        return {eid: idx for r in (0, 1, 2, 3) for idx, eid in enumerate(ranks[r])}

    # 4-pass forward/backward barycentric sweep keeping primary-boundary members cohesive.
    for pass_idx in range(4):
        pos = _order_map()
        if pass_idx % 2 == 0:
            for r in (1, 2, 3):
                if len(ranks[r]) <= 1:
                    continue
                scored: list[tuple[str, float, str]] = []
                for eid in ranks[r]:
                    nbrs = preds[eid]
                    bary = sum(pos[n] for n in nbrs) / len(nbrs) if nbrs else float(pos[eid])
                    scored.append((primary_boundary[eid] or "~", round(bary, 6), eid))
                scored.sort()
                ranks[r] = [eid for _, _, eid in scored]
                pos = _order_map()
        else:
            for r in (2, 1, 0):
                if len(ranks[r]) <= 1:
                    continue
                scored = []
                for eid in ranks[r]:
                    nbrs = succs[eid]
                    bary = sum(pos[n] for n in nbrs) / len(nbrs) if nbrs else float(pos[eid])
                    scored.append((primary_boundary[eid] or "~", round(bary, 6), eid))
                scored.sort()
                ranks[r] = [eid for _, _, eid in scored]
                pos = _order_map()

    active_ranks = [r for r in (0, 1, 2, 3) if ranks[r]]
    num_cols = max(1, len(active_ranks))

    # Ideal geometry before bounded canvas scaling.
    ideal_w = 210.0
    ideal_h = 68.0
    ideal_h_gap = 120.0
    ideal_v_gap = 34.0
    ideal_boundary_gap = 28.0

    margin_x = min(48.0, max_w * 0.05)
    top_pad = min(112.0, max_h * 0.22)
    bot_pad = min(84.0, max_h * 0.16)

    ideal_content_w = num_cols * ideal_w + max(0, num_cols - 1) * ideal_h_gap
    if 2.0 * margin_x + ideal_content_w <= max_w:
        scale_x = 1.0
        canvas_w = int(min(max_w, max(680, round(2.0 * margin_x + ideal_content_w))))
    else:
        avail_w = max(80.0, float(max_w) - 2.0 * margin_x)
        scale_x = avail_w / ideal_content_w
        canvas_w = max_w

    rel_y_by_rank: dict[int, list[float]] = {}
    rank_ideal_h: dict[int, float] = {}
    for r in active_ranks:
        offsets: list[float] = []
        cursor = 0.0
        prev_b: str | None = None
        for idx, eid in enumerate(ranks[r]):
            cur_b = primary_boundary[eid]
            if idx > 0:
                cursor += ideal_h + ideal_v_gap
                if cur_b != prev_b:
                    cursor += ideal_boundary_gap
            offsets.append(cursor)
            prev_b = cur_b
        rel_y_by_rank[r] = offsets
        rank_ideal_h[r] = offsets[-1] + ideal_h

    tallest_ideal = max(rank_ideal_h.values(), default=ideal_h)
    if top_pad + tallest_ideal + bot_pad <= max_h:
        scale_y = 1.0
        canvas_h = int(min(max_h, max(420, round(top_pad + tallest_ideal + bot_pad))))
    else:
        avail_h = max(60.0, float(max_h) - top_pad - bot_pad)
        scale_y = avail_h / tallest_ideal
        canvas_h = max_h

    node_w = round(ideal_w * scale_x, 4)
    node_h = round(ideal_h * scale_y, 4)
    h_gap = ideal_h_gap * scale_x
    total_scaled_w = num_cols * node_w + max(0, num_cols - 1) * h_gap
    start_x = max(0.0, (float(canvas_w) - total_scaled_w) / 2.0)

    node_boxes_by_id: dict[str, NodeBox] = {}
    for col_idx, r in enumerate(active_ranks):
        col_x = round(min(float(canvas_w) - node_w, max(0.0, start_x + col_idx * (node_w + h_gap))), 4)
        rank_extra_y = ((tallest_ideal - rank_ideal_h[r]) * scale_y) / 2.0
        offsets = rel_y_by_rank[r]
        for order_idx, eid in enumerate(ranks[r]):
            raw_y = top_pad + rank_extra_y + offsets[order_idx] * scale_y
            y = round(min(float(canvas_h) - node_h, max(0.0, raw_y)), 4)
            el = el_by_id[eid]
            node_boxes_by_id[eid] = NodeBox(
                id=eid,
                kind=_text(el.get("kind")) or "process",
                label=_clean_line(_text(el.get("name"))),
                x=col_x,
                y=y,
                width=node_w,
                height=node_h,
                rank=r,
                order=order_idx,
                boundary_id=primary_boundary[eid],
                stride_letters=_ordered_stride_letters(node_strides[eid]),
                max_priority=_best_priority(node_priorities[eid]),
                threat_count=node_threat_counts[eid],
            )

    ordered_nodes = tuple(
        node_boxes_by_id[eid]
        for r in (0, 1, 2, 3)
        for eid in ranks[r]
    )

    # Boundary boxes over kept members.
    boundary_boxes: list[BoundaryBox] = []
    pad_x = max(4.0, 14.0 * scale_x)
    pad_top = max(6.0, 22.0 * scale_y)
    pad_bot = max(4.0, 12.0 * scale_y)
    for boundary in scoped_boundaries:
        bid = _text(boundary.get("id"))
        members = tuple(sorted({_text(m) for m in (boundary.get("inside") or ())} & kept_ids))
        if not members:
            continue
        primary_members = [m for m in members if primary_boundary[m] == bid]
        box_members = primary_members if primary_members else list(members)
        member_nodes = [node_boxes_by_id[m] for m in box_members]
        bx0 = max(2.0, min(n.x for n in member_nodes) - pad_x)
        by0 = max(2.0, min(n.y for n in member_nodes) - pad_top)
        bx1 = min(float(canvas_w) - 2.0, max(n.x + n.width for n in member_nodes) + pad_x)
        by1 = min(float(canvas_h) - 2.0, max(n.y + n.height for n in member_nodes) + pad_bot)
        bkind = _text(boundary.get("kind")) or "network"
        raw_name = _text(boundary.get("name")).strip()
        blabel = _clean_line(raw_name if raw_name else f"{bkind} boundary", max_len=64)
        boundary_boxes.append(
            BoundaryBox(
                id=bid,
                kind=bkind,
                label=blabel,
                x=round(bx0, 4),
                y=round(by0, 4),
                width=round(max(8.0, bx1 - bx0), 4),
                height=round(max(8.0, by1 - by0), 4),
                member_ids=members,
            )
        )

    # Port staggering for clean parallel edges.
    out_flows: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    in_flows: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    for flow in kept_flows:
        fid = _text(flow.get("id"))
        out_flows[_text(flow.get("source"))].append(fid)
        in_flows[_text(flow.get("target"))].append(fid)

    def _port_offset(flow_list: list[str], fid: str, span: float) -> float:
        total = len(flow_list)
        if total <= 1:
            return 0.0
        idx = flow_list.index(fid)
        usable = span * 0.56
        return -usable / 2.0 + (usable * idx) / (total - 1)

    def _clamp_pt(px: float, py: float) -> tuple[float, float]:
        return (
            round(min(float(canvas_w) - 2.0, max(2.0, px)), 4),
            round(min(float(canvas_h) - 2.0, max(2.0, py)), 4),
        )

    edge_routes: list[EdgeRoute] = []
    for flow_idx, flow in enumerate(kept_flows, start=1):
        fid = _text(flow.get("id"))
        src_id = _text(flow.get("source"))
        dst_id = _text(flow.get("target"))
        src = node_boxes_by_id[src_id]
        dst = node_boxes_by_id[dst_id]
        interaction = _text(flow.get("interaction")) or "flow"
        data_label = _text(flow.get("data")).strip()
        raw_edge_label = f"F{flow_idx}: {interaction}" + (f" ({data_label})" if data_label else "")
        edge_label = _clean_line(raw_edge_label, max_len=56)
        crosses = bool(flow.get("crosses")) or (src.boundary_id != dst.boundary_id)

        out_off = _port_offset(out_flows[src_id], fid, src.height)
        in_off = _port_offset(in_flows[dst_id], fid, dst.height)

        if src_id == dst_id:
            loop_h = max(10.0, 22.0 * scale_y)
            loop_w = max(12.0, 26.0 * scale_x)
            p0 = _clamp_pt(src.x + src.width * 0.65, src.y)
            p1 = _clamp_pt(src.x + src.width * 0.65, src.y - loop_h)
            p2 = _clamp_pt(src.x + src.width + loop_w, src.y - loop_h)
            p3 = _clamp_pt(src.x + src.width, src.y + src.height * 0.35)
            points = (p0, p1, p2, p3)
            lx, ly = _clamp_pt((p1[0] + p2[0]) / 2.0, p1[1] - 4.0 * scale_y)
        elif src.x + src.width <= dst.x:
            sx, sy = src.x + src.width, src.y + src.height / 2.0 + out_off
            tx, ty = dst.x, dst.y + dst.height / 2.0 + in_off
            lane_shift = ((flow_idx % 5) - 2) * 5.0 * scale_x
            mid_x = (sx + tx) / 2.0 + lane_shift
            p0 = _clamp_pt(sx, sy)
            p1 = _clamp_pt(mid_x, sy)
            p2 = _clamp_pt(mid_x, ty)
            p3 = _clamp_pt(tx, ty)
            points = (p0, p1, p2, p3)
            lx, ly = _clamp_pt(mid_x, (sy + ty) / 2.0 - 6.0 * scale_y)
        elif dst.x + dst.width <= src.x:
            sx, sy = src.x, src.y + src.height * 0.72 + out_off * 0.5
            tx, ty = dst.x + dst.width, dst.y + dst.height * 0.72 + in_off * 0.5
            arc_y = max(src.y + src.height, dst.y + dst.height) + (16.0 + (flow_idx % 3) * 8.0) * scale_y
            p0 = _clamp_pt(sx, sy)
            p1 = _clamp_pt((sx * 0.75 + tx * 0.25), arc_y)
            p2 = _clamp_pt((sx * 0.25 + tx * 0.75), arc_y)
            p3 = _clamp_pt(tx, ty)
            points = (p0, p1, p2, p3)
            lx, ly = _clamp_pt((sx + tx) / 2.0, arc_y - 4.0 * scale_y)
        else:
            # Same-rank vertical connection routed along a right-side channel.
            sx, sy = src.x + src.width, src.y + src.height / 2.0 + out_off
            tx, ty = dst.x + dst.width, dst.y + dst.height / 2.0 + in_off
            chan_x = max(sx, tx) + (20.0 + (flow_idx % 4) * 6.0) * scale_x
            p0 = _clamp_pt(sx, sy)
            p1 = _clamp_pt(chan_x, sy)
            p2 = _clamp_pt(chan_x, ty)
            p3 = _clamp_pt(tx, ty)
            points = (p0, p1, p2, p3)
            lx, ly = _clamp_pt(chan_x, (sy + ty) / 2.0)

        edge_routes.append(
            EdgeRoute(
                id=fid,
                source=src_id,
                sink=dst_id,
                label=edge_label,
                interaction=interaction,
                crosses_boundary=crosses,
                points=points,
                label_x=lx,
                label_y=ly,
                stride_letters=_ordered_stride_letters(edge_strides[fid]),
                threat_count=edge_threat_counts[fid],
            )
        )

    return LayoutGraph(
        nodes=ordered_nodes,
        boundaries=tuple(boundary_boxes),
        edges=tuple(edge_routes),
        width=canvas_w,
        height=canvas_h,
        truncated_nodes=truncated_nodes,
        truncated_edges=truncated_edges,
    )
