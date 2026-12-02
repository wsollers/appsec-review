"""Deterministic compound-graph Sugiyama layout for DFD and STRIDE SVG/TM7/OTM exports."""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Mapping

from appsec_review.threat_model.contract import Limits, element_id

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

KIND_NEST_ORDER: Mapping[str, int] = {
    "process": 0,
    "storage": 1,
    "file_content": 2,
    "launch_environment": 3,
    "local_user": 4,
    "container": 5,
    "host": 6,
    "privilege": 7,
    "network": 8,
    "subsystem": 9,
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
    header_lines: tuple[str, ...] = ()
    header_height: float = 22.0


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
    callout_width: float = 0.0
    callout_height: float = 0.0


@dataclass(frozen=True, slots=True)
class LayoutGraph:
    nodes: tuple[NodeBox, ...]
    boundaries: tuple[BoundaryBox, ...]
    edges: tuple[EdgeRoute, ...]
    width: int
    height: int
    truncated_nodes: int
    truncated_edges: int
    scale: float = 1.0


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
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max(1, max_len - 1)].rstrip() + "…"


def _wrap_boundary_header(label: str, kind: str, max_chars: int = 44) -> tuple[str, ...]:
    full = " ".join(f"{label} [{kind}]".split())
    if len(full) <= max_chars:
        return (full,)
    words = full.split(" ")
    target = max(max_chars, min(56, (len(full) + 1) // 2 + 5))
    line1_words: list[str] = []
    cur_len = 0
    split_idx = 0
    for idx, word in enumerate(words):
        added = len(word) if not line1_words else len(word) + 1
        if line1_words and cur_len + added > target:
            break
        line1_words.append(word)
        cur_len += added
        split_idx = idx + 1
    line1 = " ".join(line1_words)[:60].rstrip()
    rem = " ".join(words[split_idx:]).strip()
    if not rem:
        return (line1,)
    if len(rem) > 60:
        rem = rem[:59].rstrip() + "…"
    return (line1, rem)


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
        has_pieces = bool(_sorted_records(threat_model, "pieces"))
        non_subsystem = [b for b in all_boundaries if _text(b.get("kind")) != "subsystem"]
        system_boundaries = non_subsystem if (has_pieces and non_subsystem) else all_boundaries
        return all_elements, all_flows, system_boundaries, all_threats

    piece = _find_piece(threat_model, piece_id)
    if piece is None:
        return [], [], [], []

    canonical_pid = _text(piece.get("id"))
    piece_slug = _text(piece.get("slug"))
    primary_el_ids = {_text(eid) for eid in (piece.get("element_ids") or ()) if _text(eid)}
    piece_flow_ids = {_text(fid) for fid in (piece.get("flow_ids") or ()) if _text(fid)}
    piece_boundary_ids = {_text(bid) for bid in (piece.get("boundary_ids") or ()) if _text(bid)}
    piece_threat_ids = {_text(tid) for tid in (piece.get("threat_ids") or ()) if _text(tid)}

    other_piece_sub_bids = {
        element_id("tb", {"subsystem": _text(other.get("slug")), "kind": "subsystem"})
        for other in _sorted_records(threat_model, "pieces")
        if _text(other.get("id")) != canonical_pid and _text(other.get("slug"))
    }
    own_sub_bid = (
        element_id("tb", {"subsystem": piece_slug, "kind": "subsystem"})
        if piece_slug
        else ""
    )
    if own_sub_bid:
        other_piece_sub_bids.discard(own_sub_bid)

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
    wanted_boundaries = (piece_boundary_ids | crossed_by_flows) - other_piece_sub_bids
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


def _simplify_orthogonal(points: list[tuple[float, float]]) -> tuple[tuple[float, float], ...]:
    if len(points) <= 2:
        return tuple((round(x, 4), round(y, 4)) for x, y in points)
    deduped: list[tuple[float, float]] = [points[0]]
    for pt in points[1:]:
        if math.hypot(pt[0] - deduped[-1][0], pt[1] - deduped[-1][1]) > 0.5:
            deduped.append(pt)
    if len(deduped) <= 2:
        return tuple((round(x, 4), round(y, 4)) for x, y in deduped)
    cleaned: list[tuple[float, float]] = [deduped[0]]
    for idx in range(1, len(deduped) - 1):
        p_prev = cleaned[-1]
        p_cur = deduped[idx]
        p_next = deduped[idx + 1]
        same_x = abs(p_prev[0] - p_cur[0]) < 0.5 and abs(p_cur[0] - p_next[0]) < 0.5
        same_y = abs(p_prev[1] - p_cur[1]) < 0.5 and abs(p_cur[1] - p_next[1]) < 0.5
        if not (same_x or same_y):
            cleaned.append(p_cur)
    cleaned.append(deduped[-1])
    return tuple((round(x, 4), round(y, 4)) for x, y in cleaned)


def _rects_overlap(
    ax0: float, ay0: float, ax1: float, ay1: float,
    bx0: float, by0: float, bx1: float, by1: float,
    pad: float = 0.0,
) -> bool:
    return not (
        ax1 + pad <= bx0
        or bx1 + pad <= ax0
        or ay1 + pad <= by0
        or by1 + pad <= ay0
    )


def layout_dfd(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any] | None = None,
    limits: Limits = Limits(),
    *,
    piece_id: str | None = None,
) -> LayoutGraph:
    """Compute a deterministic compound-graph Sugiyama layout bounded by ``limits``."""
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

    # Threat metrics per node and per flow.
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

    # 1. Layering into 4 Yourdon-DeMarco ranks.
    ext_ids = {_text(el.get("id")) for el in scoped_elements if _text(el.get("kind")) == "external_entity"}
    entry_processes = {
        _text(ep.get("process"))
        for ep in _sorted_records(threat_model, "entry_points")
        if _text(ep.get("process"))
    }
    ext_connected_processes = {
        endpoint
        for flow in valid_scoped_flows
        if (_text(flow.get("source")) in ext_ids or _text(flow.get("target")) in ext_ids)
        for endpoint in (_text(flow.get("source")), _text(flow.get("target")))
        if endpoint not in ext_ids
    }
    ingress_ids = entry_processes | ext_connected_processes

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
            r = 1 if eid in ingress_ids else 2
        else:
            r = 2
        node_rank[eid] = r
        ranks[r].append(eid)

    active_ranks = [r for r in (0, 1, 2, 3) if ranks[r]]
    col_of_rank = {r: idx for idx, r in enumerate(active_ranks)}
    node_col = {eid: col_of_rank[node_rank[eid]] for eid in kept_ids}

    # 2. Active boundaries sorted from innermost (smallest, tightest kind) to outermost.
    boundary_specs: list[dict[str, Any]] = []
    for boundary in scoped_boundaries:
        bid = _text(boundary.get("id"))
        members = tuple(sorted({_text(m) for m in (boundary.get("inside") or ())} & kept_ids))
        if not members:
            continue
        bkind = _text(boundary.get("kind")) or "network"
        raw_name = _text(boundary.get("name")).strip()
        blabel = _clean_line(raw_name if raw_name else f"{bkind} boundary", max_len=96)
        h_lines = _wrap_boundary_header(blabel, bkind, max_chars=44)
        h_height = 22.0 if len(h_lines) == 1 else 36.0
        req_w = max(len(line) for line in h_lines) * 6.9 + 24.0
        cols_touched = sorted({node_col[m] for m in members})
        boundary_specs.append({
            "id": bid,
            "kind": bkind,
            "label": blabel,
            "members": members,
            "member_set": frozenset(members),
            "header_lines": h_lines,
            "header_height": h_height,
            "req_width": req_w,
            "cols": cols_touched,
        })

    boundary_specs.sort(
        key=lambda b: (len(b["members"]), KIND_NEST_ORDER.get(b["kind"], 50), b["id"])
    )

    # Primary (innermost) boundary per kept element.
    primary_boundary: dict[str, str | None] = {eid: None for eid in kept_ids}
    for b in boundary_specs:
        for m in b["members"]:
            if primary_boundary[m] is None:
                primary_boundary[m] = b["id"]

    # 3. Cluster-cohesive barycentric ordering within each active rank.
    # Proper-subset boundaries (multi-member in rank r, or multi-column touching a proper subset of rank r)
    # induce laminar contiguous intervals; within each interval nodes sort by cross-rank barycenter.
    rank_cluster_keys: dict[str, tuple[int, ...]] = {eid: () for eid in kept_ids}
    for r in active_ranks:
        r_set = frozenset(ranks[r])
        if len(r_set) <= 1:
            continue
        proper_bounds: list[dict[str, Any]] = []
        for b in boundary_specs:
            mr = b["member_set"] & r_set
            if not mr or len(mr) == len(r_set):
                continue
            if len(mr) >= 2 or len(b["cols"]) >= 2:
                proper_bounds.append(b)
        # Largest subset first, multi-column interface subsets prioritized inside their parent.
        proper_bounds.sort(
            key=lambda b: (-len(b["member_set"] & r_set), 0 if len(b["cols"]) >= 2 else 1, b["id"])
        )
        for eid in ranks[r]:
            rank_cluster_keys[eid] = tuple(0 if eid in b["member_set"] else 1 for b in proper_bounds)

    left_nbrs: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    right_nbrs: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    all_cross_nbrs: dict[str, list[str]] = {eid: [] for eid in kept_ids}
    for flow in kept_flows:
        u, v = _text(flow.get("source")), _text(flow.get("target"))
        if u == v or node_col[u] == node_col[v]:
            continue
        if node_col[u] < node_col[v]:
            right_nbrs[u].append(v)
            left_nbrs[v].append(u)
        else:
            left_nbrs[u].append(v)
            right_nbrs[v].append(u)
        all_cross_nbrs[u].append(v)
        all_cross_nbrs[v].append(u)

    for r in active_ranks:
        ranks[r].sort(key=lambda eid: (rank_cluster_keys[eid], eid))

    def _norm_pos() -> dict[str, float]:
        out: dict[str, float] = {}
        for r in active_ranks:
            total = len(ranks[r])
            for idx, eid in enumerate(ranks[r]):
                out[eid] = idx / max(1, total - 1) if total > 1 else 0.5
        return out

    for sweep in range(6):
        pos = _norm_pos()
        seq = active_ranks[1:] if sweep % 2 == 0 else list(reversed(active_ranks[:-1]))
        for r in seq:
            if len(ranks[r]) <= 1:
                continue
            scored: list[tuple[tuple[int, ...], float, str]] = []
            for eid in ranks[r]:
                preferred = left_nbrs[eid] if sweep % 2 == 0 else right_nbrs[eid]
                nbrs = preferred if preferred else all_cross_nbrs[eid]
                bary = sum(pos[n] for n in nbrs) / len(nbrs) if nbrs else pos[eid]
                scored.append((rank_cluster_keys[eid], round(bary, 6), eid))
            scored.sort()
            ranks[r] = [eid for _, _, eid in scored]
            pos = _norm_pos()

    # 4. Classify flows by column span to size node heights from exact per-side port counts.
    left_port_Count: dict[str, int] = {eid: 0 for eid in kept_ids}
    right_port_Count: dict[str, int] = {eid: 0 for eid in kept_ids}
    self_loops_by_node: dict[str, list[int]] = {eid: [] for eid in kept_ids}
    same_col_flows: dict[int, list[int]] = {c: [] for c in range(len(active_ranks))}
    corridor_flows: dict[int, list[int]] = {c: [] for c in range(max(0, len(active_ranks) - 1))}
    skip_flows: list[int] = []

    for f_idx, flow in enumerate(kept_flows):
        u, v = _text(flow.get("source")), _text(flow.get("target"))
        cu, cv = node_col[u], node_col[v]
        if u == v:
            self_loops_by_node[u].append(f_idx)
        elif cu == cv:
            same_col_flows[cu].append(f_idx)
            right_port_Count[u] += 1
            right_port_Count[v] += 1
        elif abs(cu - cv) == 1:
            g = min(cu, cv)
            corridor_flows[g].append(f_idx)
            left_node = u if cu < cv else v
            right_node = v if cu < cv else u
            right_port_Count[left_node] += 1
            left_port_Count[right_node] += 1
        else:
            skip_flows.append(f_idx)
            if cu < cv:
                right_port_Count[u] += 1
                left_port_Count[v] += 1
            else:
                left_port_Count[u] += 1
                right_port_Count[v] += 1

    ideal_node_w: dict[str, float] = {}
    ideal_node_h: dict[str, float] = {}
    for eid in kept_ids:
        clean_title = _clean_line(_text(el_by_id[eid].get("name")), max_len=38)
        short_id = eid.split(":", 1)[-1][:8]
        kind_str = _text(el_by_id[eid].get("kind")) or "process"
        caption = f"{kind_str} · {short_id}"
        w = max(228.0, min(300.0, max(len(clean_title) * 7.4 + 42.0, len(caption) * 6.4 + 34.0)))
        max_ports = max(1, left_port_Count[eid], right_port_Count[eid])
        h = max(86.0, 34.0 + 30.0 * max_ports)
        ideal_node_w[eid] = w
        ideal_node_h[eid] = h

    # Pre-calculate edge labels & callout card dimensions.
    edge_meta: list[dict[str, Any]] = []
    for f_idx, flow in enumerate(kept_flows, start=1):
        fid = _text(flow.get("id"))
        src_id = _text(flow.get("source"))
        dst_id = _text(flow.get("target"))
        interaction = _text(flow.get("interaction")) or "flow"
        data_label = _text(flow.get("data")).strip()
        raw_edge_label = f"F{f_idx}: {interaction}" + (f" ({data_label})" if data_label else "")
        edge_label = _clean_line(raw_edge_label, max_len=46)
        crosses = bool(flow.get("crosses")) or (primary_boundary[src_id] != primary_boundary[dst_id])
        s_letters = _ordered_stride_letters(edge_strides[fid])
        t_count = edge_threat_counts[fid]

        txt_w = len(edge_label) * 6.1 + 18.0
        if t_count > 0:
            pill_str = f"{t_count}T {''.join(s_letters)}".strip()
            pill_w = max(38.0, len(pill_str) * 6.2 + 12.0) + 8.0
        else:
            pill_w = 0.0
        card_w = round(txt_w + pill_w + 6.0, 2)
        card_h = 24.0
        edge_meta.append({
            "fid": fid,
            "src": src_id,
            "dst": dst_id,
            "label": edge_label,
            "interaction": interaction,
            "crosses": crosses,
            "stride_letters": s_letters,
            "threat_count": t_count,
            "card_w": card_w,
            "card_h": card_h,
        })

    # 5. Simulate concentric boundary shells to reserve exact vertical & horizontal margins per node.
    virt_top: dict[str, float] = {eid: 0.0 for eid in kept_ids}
    virt_bot: dict[str, float] = {eid: 0.0 for eid in kept_ids}
    virt_left: dict[str, float] = {eid: 0.0 for eid in kept_ids}
    virt_right: dict[str, float] = {eid: 0.0 for eid in kept_ids}
    # Snapshot per-boundary accumulated vertical shells on members for multi-column separation checks.
    b_member_shell_snap: list[tuple[dict[str, Any], dict[str, float], dict[str, float]]] = []

    for eid, loops in self_loops_by_node.items():
        if loops:
            virt_top[eid] += 36.0
            virt_right[eid] += 44.0

    for b in boundary_specs:
        mset = b["member_set"]
        hh = b["header_height"]
        req_w = b["req_width"]
        for c in b["cols"]:
            col_nodes = [eid for eid in ranks[active_ranks[c]] if eid in mset]
            if not col_nodes:
                continue
            virt_top[col_nodes[0]] += hh + 8.0
            virt_bot[col_nodes[-1]] += 12.0

        if len(b["cols"]) == 1:
            cur_w = max(ideal_node_w[m] + virt_left[m] + virt_right[m] for m in b["members"])
            target_w = max(cur_w + 24.0, req_w)
            add_side = max(12.0, (target_w - cur_w) / 2.0)
            for m in b["members"]:
                virt_left[m] += add_side
                virt_right[m] += add_side
        else:
            c_min, c_max = b["cols"][0], b["cols"][-1]
            for m in b["members"]:
                if node_col[m] == c_min:
                    virt_left[m] += 14.0
                if node_col[m] == c_max:
                    virt_right[m] += 14.0

        b_member_shell_snap.append((
            b,
            {m: virt_top[m] for m in b["members"]},
            {m: virt_bot[m] for m in b["members"]},
        ))

    # 6. Place node Y coordinates in ideal space with neighbor alignment & non-member exclusion.
    base_v_gap = 38.0
    skip_top_lanes = (len(skip_flows) + 1) // 2
    skip_bot_lanes = len(skip_flows) // 2
    ideal_top_start = 20.0 + skip_top_lanes * 34.0

    node_y: dict[str, float] = {}
    for r in active_ranks:
        cursor = ideal_top_start
        for idx, eid in enumerate(ranks[r]):
            if idx == 0:
                cursor += virt_top[eid]
            else:
                prev = ranks[r][idx - 1]
                cursor = node_y[prev] + ideal_node_h[prev] + virt_bot[prev] + base_v_gap + virt_top[eid]
            node_y[eid] = cursor

    # Monotonic Y-alignment pass: pull lighter-shell columns down to align horizontally with heavier peers.
    multi_col_subset_members: set[str] = set()
    for b in boundary_specs:
        if len(b["cols"]) >= 2:
            for c in b["cols"]:
                r_nodes = ranks[active_ranks[c]]
                mc = b["member_set"] & frozenset(r_nodes)
                if 0 < len(mc) < len(r_nodes):
                    multi_col_subset_members.update(mc)

    col_weight_order = sorted(
        active_ranks,
        key=lambda r: sum(virt_top[e] + virt_bot[e] + ideal_node_h[e] for e in ranks[r]),
        reverse=True,
    )
    for _ in range(2):
        for r in col_weight_order:
            r_list = ranks[r]
            for idx, eid in enumerate(r_list):
                if eid in multi_col_subset_members:
                    continue
                nbrs = all_cross_nbrs[eid]
                if not nbrs:
                    continue
                target_cy = sum(node_y[n] + ideal_node_h[n] / 2.0 for n in nbrs) / len(nbrs)
                desired_y = target_cy - ideal_node_h[eid] / 2.0
                min_y = (
                    ideal_top_start + virt_top[eid]
                    if idx == 0
                    else node_y[r_list[idx - 1]] + ideal_node_h[r_list[idx - 1]] + virt_bot[r_list[idx - 1]] + base_v_gap + virt_top[eid]
                )
                if desired_y > node_y[eid]:
                    delta = max(0.0, desired_y - node_y[eid])
                    node_y[eid] = max(min_y, node_y[eid] + delta)
                    for k in range(idx + 1, len(r_list)):
                        prev_e = r_list[k - 1]
                        cur_e = r_list[k]
                        req_next = node_y[prev_e] + ideal_node_h[prev_e] + virt_bot[prev_e] + base_v_gap + virt_top[cur_e]
                        if node_y[cur_e] < req_next:
                            node_y[cur_e] = req_next

    # Enforce strict non-member vertical separation for multi-column boundaries.
    for _ in range(3):
        changed = False
        for b, snap_top, snap_bot in b_member_shell_snap:
            if len(b["cols"]) < 2:
                continue
            by0 = min(node_y[m] - snap_top[m] for m in b["members"])
            by1 = max(node_y[m] + ideal_node_h[m] + snap_bot[m] for m in b["members"])
            c_min, c_max = b["cols"][0], b["cols"][-1]
            for c in range(c_min, c_max + 1):
                r_list = ranks[active_ranks[c]]
                member_indices = [i for i, eid in enumerate(r_list) if eid in b["member_set"]]
                for i, w in enumerate(r_list):
                    if w in b["member_set"]:
                        continue
                    wy0 = node_y[w] - virt_top[w]
                    wy1 = node_y[w] + ideal_node_h[w] + virt_bot[w]
                    if wy1 + 20.0 <= by0 or wy0 - 20.0 >= by1:
                        continue
                    # Push down whichever block sits lower in topological rank order.
                    if not member_indices or i > max(member_indices):
                        shift = (by1 + 28.0) - wy0
                        if shift > 0.1:
                            for k in range(i, len(r_list)):
                                node_y[r_list[k]] += shift
                            changed = True
                            break
                    else:
                        shift = (wy1 + 28.0) - by0
                        if shift > 0.1:
                            for mc in b["cols"]:
                                mr_list = ranks[active_ranks[mc]]
                                first_m = next((mi for mi, me in enumerate(mr_list) if me in b["member_set"]), None)
                                if first_m is not None:
                                    for k in range(first_m, len(mr_list)):
                                        node_y[mr_list[k]] += shift
                            changed = True
                            break
        if not changed:
            break

    # 7. Compute column X centers & clean inter-column routing corridors.
    num_cols = len(active_ranks)
    col_left_reach: list[float] = []
    col_right_reach: list[float] = []
    for c, r in enumerate(active_ranks):
        l_reach = max(ideal_node_w[e] / 2.0 + virt_left[e] for e in ranks[r])
        r_reach = max(ideal_node_w[e] / 2.0 + virt_right[e] for e in ranks[r])
        if same_col_flows[c]:
            max_sc_card = max(edge_meta[fi]["card_w"] for fi in same_col_flows[c])
            r_reach += 36.0 + len(same_col_flows[c]) * 24.0 + max_sc_card
        col_left_reach.append(l_reach)
        col_right_reach.append(r_reach)

    corridor_widths: list[float] = []
    for g in range(max(0, num_cols - 1)):
        f_indices = corridor_flows[g]
        if f_indices:
            max_cw = max(edge_meta[fi]["card_w"] for fi in f_indices)
            tracks_w = max(24.0, len(f_indices) * 22.0 + 20.0)
            cw = max(210.0, max_cw + tracks_w + 56.0)
        else:
            cw = 150.0
        corridor_widths.append(cw)

    # Ensure multi-column boundary labels never exceed their horizontal span.
    for b in boundary_specs:
        if len(b["cols"]) >= 2:
            c0, c1 = b["cols"][0], b["cols"][-1]
            span = (
                col_left_reach[c0]
                + col_right_reach[c0]
                + sum(
                    corridor_widths[g] + col_left_reach[g + 1] + col_right_reach[g + 1]
                    for g in range(c0, c1)
                )
            )
            if b["req_width"] > span:
                extra_each = (b["req_width"] - span) / max(1, c1 - c0)
                for g in range(c0, c1):
                    corridor_widths[g] += extra_each

    col_cx: list[float] = []
    corridor_bounds: list[tuple[float, float]] = []
    cur_x = 24.0 + col_left_reach[0]
    col_cx.append(cur_x)
    for g in range(num_cols - 1):
        cx0 = col_cx[g] + col_right_reach[g]
        cx1 = cx0 + corridor_widths[g]
        corridor_bounds.append((cx0, cx1))
        col_cx.append(cx1 + col_left_reach[g + 1])

    node_x: dict[str, float] = {}
    for c, r in enumerate(active_ranks):
        for eid in ranks[r]:
            node_x[eid] = col_cx[c] - ideal_node_w[eid] / 2.0

    # 8. Build exact concentric BoundaryBoxes in ideal space.
    ideal_boundaries: list[dict[str, Any]] = []
    for b in boundary_specs:
        mset = b["member_set"]
        xs0 = [node_x[m] for m in b["members"]]
        ys0 = [node_y[m] for m in b["members"]]
        xs1 = [node_x[m] + ideal_node_w[m] for m in b["members"]]
        ys1 = [node_y[m] + ideal_node_h[m] for m in b["members"]]

        has_inner = False
        same_col_partial = 0
        for prev in ideal_boundaries:
            if prev["member_set"] <= mset:
                has_inner = True
                xs0.append(prev["x"])
                ys0.append(prev["y"])
                xs1.append(prev["x"] + prev["w"])
                ys1.append(prev["y"] + prev["h"])
            elif prev["member_set"] & mset and prev["cols"] == b["cols"]:
                same_col_partial += 1

        pad_side = (11.0 if has_inner else 14.0) + same_col_partial * 8.0
        pad_bot = 10.0 if has_inner else 12.0
        pad_top = b["header_height"] + 6.0

        bx0 = min(xs0) - pad_side
        bx1 = max(xs1) + pad_side
        by0 = min(ys0) - pad_top
        by1 = max(ys1) + pad_bot

        if bx1 - bx0 < b["req_width"]:
            extra = b["req_width"] - (bx1 - bx0)
            bx0 -= extra / 2.0
            bx1 += extra / 2.0

        # De-conflict header band against any earlier boundary (including multi-column partial overlaps)
        # without ever pulling bx0/bx1 into non-member columns.
        for _ in range(len(ideal_boundaries) + 1):
            collided = False
            for prev in ideal_boundaries:
                if bx1 <= prev["x"] + 1.0 or bx0 >= prev["x"] + prev["w"] - 1.0:
                    continue
                prev_hdr_y0 = prev["y"]
                prev_hdr_y1 = prev["y"] + prev["header_height"] + 3.0
                cur_hdr_y0 = by0
                cur_hdr_y1 = by0 + b["header_height"] + 3.0
                if cur_hdr_y0 < prev_hdr_y1 and cur_hdr_y1 > prev_hdr_y0:
                    by0 = prev_hdr_y0 - (b["header_height"] + 6.0)
                    collided = True
            if not collided:
                break

        ideal_boundaries.append({
            **b,
            "x": bx0,
            "y": by0,
            "w": bx1 - bx0,
            "h": by1 - by0,
        })

    # 9. Assign monotone per-side port Y coordinates on every node.
    left_inc: dict[str, list[tuple[float, int, str, int]]] = {eid: [] for eid in kept_ids}
    right_inc: dict[str, list[tuple[float, int, str, int]]] = {eid: [] for eid in kept_ids}

    for f_idx, meta in enumerate(edge_meta):
        u, v = meta["src"], meta["dst"]
        cu, cv = node_col[u], node_col[v]
        if u == v:
            continue
        u_cy = node_y[u] + ideal_node_h[u] / 2.0
        v_cy = node_y[v] + ideal_node_h[v] / 2.0
        if cu == cv:
            right_inc[u].append((v_cy, 0, meta["fid"], f_idx))
            right_inc[v].append((u_cy, 1, meta["fid"], f_idx))
        elif cu < cv:
            # Forward left -> right: incoming/forward gets 0 so bidirectional pairs stay parallel (upper=fwd, lower=rev)
            right_inc[u].append((v_cy, 0, meta["fid"], f_idx))
            left_inc[v].append((u_cy, 0, meta["fid"], f_idx))
        else:
            # Reverse right -> left
            left_inc[u].append((v_cy, 1, meta["fid"], f_idx))
            right_inc[v].append((u_cy, 1, meta["fid"], f_idx))

    port_y_src: dict[int, float] = {}
    port_y_dst: dict[int, float] = {}

    def _assign_side_ports(eid: str, items: list[tuple[float, int, str, int]], is_right_side: bool) -> None:
        if not items:
            return
        items.sort()
        total = len(items)
        ny, nh = node_y[eid], ideal_node_h[eid]
        if total == 1:
            ys = [ny + nh / 2.0]
        else:
            margin = min(22.0, nh * 0.24)
            span = max(12.0, nh - 2.0 * margin)
            ys = [ny + margin + (span * i) / (total - 1) for i in range(total)]
        for (_, _, _, f_idx), py in zip(items, ys):
            u, v = edge_meta[f_idx]["src"], edge_meta[f_idx]["dst"]
            cu, cv = node_col[u], node_col[v]
            if cu == cv:
                if u == eid and f_idx not in port_y_src:
                    port_y_src[f_idx] = py
                else:
                    port_y_dst[f_idx] = py
            elif is_right_side:
                if cu < cv and u == eid:
                    port_y_src[f_idx] = py
                else:
                    port_y_dst[f_idx] = py
            else:
                if cu < cv and v == eid:
                    port_y_dst[f_idx] = py
                else:
                    port_y_src[f_idx] = py

    for eid in sorted(kept_ids):
        _assign_side_ports(eid, left_inc[eid], is_right_side=False)
        _assign_side_ports(eid, right_inc[eid], is_right_side=True)

    # 10. Planar corridor & bypass routing + callout anchor assignment in ideal space.
    ideal_routes: dict[int, tuple[tuple[tuple[float, float], ...], float, float]] = {}

    # 10a. Self-loops
    for eid, f_indices in self_loops_by_node.items():
        nx, ny, nw, nh = node_x[eid], node_y[eid], ideal_node_w[eid], ideal_node_h[eid]
        for k, f_idx in enumerate(f_indices):
            loop_h = 24.0 + k * 26.0
            loop_w = 30.0 + k * 14.0
            p0 = (nx + nw * 0.68, ny)
            p1 = (nx + nw * 0.68, ny - loop_h)
            p2 = (nx + nw + loop_w, ny - loop_h)
            p3 = (nx + nw, ny + min(nh * 0.36, 30.0 + k * 12.0))
            pts = _simplify_orthogonal([p0, p1, p2, p3])
            ideal_routes[f_idx] = (pts, (p1[0] + p2[0]) / 2.0, p1[1] - 14.0)

    # 10b. Same-column vertical flows
    for c, f_indices in same_col_flows.items():
        if not f_indices:
            continue
        r_nodes = ranks[active_ranks[c]]
        outer_r = max(
            [node_x[e] + ideal_node_w[e] for e in r_nodes]
            + [b["x"] + b["w"] for b in ideal_boundaries if c in b["cols"] and b["cols"][-1] == c]
        )
        for k, f_idx in enumerate(f_indices):
            u, v = edge_meta[f_idx]["src"], edge_meta[f_idx]["dst"]
            sx, sy = node_x[u] + ideal_node_w[u], port_y_src[f_idx]
            tx, ty = node_x[v] + ideal_node_w[v], port_y_dst[f_idx]
            chan_x = outer_r + 28.0 + k * 24.0
            pts = _simplify_orthogonal([(sx, sy), (chan_x, sy), (chan_x, ty), (tx, ty)])
            ideal_routes[f_idx] = (pts, chan_x + edge_meta[f_idx]["card_w"] / 2.0 + 10.0, (sy + ty) / 2.0)

    # 10c. Adjacent-column corridor flows (planar non-crossing dogleg tracks + separated callout zone)
    for g, f_indices in corridor_flows.items():
        if not f_indices:
            continue
        cx0, cx1 = corridor_bounds[g]
        left_col_nodes = ranks[active_ranks[g]]
        right_col_nodes = ranks[active_ranks[g + 1]]
        max_l_deg = max((right_port_Count[e] for e in left_col_nodes), default=1)
        max_r_deg = max((left_port_Count[e] for e in right_col_nodes), default=1)
        max_cw = max(edge_meta[fi]["card_w"] for fi in f_indices)

        # Prepare left/right Y per corridor edge
        items_g: list[tuple[int, float, float, float, float, bool]] = []
        for fi in f_indices:
            u, v = edge_meta[fi]["src"], edge_meta[fi]["dst"]
            if node_col[u] < node_col[v]:
                xl, yl = node_x[u] + ideal_node_w[u], port_y_src[fi]
                xr, yr = node_x[v], port_y_dst[fi]
                fwd = True
            else:
                xl, yl = node_x[v] + ideal_node_w[v], port_y_dst[fi]
                xr, yr = node_x[u], port_y_src[fi]
                fwd = False
            items_g.append((fi, xl, yl, xr, yr, fwd))

        # Planar dogleg track order:
        # When callouts sit on the left horizontal leg (max_l_deg <= max_r_deg), vertical turns sit in the right zone:
        #   - going down (yl <= yr): smaller yl gets larger track_x so upper horizontal bypasses lower vertical
        #   - going up   (yl >  yr): larger yl gets larger track_x so lower horizontal bypasses upper vertical
        callouts_on_left = max_l_deg <= max_r_deg
        down_items = [it for it in items_g if it[2] <= it[4]]
        up_items = [it for it in items_g if it[2] > it[4]]

        if callouts_on_left:
            down_items.sort(key=lambda it: (-it[2], -it[4], it[0]))
            up_items.sort(key=lambda it: (it[2], it[4], it[0]))
            ordered_tracks = down_items + up_items
            callout_cx = cx0 + 18.0 + max_cw / 2.0
            t_start = max(cx0 + 34.0 + max_cw, cx1 - 20.0 - max(1, len(ordered_tracks)) * 20.0)
            t_end = cx1 - 20.0
        else:
            # Mirror image when left column is the fan-out hub and right column is spread out
            down_items.sort(key=lambda it: (it[4], it[2], it[0]))
            up_items.sort(key=lambda it: (-it[4], -it[2], it[0]))
            ordered_tracks = down_items + up_items
            callout_cx = cx1 - 18.0 - max_cw / 2.0
            t_start = cx0 + 20.0
            t_end = min(cx1 - 34.0 - max_cw, cx0 + 20.0 + max(1, len(ordered_tracks)) * 20.0)

        n_tr = len(ordered_tracks)
        for t_idx, (fi, xl, yl, xr, yr, fwd) in enumerate(ordered_tracks):
            if abs(yl - yr) < 1.5:
                pts_lr = [(xl, yl), (xr, yl)]
                lx, ly = (cx0 + cx1) / 2.0, yl
            else:
                tx_track = (
                    (t_start + t_end) / 2.0
                    if n_tr <= 1
                    else t_start + ((t_end - t_start) * t_idx) / (n_tr - 1)
                )
                pts_lr = [(xl, yl), (tx_track, yl), (tx_track, yr), (xr, yr)]
                if callouts_on_left:
                    lx, ly = callout_cx, yl
                else:
                    lx, ly = callout_cx, yr

            pts_dir = pts_lr if fwd else list(reversed(pts_lr))
            ideal_routes[fi] = (_simplify_orthogonal(pts_dir), lx, ly)

    # 10d. Multi-column skip flows routed cleanly above/below intermediate columns
    if skip_flows:
        all_top_y = min(
            [node_y[e] for e in kept_ids] + [b["y"] for b in ideal_boundaries],
            default=ideal_top_start,
        )
        all_bot_y = max(
            [node_y[e] + ideal_node_h[e] for e in kept_ids] + [b["y"] + b["h"] for b in ideal_boundaries],
            default=ideal_top_start + 120.0,
        )
        for s_idx, fi in enumerate(skip_flows):
            u, v = edge_meta[fi]["src"], edge_meta[fi]["dst"]
            cu, cv = node_col[u], node_col[v]
            sy, ty = port_y_src[fi], port_y_dst[fi]
            if cu < cv:
                sx, tx = node_x[u] + ideal_node_w[u], node_x[v]
                c_out = (corridor_bounds[cu][0] + corridor_bounds[cu][1]) / 2.0
                c_in = (corridor_bounds[cv - 1][0] + corridor_bounds[cv - 1][1]) / 2.0
            else:
                sx, tx = node_x[u], node_x[v] + ideal_node_w[v]
                c_out = (corridor_bounds[cu - 1][0] + corridor_bounds[cu - 1][1]) / 2.0
                c_in = (corridor_bounds[cv][0] + corridor_bounds[cv][1]) / 2.0

            lane_num = s_idx // 2
            bypass_y = (
                all_top_y - 26.0 - lane_num * 32.0
                if s_idx % 2 == 0
                else all_bot_y + 26.0 + lane_num * 32.0
            )
            pts = _simplify_orthogonal([(sx, sy), (c_out, sy), (c_out, bypass_y), (c_in, bypass_y), (c_in, ty), (tx, ty)])
            ideal_routes[fi] = (pts, (c_out + c_in) / 2.0, bypass_y)

    # 11. Deterministic callout collision guard against nodes, boundary headers, and earlier callouts.
    obstacles: list[tuple[float, float, float, float]] = []
    for eid in kept_ids:
        obstacles.append((
            node_x[eid] - 4.0,
            node_y[eid] - 4.0,
            node_x[eid] + ideal_node_w[eid] + 4.0,
            node_y[eid] + ideal_node_h[eid] + 4.0,
        ))
    for b in ideal_boundaries:
        obstacles.append((
            b["x"],
            b["y"],
            b["x"] + b["w"],
            b["y"] + b["header_height"] + 2.0,
        ))

    placed_callouts: list[tuple[float, float, float, float]] = []
    resolved_labels: dict[int, tuple[float, float]] = {}

    for f_idx in range(len(edge_meta)):
        pts, base_lx, base_ly = ideal_routes[f_idx]
        cw, ch = edge_meta[f_idx]["card_w"], edge_meta[f_idx]["card_h"]

        # Candidate positions: primary anchor, segment midpoints, then small vertical offsets.
        candidates: list[tuple[float, float]] = [(base_lx, base_ly)]
        for a, b_pt in zip(pts, pts[1:]):
            if math.hypot(b_pt[0] - a[0], b_pt[1] - a[1]) >= 30.0:
                candidates.append(((a[0] + b_pt[0]) / 2.0, (a[1] + b_pt[1]) / 2.0))
        for step in range(1, 10):
            dy = step * (ch + 6.0)
            candidates.append((base_lx, base_ly - dy))
            candidates.append((base_lx, base_ly + dy))

        chosen = (base_lx, base_ly)
        for cx_cand, cy_cand in candidates:
            rx0, ry0 = cx_cand - cw / 2.0, cy_cand - ch / 2.0
            rx1, ry1 = cx_cand + cw / 2.0, cy_cand + ch / 2.0
            if any(_rects_overlap(rx0, ry0, rx1, ry1, ox0, oy0, ox1, oy1, pad=2.0) for ox0, oy0, ox1, oy1 in obstacles):
                continue
            if any(_rects_overlap(rx0, ry0, rx1, ry1, px0, py0, px1, py1, pad=5.0) for px0, py0, px1, py1 in placed_callouts):
                continue
            chosen = (cx_cand, cy_cand)
            break

        placed_callouts.append((chosen[0] - cw / 2.0, chosen[1] - ch / 2.0, chosen[0] + cw / 2.0, chosen[1] + ch / 2.0))
        resolved_labels[f_idx] = chosen

    # 12. Compute exact bounding box of the entire diagram body and apply uniform affine fit if needed.
    all_xs: list[float] = []
    all_ys: list[float] = []
    for eid in kept_ids:
        all_xs.extend((node_x[eid], node_x[eid] + ideal_node_w[eid]))
        all_ys.extend((node_y[eid], node_y[eid] + ideal_node_h[eid]))
    for b in ideal_boundaries:
        all_xs.extend((b["x"], b["x"] + b["w"]))
        all_ys.extend((b["y"], b["y"] + b["h"]))
    for pts, _, _ in ideal_routes.values():
        for px, py in pts:
            all_xs.append(px)
            all_ys.append(py)
    for cx0, cy0, cx1, cy1 in placed_callouts:
        all_xs.extend((cx0, cx1))
        all_ys.extend((cy0, cy1))

    min_x = min(all_xs)
    max_x = max(all_xs)
    min_y = min(all_ys)
    max_y = max(all_ys)
    body_w = max(120.0, max_x - min_x)
    body_h = max(80.0, max_y - min_y)

    is_truncated = truncated_nodes > 0 or truncated_edges > 0
    header_band = min(72.0 if is_truncated else 52.0, max_h * 0.22)
    footer_band = min(52.0, max_h * 0.16)
    side_margin = min(32.0, max_w * 0.04)
    v_pad = min(20.0, max_h * 0.04)

    avail_w = max(80.0, float(max_w) - 2.0 * side_margin)
    avail_h = max(60.0, float(max_h) - header_band - footer_band - 2.0 * v_pad)
    scale = min(1.0, avail_w / body_w, avail_h / body_h)

    scaled_body_w = body_w * scale
    scaled_body_h = body_h * scale

    canvas_w = int(min(max_w, max(720 if max_w >= 720 else max_w, math.ceil(scaled_body_w + 2.0 * side_margin))))
    canvas_h = int(min(max_h, max(380 if max_h >= 380 else max_h, math.ceil(header_band + footer_band + 2.0 * v_pad + scaled_body_h))))

    offset_x = (float(canvas_w) - scaled_body_w) / 2.0 - min_x * scale
    usable_mid_h = max(scaled_body_h, float(canvas_h) - header_band - footer_band)
    offset_y = header_band + (usable_mid_h - scaled_body_h) / 2.0 - min_y * scale

    def _tx(val: float) -> float:
        return round(offset_x + val * scale, 4)

    def _ty(val: float) -> float:
        return round(offset_y + val * scale, 4)

    node_boxes_by_id: dict[str, NodeBox] = {}
    for r in active_ranks:
        for order_idx, eid in enumerate(ranks[r]):
            el = el_by_id[eid]
            node_boxes_by_id[eid] = NodeBox(
                id=eid,
                kind=_text(el.get("kind")) or "process",
                label=_clean_line(_text(el.get("name"))),
                x=_tx(node_x[eid]),
                y=_ty(node_y[eid]),
                width=round(ideal_node_w[eid] * scale, 4),
                height=round(ideal_node_h[eid] * scale, 4),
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

    boundary_boxes = tuple(
        BoundaryBox(
            id=b["id"],
            kind=b["kind"],
            label=b["label"],
            x=_tx(b["x"]),
            y=_ty(b["y"]),
            width=round(max(8.0, b["w"] * scale), 4),
            height=round(max(8.0, b["h"] * scale), 4),
            member_ids=b["members"],
            header_lines=b["header_lines"],
            header_height=round(b["header_height"] * scale, 4),
        )
        for b in sorted(ideal_boundaries, key=lambda item: item["id"])
    )

    edge_routes: list[EdgeRoute] = []
    for f_idx, meta in enumerate(edge_meta):
        pts, _, _ = ideal_routes[f_idx]
        lx, ly = resolved_labels[f_idx]
        scaled_pts = tuple((_tx(px), _ty(py)) for px, py in pts)
        edge_routes.append(
            EdgeRoute(
                id=meta["fid"],
                source=meta["src"],
                sink=meta["dst"],
                label=meta["label"],
                interaction=meta["interaction"],
                crosses_boundary=meta["crosses"],
                points=scaled_pts,
                label_x=_tx(lx),
                label_y=_ty(ly),
                stride_letters=meta["stride_letters"],
                threat_count=meta["threat_count"],
                callout_width=round(meta["card_w"] * scale, 4),
                callout_height=round(meta["card_h"] * scale, 4),
            )
        )

    return LayoutGraph(
        nodes=ordered_nodes,
        boundaries=boundary_boxes,
        edges=tuple(edge_routes),
        width=canvas_w,
        height=canvas_h,
        truncated_nodes=truncated_nodes,
        truncated_edges=truncated_edges,
        scale=round(scale, 6),
    )
