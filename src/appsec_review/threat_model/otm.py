"""Deterministic Open Threat Model (OTM v0.2.0) dictionary export (stdlib only)."""
from __future__ import annotations

import re
from typing import Any, Mapping

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.contract import Limits, canonical_sha256
from appsec_review.threat_model.layout import LayoutGraph, layout_dfd

OTM_VERSION = "0.2.0"
DEFAULT_TRUST_ZONE_ID = "tz:system-default"

_SLUG_UNSAFE_RE = re.compile(r"[^a-z0-9-]+")

BOUNDARY_TRUST_RATINGS: Mapping[str, int] = {
    "deployment_exposure": 15,
    "network": 25,
    "file_content": 30,
    "supply_chain": 35,
    "loaded_code": 40,
    "launch_environment": 45,
    "local_user": 50,
    "subsystem": 60,
    "process": 65,
    "storage": 75,
    "privilege": 85,
}

SENSITIVITY_BASE_SCORE: Mapping[str, int] = {
    "restricted_secret": 95,
    "confidential": 80,
    "internal": 55,
    "unclassified": 25,
}

PRIORITY_LIKELIHOOD_IMPACT: Mapping[str, tuple[int, int]] = {
    "priority_1_immediate": (85, 90),
    "priority_1_critical": (85, 90),
    "priority_2_elevated": (70, 75),
    "priority_3_standard": (50, 55),
    "priority_4_background": (30, 35),
}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _int_clean(value: Any) -> Any:
    """Convert any nested floats to rounded ints so ``contract.canonical`` has purely discrete values."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(round(value))
    if isinstance(value, Mapping):
        return {str(k): _int_clean(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_int_clean(v) for v in value]
    return value


def _piece_slug(piece: Mapping[str, Any], used: set[str]) -> str:
    raw = _text(piece.get("slug")).strip().lower() or _text(piece.get("id")).strip().lower()
    base = _SLUG_UNSAFE_RE.sub("-", raw).strip("-") or "piece"
    slug = base
    if slug in used:
        suffix = _text(piece.get("id")).split(":", 1)[-1][:8] or "dup"
        slug = f"{base}-{suffix}"
    used.add(slug)
    return slug


def _sorted_records(doc: Mapping[str, Any] | None, key: str) -> list[Mapping[str, Any]]:
    if not isinstance(doc, Mapping):
        return []
    items = [item for item in (doc.get(key) or ()) if isinstance(item, Mapping) and _text(item.get("id"))]
    return sorted(items, key=lambda item: _text(item.get("id")))


def _merged_records(primary: Mapping[str, Any], secondary: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    merged: dict[str, Mapping[str, Any]] = {}
    for item in _sorted_records(secondary, key):
        merged[_text(item.get("id"))] = item
    for item in _sorted_records(primary, key):
        merged[_text(item.get("id"))] = item
    return [merged[k] for k in sorted(merged)]


def _extract_cwes(crosswalk: Any) -> list[str]:
    if not isinstance(crosswalk, Mapping):
        return []
    found: set[str] = set()
    for key in ("cwe_families", "cwe", "cwes"):
        val = crosswalk.get(key)
        if isinstance(val, (list, tuple)):
            for item in val:
                if _text(item).strip():
                    found.add(_text(item).strip())
        elif _text(val).strip():
            found.add(_text(val).strip())
    return sorted(found)


def _asset_cia_scores(asset: Mapping[str, Any]) -> tuple[int, int, int, str]:
    sensitivity = _text(asset.get("sensitivity")) or "unclassified"
    base = SENSITIVITY_BASE_SCORE.get(sensitivity, 40)
    concerns = {_text(c) for c in (asset.get("cia_concerns") or ()) if _text(c)}
    if not concerns:
        return base, base, base, sensitivity
    low = max(10, base // 3)
    c_score = base if "confidentiality" in concerns else low
    i_score = base if "integrity" in concerns else low
    a_score = base if "availability" in concerns else low
    return c_score, i_score, a_score, sensitivity


def _collect_all_evidence(dfd: Mapping[str, Any], threat_model: Mapping[str, Any]) -> list[dict[str, Any]]:
    by_ref: dict[str, dict[str, Any]] = {}
    for doc in (dfd, threat_model):
        if not isinstance(doc, Mapping):
            continue
        for value in doc.values():
            if not isinstance(value, (list, tuple)):
                continue
            for item in value:
                if not isinstance(item, Mapping):
                    continue
                for ev in item.get("evidence") or ():
                    if isinstance(ev, Mapping) and _text(ev.get("ref")):
                        by_ref[_text(ev.get("ref"))] = _int_clean(ev)
                mit = item.get("mitigation")
                if isinstance(mit, Mapping):
                    for ev in mit.get("evidence") or ():
                        if isinstance(ev, Mapping) and _text(ev.get("ref")):
                            by_ref[_text(ev.get("ref"))] = _int_clean(ev)
    return [by_ref[k] for k in sorted(by_ref)]


def render_otm(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    result: Mapping[str, Any],
    limits: Limits,
    *,
    unit_id: str = "publication.render",
) -> tuple[dict[str, Any], tuple[Mapping[str, Any], ...]]:
    """Render Open Threat Model v0.2.0 dictionary and any diagram-truncation ``producer_gap``s."""
    origin = dfd.get("origin") if isinstance(dfd.get("origin"), Mapping) else (
        threat_model.get("origin") if isinstance(threat_model.get("origin"), Mapping) else {}
    )
    run_id = _text(origin.get("run_id")) or "unknown-run"
    snapshot = _text(origin.get("target_snapshot")) or "unknown-snapshot"

    elements = _sorted_records(dfd, "elements")
    flows = _sorted_records(dfd, "flows")
    boundaries = _sorted_records(dfd, "boundaries")
    pieces = _sorted_records(threat_model, "pieces")
    roles = _sorted_records(threat_model, "roles")
    assumptions = _sorted_records(threat_model, "assumptions")
    assets = _merged_records(threat_model, dfd, "assets")
    actors = _sorted_records(threat_model, "actors")
    entry_points = _sorted_records(threat_model, "entry_points")
    threats = _sorted_records(threat_model, "threats")

    # Layouts for diagram representations
    sys_layout = layout_dfd(dfd, threat_model, limits)
    gaps_by_id: dict[str, Mapping[str, Any]] = {}
    if sys_layout.truncated_nodes > 0 or sys_layout.truncated_edges > 0:
        gap = producer_gap(
            GapCode.TRUNCATED,
            f"OTM system diagram representation truncated {sys_layout.truncated_nodes} node(s) and {sys_layout.truncated_edges} edge(s)",
            unit_id=unit_id,
            scope_id="publication.otm_diagram",
        )
        gaps_by_id[str(gap["gap_id"])] = gap

    representations: list[dict[str, Any]] = [
        {
            "id": "system-dfd",
            "name": "System DFD",
            "type": "diagram",
            "size": {"width": int(sys_layout.width), "height": int(sys_layout.height)},
        }
    ]

    piece_slug_by_id: dict[str, str] = {}
    piece_layouts: dict[str, LayoutGraph] = {}
    used_slugs: set[str] = set()
    for piece in pieces:
        pid = _text(piece.get("id"))
        slug = _piece_slug(piece, used_slugs)
        piece_slug_by_id[pid] = slug
        rep_id = f"piece-{slug}"
        p_layout = layout_dfd(dfd, threat_model, limits, piece_id=pid)
        piece_layouts[rep_id] = p_layout
        if p_layout.truncated_nodes > 0 or p_layout.truncated_edges > 0:
            gap = producer_gap(
                GapCode.TRUNCATED,
                f"OTM piece diagram {rep_id} truncated {p_layout.truncated_nodes} node(s) and {p_layout.truncated_edges} edge(s)",
                unit_id=unit_id,
                scope_id=f"publication.otm_diagram.{slug}",
            )
            gaps_by_id[str(gap["gap_id"])] = gap
        representations.append(
            {
                "id": rep_id,
                "name": f"Piece: {_text(piece.get('name')) or slug}",
                "type": "diagram",
                "size": {"width": int(p_layout.width), "height": int(p_layout.height)},
            }
        )

    all_layouts: list[tuple[str, LayoutGraph]] = [("system-dfd", sys_layout)] + [
        (f"piece-{piece_slug_by_id[_text(p.get('id'))]}", piece_layouts[f"piece-{piece_slug_by_id[_text(p.get('id'))]}"])
        for p in pieces
    ]

    node_pos_by_rep: dict[str, dict[str, Any]] = {}
    boundary_pos_by_rep: dict[str, dict[str, Any]] = {}
    for rep_id, graph in all_layouts:
        for n in graph.nodes:
            node_pos_by_rep.setdefault(n.id, {})[rep_id] = {
                "representation": rep_id,
                "id": f"{rep_id}:{n.id}",
                "position": {"x": int(round(n.x)), "y": int(round(n.y))},
                "size": {"width": max(1, int(round(n.width))), "height": max(1, int(round(n.height)))},
            }
        for b in graph.boundaries:
            boundary_pos_by_rep.setdefault(b.id, {})[rep_id] = {
                "representation": rep_id,
                "id": f"{rep_id}:{b.id}",
                "position": {"x": int(round(b.x)), "y": int(round(b.y))},
                "size": {"width": max(1, int(round(b.width))), "height": max(1, int(round(b.height)))},
            }

    # Trust Zones
    trust_zones: list[dict[str, Any]] = [
        {
            "id": DEFAULT_TRUST_ZONE_ID,
            "name": "Default System Zone",
            "type": "system",
            "risk": {"trustRating": 50},
            "representations": [],
            "attributes": {"basis": "derived", "default": True},
        }
    ]
    primary_tz_for_element: dict[str, str] = {}
    for boundary in boundaries:
        bid = _text(boundary.get("id"))
        bkind = _text(boundary.get("kind")) or "network"
        bname = _text(boundary.get("name")).strip() or f"{bkind} boundary"
        rating = int(BOUNDARY_TRUST_RATINGS.get(bkind, 50))
        for member in sorted(_text(m) for m in (boundary.get("inside") or ()) if _text(m)):
            if member not in primary_tz_for_element:
                primary_tz_for_element[member] = bid
        b_reps = [boundary_pos_by_rep[bid][rep_id] for rep_id, _ in all_layouts if rep_id in boundary_pos_by_rep.get(bid, {})]
        trust_zones.append(
            {
                "id": bid,
                "name": bname,
                "type": bkind,
                "risk": {"trustRating": rating},
                "representations": b_reps,
                "attributes": {
                    "basis": _text(boundary.get("basis")) or "derived",
                    "evidence": _int_clean(list(boundary.get("evidence") or ())),
                },
            }
        )
    valid_tz_ids = {tz["id"] for tz in trust_zones}

    # Assets
    otm_assets: list[dict[str, Any]] = []
    assets_by_holder: dict[str, list[str]] = {}
    for asset in assets:
        aid = _text(asset.get("id"))
        aname = _text(asset.get("name")) or aid
        akind = _text(asset.get("asset_kind")) or "application_data"
        basis = _text(asset.get("basis")) or "derived"
        c_score, i_score, a_score, sensitivity = _asset_cia_scores(asset)
        holders = sorted({_text(h) for h in (asset.get("held_by") or ()) if _text(h)})
        for holder in holders:
            assets_by_holder.setdefault(holder, []).append(aid)
        otm_assets.append(
            {
                "id": aid,
                "name": aname,
                "description": f"{akind} (sensitivity={sensitivity}, basis={basis})",
                "risk": {
                    "confidentiality": c_score,
                    "integrity": i_score,
                    "availability": a_score,
                    "comment": sensitivity,
                },
                "attributes": {
                    "asset_kind": akind,
                    "sensitivity": sensitivity,
                    "basis": basis,
                    "held_by": holders,
                    **({"holders_incomplete": why} if (why := _text(asset.get("holders_incomplete"))) else {}),
                },
            }
        )
    valid_asset_ids = {a["id"] for a in otm_assets}

    # Threats & Mitigations
    otm_threats: list[dict[str, Any]] = []
    otm_mitigations: list[dict[str, Any]] = []
    threat_instances_by_element: dict[str, list[dict[str, Any]]] = {}
    threat_instances_by_flow: dict[str, list[dict[str, Any]]] = {}

    for threat in threats:
        tid = _text(threat.get("id"))
        title = _text(threat.get("title")) or tid
        question = _text(threat.get("question")) or title
        stride = _text(threat.get("stride")) or "tampering"
        prio = _text(threat.get("priority"))
        likelihood, impact = PRIORITY_LIKELIHOOD_IMPACT.get(prio, (50, 55))
        impact_comment = _text(threat.get("impact_summary")) or (prio or "unspecified")
        cwes = _extract_cwes(threat.get("crosswalk"))

        otm_threats.append(
            {
                "id": tid,
                "name": title,
                "description": question,
                "categories": [stride],
                "cwes": cwes,
                "risk": {
                    "likelihood": likelihood,
                    "impact": impact,
                    "comment": impact_comment,
                },
            }
        )

        mit = threat.get("mitigation") if isinstance(threat.get("mitigation"), Mapping) else {}
        mit_state = _text(mit.get("state")) or "not_examined"
        mit_ev = _int_clean(list(mit.get("evidence") or ()))
        raw_controls: set[str] = set()
        for c in threat.get("related_controls") or ():
            if isinstance(c, Mapping):
                label = _text(c.get("id")) or _text(c.get("control_id")) or _text(c.get("name")) or _text(c.get("title"))
                if label:
                    raw_controls.add(label)
            elif _text(c):
                raw_controls.add(_text(c))
        controls = sorted(raw_controls)
        evidenced_mitigated = mit_state == "evidence_found" and bool(mit_ev)

        mit_id = f"mit:{tid.split(':', 1)[-1]}"
        if evidenced_mitigated:
            risk_reduction = 80
            otm_threat_state = "mitigated"
            otm_mit_state = "implemented"
        elif mit_state == "partially_mitigated":
            risk_reduction = 0 if threat.get("control_assessments") else 40
            otm_threat_state = "exposed"
            otm_mit_state = "partially_implemented"
        elif mit_state == "gap_identified":
            risk_reduction = 0
            otm_threat_state = "exposed"
            otm_mit_state = "required"
        else:
            risk_reduction = 0
            otm_threat_state = "discovered"
            otm_mit_state = "required"

        mit_desc = _text(mit.get("summary")) or (
            f"state={mit_state}" + (f"; controls={', '.join(controls)}" if controls else "")
        )
        otm_mitigations.append(
            {
                "id": mit_id,
                "name": f"Mitigation status for {tid}",
                "description": mit_desc,
                "riskReduction": risk_reduction,
                "attributes": {
                    "state": mit_state,
                    "evidence": mit_ev,
                    "related_controls": controls,
                    "control_assessments": _int_clean(threat.get("control_assessments", [])),
                },
            }
        )

        inst = {
            "threat": tid,
            "state": otm_threat_state,
            "mitigations": [{"mitigation": mit_id, "state": otm_mit_state}],
        }
        for eid in sorted({_text(x) for x in (threat.get("element_ids") or ()) if _text(x)}):
            threat_instances_by_element.setdefault(eid, []).append(inst)
        for fid in sorted({_text(x) for x in (threat.get("flow_ids") or ()) if _text(x)}):
            threat_instances_by_flow.setdefault(fid, []).append(inst)

    # Piece membership lookup for element/flow tags
    element_piece_slugs: dict[str, set[str]] = {}
    flow_piece_slugs: dict[str, set[str]] = {}
    for piece in pieces:
        pid = _text(piece.get("id"))
        slug = piece_slug_by_id[pid]
        for eid in piece.get("element_ids") or ():
            if _text(eid):
                element_piece_slugs.setdefault(_text(eid), set()).add(slug)
        for fid in piece.get("flow_ids") or ():
            if _text(fid):
                flow_piece_slugs.setdefault(_text(fid), set()).add(slug)

    # Components
    otm_components: list[dict[str, Any]] = []
    component_ids: set[str] = set()
    for el in elements:
        eid = _text(el.get("id"))
        component_ids.add(eid)
        ekind = _text(el.get("kind")) or "process"
        ename = _text(el.get("name")) or eid
        tz_id = primary_tz_for_element.get(eid, DEFAULT_TRUST_ZONE_ID)
        if tz_id not in valid_tz_ids:
            tz_id = DEFAULT_TRUST_ZONE_ID

        held_assets = sorted(set(assets_by_holder.get(eid, ())) & valid_asset_ids)
        stored_assets = held_assets if ekind == "data_store" else []
        processed_assets = [] if ekind == "data_store" else held_assets

        slugs = set(element_piece_slugs.get(eid, set()))
        for pid in el.get("piece_ids") or ():
            if _text(pid) in piece_slug_by_id:
                slugs.add(piece_slug_by_id[_text(pid)])
        tags = sorted({f"basis:{_text(el.get('basis')) or 'derived'}", *(f"piece:{s}" for s in slugs)})

        c_reps = [node_pos_by_rep[eid][rep_id] for rep_id, _ in all_layouts if rep_id in node_pos_by_rep.get(eid, {})]
        otm_components.append(
            {
                "id": eid,
                "name": ename,
                "type": ekind,
                "parent": {"trustZone": tz_id},
                "representations": c_reps,
                "assets": {"processed": processed_assets, "stored": stored_assets},
                "threats": threat_instances_by_element.get(eid, []),
                "tags": tags,
            }
        )

    # Dataflows (preserving strict endpoint referential integrity)
    otm_dataflows: list[dict[str, Any]] = []
    for flow in flows:
        fid = _text(flow.get("id"))
        src = _text(flow.get("source"))
        dst = _text(flow.get("target"))
        if src not in component_ids or dst not in component_ids:
            continue
        interaction = _text(flow.get("interaction")) or "flow"
        fname = _text(flow.get("data")).strip() or f"{interaction} ({fid.split(':', 1)[-1][:8]})"
        flow_assets = sorted((set(assets_by_holder.get(src, ())) | set(assets_by_holder.get(dst, ()))) & valid_asset_ids)

        f_slugs = set(flow_piece_slugs.get(fid, set()))
        for pid in flow.get("piece_ids") or ():
            if _text(pid) in piece_slug_by_id:
                f_slugs.add(piece_slug_by_id[_text(pid)])
        crossed = sorted({_text(c) for c in (flow.get("crosses") or ()) if _text(c)})
        f_attrs = flow.get("attributes") if isinstance(flow.get("attributes"), Mapping) else {}
        f_cstate = _text(f_attrs.get("control_state")).strip()
        f_bctrls = [
            _int_clean(dict(bc))
            for bc in (f_attrs.get("boundary_controls") or ())
            if isinstance(bc, Mapping)
        ]
        tag_set = {
            f"interaction:{interaction}",
            f"basis:{_text(flow.get('basis')) or 'derived'}",
            *(f"crosses:{c}" for c in crossed),
            *(f"piece:{s}" for s in f_slugs),
        }
        if f_cstate:
            tag_set.add(f"controls:{f_cstate}")
        ftags = sorted(tag_set)

        df_entry: dict[str, Any] = {
            "id": fid,
            "name": fname,
            "source": src,
            "destination": dst,
            "bidirectional": False,
            "assets": flow_assets,
            "threats": threat_instances_by_flow.get(fid, []),
            "tags": ftags,
        }
        if f_cstate or f_bctrls:
            df_entry["attributes"] = {
                "control_state": f_cstate or "not_examined",
                "boundary_controls": f_bctrls,
            }
        otm_dataflows.append(df_entry)

    ordered_gaps = tuple(gaps_by_id[gid] for gid in sorted(gaps_by_id))
    result_gaps = [ _int_clean(g) for g in (result.get("gaps") or ()) if isinstance(g, Mapping) ]
    combined_gaps_by_id: dict[str, Any] = {}
    for g in (*result_gaps, *(_int_clean(g) for g in ordered_gaps)):
        key = _text(g.get("gap_id")) or f"{_text(g.get('code'))}:{_text(g.get('scope_id'))}:{_text(g.get('reason'))}"
        combined_gaps_by_id[key] = g

    ledger_rows = sorted(
        (_int_clean(r) for r in (result.get("input_ledger") or ()) if isinstance(r, Mapping)),
        key=lambda r: (_text(r.get("producer")), _text(r.get("output_kind"))),
    )
    unknowns = _merged_records(threat_model, dfd, "unknowns")
    terminal_status = _text(result.get("terminal_status")) or (
        "COMPLETED_WITH_GAPS" if combined_gaps_by_id else "SUCCEEDED"
    )

    otm_doc: dict[str, Any] = {
        "otmVersion": OTM_VERSION,
        "project": {
            "id": f"appsec-review:{run_id}",
            "name": f"appsec-review {run_id}",
            "description": f"Generated untrusted threat model for snapshot {snapshot}",
            "owner": "appsec-review (generated)",
            "attributes": {
                "origin": _int_clean(dict(origin)),
                "terminal_status": terminal_status,
                "supplied_documents": sorted({_text(d) for d in (threat_model.get("supplied_documents") or ()) if _text(d)}),
                "source_dfd_sha256": canonical_sha256(dfd),
                "source_tm_sha256": canonical_sha256(threat_model),
            },
        },
        "representations": representations,
        "trustZones": trust_zones,
        "components": otm_components,
        "dataflows": otm_dataflows,
        "assets": otm_assets,
        "threats": otm_threats,
        "mitigations": otm_mitigations,
        "x_appsec_review": {
            "roles": _int_clean(roles),
            "assumptions": _int_clean(assumptions),
            "pieces": _int_clean(pieces),
            "actors": _int_clean(actors),
            "entry_points": _int_clean(entry_points),
            "unknowns": _int_clean(unknowns),
            "gaps": [combined_gaps_by_id[k] for k in sorted(combined_gaps_by_id)],
            "input_ledger": ledger_rows,
            "evidence": _collect_all_evidence(dfd, threat_model),
        },
    }

    return otm_doc, ordered_gaps
