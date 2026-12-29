"""Deterministic Microsoft Threat Modeling Tool (.tm7) XML export (stdlib only)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping
import uuid
from xml.sax.saxutils import escape as _sax_escape

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.contract import Limits, canonical_sha256, priority_reasons, shown_assets
from appsec_review.threat_model.layout import LayoutGraph, layout_dfd

TM7_NAMESPACE = uuid.UUID("7b8e4f30-6b4d-4d91-9e1a-2c5f8a10b707")
NIL_GUID = "00000000-0000-0000-0000-000000000000"

MODEL_NS = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
ARRAYS_NS = "http://schemas.microsoft.com/2003/10/Serialization/Arrays"

_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_XML_ENTITIES = {'"': "&quot;", "'": "&apos;"}

STRIDE_LABELS: Mapping[str, str] = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information_disclosure": "Information Disclosure",
    "denial_of_service": "Denial of Service",
    "elevation_of_privilege": "Elevation of Privilege",
}

STRIDE_DESCRIPTIONS: Mapping[str, str] = {
    "spoofing": "Impersonating an identity, peer, or component.",
    "tampering": "Unauthorized modification of data in transit or at rest.",
    "repudiation": "Performing actions without verifiable audit attribution.",
    "information_disclosure": "Exposing confidential or sensitive information to unauthorized actors.",
    "denial_of_service": "Degrading or exhausting availability of a process, flow, or store.",
    "elevation_of_privilege": "Gaining capabilities or privileges beyond authorized trust boundaries.",
}

ELEMENT_GENERIC_TYPES: Mapping[str, tuple[str, str]] = {
    "process": ("GE.P", "StencilCircle"),
    "data_store": ("GE.DS", "StencilParallelLines"),
    "external_entity": ("GE.EI", "StencilRectangle"),
}

STANDARD_ELEMENTS: tuple[tuple[str, str, str], ...] = (
    ("GE.P", "Generic Process", "Process"),
    ("GE.DS", "Generic Data Store", "DataStore"),
    ("GE.EI", "Generic External Interactor", "ExternalInteractor"),
    ("GE.DF", "Generic Data Flow", "Connector"),
    ("GE.TB.B", "Generic Trust Border Boundary", "BorderBoundary"),
)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _esc(value: Any) -> str:
    cleaned = _XML_ILLEGAL_RE.sub("", _text(value))
    return _sax_escape(cleaned, _XML_ENTITIES)


def _esc_single_line(value: Any, max_len: int = 240) -> str:
    collapsed = " ".join(_XML_ILLEGAL_RE.sub("", _text(value)).split())
    if len(collapsed) > max_len:
        collapsed = collapsed[: max(1, max_len - 3)].rstrip() + "..."
    return _sax_escape(collapsed, _XML_ENTITIES)


def _guid(scope: str, identity: str) -> str:
    return str(uuid.uuid5(TM7_NAMESPACE, f"{scope}:{identity}"))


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


def _tmt_priority(priority: str | None) -> str:
    p = _text(priority).strip().lower()
    if p in {"priority_1_immediate", "priority_1_critical", "priority_2_elevated", "p1", "p2", "critical", "high"}:
        return "High"
    if p in {"priority_3_standard", "p3", "medium"}:
        return "Medium"
    if p in {"priority_4_background", "p4", "low"}:
        return "Low"
    return "Medium"


def _tmt_state(mitigation: Any) -> str:
    if not isinstance(mitigation, Mapping):
        return "NotStarted"
    state = _text(mitigation.get("state")).strip()
    evidence = mitigation.get("evidence") or ()
    if state == "evidence_found":
        return "Mitigated" if bool(evidence) else "NeedsInvestigation"
    if state in {"partially_mitigated", "gap_identified"}:
        return "NeedsInvestigation"
    return "NotStarted"


def _extract_cwe_list(crosswalk: Any) -> list[str]:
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


def _extract_owasp_asvs_list(crosswalk: Any) -> list[str]:
    if not isinstance(crosswalk, Mapping):
        return []
    found: set[str] = set()
    for key in ("asvs", "masvs", "top10_2025", "api_top10_2023", "owasp_asvs", "owasp"):
        val = crosswalk.get(key)
        if isinstance(val, (list, tuple)):
            for item in val:
                if _text(item).strip():
                    found.add(_text(item).strip())
        elif _text(val).strip():
            found.add(_text(val).strip())
    return sorted(found)


def _format_assumptions_meta(roles: list[Mapping[str, Any]], assumptions: list[Mapping[str, Any]]) -> str:
    parts: list[str] = []
    if roles:
        parts.append("Roles & Trust Levels:")
        for role in roles:
            rid = _text(role.get("id"))
            rname = _text(role.get("name")) or rid
            rkind = _text(role.get("kind")) or "unknown"
            trust = _text(role.get("trust_level")) or "unknown"
            basis = _text(role.get("basis")) or "derived"
            parts.append(f"- [{rid}] {rname} (kind={rkind}, trust_level={trust}, basis={basis})")
    if assumptions:
        if parts:
            parts.append("")
        parts.append("Security Assumptions:")
        for item in assumptions:
            aid = _text(item.get("id"))
            cat = _text(item.get("category")) or "general"
            state = _text(item.get("state")) or "unverified_static_scope"
            basis = _text(item.get("basis")) or "derived"
            stmt = " ".join(_text(item.get("statement")).split())
            guidance = " ".join(_text(item.get("validation_guidance")).split())
            line = f"- [{aid}] ({state}; basis={basis}; category={cat}) {stmt}"
            if guidance:
                line += f" | Validation: {guidance}"
            parts.append(line)
    return "\n".join(parts) if parts else "None recorded."


def _format_external_dependencies(
    elements: list[Mapping[str, Any]],
    supplied_documents: Iterable[Any],
) -> str:
    parts: list[str] = []
    externals = [el for el in elements if _text(el.get("kind")) == "external_entity"]
    if externals:
        parts.append("External Entities:")
        for ext in externals:
            parts.append(f"- [{_text(ext.get('id'))}] {_text(ext.get('name'))} (basis={_text(ext.get('basis'))})")
    docs = sorted({_text(d).strip() for d in supplied_documents if _text(d).strip()})
    if docs:
        if parts:
            parts.append("")
        parts.append("Supplied Documents (UNTRUSTED TARGET CLAIMS):")
        for doc_id in docs:
            parts.append(f"- {doc_id}")
    return "\n".join(parts) if parts else "None recorded."


def _render_surface_xml(
    *,
    surface_key: str,
    header: str,
    graph: LayoutGraph,
) -> list[str]:
    surface_guid = _guid("surface", surface_key)
    lines = [
        "    <DrawingSurfaceModel>",
        f"      <Guid>{surface_guid}</Guid>",
        f"      <Header>{_esc_single_line(header, 120)}</Header>",
        "      <Zoom>1</Zoom>",
        "      <Borders>",
    ]
    for node in graph.nodes:
        generic_type_id, border_type = ELEMENT_GENERIC_TYPES.get(node.kind, ("GE.P", "StencilCircle"))
        nguid = _guid(f"surface:{surface_key}:element", node.id)
        lines.extend([
            "        <Border>",
            f"          <Guid>{nguid}</Guid>",
            f"          <GenericTypeId>{generic_type_id}</GenericTypeId>",
            f"          <BorderType>{border_type}</BorderType>",
            f"          <Name>{_esc_single_line(node.label, 120)}</Name>",
            f"          <CanonicalId>{_esc_single_line(node.id, 80)}</CanonicalId>",
            f"          <Left>{int(round(node.x))}</Left>",
            f"          <Top>{int(round(node.y))}</Top>",
            f"          <Width>{max(1, int(round(node.width)))}</Width>",
            f"          <Height>{max(1, int(round(node.height)))}</Height>",
            "        </Border>",
        ])
    for boundary in graph.boundaries:
        bguid = _guid(f"surface:{surface_key}:boundary", boundary.id)
        lines.extend([
            "        <Border>",
            f"          <Guid>{bguid}</Guid>",
            "          <GenericTypeId>GE.TB.B</GenericTypeId>",
            "          <BorderType>BorderBoundary</BorderType>",
            f"          <Name>{_esc_single_line(boundary.label, 120)}</Name>",
            f"          <CanonicalId>{_esc_single_line(boundary.id, 80)}</CanonicalId>",
            f"          <Left>{int(round(boundary.x))}</Left>",
            f"          <Top>{int(round(boundary.y))}</Top>",
            f"          <Width>{max(1, int(round(boundary.width)))}</Width>",
            f"          <Height>{max(1, int(round(boundary.height)))}</Height>",
            "        </Border>",
        ])
    lines.append("      </Borders>")
    lines.append("      <Lines>")
    for edge in graph.edges:
        lguid = _guid(f"surface:{surface_key}:flow", edge.id)
        sguid = _guid(f"surface:{surface_key}:element", edge.source)
        tguid = _guid(f"surface:{surface_key}:element", edge.sink)
        sx, sy = edge.points[0] if edge.points else (0.0, 0.0)
        tx, ty = edge.points[-1] if edge.points else (0.0, 0.0)
        lines.extend([
            "        <Line>",
            f"          <Guid>{lguid}</Guid>",
            "          <GenericTypeId>GE.DF</GenericTypeId>",
            f"          <Name>{_esc_single_line(edge.label, 120)}</Name>",
            f"          <CanonicalId>{_esc_single_line(edge.id, 80)}</CanonicalId>",
            f"          <SourceGuid>{sguid}</SourceGuid>",
            f"          <TargetGuid>{tguid}</TargetGuid>",
            f"          <SourceX>{int(round(sx))}</SourceX>",
            f"          <SourceY>{int(round(sy))}</SourceY>",
            f"          <TargetX>{int(round(tx))}</TargetX>",
            f"          <TargetY>{int(round(ty))}</TargetY>",
            f"          <HandleX>{int(round(edge.label_x))}</HandleX>",
            f"          <HandleY>{int(round(edge.label_y))}</HandleY>",
            "        </Line>",
        ])
    lines.append("      </Lines>")
    lines.append("    </DrawingSurfaceModel>")
    return lines


def _kv_xml(key: str, value: str, indent: str = "          ") -> list[str]:
    return [
        f"{indent}<a:KeyValueOfstringstring>",
        f"{indent}  <a:Key>{_esc(key)}</a:Key>",
        f"{indent}  <a:Value>{_esc(value)}</a:Value>",
        f"{indent}</a:KeyValueOfstringstring>",
    ]


def render_tm7(
    dfd: Mapping[str, Any],
    threat_model: Mapping[str, Any],
    result: Mapping[str, Any],
    limits: Limits,
    *,
    unit_id: str = "publication.render",
) -> tuple[str, tuple[Mapping[str, Any], ...]]:
    """Export the generated DFD and STRIDE threat model to Microsoft TMT v7 XML (``.tm7``)."""
    origin = dfd.get("origin") if isinstance(dfd.get("origin"), Mapping) else (
        threat_model.get("origin") if isinstance(threat_model.get("origin"), Mapping) else {}
    )
    run_id = _text(origin.get("run_id")) or "unknown-run"
    attempt_id = _text(origin.get("attempt_id")) or "unknown-attempt"
    snapshot = _text(origin.get("target_snapshot")) or "unknown-snapshot"
    dfd_sha = canonical_sha256(dfd)
    tm_sha = canonical_sha256(threat_model)

    elements = _sorted_records(dfd, "elements")
    flows = _sorted_records(dfd, "flows")
    boundaries = _sorted_records(dfd, "boundaries")
    pieces = _sorted_records(threat_model, "pieces")
    roles = _sorted_records(threat_model, "roles")
    assumptions = _sorted_records(threat_model, "assumptions")
    assets = _merged_records(threat_model, dfd, "assets")
    all_threats = _sorted_records(threat_model, "threats")
    gaps_in_result = [g for g in (result.get("gaps") or ()) if isinstance(g, Mapping)]

    max_threats = max(1, int(limits.max_tm7_threats))
    kept_threats = all_threats[:max_threats]
    emitted_gaps: list[Mapping[str, Any]] = []
    if len(all_threats) > max_threats:
        omitted = len(all_threats) - max_threats
        emitted_gaps.append(
            producer_gap(
                GapCode.TRUNCATED,
                f"TM7 export omitted {omitted} threat(s) exceeding max_tm7_threats={max_threats}",
                unit_id=unit_id,
                scope_id="publication.max_tm7_threats",
            )
        )

    flows_by_id = {_text(f.get("id")): f for f in flows}
    sys_surface_key = "system"
    sys_surface_guid = _guid("surface", sys_surface_key)
    sys_layout = layout_dfd(dfd, threat_model, limits)

    unique_gap_keys = {
        _text(g.get("gap_id")) or f"{_text(g.get('code'))}:{_text(g.get('scope_id'))}:{_text(g.get('reason'))}"
        for g in (*gaps_in_result, *emitted_gaps)
    }
    high_level_desc = (
        f"GENERATED UNTRUSTED THREAT MODEL (appsec-review)\n"
        f"run_id: {run_id}\n"
        f"attempt_id: {attempt_id}\n"
        f"target_snapshot: {snapshot}\n"
        f"source_dfd_sha256: {dfd_sha}\n"
        f"source_tm_sha256: {tm_sha}\n"
        f"summary: elements={len(elements)}, flows={len(flows)}, boundaries={len(boundaries)}, "
        f"pieces={len(pieces)}, roles={len(roles)}, assumptions={len(assumptions)}, "
        f"assets={len(assets)}, threats={len(all_threats)} (exported={len(kept_threats)}), "
        f"gaps={len(unique_gap_keys)}"
    )
    assumptions_text = _format_assumptions_meta(roles, assumptions)
    ext_deps_text = _format_external_dependencies(elements, threat_model.get("supplied_documents") or ())
    tm_name = f"appsec-review {run_id}"

    lines: list[str] = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<ThreatModel xmlns="{MODEL_NS}" xmlns:i="{XSI_NS}">',
        "  <Version>4.3</Version>",
        "  <MetaInformation>",
        f"    <Assumptions>{_esc(assumptions_text)}</Assumptions>",
        "    <Contributors>appsec-review (generated, untrusted)</Contributors>",
        f"    <ExternalDependencies>{_esc(ext_deps_text)}</ExternalDependencies>",
        f"    <HighLevelSystemDescription>{_esc(high_level_desc)}</HighLevelSystemDescription>",
        "    <Owner />",
        "    <Reviewer />",
        f"    <ThreatModelName>{_esc_single_line(tm_name, 120)}</ThreatModelName>",
        "  </MetaInformation>",
        "  <DrawingSurfaceList>",
    ]

    lines.extend(_render_surface_xml(surface_key=sys_surface_key, header="System Overview", graph=sys_layout))
    for piece in pieces:
        pid = _text(piece.get("id"))
        pname = _text(piece.get("name")) or _text(piece.get("slug")) or pid
        piece_graph = layout_dfd(dfd, threat_model, limits, piece_id=pid)
        lines.extend(_render_surface_xml(surface_key=f"piece:{pid}", header=f"Piece: {pname}", graph=piece_graph))

    lines.append("  </DrawingSurfaceList>")
    lines.append(f'  <ThreatInstances xmlns:a="{ARRAYS_NS}">')

    referenced_templates: dict[str, tuple[str, str, str]] = {}
    for threat in kept_threats:
        tid = _text(threat.get("id"))
        tguid = _guid("threat", tid)
        stride_raw = _text(threat.get("stride"))
        category_label = STRIDE_LABELS.get(stride_raw, "Tampering")
        priority_raw = _text(threat.get("priority"))
        tmt_prio = _tmt_priority(priority_raw)
        mitigation = threat.get("mitigation") if isinstance(threat.get("mitigation"), Mapping) else {}
        tmt_state = _tmt_state(mitigation)

        t_flows = [_text(fid) for fid in (threat.get("flow_ids") or ()) if _text(fid)]
        t_elems = [_text(eid) for eid in (threat.get("element_ids") or ()) if _text(eid)]
        primary_fid = t_flows[0] if t_flows else ""
        if primary_fid and primary_fid in flows_by_id:
            f_rec = flows_by_id[primary_fid]
            flow_guid = _guid(f"surface:{sys_surface_key}:flow", primary_fid)
            src_guid = _guid(f"surface:{sys_surface_key}:element", _text(f_rec.get("source")))
            dst_guid = _guid(f"surface:{sys_surface_key}:element", _text(f_rec.get("target")))
        else:
            flow_guid = NIL_GUID
            src_guid = _guid(f"surface:{sys_surface_key}:element", t_elems[0]) if t_elems else NIL_GUID
            dst_guid = (
                _guid(f"surface:{sys_surface_key}:element", t_elems[1])
                if len(t_elems) > 1
                else src_guid
            )

        type_id = _text(threat.get("template_id")) or _text(threat.get("state")) or "generated"
        title = _text(threat.get("title")) or tid
        question = _text(threat.get("question"))
        precond = _text(threat.get("precondition"))
        impact = _text(threat.get("impact_summary"))

        desc_parts = [f"Question: {question}"] if question else []
        if precond:
            desc_parts.append(f"Precondition: {precond}")
        if impact:
            desc_parts.append(f"Impact: {impact}")
        full_description = " | ".join(desc_parts) or title

        mit_state = _text(mitigation.get("state")) or "not_examined"
        mit_summary = _text(mitigation.get("summary"))
        controls: list[str] = []
        for c in threat.get("related_controls") or ():
            if isinstance(c, Mapping):
                label = _text(c.get("id")) or _text(c.get("control_id")) or _text(c.get("name")) or _text(c.get("title"))
                if label:
                    controls.append(label)
            elif _text(c):
                controls.append(_text(c))
        mit_ev_refs = [
            f"{_text(ev.get('ref'))} ({_text(ev.get('locator'))})"
            for ev in (mitigation.get("evidence") or ())
            if isinstance(ev, Mapping) and _text(ev.get("ref"))
        ]
        t_ev_refs = [
            f"{_text(ev.get('ref'))} ({_text(ev.get('locator'))})"
            for ev in (threat.get("evidence") or ())
            if isinstance(ev, Mapping) and _text(ev.get("ref"))
        ]
        state_parts = [f"mitigation_state={mit_state}"]
        for row in threat.get("control_assessments", ()):
            expected = row["expected"]
            label = (f"{expected['requirement_id']}/{expected['failure_mode']}" if expected
                     else f"Unmapped ({row['unmapped_reason']})")
            state_parts.append(f"{label}: {row['state']}; "
                               f"{row['established'] or 'no threat-specific evidence'}; "
                               f"{row['supplier_role']}: {row['missing_fact']}")
        if mit_summary:
            state_parts.append(f"summary={mit_summary}")
        if controls:
            state_parts.append(f"related_controls={', '.join(sorted(controls))}")
        if mit_ev_refs:
            state_parts.append(f"mitigation_evidence={'; '.join(mit_ev_refs)}")
        if t_ev_refs:
            state_parts.append(f"threat_evidence={'; '.join(t_ev_refs)}")
        state_info = " | ".join(state_parts)

        cwes = ", ".join(_extract_cwe_list(threat.get("crosswalk")))
        owasp_asvs = ", ".join(_extract_owasp_asvs_list(threat.get("crosswalk")))
        t_roles = ", ".join(sorted(_text(r) for r in (threat.get("role_ids") or ()) if _text(r)))
        t_assumptions = ", ".join(sorted(_text(a) for a in (threat.get("assumption_ids") or ()) if _text(a)))
        t_assets = ", ".join(shown_assets(threat))
        t_pieces = ", ".join(sorted(_text(p) for p in (threat.get("piece_ids") or ()) if _text(p)))
        flow_bctrl_parts: list[str] = []
        for fid in t_flows:
            f_attrs = (flows_by_id.get(fid) or {}).get("attributes")
            if not isinstance(f_attrs, Mapping):
                continue
            f_cstate = _text(f_attrs.get("control_state")).strip()
            if f_cstate:
                flow_bctrl_parts.append(f"{fid}: state={f_cstate}")
            for bc in f_attrs.get("boundary_controls") or ():
                if not isinstance(bc, Mapping):
                    continue
                bc_id = _text(bc.get("control_id")).strip()
                bc_st = _text(bc.get("state")).strip()
                bc_sum = _text(bc.get("summary")).strip()
                if bc_id:
                    entry = f"{bc_id} [{bc_st}]" if bc_st else bc_id
                    if bc_sum:
                        entry = f"{entry}: {bc_sum}"
                    flow_bctrl_parts.append(entry)
        t_boundary_controls = "; ".join(flow_bctrl_parts)

        if type_id not in referenced_templates:
            referenced_templates[type_id] = (category_label, title, question or full_description)

        lines.extend([
            "    <a:KeyValueOfstringThreatpc_P0_PhOB>",
            f"      <a:Key>{tguid}</a:Key>",
            "      <a:Value>",
            f"        <Category>{_esc(category_label)}</Category>",
            f"        <DrawingSurfaceGuid>{sys_surface_guid}</DrawingSurfaceGuid>",
            f"        <FlowGuid>{flow_guid}</FlowGuid>",
            f"        <Id>{_esc_single_line(tid, 80)}</Id>",
            f"        <Priority>{tmt_prio}</Priority>",
            f"        <SourceGuid>{src_guid}</SourceGuid>",
            f"        <State>{tmt_state}</State>",
            f"        <TargetGuid>{dst_guid}</TargetGuid>",
            f"        <Title>{_esc_single_line(title, 200)}</Title>",
            f"        <TypeId>{_esc_single_line(type_id, 120)}</TypeId>",
            "        <Upgraded>false</Upgraded>",
            "        <Properties>",
            *_kv_xml("Title", title),
            *_kv_xml("UserThreatCategory", category_label),
            *_kv_xml("UserThreatShortDescription", question or title),
            *_kv_xml("UserThreatDescription", full_description),
            *_kv_xml("StateInformation", state_info),
            *_kv_xml("Priority", priority_raw or "unspecified"),
            *_kv_xml("Why this priority", priority_reasons(threat)),
            *_kv_xml("CWE", cwes),
            *_kv_xml("OWASP_ASVS", owasp_asvs),
            *_kv_xml("Roles", t_roles),
            *_kv_xml("Assumptions", t_assumptions),
            *_kv_xml("Assets", t_assets),
            *_kv_xml("Pieces", t_pieces),
            *_kv_xml("BoundaryControls", t_boundary_controls),
            "        </Properties>",
            "      </a:Value>",
            "    </a:KeyValueOfstringThreatpc_P0_PhOB>",
        ])

    lines.append("  </ThreatInstances>")
    lines.append("  <KnowledgeBase>")
    lines.append("    <ThreatCategories>")
    for stride_key, stride_name in STRIDE_LABELS.items():
        lines.extend([
            "      <ThreatCategory>",
            f"        <Id>{_esc(stride_key)}</Id>",
            f"        <Name>{_esc(stride_name)}</Name>",
            f"        <ShortDescription>{_esc(STRIDE_DESCRIPTIONS[stride_key])}</ShortDescription>",
            "      </ThreatCategory>",
        ])
    lines.append("    </ThreatCategories>")
    lines.append("    <StandardElements>")
    for elem_id, elem_name, shape_kind in STANDARD_ELEMENTS:
        lines.extend([
            "      <StandardElement>",
            f"        <Id>{elem_id}</Id>",
            f"        <Name>{elem_name}</Name>",
            f"        <Shape>{shape_kind}</Shape>",
            "      </StandardElement>",
        ])
    lines.append("    </StandardElements>")
    lines.append("    <ThreatTypes>")
    for type_id in sorted(referenced_templates):
        cat_name, short_title, desc = referenced_templates[type_id]
        lines.extend([
            "      <ThreatType>",
            f"        <Id>{_esc_single_line(type_id, 120)}</Id>",
            f"        <Category>{_esc(cat_name)}</Category>",
            f"        <ShortTitle>{_esc_single_line(short_title, 160)}</ShortTitle>",
            f"        <Description>{_esc(desc)}</Description>",
            "      </ThreatType>",
        ])
    lines.append("    </ThreatTypes>")
    lines.append("  </KnowledgeBase>")
    lines.append("</ThreatModel>")

    return "\n".join(lines) + "\n", tuple(emitted_gaps)
