"""Deterministic STRIDE threat enumeration of the generated threat model (T-107, step ``threats.enumerate``).

Applies both flow-level and element-level STRIDE templates from ``threat-templates.json``, evaluates
corroborated mitigation evidence without promoting ``Basis.DECLARED`` claims, links threats to
assets, roles, assumptions and system pieces, and computes deterministic priority, precondition and
impact summaries.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from appsec_review.threat_model.assemble import Assembly, bounded_evidence
from appsec_review.threat_model.contract import (
    AssetSensitivity, Basis, BoundaryKind, Element, ElementKind, EvidenceRef, Fact, FactKind, Flow, Interaction,
    Limits, Mitigation, MitigationState, Stride, Threat, ThreatPriority, ThreatState, element_id,
)
from appsec_review.threat_model.reference import Reference
from appsec_review.threat_model.view import truncated_gap

THREAT_BOUND = "threats.max_threats"

_EXTERNAL_REPUDIATION_BOUNDARIES = frozenset({
    BoundaryKind.NETWORK, BoundaryKind.PRIVILEGE, BoundaryKind.SUPPLY_CHAIN,
})
_HIGH_RISK_INTERACTIONS = frozenset({
    Interaction.PROCESS_SPAWN,
    Interaction.CODE_LOAD,
    Interaction.DESERIALIZE,
    Interaction.DATASTORE_QUERY,
    Interaction.AUTH_VERIFY,
    Interaction.SECRET_READ,
    Interaction.PRIVILEGE_CHANGE,
})
_EXTERNAL_BOUNDARIES = frozenset({BoundaryKind.NETWORK, BoundaryKind.SUPPLY_CHAIN})
_STRIDE_IMPACT_PHRASES: Mapping[Stride, str] = {
    Stride.SPOOFING: "caller or peer identity spoofing",
    Stride.TAMPERING: "unauthorized state or payload tampering",
    Stride.REPUDIATION: "unattributed or deniable security-relevant actions",
    Stride.INFORMATION_DISCLOSURE: "unauthorized disclosure of sensitive data or internals",
    Stride.DENIAL_OF_SERVICE: "resource exhaustion or service degradation",
    Stride.ELEVATION_OF_PRIVILEGE: "unauthorized privilege or capability escalation",
}


def _norm(value: Any) -> str:
    return str(value).strip().lower().replace("-", "_").replace(" ", "_") if isinstance(value, str) else ""


def _evidence_path(ev: EvidenceRef) -> str | None:
    if ev.kind != "index_entity" or not ev.locator:
        return None
    return ev.locator.split(":", 1)[0]


def _top_segment(path: str) -> str:
    stripped = path.strip("/")
    return stripped.split("/", 1)[0] if "/" in stripped else ""


def _parse_stride_hints(raw: Any) -> frozenset[Stride]:
    by_val = {item.value: item for item in Stride}
    found: set[Stride] = set()
    items = (raw,) if isinstance(raw, (str, Stride)) else (raw or ())
    for item in items:
        if isinstance(item, Stride):
            found.add(item)
        elif (k := _norm(item)) in by_val:
            found.add(by_val[k])
    return frozenset(found)


def _parse_interaction_hints(raw: Any) -> frozenset[Interaction]:
    by_val = {item.value: item for item in Interaction}
    found: set[Interaction] = set()
    items = (raw,) if isinstance(raw, (str, Interaction)) else (raw or ())
    for item in items:
        if isinstance(item, Interaction):
            found.add(item)
        elif (k := _norm(item)) in by_val:
            found.add(by_val[k])
    return frozenset(found)


def _is_declared_only(fact: Fact) -> bool:
    if fact.basis is Basis.DECLARED:
        return True
    return bool(fact.evidence) and all(ev.basis is Basis.DECLARED for ev in fact.evidence)


def _evaluate_mitigation(
    *,
    stride: Stride,
    template_id: str,
    element_ids: tuple[str, ...],
    flow_ids: tuple[str, ...],
    threat_interactions: frozenset[Interaction],
    threat_evidence: tuple[EvidenceRef, ...],
    elements_by_id: Mapping[str, Element],
    process_count: int,
    hints: Sequence[Fact],
    ref_limit: int,
) -> tuple[Mitigation, tuple[Mapping[str, Any], ...]]:
    if not hints:
        return Mitigation(MitigationState.NOT_EXAMINED), ()

    elem_objs = [elements_by_id[eid] for eid in element_ids if eid in elements_by_id]
    elem_names = {e.name.lower() for e in elem_objs}
    elem_comps = {c for e in elem_objs for c in e.component_ids}
    elem_units = {
        u for e in elem_objs if isinstance(u := e.attributes.get("build_unit_id"), str) and u
    }
    threat_paths: set[str] = set()
    for ev in (*threat_evidence, *(ev for e in elem_objs for ev in e.evidence)):
        if (lp := _evidence_path(ev)) is not None:
            threat_paths.add(lp)
    for e in elem_objs:
        for attr_key in ("path", "artifact_path"):
            if isinstance(p := e.attributes.get(attr_key), str) and p:
                threat_paths.add(p)
    threat_prefixes = {_top_segment(p) for p in threat_paths if _top_segment(p)}

    pos_ev: list[EvidenceRef] = []
    partial_ev: list[EvidenceRef] = []
    gap_ev: list[EvidenceRef] = []
    control_map: dict[str, Mapping[str, Any]] = {}

    for fact in hints:
        if fact.kind is not FactKind.MITIGATION_HINT or not fact.evidence:
            continue
        attrs = fact.attributes
        target_id = attrs.get("element_id") or attrs.get("target_id") or attrs.get("flow_id")
        comp_id = attrs.get("component_id")
        unit_id = attrs.get("build_unit_id")
        hint_path = attrs.get("path")
        if not isinstance(hint_path, str) or not hint_path:
            hint_path = next((_evidence_path(ev) for ev in fact.evidence if _evidence_path(ev)), None)

        if isinstance(target_id, str) and target_id.strip():
            if target_id not in element_ids and target_id not in flow_ids and target_id.lower() not in elem_names:
                continue
        elif isinstance(comp_id, str) and comp_id.strip():
            if comp_id not in elem_comps and comp_id.lower() not in elem_names:
                continue
        elif isinstance(unit_id, str) and unit_id.strip():
            if unit_id not in elem_units:
                continue
        elif isinstance(hint_path, str) and hint_path.strip():
            h_top = _top_segment(hint_path)
            path_hit = (
                hint_path in threat_paths
                or (bool(h_top) and h_top in threat_prefixes)
                or (process_count <= 1 and not threat_prefixes)
            )
            if not path_hit:
                continue

        tmpl_hint = attrs.get("template_id") or attrs.get("template_hints")
        if tmpl_hint:
            tmpl_set = {tmpl_hint} if isinstance(tmpl_hint, str) else set(tmpl_hint)
            if template_id not in tmpl_set:
                continue

        s_hints = _parse_stride_hints(attrs.get("stride_hints"))
        i_hints = _parse_interaction_hints(attrs.get("interaction_hints"))
        if s_hints and stride not in s_hints:
            continue
        if i_hints and not bool(threat_interactions & i_hints):
            continue

        state_token = _norm(attrs.get("state_hint") or attrs.get("state") or "evidence_found")
        declared_only = _is_declared_only(fact)

        if state_token == "gap_identified":
            gap_ev.extend(fact.evidence)
        elif state_token == "partially_mitigated":
            if declared_only:
                continue
            partial_ev.extend(fact.evidence)
        elif state_token in {"evidence_found", "mitigated", "verified"}:
            if declared_only:
                continue
            pos_ev.extend(fact.evidence)
        else:
            continue

        ctrl_id = None
        for ctrl_key in ("control_id", "mitigation_kind"):
            ctrl = attrs.get(ctrl_key)
            if isinstance(ctrl, str) and ctrl.strip():
                ctrl_id = ctrl.strip()
                break
        if ctrl_id and ctrl_id not in control_map:
            rec: dict[str, Any] = {"control_id": ctrl_id}
            if isinstance(src := attrs.get("source"), str) and src.strip():
                rec["source"] = src.strip()
            if isinstance(summ := attrs.get("summary"), str) and summ.strip():
                rec["summary"] = summ.strip()
            control_map[ctrl_id] = rec

    sorted_controls = tuple(control_map[k] for k in sorted(control_map))
    if partial_ev or (pos_ev and gap_ev):
        merged = bounded_evidence((*partial_ev, *pos_ev, *gap_ev), ref_limit)
        return Mitigation(MitigationState.PARTIALLY_MITIGATED, merged), sorted_controls
    if gap_ev:
        return Mitigation(MitigationState.GAP_IDENTIFIED, bounded_evidence(gap_ev, ref_limit)), sorted_controls
    if pos_ev:
        return Mitigation(MitigationState.EVIDENCE_FOUND, bounded_evidence(pos_ev, ref_limit)), sorted_controls
    return Mitigation(MitigationState.NOT_FOUND_IN_EVIDENCE), ()


def _compute_priority(
    *,
    stride: Stride,
    flow_ids: tuple[str, ...],
    boundary_kinds: frozenset[BoundaryKind],
    interactions: frozenset[Interaction],
    sensitivities: frozenset[AssetSensitivity],
    mitigation_state: MitigationState,
) -> ThreatPriority:
    score = 0
    if boundary_kinds & _EXTERNAL_BOUNDARIES:
        score += 3 if flow_ids else 2
    elif boundary_kinds:
        score += 2 if flow_ids else 1

    if AssetSensitivity.RESTRICTED_SECRET in sensitivities:
        score += 2
    elif AssetSensitivity.CONFIDENTIAL in sensitivities:
        score += 1

    if interactions & _HIGH_RISK_INTERACTIONS:
        score += 2
    elif stride in {Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING} and interactions:
        score += 1

    if mitigation_state is MitigationState.GAP_IDENTIFIED:
        score += 2
    elif mitigation_state is MitigationState.EVIDENCE_FOUND:
        score -= 3

    if score >= 6:
        return ThreatPriority.PRIORITY_1_IMMEDIATE
    if score >= 4:
        return ThreatPriority.PRIORITY_2_ELEVATED
    if score >= 2:
        return ThreatPriority.PRIORITY_3_STANDARD
    return ThreatPriority.PRIORITY_4_BACKGROUND


def _build_precondition(
    *,
    element_names: Sequence[str],
    flow: Flow | None,
    boundary_names: Sequence[str],
    role_names: Sequence[str],
    interaction: Interaction | None,
) -> str:
    caller = role_names[0] if role_names else "Caller or peer"
    bdesc = boundary_names[0] if boundary_names else "trust boundary"
    if flow is not None:
        return f"{caller} sends or triggers {flow.interaction.value} traffic across {bdesc} involving {', '.join(element_names)}."
    if interaction is not None:
        return f"{caller} reaches {', '.join(element_names)} via {interaction.value} within {bdesc}."
    return f"{caller} interacts with {', '.join(element_names)} across or within {bdesc}."


def _build_impact_summary(
    *,
    stride: Stride,
    element_names: Sequence[str],
    asset_summaries: Sequence[tuple[str, tuple[str, ...]]],
) -> str:
    consequence = _STRIDE_IMPACT_PHRASES[stride]
    target_desc = ", ".join(element_names)
    if asset_summaries:
        aname, props = asset_summaries[0]
        prop_str = "/".join(props)
        return f"Unmitigated risk enables {consequence} on {target_desc}, threatening {prop_str} of {aname}."
    return f"Unmitigated risk enables {consequence} affecting {target_desc}."


def enumerate_threats(
    assembly: Assembly,
    reference: Reference,
    limits: Limits,
    *,
    unit_id: str = "threats.enumerate",
    emit_element_stride_threats: bool = True,
    mitigation_facts: Sequence[Fact] = (),
) -> tuple[tuple[Threat, ...], tuple[Mapping[str, Any], ...]]:
    """Enumerate deterministic flow and element STRIDE candidate threats, sorted by id."""
    boundaries_by_id = {b.id: b for b in assembly.boundaries}
    elements_by_id = {e.id: e for e in assembly.elements}
    actors_by_id = {a.id: a for a in assembly.actors}
    eps_by_proc: dict[str, set[str]] = {}
    for ep in assembly.entry_points:
        eps_by_proc.setdefault(ep.process, set()).add(ep.id)

    assets_by_holder: dict[str, list[Any]] = {}
    for asset in assembly.assets:
        for holder in asset.held_by:
            assets_by_holder.setdefault(holder, []).append(asset)

    flows_by_elem: dict[str, list[Flow]] = {e.id: [] for e in assembly.elements}
    for flow in assembly.flows:
        flows_by_elem.setdefault(flow.source, []).append(flow)
        if flow.target != flow.source:
            flows_by_elem.setdefault(flow.target, []).append(flow)

    elem_boundaries: dict[str, set[str]] = {e.id: set() for e in assembly.elements}
    for b in assembly.boundaries:
        for member in b.inside:
            if member in elem_boundaries:
                elem_boundaries[member].add(b.id)
    for flow in assembly.flows:
        for bid in flow.crosses:
            if bid in boundaries_by_id:
                elem_boundaries.setdefault(flow.source, set()).add(bid)
                elem_boundaries.setdefault(flow.target, set()).add(bid)
    for elem in assembly.elements:
        if elem.kind is ElementKind.DATA_STORE and not elem_boundaries[elem.id]:
            for flow in flows_by_elem.get(elem.id, ()):
                peer_id = flow.source if flow.target == elem.id else flow.target
                elem_boundaries[elem.id].update(elem_boundaries.get(peer_id, ()))

    process_count = sum(1 for e in assembly.elements if e.kind is ElementKind.PROCESS)
    examine_mitigations = len(mitigation_facts) > 0
    hint_facts = tuple(f for f in mitigation_facts if f.kind is FactKind.MITIGATION_HINT)

    def make_threat(
        *,
        identity: str,
        stride: Stride,
        template_id: str,
        title: str,
        question: str,
        element_ids: tuple[str, ...],
        flow_ids: tuple[str, ...],
        boundary_ids: tuple[str, ...],
        evidence: tuple[EvidenceRef, ...],
        obligations: tuple[str, ...],
        flow_obj: Flow | None,
        interactions: frozenset[Interaction],
    ) -> Threat:
        crosswalk = {key: list(values) for key, values in reference.crosswalk_for(template_id).items()}
        if examine_mitigations:
            mitigation, related_controls = _evaluate_mitigation(
                stride=stride,
                template_id=template_id,
                element_ids=element_ids,
                flow_ids=flow_ids,
                threat_interactions=interactions,
                threat_evidence=evidence,
                elements_by_id=elements_by_id,
                process_count=process_count,
                hints=hint_facts,
                ref_limit=limits.max_mitigation_refs_per_threat,
            )
        else:
            mitigation, related_controls = Mitigation(MitigationState.NOT_EXAMINED), ()

        matched_assets = sorted(
            {a.id: a for eid in element_ids for a in assets_by_holder.get(eid, ())}.values(),
            key=lambda a: a.id,
        )
        asset_ids = tuple(a.id for a in matched_assets)

        ep_candidates = set().union(*(eps_by_proc.get(eid, set()) for eid in element_ids)) if element_ids else set()
        b_set = frozenset(boundary_ids)
        e_set = frozenset(element_ids)
        role_objs = [
            r for r in assembly.roles
            if (set(r.boundary_ids) & b_set)
            or (set(r.allowed_entry_point_ids) & ep_candidates)
            or any(
                aid in actors_by_id and actors_by_id[aid].external_entity in e_set
                for aid in r.actor_ids
            )
        ]
        role_ids = tuple(sorted(r.id for r in role_objs))

        subj_scope = e_set | frozenset(flow_ids) | b_set | frozenset(asset_ids) | frozenset(role_ids)
        assumption_ids = tuple(sorted(
            asmp.id for asmp in assembly.assumptions if set(asmp.subject_ids) & subj_scope
        ))

        pids: set[str] = set()
        if flow_obj is not None:
            pids.update(flow_obj.piece_ids)
        if not pids:
            for eid in element_ids:
                if eid in elements_by_id:
                    pids.update(elements_by_id[eid].piece_ids)
        piece_ids = tuple(sorted(pids))

        b_kinds = frozenset(boundaries_by_id[bid].kind for bid in boundary_ids if bid in boundaries_by_id)
        sensitivities = frozenset(a.sensitivity for a in matched_assets)
        priority = _compute_priority(
            stride=stride,
            flow_ids=flow_ids,
            boundary_kinds=b_kinds,
            interactions=interactions,
            sensitivities=sensitivities,
            mitigation_state=mitigation.state,
        )
        elem_names = [elements_by_id[eid].name for eid in element_ids if eid in elements_by_id] or list(element_ids)
        b_names = [
            boundaries_by_id[bid].name or boundaries_by_id[bid].kind.value
            for bid in boundary_ids if bid in boundaries_by_id
        ]
        r_names = [r.name for r in sorted(role_objs, key=lambda x: x.id)]
        lead_interaction = flow_obj.interaction if flow_obj is not None else (
            min(interactions, key=lambda x: x.value) if interactions else None
        )
        precondition = _build_precondition(
            element_names=elem_names,
            flow=flow_obj,
            boundary_names=b_names,
            role_names=r_names,
            interaction=lead_interaction,
        )
        asset_summaries = [
            (a.name, tuple(p.value for p in a.cia_concerns))
            for a in matched_assets
        ]
        impact_summary = _build_impact_summary(
            stride=stride,
            element_names=elem_names,
            asset_summaries=asset_summaries,
        )

        return Threat(
            identity,
            ThreatState.CANDIDATE,
            stride,
            template_id,
            title,
            question,
            element_ids,
            flow_ids,
            boundary_ids,
            evidence,
            obligations,
            mitigation,
            related_controls,
            crosswalk,
            asset_ids=asset_ids,
            role_ids=role_ids,
            assumption_ids=assumption_ids,
            piece_ids=piece_ids,
            priority=priority,
            precondition=precondition,
            impact_summary=impact_summary,
        )

    threats: dict[str, Threat] = {}
    for flow in assembly.flows:
        direction = flow.attributes.get("direction")
        for boundary in flow.crosses:
            if boundary not in boundaries_by_id:
                continue
            for template in reference.templates_for(flow.interaction, boundaries_by_id[boundary].kind, direction):
                identity = element_id("threat", {"template": template.template_id, "flow": flow.id})
                threats[identity] = make_threat(
                    identity=identity,
                    stride=template.stride,
                    template_id=template.template_id,
                    title=template.title,
                    question=template.question,
                    element_ids=tuple(sorted({flow.source, flow.target})),
                    flow_ids=(flow.id,),
                    boundary_ids=flow.crosses,
                    evidence=flow.evidence,
                    obligations=template.obligations,
                    flow_obj=flow,
                    interactions=frozenset((flow.interaction,)),
                )

    if emit_element_stride_threats and assembly.boundaries:
        ref_limit = limits.max_evidence_refs_per_element
        for elem in assembly.elements:
            touching = flows_by_elem.get(elem.id, ())
            touching_interactions = frozenset(f.interaction for f in touching)
            if elem.kind is ElementKind.EXTERNAL_ENTITY:
                ext_bids = tuple(sorted({
                    bid for f in touching for bid in f.crosses
                    if bid in boundaries_by_id and boundaries_by_id[bid].kind in _EXTERNAL_REPUDIATION_BOUNDARIES
                }))
                if not ext_bids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.EXTERNAL_ENTITY, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=ext_bids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
            elif elem.kind is ElementKind.PROCESS:
                pbids = tuple(sorted(elem_boundaries.get(elem.id, set())))
                if not pbids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.PROCESS, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=pbids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
            elif elem.kind is ElementKind.DATA_STORE:
                sbids = tuple(sorted(elem_boundaries.get(elem.id, set())))
                if not sbids:
                    continue
                for etmpl in reference.element_templates_for(ElementKind.DATA_STORE, None):
                    identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                    threats[identity] = make_threat(
                        identity=identity,
                        stride=etmpl.stride,
                        template_id=etmpl.template_id,
                        title=etmpl.title,
                        question=etmpl.question,
                        element_ids=(elem.id,),
                        flow_ids=(),
                        boundary_ids=sbids,
                        evidence=elem.evidence,
                        obligations=etmpl.obligations,
                        flow_obj=None,
                        interactions=touching_interactions,
                    )
                for ix in sorted(touching_interactions, key=lambda x: x.value):
                    ix_templates = reference.element_templates_for(ElementKind.DATA_STORE, ix)
                    if not ix_templates:
                        continue
                    ix_flows = [f for f in touching if f.interaction is ix]
                    ix_ev = bounded_evidence((ev for f in ix_flows for ev in f.evidence), ref_limit)
                    for etmpl in ix_templates:
                        identity = element_id("threat", {"element": elem.id, "template": etmpl.template_id})
                        threats[identity] = make_threat(
                            identity=identity,
                            stride=etmpl.stride,
                            template_id=etmpl.template_id,
                            title=etmpl.title,
                            question=etmpl.question,
                            element_ids=(elem.id,),
                            flow_ids=(),
                            boundary_ids=sbids,
                            evidence=ix_ev,
                            obligations=etmpl.obligations,
                            flow_obj=None,
                            interactions=frozenset((ix,)),
                        )

    ordered = tuple(threats[identity] for identity in sorted(threats))
    if len(ordered) <= limits.max_threats:
        return ordered, ()
    return ordered[:limits.max_threats], (truncated_gap(THREAT_BOUND, limits.max_threats, unit_id=unit_id),)
