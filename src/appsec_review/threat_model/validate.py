"""Citation resolution and document validation of the generated threat model (T-107).

Design: docs/architecture/dfd-and-threat-model-generation.md sections 6.4, 7 and 11. Both functions
are pure: the caller supplies ``resolves``, the only thing here that knows the accepted evidence.

``resolve_citations`` (step ``validation.resolve_citations``) asks once per distinct reference. A
record keeps the references that resolve. An element, flow, entry point, actor or threat left with
none is removed and demoted to a ``citation_unresolved`` unknown with a ``location_unresolved`` gap
scoped to its former id. Removal then cascades, and the cascaded records are counted in the reason
of the gap that caused them (the smallest causing id when there are several), not reported as gaps:

- a flow with a removed endpoint is removed;
- a derived element (external entity, data store) whose flows are all removed is removed;
- a boundary keeps its existing members and the evidence of its surviving crossing flows, and is
  removed when no crossing flow survives. A boundary is derived, so it is never demoted directly;
- entry points of a removed process and actors of a removed external entity are removed;
- a threat with a removed flow is removed;
- an unknown about a removed record is dropped, the demotion unknown replaces it.

``validate_documents`` checks the plain published forms before publication and raises ``ValueError``
naming the first violation. A violation rejects the attempt; nothing is repaired.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Mapping, Sequence

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model import schemas
from appsec_review.threat_model.assemble import Assembly, bounded_evidence
from appsec_review.threat_model.codec import boundary_evidence
from appsec_review.threat_model.contract import (
    Basis, BoundaryKind, ControlAssessmentState, ElementKind, EvidenceRef, Flow, Mitigation, MitigationState,
    Threat, UnknownKind, unknown,
)
from appsec_review.threat_model.control_places import failure_note
from appsec_review.threat_model.threats import without_failure

_EVIDENCED_STATES = frozenset({
    MitigationState.EVIDENCE_FOUND, MitigationState.PARTIALLY_MITIGATED, MitigationState.GAP_IDENTIFIED,
})


def resolve_citations(assembly: Assembly, threats: Sequence[Threat], resolves: Callable[[EvidenceRef], bool], *,
                      unit_id: str = "validation.resolve_citations"
                      ) -> tuple[Assembly, tuple[Threat, ...], tuple[Mapping[str, Any], ...]]:
    """The assembly and threats with only resolving citations, and the gaps of the demoted records."""
    records = (
        *assembly.elements, *assembly.flows, *assembly.boundaries, *assembly.entry_points, *assembly.actors,
        *assembly.assets, *assembly.roles, *assembly.assumptions, *assembly.pieces, *threats,
    )
    cited: dict[str, EvidenceRef] = {}
    for record in records:
        mitigation = record.mitigation.evidence if isinstance(record, Threat) else ()
        context = boundary_evidence(record) if isinstance(record, Flow) else ()
        for item in (*record.evidence, *mitigation, *context):
            cited.setdefault(item.ref, item)
    resolved = {ref.ref for ref in sorted(cited.values(), key=lambda r: (r.publication.sha256, r.ref)) if resolves(ref)}

    def kept(record: Any) -> tuple[EvidenceRef, ...]:
        return tuple(item for item in record.evidence if item.ref in resolved)

    had_crossing = {bid for flow in assembly.flows for bid in flow.crosses}

    # Direct demotions: primary records (and explicitly evidenced/flow records) whose own citations all
    # failed. Derived projections (crossing boundaries, derived assets/roles/assumptions, pieces and
    # element-only STRIDE threats) cascade from removed parents first and demote directly only if their
    # parents survived while their own citations all failed.
    cause: dict[str, str] = {}
    citations: dict[str, int] = {}
    non_derived_boundaries = tuple(b for b in assembly.boundaries if b.id not in had_crossing and b.inside)
    non_derived_extras = tuple(
        r for r in (*assembly.assets, *assembly.roles, *assembly.assumptions) if r.basis is not Basis.DERIVED
    )
    flow_threats_all = tuple(t for t in threats if t.flow_ids)
    for record in (
        *assembly.elements, *assembly.flows, *non_derived_boundaries, *assembly.entry_points, *assembly.actors,
        *non_derived_extras, *flow_threats_all,
    ):
        if not kept(record):
            cause[record.id], citations[record.id] = record.id, len(record.evidence)

    def cascade(identity: str, causes: Sequence[str]) -> None:
        found = sorted(cause[item] for item in causes if item in cause)
        if identity not in cause and found:
            cause[identity] = found[0]

    for flow in assembly.flows:
        cascade(flow.id, (flow.source, flow.target))
    for element in assembly.elements:
        touching = [flow.id for flow in assembly.flows if element.id in (flow.source, flow.target)]
        if element.kind is not ElementKind.PROCESS and touching and all(item in cause for item in touching):
            cascade(element.id, touching)
    for boundary in assembly.boundaries:
        crossing = [flow.id for flow in assembly.flows if boundary.id in flow.crosses]
        if boundary.id in had_crossing:
            if all(item in cause for item in crossing):
                cascade(boundary.id, crossing)
        elif boundary.inside and all(item in cause for item in boundary.inside):
            cascade(boundary.id, boundary.inside)
    for entry_point in assembly.entry_points:
        cascade(entry_point.id, (entry_point.process,))
    for actor in assembly.actors:
        cascade(actor.id, (actor.external_entity,))
    for asset in assembly.assets:
        if asset.held_by and all(item in cause for item in asset.held_by):
            cascade(asset.id, asset.held_by)
    for role in assembly.roles:
        links = (*role.actor_ids, *role.allowed_entry_point_ids, *role.boundary_ids)
        if links and all(item in cause for item in links):
            cascade(role.id, links)
    for assumption in assembly.assumptions:
        if assumption.subject_ids and all(item in cause for item in assumption.subject_ids):
            cascade(assumption.id, assumption.subject_ids)
    for threat in threats:
        if threat.flow_ids:
            cascade(threat.id, threat.flow_ids)
        else:
            cascade(threat.id, threat.element_ids)
    for piece in assembly.pieces:
        if piece.element_ids and all(item in cause for item in piece.element_ids):
            cascade(piece.id, piece.element_ids)

    # Safety net: any remaining derived record whose parents survived but whose own citations all failed
    # is demoted directly so no published record ever carries empty evidence_refs.
    for record in (
        *assembly.assets, *assembly.roles, *assembly.assumptions,
        *(t for t in threats if not t.flow_ids), *assembly.pieces,
    ):
        if record.id not in cause and not kept(record):
            cause[record.id], citations[record.id] = record.id, len(record.evidence)
    for threat in threats:
        if not threat.flow_ids:
            cascade(threat.id, threat.element_ids)
    for piece in assembly.pieces:
        if piece.element_ids and all(item in cause for item in piece.element_ids):
            cascade(piece.id, piece.element_ids)

    elements_raw = [replace(item, evidence=kept(item)) for item in assembly.elements if item.id not in cause]
    existing = {item.id for item in elements_raw}
    gaps = []
    flows_raw = []
    for flow in assembly.flows:
        if flow.id in cause:
            continue
        attrs = flow.attributes
        if attrs.get("control_state") == "context_only":
            before = attrs["boundary_controls"]
            after = tuple(item for item in before if item["evidence"]["ref"] in resolved)
            if len(before) != len(after):
                gaps.append(producer_gap(GapCode.LOCATION_UNRESOLVED, "Unresolved boundary observations omitted.",
                                         unit_id=unit_id, scope_id=flow.id))
            attrs = {**attrs, "boundary_controls": after}
        flows_raw.append(replace(flow, evidence=kept(flow), attributes=attrs))
    boundaries = []
    for boundary in assembly.boundaries:
        if boundary.id in had_crossing:
            crossing = [flow for flow in flows_raw if boundary.id in flow.crosses]
            if boundary.id in cause or not crossing:
                cause.setdefault(boundary.id, "")  # never crossed: removed, caused by no demotion
                continue
            surviving = {item.ref for flow in crossing for item in flow.evidence}
            evidence = tuple(item for item in kept(boundary) if item.ref in surviving) or bounded_evidence(
                (item for flow in crossing for item in flow.evidence), len(boundary.evidence))
            boundaries.append(replace(boundary, evidence=evidence,
                                      inside=tuple(item for item in boundary.inside if item in existing)))
        else:
            inside = tuple(item for item in boundary.inside if item in existing)
            if boundary.id in cause or not inside:
                cause.setdefault(boundary.id, "")
                continue
            boundaries.append(replace(boundary, evidence=kept(boundary), inside=inside))
    present = {item.id for item in boundaries}
    flows_raw = [replace(flow, crosses=tuple(item for item in flow.crosses if item in present)) for flow in flows_raw]
    flow_ids = {item.id for item in flows_raw}
    entry_points = tuple(replace(item, evidence=kept(item)) for item in assembly.entry_points if item.id not in cause)
    entry_point_ids = {item.id for item in entry_points}
    actors = tuple(replace(item, evidence=kept(item)) for item in assembly.actors if item.id not in cause)
    actor_ids = {item.id for item in actors}
    assets = tuple(
        replace(item, evidence=kept(item), held_by=tuple(member for member in item.held_by if member in existing))
        for item in assembly.assets if item.id not in cause
    )
    asset_ids = {item.id for item in assets}
    roles_raw = [
        replace(
            item, evidence=kept(item),
            actor_ids=tuple(aid for aid in item.actor_ids if aid in actor_ids),
            allowed_entry_point_ids=tuple(eid for eid in item.allowed_entry_point_ids if eid in entry_point_ids),
            boundary_ids=tuple(bid for bid in item.boundary_ids if bid in present),
        )
        for item in assembly.roles if item.id not in cause
    ]
    role_ids = {item.id for item in roles_raw}
    known_subjects = existing | flow_ids | present | entry_point_ids | actor_ids | asset_ids | role_ids
    assumptions_raw = [
        replace(item, evidence=kept(item),
                subject_ids=tuple(sid for sid in item.subject_ids if sid in known_subjects))
        for item in assembly.assumptions if item.id not in cause
    ]
    assumption_ids = {item.id for item in assumptions_raw}

    remaining_raw = []
    for threat in threats:
        if threat.id in cause:
            continue
        found = tuple(item for item in threat.mitigation.evidence if item.ref in resolved)
        assessments = threat.control_assessments
        if assessments and found != threat.mitigation.evidence:
            assessments = tuple(
                row if row.expected is None or set(row.evidence_refs) <= resolved else
                replace(row, state=ControlAssessmentState.CANNOT_VERIFY, established=None, evidence_refs=(),
                        missing_fact=f"{failure_note(row.missing_fact)}Supply resolving evidence for "
                                     f"{row.expected.requirement_id} on this operation. " + " ".join(threat.obligations))
                for row in assessments)
            credited = {key for row in threat.control_assessments for key in row.evidence_refs}
            surviving = {key for row in assessments for key in row.evidence_refs}
            failures = {item.ref for item in found if item.ref not in credited}
            found = tuple(item for item in found if item.ref in surviving | failures)
            if failures:
                mitigation = Mitigation(MitigationState.GAP_IDENTIFIED, found)
            else:
                mitigation = (Mitigation(MitigationState.PARTIALLY_MITIGATED, found) if found
                              else Mitigation(MitigationState.NOT_FOUND_IN_EVIDENCE))
                if threat.mitigation.state is MitigationState.GAP_IDENTIFIED:
                    threat, assessments = without_failure(threat, assessments)
            gaps.append(producer_gap(GapCode.LOCATION_UNRESOLVED,
                                     "A scoped control assessment lost a required citation.",
                                     unit_id=unit_id, scope_id=threat.id))
        elif found == threat.mitigation.evidence:
            mitigation = threat.mitigation
        elif found:
            state = threat.mitigation.state if threat.mitigation.state in _EVIDENCED_STATES else MitigationState.EVIDENCE_FOUND
            mitigation = Mitigation(state, found)
        else:
            mitigation = Mitigation(MitigationState.NOT_EXAMINED)
        remaining_raw.append(replace(
            threat, evidence=kept(threat), mitigation=mitigation, control_assessments=assessments,
            boundary_ids=tuple(item for item in threat.boundary_ids if item in present),
            asset_ids=tuple(item for item in threat.asset_ids if item in asset_ids),
            relevant_asset_count=sum(item in asset_ids for item in threat.asset_ids[:threat.relevant_asset_count]),
            role_ids=tuple(item for item in threat.role_ids if item in role_ids),
            assumption_ids=tuple(item for item in threat.assumption_ids if item in assumption_ids),
        ))
    threat_ids = {item.id for item in remaining_raw}

    pieces = tuple(
        replace(
            item, evidence=kept(item),
            element_ids=tuple(eid for eid in item.element_ids if eid in existing),
            flow_ids=tuple(fid for fid in item.flow_ids if fid in flow_ids),
            boundary_ids=tuple(bid for bid in item.boundary_ids if bid in present),
            entry_point_ids=tuple(eid for eid in item.entry_point_ids if eid in entry_point_ids),
            asset_ids=tuple(aid for aid in item.asset_ids if aid in asset_ids),
            role_ids=tuple(rid for rid in item.role_ids if rid in role_ids),
            assumption_ids=tuple(aid for aid in item.assumption_ids if aid in assumption_ids),
            threat_ids=tuple(tid for tid in item.threat_ids if tid in threat_ids),
        )
        for item in assembly.pieces if item.id not in cause
    )
    piece_ids = {item.id for item in pieces}

    elements = tuple(
        item if all(pid in piece_ids for pid in item.piece_ids)
        else replace(item, piece_ids=tuple(pid for pid in item.piece_ids if pid in piece_ids))
        for item in elements_raw
    )
    flows = tuple(
        item if all(pid in piece_ids for pid in item.piece_ids)
        else replace(item, piece_ids=tuple(pid for pid in item.piece_ids if pid in piece_ids))
        for item in flows_raw
    )
    roles = tuple(
        item if all(pid in piece_ids for pid in item.piece_ids)
        else replace(item, piece_ids=tuple(pid for pid in item.piece_ids if pid in piece_ids))
        for item in roles_raw
    )
    assumptions = tuple(
        item if all(pid in piece_ids for pid in item.piece_ids)
        else replace(item, piece_ids=tuple(pid for pid in item.piece_ids if pid in piece_ids))
        for item in assumptions_raw
    )
    remaining = tuple(
        item if all(pid in piece_ids for pid in item.piece_ids)
        else replace(item, piece_ids=tuple(pid for pid in item.piece_ids if pid in piece_ids))
        for item in remaining_raw
    )

    unknowns = {item.id: item for item in assembly.unknowns if not any(subject in cause for subject in item.subject_ids)}
    for identity in sorted(citations):
        count = citations[identity]
        cascaded = sum(1 for removed, by in cause.items() if by == identity and removed != identity)
        demoted = unknown(UnknownKind.CITATION_UNRESOLVED,
                          f"{identity} was removed from the model: none of its {count} citations resolved")
        unknowns[demoted.id] = demoted
        reason = f"none of the {count} citations of {identity} resolved; the record was removed"
        if cascaded:
            reason += f" and {cascaded} records that depend on it were removed with it"
        gaps.append(producer_gap(GapCode.LOCATION_UNRESOLVED, reason, unit_id=unit_id, scope_id=identity))

    return (Assembly(
        elements, flows, tuple(boundaries), entry_points, actors,
        tuple(unknowns[identity] for identity in sorted(unknowns)), assembly.gaps,
        assets, roles, assumptions, pieces, assembly.supplied_documents, assembly.evidence_files,
        assembly.flow_operations, assembly.unweighted_locations,
    ), remaining, tuple(gaps))


def _fail(message: str) -> None:
    raise ValueError(f"generated model documents are invalid: {message}")


def _sorted(label: str, keys: Sequence[Any]) -> None:
    for index in range(1, len(keys)):
        if keys[index - 1] > keys[index]:
            _fail(f"{label} is not sorted at index {index}")


def _unique(label: str, groups: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
    seen: dict[str, str] = {}
    for name, records in groups.items():
        for record in records:
            if record["id"] in seen:
                _fail(f"{label} repeats the id {record['id']} ({seen[record['id']]}, {name})")
            seen[record["id"]] = name


def _exists(label: str, identity: Any, known: Any, what: str) -> None:
    if identity not in known:
        _fail(f"{label} names {identity}, which is not {what}")


def validate_documents(dfd: Mapping[str, Any], threat_model: Mapping[str, Any], evidence: Mapping[str, Any],
                       result: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` naming the first violation of the four plain published documents."""
    for document in (dfd, threat_model, evidence, result):
        schemas.validate_document(document)
    for name, document in (("threat model", threat_model), ("evidence", evidence), ("result", result)):
        if document["origin"] != dfd["origin"]:
            _fail(f"the origin of the {name} document differs from the DFD's")

    dfd_arrays = {key: list(dfd[key]) for key in ("elements", "flows", "boundaries", "unknowns")}
    model_arrays = {
        key: list(threat_model[key])
        for key in ("pieces", "roles", "assumptions", "assets", "actors", "entry_points", "threats", "unknowns")
    }
    for label, arrays in (("dfd", dfd_arrays), ("threat model", model_arrays)):
        for key, records in arrays.items():
            _sorted(f"{label} {key}", [record["id"] for record in records])
        _unique(f"the {label} document", arrays)
    slugs = [piece["slug"] for piece in model_arrays["pieces"]]
    if len(slugs) != len(set(slugs)):
        dup = min(slug for slug in set(slugs) if slugs.count(slug) > 1)
        _fail(f"the threat model document repeats the slug {dup}")
    references = [item["ref"] for item in evidence["references"]]
    _sorted("evidence references", references)
    _sorted("result input_ledger", [(row["producer"], row["output_kind"]) for row in result["input_ledger"]])

    kinds = {item["id"]: item["kind"] for item in dfd_arrays["elements"]}
    flows = {item["id"] for item in dfd_arrays["flows"]}
    boundaries = {item["id"] for item in dfd_arrays["boundaries"]}
    pieces = {item["id"] for item in model_arrays["pieces"]}
    roles = {item["id"] for item in model_arrays["roles"]}
    assumptions = {item["id"] for item in model_arrays["assumptions"]}
    assets = {item["id"] for item in model_arrays["assets"]}
    actors = {item["id"] for item in model_arrays["actors"]}
    entry_points = {item["id"] for item in model_arrays["entry_points"]}
    threats = {item["id"] for item in model_arrays["threats"]}
    all_subjects = (set(kinds) | flows | boundaries | pieces | roles | assumptions | assets | actors
                    | entry_points | threats)

    for element in dfd_arrays["elements"]:
        for pid in element["piece_ids"]:
            _exists(f"element {element['id']} piece_ids", pid, pieces, "a system piece")
    crossed_boundaries: set[str] = set()
    for flow in dfd_arrays["flows"]:
        for end in ("source", "target"):
            _exists(f"flow {flow['id']} {end}", flow[end], kinds, "an element")
        for crossed in flow["crosses"]:
            _exists(f"flow {flow['id']} crosses", crossed, boundaries, "a boundary")
            crossed_boundaries.add(crossed)
        for pid in flow["piece_ids"]:
            _exists(f"flow {flow['id']} piece_ids", pid, pieces, "a system piece")
    for boundary in dfd_arrays["boundaries"]:
        for member in boundary["inside"]:
            _exists(f"boundary {boundary['id']} inside", member, kinds, "an element")
        if boundary["kind"] in {BoundaryKind.STORAGE.value, BoundaryKind.SUBSYSTEM.value}:
            if not boundary["inside"] and boundary["id"] not in crossed_boundaries:
                _fail(f"boundary {boundary['id']} ({boundary['kind']}) encloses no element and no flow crosses it")
        elif boundary["id"] not in crossed_boundaries:
            _fail(f"no flow crosses boundary {boundary['id']} ({boundary['kind']})")
    processes = {identity for identity, kind in kinds.items() if kind == ElementKind.PROCESS.value}
    externals = {identity for identity, kind in kinds.items() if kind == ElementKind.EXTERNAL_ENTITY.value}
    for entry_point in model_arrays["entry_points"]:
        _exists(f"entry point {entry_point['id']} process", entry_point["process"], processes, "a process")
    for actor in model_arrays["actors"]:
        _exists(f"actor {actor['id']} external_entity", actor["external_entity"], externals, "an external entity")
    for asset in model_arrays["assets"]:
        for holder in asset["held_by"]:
            _exists(f"asset {asset['id']} held_by", holder, kinds, "an element")
    for role in model_arrays["roles"]:
        for aid in role["actor_ids"]:
            _exists(f"role {role['id']} actor_ids", aid, actors, "an actor")
        for eid in role["allowed_entry_point_ids"]:
            _exists(f"role {role['id']} allowed_entry_point_ids", eid, entry_points, "an entry point")
        for bid in role["boundary_ids"]:
            _exists(f"role {role['id']} boundary_ids", bid, boundaries, "a boundary")
        for pid in role["piece_ids"]:
            _exists(f"role {role['id']} piece_ids", pid, pieces, "a system piece")
    for assumption in model_arrays["assumptions"]:
        for sid in assumption["subject_ids"]:
            _exists(f"assumption {assumption['id']} subject_ids", sid, all_subjects, "a model subject")
        for pid in assumption["piece_ids"]:
            _exists(f"assumption {assumption['id']} piece_ids", pid, pieces, "a system piece")
    for threat in model_arrays["threats"]:
        if threat["control_assessments"]:
            credited = {ref for row in threat["control_assessments"] for ref in row["evidence_refs"]}
            cited = {ev["ref"] for ev in threat["mitigation"]["evidence"]}
            failed = threat["mitigation"]["state"] == MitigationState.GAP_IDENTIFIED.value
            permitted = ({MitigationState.GAP_IDENTIFIED.value} if failed and threat["flow_ids"] else
                         {MitigationState.PARTIALLY_MITIGATED.value} if credited else
                         {MitigationState.NOT_EXAMINED.value, MitigationState.NOT_FOUND_IN_EVIDENCE.value})
            if threat["mitigation"]["state"] not in permitted or threat["related_controls"]:
                _fail(f"control assessment disagrees with reported mitigation for {threat['id']}")
            if not (credited < cited if failed else credited == cited):
                _fail(f"control assessment citations disagree with mitigation evidence for {threat['id']}")
            operations = {ev["ref"] for ev in threat["evidence"]}
            for row in threat["control_assessments"]:
                if row["evidence_refs"] and (not threat["flow_ids"] or not operations.intersection(row["evidence_refs"])):
                    _fail(f"control assessment lacks an operation citation for {threat['id']}")
        for key, known, what in (
            ("element_ids", kinds, "an element"), ("flow_ids", flows, "a flow"),
            ("boundary_ids", boundaries, "a boundary"), ("asset_ids", assets, "an asset"),
            ("role_ids", roles, "a role"), ("assumption_ids", assumptions, "an assumption"),
            ("piece_ids", pieces, "a system piece"),
        ):
            for identity in threat[key]:
                _exists(f"threat {threat['id']} {key}", identity, known, what)
    for piece in model_arrays["pieces"]:
        for key, known, what in (
            ("element_ids", kinds, "an element"), ("flow_ids", flows, "a flow"),
            ("boundary_ids", boundaries, "a boundary"), ("entry_point_ids", entry_points, "an entry point"),
            ("asset_ids", assets, "an asset"), ("role_ids", roles, "a role"),
            ("assumption_ids", assumptions, "an assumption"), ("threat_ids", threats, "a threat"),
        ):
            for identity in piece[key]:
                _exists(f"piece {piece['id']} {key}", identity, known, what)

    listed = set(references)
    if len(references) != len(listed):
        _fail(f"the evidence document repeats the reference {min(r for r in listed if references.count(r) > 1)}")
    cited: set[str] = set()
    for label, arrays in (("dfd", dfd_arrays), ("threat model", model_arrays)):
        for key, records in arrays.items():
            for record in records:
                groups = [record.get("evidence") or ()]
                if key == "flows":
                    groups.append([obs["evidence"] for obs in record["attributes"].get("boundary_controls", ())
                                   if obs.get("state") == "context_only"])
                if key == "threats":
                    groups.append(record["mitigation"].get("evidence") or ())
                for item in (item for group in groups for item in group):
                    if item["ref"] not in listed:
                        _fail(f"{label} {key} {record['id']} cites {item['ref']}, which is not in the evidence document")
                    cited.add(item["ref"])
    uncited = sorted(listed - cited)
    if uncited:
        _fail(f"the evidence document lists {uncited[0]}, which no record cites")
