"""Plain JSON back to contract records (T-107): the exact inverse of ``contract.canonical``.

The job's units pass records to later units through attempt-owned files, so every record that
crosses a unit boundary is written with ``contract.canonical`` and read back here. For each record
type ``from_plain(json.loads(canonical(x))) == x``. Reading is strict: an unknown key, a missing key
that no ``OPTIONAL_*_FIELDS`` names (fields that older versions did not write; those of an assembly
only when the caller asks for ``older``), a value outside a closed vocabulary or an identity that does not match its content raises ``ValueError`` (the
dataclasses re-check their own invariants, so a changed file cannot produce a record the contract
would not have built).
"""
from __future__ import annotations

from dataclasses import fields
from typing import Any, Callable, Mapping, Sequence, TypeVar

from appsec_review.threat_model.assemble import OPTIONAL_ASSEMBLY_FIELDS, Assembly
from appsec_review.threat_model.contract import (
    OPTIONAL_ASSET_FIELDS, OPTIONAL_THREAT_FIELDS,
    Actor, Asset, AssetKind, AssetSensitivity, Assumption, AssumptionCategory, AssumptionState, Basis, Boundary,
    BoundaryKind, ControlAssessment, ControlAssessmentState, Element, ElementKind, EntryPoint, EvidenceRef,
    ExpectedControl, Fact, FactKind, Flow, HoldersIncomplete, InputLedgerRow, InputState,
    Interaction, LaneResult, Mitigation, MitigationState, NameBasis, Origin, PieceKind, PriorityFactor,
    PriorityFactorKind, Publication, Role, RoleKind,
    SecurityProperty, Stride, SystemPiece, Threat, ThreatPriority, ThreatState, TrustLevel, Unknown, UnknownKind,
)

T = TypeVar("T")


def _object(value: Any, kind: type, optional: frozenset[str] = frozenset()) -> Mapping[str, Any]:
    expected = {item.name for item in fields(kind)}
    found = set(value) if isinstance(value, Mapping) else set()
    if not isinstance(value, Mapping) or found - expected or expected - found - optional:
        raise ValueError(f"{kind.__name__} record has the wrong keys: unknown={sorted(map(str, found - expected))}, "
                         f"missing={sorted(expected - found - optional)}")
    return value


def _array(value: Any, label: str) -> Sequence[Any]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{label} must be an array")
    return value


def _each(value: Any, label: str, read: Callable[[Any], T]) -> tuple[T, ...]:
    return tuple(read(item) for item in _array(value, label))


def _texts(value: Any, label: str) -> tuple[str, ...]:
    items = _array(value, label)
    if any(not isinstance(item, str) for item in items):
        raise ValueError(f"{label} must be an array of text")
    return tuple(items)


def _files(value: Any, label: str) -> dict[str, tuple[str, ...]]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be an object")
    return {str(key): _texts(item, f"{label}.{key}") for key, item in value.items()}


def _gaps(value: Any, label: str) -> tuple[Mapping[str, Any], ...]:
    items = _array(value, label)
    if any(not isinstance(item, Mapping) for item in items):
        raise ValueError(f"{label} must be an array of gap records")
    return tuple(dict(item) for item in items)


def publication_from_plain(value: Any) -> Publication:
    return Publication(**_object(value, Publication))


def evidence_ref_from_plain(value: Any) -> EvidenceRef:
    record = _object(value, EvidenceRef)
    return EvidenceRef(**{**record, "publication": publication_from_plain(record["publication"]),
                          "basis": Basis(record["basis"])})


def _evidence(value: Any) -> tuple[EvidenceRef, ...]:
    return _each(value, "evidence", evidence_ref_from_plain)


def boundary_evidence(flow: Flow) -> tuple[EvidenceRef, ...]:
    return tuple(evidence_ref_from_plain(item["evidence"]) for item in flow.attributes.get("boundary_controls", ())
                 if item.get("state") == "context_only")


def fact_from_plain(value: Any) -> Fact:
    record = _object(value, Fact)
    return Fact(FactKind(record["kind"]), record["native_identity"], record["name"], Basis(record["basis"]),
                _evidence(record["evidence"]), record["attributes"])


def unknown_from_plain(value: Any) -> Unknown:
    record = _object(value, Unknown)
    return Unknown(record["id"], UnknownKind(record["kind"]), _texts(record["subject_ids"], "subject_ids"),
                   record["statement"], _texts(record["would_resolve"], "would_resolve"))


def ledger_row_from_plain(value: Any) -> InputLedgerRow:
    record = _object(value, InputLedgerRow)
    return InputLedgerRow(**{**record, "state": InputState(record["state"])})


def lane_result_from_plain(value: Any) -> LaneResult:
    record = _object(value, LaneResult)
    return LaneResult(_each(record["facts"], "facts", fact_from_plain), _gaps(record["gaps"], "gaps"),
                      _each(record["ledger"], "ledger", ledger_row_from_plain),
                      _each(record["unknowns"], "unknowns", unknown_from_plain))


def element_from_plain(value: Any) -> Element:
    record = _object(value, Element)
    return Element(record["id"], ElementKind(record["kind"]), record["name"], NameBasis(record["name_basis"]),
                   Basis(record["basis"]), _evidence(record["evidence"]), record["attributes"],
                   _texts(record["component_ids"], "component_ids"), _texts(record["piece_ids"], "piece_ids"))


def flow_from_plain(value: Any) -> Flow:
    record = _object(value, Flow)
    return Flow(record["id"], record["source"], record["target"], Interaction(record["interaction"]),
                Basis(record["basis"]), _evidence(record["evidence"]), _texts(record["crosses"], "crosses"),
                record["data"], record["attributes"], _texts(record["piece_ids"], "piece_ids"))


def boundary_from_plain(value: Any) -> Boundary:
    record = _object(value, Boundary)
    return Boundary(record["id"], BoundaryKind(record["kind"]), _texts(record["inside"], "inside"),
                    Basis(record["basis"]), _evidence(record["evidence"]), record["name"])


def entry_point_from_plain(value: Any) -> EntryPoint:
    record = _object(value, EntryPoint)
    return EntryPoint(record["id"], record["process"], Interaction(record["interaction"]), record["source_class"],
                      record["enclosing_symbol"], Basis(record["basis"]), _evidence(record["evidence"]))


def actor_from_plain(value: Any) -> Actor:
    record = _object(value, Actor)
    return Actor(record["id"], record["external_entity"],
                 _texts(record["attacker_position_candidates"], "attacker_position_candidates"),
                 _evidence(record["evidence"]))


def asset_from_plain(value: Any) -> Asset:
    record = _object(value, Asset, OPTIONAL_ASSET_FIELDS)
    incomplete = record.get("holders_incomplete")
    return Asset(
        record["id"], record["name"], _texts(record["held_by"], "held_by"), Basis(record["basis"]),
        _evidence(record["evidence"]), AssetKind(record["asset_kind"]), AssetSensitivity(record["sensitivity"]),
        _each(record["cia_concerns"], "cia_concerns", SecurityProperty),
        None if incomplete is None else HoldersIncomplete(incomplete),
    )


def role_from_plain(value: Any) -> Role:
    record = _object(value, Role)
    return Role(
        record["id"], record["name"], RoleKind(record["kind"]), TrustLevel(record["trust_level"]),
        record["description"], _texts(record["actor_ids"], "actor_ids"),
        _texts(record["allowed_entry_point_ids"], "allowed_entry_point_ids"),
        _texts(record["boundary_ids"], "boundary_ids"), _texts(record["piece_ids"], "piece_ids"),
        Basis(record["basis"]), _evidence(record["evidence"]),
    )


def assumption_from_plain(value: Any) -> Assumption:
    record = _object(value, Assumption)
    return Assumption(
        record["id"], AssumptionCategory(record["category"]), AssumptionState(record["state"]),
        record["statement"], record["rationale"], record["impact_if_false"], record["validation_guidance"],
        _texts(record["subject_ids"], "subject_ids"), _texts(record["piece_ids"], "piece_ids"),
        Basis(record["basis"]), _evidence(record["evidence"]),
    )


def piece_from_plain(value: Any) -> SystemPiece:
    record = _object(value, SystemPiece)
    return SystemPiece(
        record["id"], record["slug"], PieceKind(record["kind"]), record["name"], record["summary"],
        _texts(record["element_ids"], "element_ids"), _texts(record["flow_ids"], "flow_ids"),
        _texts(record["boundary_ids"], "boundary_ids"), _texts(record["entry_point_ids"], "entry_point_ids"),
        _texts(record["asset_ids"], "asset_ids"), _texts(record["role_ids"], "role_ids"),
        _texts(record["assumption_ids"], "assumption_ids"), _texts(record["threat_ids"], "threat_ids"),
        Basis(record["basis"]), _evidence(record["evidence"]),
    )


def mitigation_from_plain(value: Any) -> Mitigation:
    record = _object(value, Mitigation)
    return Mitigation(MitigationState(record["state"]), _evidence(record["evidence"]))


def _assessment(value: Any) -> ControlAssessment:
    row = _object(value, ControlAssessment)
    return ControlAssessment(None if row["expected"] is None else ExpectedControl(**_object(row["expected"], ExpectedControl)),
                             ControlAssessmentState(row["state"]), row["established"],
                             _texts(row["evidence_refs"], "assessment evidence"),
                             row["missing_fact"], row["supplier_role"], row["unmapped_reason"])


def _priority_factor(value: Any) -> PriorityFactor:
    row = _object(value, PriorityFactor)
    return PriorityFactor(PriorityFactorKind(row["factor"]), row["points"], row["reason"])


def threat_from_plain(value: Any) -> Threat:
    record = _object(value, Threat, OPTIONAL_THREAT_FIELDS)
    return Threat(
        record["id"], ThreatState(record["state"]), Stride(record["stride"]), record["template_id"],
        record["title"], record["question"], _texts(record["element_ids"], "element_ids"),
        _texts(record["flow_ids"], "flow_ids"), _texts(record["boundary_ids"], "boundary_ids"),
        _evidence(record["evidence"]), _texts(record["obligations"], "obligations"),
        mitigation_from_plain(record["mitigation"]),
        tuple(_array(record["related_controls"], "related_controls")), record["crosswalk"],
        _texts(record["asset_ids"], "asset_ids"), _texts(record["role_ids"], "role_ids"),
        _texts(record["assumption_ids"], "assumption_ids"), _texts(record["piece_ids"], "piece_ids"),
        ThreatPriority(record["priority"]), record["precondition"], record["impact_summary"],
        _each(record["control_assessments"], "control_assessments", _assessment),
        _each(record.get("priority_factors", ()), "priority_factors", _priority_factor),
        record.get("relevant_asset_count", 0),
    )


def threats_from_plain(value: Any) -> tuple[Threat, ...]:
    return _each(value, "threats", threat_from_plain)


def origin_from_plain(value: Any) -> Origin:
    return Origin(**_object(value, Origin))


def assembly_from_plain(value: Any, *, older: bool = False) -> Assembly:
    """``older`` accepts a file without ``OPTIONAL_ASSEMBLY_FIELDS``; the caller then records what is lost."""
    record = _object(value, Assembly, OPTIONAL_ASSEMBLY_FIELDS if older else frozenset())
    return Assembly(
        _each(record["elements"], "elements", element_from_plain),
        _each(record["flows"], "flows", flow_from_plain),
        _each(record["boundaries"], "boundaries", boundary_from_plain),
        _each(record["entry_points"], "entry_points", entry_point_from_plain),
        _each(record["actors"], "actors", actor_from_plain),
        _each(record["unknowns"], "unknowns", unknown_from_plain),
        _gaps(record["gaps"], "gaps"),
        _each(record["assets"], "assets", asset_from_plain),
        _each(record["roles"], "roles", role_from_plain),
        _each(record["assumptions"], "assumptions", assumption_from_plain),
        _each(record["pieces"], "pieces", piece_from_plain),
        _texts(record["supplied_documents"], "supplied_documents"),
        _files(record["evidence_files"], "evidence_files"),
        _files(record.get("flow_operations", {}), "flow_operations"),
        _files(record.get("unweighted_locations", {}), "unweighted_locations"),
    )


__all__ = [
    "actor_from_plain", "assembly_from_plain", "asset_from_plain", "assumption_from_plain", "boundary_from_plain",
    "element_from_plain", "entry_point_from_plain", "evidence_ref_from_plain", "fact_from_plain", "flow_from_plain",
    "lane_result_from_plain", "ledger_row_from_plain", "mitigation_from_plain", "origin_from_plain",
    "piece_from_plain", "publication_from_plain", "role_from_plain", "threat_from_plain", "threats_from_plain",
    "unknown_from_plain",
]
