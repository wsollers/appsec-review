"""Unit tests for Open Threat Model (OTM v0.2.0) export (otm.py)."""
from __future__ import annotations

import json
from typing import Any

from appsec_review.threat_model import contract
from appsec_review.threat_model.contract import (
    Asset,
    AssetKind,
    AssetSensitivity,
    Assumption,
    AssumptionCategory,
    AssumptionState,
    Basis,
    Boundary,
    BoundaryKind,
    Element,
    ElementKind,
    EntryPoint,
    Flow,
    InputLedgerRow,
    InputState,
    Interaction,
    Limits,
    Mitigation,
    MitigationState,
    NameBasis,
    Origin,
    PieceKind,
    Role,
    RoleKind,
    SecurityProperty,
    Stride,
    SystemPiece,
    Threat,
    ThreatPriority,
    ThreatState,
    TrustLevel,
    UnknownKind,
    cite,
    element_id,
    sorted_records,
    unknown,
)
from appsec_review.threat_model.otm import OTM_VERSION, render_otm
from tests.threat_model_support import SHA_A, record, span


def _ref(entity_id: str, basis: Basis = Basis.DECLARED, *, path: str = "src/app.py", line: int = 7):
    return cite(record("job_target_catalog", "build_units", "build_unit", entity_id, at=span(path, line)), basis, "rule")


def _plain(doc: Any) -> Any:
    return json.loads(contract.canonical(doc))


def _reordered(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _reordered(value[k]) for k in reversed(list(value))}
    return [_reordered(v) for v in value] if isinstance(value, list) else value


def _otm_fixture() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    ext = Element(element_id("ext", "user"), ElementKind.EXTERNAL_ENTITY, "browser", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:ext"),))
    proc = Element(element_id("proc", "web"), ElementKind.PROCESS, "web-api", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:proc"),))
    store = Element(element_id("store", "vault"), ElementKind.DATA_STORE, "token-store", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:store"),))
    tb = Boundary(element_id("tb", "vpc"), BoundaryKind.DEPLOYMENT_EXPOSURE, (proc.id, store.id), Basis.DERIVED, (_ref("e:tb"),), name="App namespace")

    f1 = Flow(element_id("flow", "req"), ext.id, proc.id, Interaction.NETWORK_RECEIVE, Basis.OBSERVED_SYNTAX, (_ref("e:f1"),), (tb.id,))
    f2 = Flow(element_id("flow", "tok"), proc.id, store.id, Interaction.DATASTORE_QUERY, Basis.OBSERVED_SYNTAX, (_ref("e:f2"),), ())
    ep = EntryPoint(element_id("ep", "login"), proc.id, Interaction.NETWORK_RECEIVE, "remote", "login_handler", Basis.VERIFIED_SEMANTIC, (_ref("e:ep"),))

    piece_id = element_id("piece", "session")
    asset = Asset(
        id=element_id("asset", "jwt"),
        name="Session signing key",
        held_by=(store.id, proc.id),
        basis=Basis.DERIVED,
        evidence=(_ref("e:asset"),),
        asset_kind=AssetKind.CRYPTOGRAPHIC_MATERIAL,
        sensitivity=AssetSensitivity.RESTRICTED_SECRET,
        cia_concerns=(SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
    )
    role = Role(
        id=element_id("role", "guest"),
        name="Guest user",
        kind=RoleKind.UNAUTHENTICATED_EXTERNAL,
        trust_level=TrustLevel.UNTRUSTED,
        description="Unauthenticated browser client",
        actor_ids=(),
        allowed_entry_point_ids=(ep.id,),
        boundary_ids=(tb.id,),
        piece_ids=(piece_id,),
        basis=Basis.DERIVED,
        evidence=(_ref("e:role"),),
    )
    assumption = Assumption(
        id=element_id("assump", "k8s"),
        category=AssumptionCategory.DEPLOYMENT_ENVIRONMENT,
        state=AssumptionState.EVIDENCE_SUPPORTED,
        statement="Namespace network policy restricts lateral pod traffic.",
        rationale="Verified in cluster NetworkPolicy manifest.",
        impact_if_false="Pod compromise reaches token-store directly.",
        validation_guidance="Check NetworkPolicy manifest.",
        subject_ids=(proc.id, store.id),
        piece_ids=(piece_id,),
        basis=Basis.VERIFIED_SEMANTIC,
        evidence=(_ref("e:assump"),),
    )
    t_open = Threat(
        id=element_id("threat", "spoof"),
        state=ThreatState.CANDIDATE,
        stride=Stride.SPOOFING,
        template_id="tpl.spoof",
        title="Spoofed login request",
        question="Does login enforce rate limiting and credential verification?",
        element_ids=(proc.id,),
        flow_ids=(f1.id,),
        boundary_ids=(tb.id,),
        evidence=(_ref("e:t1"),),
        obligations=("rate-limiter",),
        mitigation=Mitigation(MitigationState.GAP_IDENTIFIED, (_ref("e:gap"),)),
        related_controls=({"id": "ASVS-V2.2"},),
        priority=ThreatPriority.PRIORITY_1_IMMEDIATE,
        impact_summary="Credential stuffing and account takeover",
        role_ids=(role.id,),
        assumption_ids=(assumption.id,),
        asset_ids=(asset.id,),
        piece_ids=(piece_id,),
        crosswalk={"cwe_families": ["CWE-307"]},
    )
    t_mit = Threat(
        id=element_id("threat", "info"),
        state=ThreatState.CANDIDATE,
        stride=Stride.INFORMATION_DISCLOSURE,
        template_id="tpl.info",
        title="Key disclosure from store",
        question="Are keys encrypted at rest?",
        element_ids=(store.id,),
        flow_ids=(f2.id,),
        boundary_ids=(),
        evidence=(_ref("e:t2"),),
        obligations=("kms-envelope",),
        mitigation=Mitigation(MitigationState.EVIDENCE_FOUND, (_ref("e:mit"),)),
        related_controls=({"id": "ASVS-V6.2"},),
        priority=ThreatPriority.PRIORITY_2_ELEVATED,
        impact_summary="Session forgery across tenants",
        asset_ids=(asset.id,),
        piece_ids=(piece_id,),
        crosswalk={"cwe_families": ["CWE-311"]},
    )
    piece = SystemPiece(
        id=piece_id,
        slug="session-service",
        kind=PieceKind.AUTHENTICATION,
        name="Session Service",
        summary="Session issuance and token vault",
        element_ids=(proc.id, store.id),
        flow_ids=(f1.id, f2.id),
        boundary_ids=(tb.id,),
        entry_point_ids=(ep.id,),
        asset_ids=(asset.id,),
        role_ids=(role.id,),
        assumption_ids=(assumption.id,),
        threat_ids=(t_open.id, t_mit.id),
        basis=Basis.DERIVED,
        evidence=(_ref("e:piece"),),
    )
    unk = unknown(UnknownKind.ASSET_SENSITIVITY_UNKNOWN, "Key rotation cadence unknown", subject_ids=(store.id,))

    origin = Origin("run-otm", "att-otm", "snap-otm", {"interaction_catalog_sha256": SHA_A})
    dfd = _plain({
        "schema": contract.DFD_SCHEMA,
        "origin": origin,
        "elements": sorted_records((ext, proc, store)),
        "flows": sorted_records((f1, f2)),
        "boundaries": [tb],
        "unknowns": [unk],
    })
    tm = _plain({
        "schema": contract.THREAT_MODEL_SCHEMA,
        "origin": origin,
        "assets": [asset],
        "actors": [],
        "roles": [role],
        "assumptions": [assumption],
        "pieces": [piece],
        "entry_points": [ep],
        "threats": sorted_records((t_open, t_mit)),
        "supplied_documents": ["README.md"],
        "unknowns": [unk],
    })
    res = _plain({
        "schema": contract.RESULT_SCHEMA,
        "origin": origin,
        "terminal_status": "succeeded",
        "input_ledger": [InputLedgerRow("job_target_catalog", "build_units", InputState.READ, SHA_A, "complete", 0, 3)],
        "counts": {},
        "gaps": [],
        "artifacts": {},
    })
    return dfd, tm, res


def test_render_otm_referential_integrity_lossless_extension_and_canonical_roundtrip() -> None:
    dfd, tm, res = _otm_fixture()
    otm_doc, gaps = render_otm(dfd, tm, res, Limits())
    assert gaps == ()
    assert otm_doc["otmVersion"] == OTM_VERSION == "0.2.0"

    # Canonical serialization succeeds (proves zero floats or unsupported types) and is deterministic
    serialized = contract.canonical(otm_doc)
    otm_reordered, _ = render_otm(_reordered(dfd), _reordered(tm), _reordered(res), Limits())
    assert serialized == contract.canonical(otm_reordered)
    assert json.loads(serialized) == otm_doc

    # Representations include system-dfd and piece-session-service
    rep_ids = {r["id"] for r in otm_doc["representations"]}
    assert rep_ids == {"system-dfd", "piece-session-service"}

    # TrustZones include tz:system-default and every DFD boundary
    tz_ids = {tz["id"] for tz in otm_doc["trustZones"]}
    assert "tz:system-default" in tz_ids
    assert dfd["boundaries"][0]["id"] in tz_ids

    comp_ids = {c["id"] for c in otm_doc["components"]}
    asset_ids = {a["id"] for a in otm_doc["assets"]}
    threat_ids = {t["id"] for t in otm_doc["threats"]}
    mit_ids = {m["id"] for m in otm_doc["mitigations"]}

    assert comp_ids == {el["id"] for el in dfd["elements"]}
    assert asset_ids == {a["id"] for a in tm["assets"]}
    assert threat_ids == {t["id"] for t in tm["threats"]}

    # Every component's parent references a valid trustZone or component, and links valid assets/threats/mitigations
    for comp in otm_doc["components"]:
        parent = comp["parent"]
        assert ("trustZone" in parent and parent["trustZone"] in tz_ids) or (
            "component" in parent and parent["component"] in comp_ids
        )
        for rep in comp["representations"]:
            assert rep["representation"] in rep_ids
            assert isinstance(rep["position"]["x"], int) and isinstance(rep["position"]["y"], int)
            assert isinstance(rep["size"]["width"], int) and isinstance(rep["size"]["height"], int)
        for held in (*comp["assets"]["processed"], *comp["assets"]["stored"]):
            assert held in asset_ids
        for tlink in comp["threats"]:
            assert tlink["threat"] in threat_ids
            for mref in tlink["mitigations"]:
                assert mref["mitigation"] in mit_ids

    # Dataflows reference valid source/destination components, assets, and threats
    for df in otm_doc["dataflows"]:
        assert df["source"] in comp_ids and df["destination"] in comp_ids
        assert df["bidirectional"] is False
        assert set(df["assets"]) <= asset_ids
        for tlink in df["threats"]:
            assert tlink["threat"] in threat_ids

    # The remark that further programs may hold an asset is there only when the model has it
    def remark(**extra: str) -> object:
        marked = {**tm, "assets": [{**tm["assets"][0], **extra}]}
        return render_otm(dfd, marked, res, Limits())[0]["assets"][0]["attributes"].get("holders_incomplete")
    assert remark() is None and remark(holders_incomplete="project_file_list_open") == "project_file_list_open"

    # Assets and threats carry integer risk ratings
    for asset in otm_doc["assets"]:
        for key in ("confidentiality", "integrity", "availability"):
            assert isinstance(asset["risk"][key], int) and 0 <= asset["risk"][key] <= 100
    for threat in otm_doc["threats"]:
        assert isinstance(threat["risk"]["likelihood"], int) and isinstance(threat["risk"]["impact"], int)
        assert threat["cwes"] in (["CWE-307"], ["CWE-311"])

    # Lossless x_appsec_review extension block
    ext_block = otm_doc["x_appsec_review"]
    assert len(ext_block["roles"]) == 1
    assert len(ext_block["assumptions"]) == 1
    assert len(ext_block["pieces"]) == 1
    assert len(ext_block["unknowns"]) == 1
    assert len(ext_block["input_ledger"]) == 1
    assert len(ext_block["evidence"]) >= 1


def test_render_otm_diagram_truncation_emits_producer_gap_while_preserving_all_components() -> None:
    dfd, tm, res = _otm_fixture()
    otm_doc, gaps = render_otm(dfd, tm, res, Limits(max_svg_nodes=2), unit_id="publication.otm")
    assert len(gaps) >= 1
    assert all(
        gap["schema"] == "appsec-review/producer-gap/1" and gap["unit_id"] == "publication.otm"
        for gap in gaps
    )
    # Full architectural inventory remains complete in OTM components even when diagram layout truncates
    assert len(otm_doc["components"]) == 3
    assert otm_doc["project"]["attributes"]["supplied_documents"] == ["README.md"]
    assert contract.canonical(otm_doc)
