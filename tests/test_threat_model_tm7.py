"""Unit tests for Microsoft Threat Modeling Tool .tm7 XML export (tm7.py)."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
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
    Interaction,
    Limits,
    Mitigation,
    MitigationState,
    NameBasis,
    Origin,
    PieceKind,
    PriorityFactor,
    PriorityFactorKind,
    Role,
    RoleKind,
    SecurityProperty,
    Stride,
    SystemPiece,
    Threat,
    ThreatPriority,
    ThreatState,
    TrustLevel,
    cite,
    element_id,
    sorted_records,
)
from appsec_review.threat_model.tm7 import ARRAYS_NS, MODEL_NS, render_tm7
from tests.threat_model_support import SHA_A, record, span


def _ref(entity_id: str, basis: Basis = Basis.DECLARED, *, path: str = "src/service.py", line: int = 12):
    return cite(record("job_target_catalog", "build_units", "build_unit", entity_id, at=span(path, line)), basis, "rule")


def _plain(doc: Any) -> Any:
    return json.loads(contract.canonical(doc))


def _reordered(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _reordered(value[k]) for k in reversed(list(value))}
    return [_reordered(v) for v in value] if isinstance(value, list) else value


def _tm7_fixture(*, hostile: bool = False) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    ext = Element(
        element_id("ext", "caller"),
        ElementKind.EXTERNAL_ENTITY,
        '<script>evil()</script> & ]]> --' if hostile else "api caller",
        NameBasis.ARTIFACT_NAME,
        Basis.DECLARED,
        (_ref("e:ext"),),
    )
    proc = Element(
        element_id("proc", "svc"),
        ElementKind.PROCESS,
        "orders service \"'&" if hostile else "orders service",
        NameBasis.ARTIFACT_NAME,
        Basis.DECLARED,
        (_ref("e:proc"),),
    )
    store = Element(
        element_id("store", "db"),
        ElementKind.DATA_STORE,
        "orders-db",
        NameBasis.ARTIFACT_NAME,
        Basis.DECLARED,
        (_ref("e:store"),),
    )
    tb = Boundary(element_id("tb", "edge"), BoundaryKind.NETWORK, (proc.id, store.id), Basis.DERIVED, (_ref("e:tb"),), name="Edge net")
    f1 = Flow(element_id("flow", "in"), ext.id, proc.id, Interaction.NETWORK_RECEIVE, Basis.OBSERVED_SYNTAX, (_ref("e:f1"),), (tb.id,))
    f2 = Flow(element_id("flow", "db"), proc.id, store.id, Interaction.DATASTORE_QUERY, Basis.OBSERVED_SYNTAX, (_ref("e:f2"),), ())
    ep = EntryPoint(element_id("ep", "post"), proc.id, Interaction.NETWORK_RECEIVE, "remote", "post_order", Basis.VERIFIED_SEMANTIC, (_ref("e:ep"),))

    piece_id = element_id("piece", "orders")
    role = Role(
        id=element_id("role", "buyer"),
        name="Authenticated buyer",
        kind=RoleKind.AUTHENTICATED_USER,
        trust_level=TrustLevel.AUTHENTICATED,
        description="Customer submitting order payloads",
        actor_ids=(),
        allowed_entry_point_ids=(ep.id,),
        boundary_ids=(tb.id,),
        piece_ids=(piece_id,),
        basis=Basis.DERIVED,
        evidence=(_ref("e:role"),),
    )
    assumption = Assumption(
        id=element_id("assump", "waf"),
        category=AssumptionCategory.TRUST_BOUNDARY,
        state=AssumptionState.UNVERIFIED_STATIC_SCOPE,
        statement="Ingress traffic passes through edge WAF & <filter>." if hostile else "Ingress traffic passes through edge WAF.",
        rationale="Declared in edge gateway docs.",
        impact_if_false="Direct internet exposure of orders service.",
        validation_guidance="Verify ingress controller rules.",
        subject_ids=(proc.id,),
        piece_ids=(piece_id,),
        basis=Basis.DECLARED,
        evidence=(_ref("e:assump"),),
    )
    asset = Asset(
        id=element_id("asset", "orders"),
        name="Customer order records",
        held_by=(store.id,),
        basis=Basis.DERIVED,
        evidence=(_ref("e:asset"),),
        asset_kind=AssetKind.APPLICATION_DATA,
        sensitivity=AssetSensitivity.CONFIDENTIAL,
        cia_concerns=(SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
    )

    states_and_strides = [
        ("t1", Stride.SPOOFING, MitigationState.EVIDENCE_FOUND, ThreatPriority.PRIORITY_1_IMMEDIATE),
        ("t2", Stride.TAMPERING, MitigationState.PARTIALLY_MITIGATED, ThreatPriority.PRIORITY_2_ELEVATED),
        ("t3", Stride.REPUDIATION, MitigationState.GAP_IDENTIFIED, ThreatPriority.PRIORITY_2_ELEVATED),
        ("t4", Stride.INFORMATION_DISCLOSURE, MitigationState.NOT_FOUND_IN_EVIDENCE, ThreatPriority.PRIORITY_3_STANDARD),
        ("t5", Stride.DENIAL_OF_SERVICE, MitigationState.NOT_EXAMINED, ThreatPriority.PRIORITY_4_BACKGROUND),
        ("t6", Stride.ELEVATION_OF_PRIVILEGE, MitigationState.GAP_IDENTIFIED, ThreatPriority.PRIORITY_1_IMMEDIATE),
    ]
    threats = []
    for key, stride, mit_state, prio in states_and_strides:
        mit_ev = (_ref(f"e:mit:{key}"),) if mit_state in {
            MitigationState.EVIDENCE_FOUND,
            MitigationState.PARTIALLY_MITIGATED,
            MitigationState.GAP_IDENTIFIED,
        } else ()
        threats.append(
            Threat(
                id=element_id("threat", key),
                state=ThreatState.CANDIDATE,
                stride=stride,
                template_id=f"tpl.{key}",
                title=f"Threat {key} <tag>" if hostile else f"Threat {key}",
                question=f"Is {key} mitigated?",
                element_ids=(proc.id,),
                flow_ids=(f1.id,),
                boundary_ids=(tb.id,),
                evidence=(_ref(f"e:{key}"),),
                obligations=("authz-middleware",),
                mitigation=Mitigation(mit_state, mit_ev),
                related_controls=({"id": "ASVS-V4.1"},),
                priority=prio,
                priority_factors=(PriorityFactor(PriorityFactorKind.INPUT_ORIGIN, 5, "input from another machine"),),
                precondition="Attacker reaches HTTP endpoint",
                impact_summary="Unauthorized order access",
                role_ids=(role.id,),
                assumption_ids=(assumption.id,),
                asset_ids=(asset.id,),
                piece_ids=(piece_id,),
                crosswalk={"cwe_families": ["CWE-287", "CWE-862"], "asvs": ["V4.1"]},
            )
        )

    piece = SystemPiece(
        id=piece_id,
        slug="orders-core",
        kind=PieceKind.CORE_APPLICATION,
        name="Orders Core",
        summary="Order intake and persistence",
        element_ids=(proc.id, store.id),
        flow_ids=(f1.id, f2.id),
        boundary_ids=(tb.id,),
        entry_point_ids=(ep.id,),
        asset_ids=(asset.id,),
        role_ids=(role.id,),
        assumption_ids=(assumption.id,),
        threat_ids=tuple(t.id for t in threats),
        basis=Basis.DERIVED,
        evidence=(_ref("e:piece"),),
    )

    origin = Origin("run-tm7", "att-tm7", "snap-tm7", {"interaction_catalog_sha256": SHA_A})
    dfd = _plain({
        "schema": contract.DFD_SCHEMA,
        "origin": origin,
        "elements": sorted_records((ext, proc, store)),
        "flows": sorted_records((f1, f2)),
        "boundaries": [tb],
        "unknowns": [],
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
        "threats": sorted_records(threats),
        "supplied_documents": ["docs/architecture.md"],
        "unknowns": [],
    })
    res = _plain({
        "schema": contract.RESULT_SCHEMA,
        "origin": origin,
        "terminal_status": "succeeded",
        "input_ledger": [],
        "counts": {},
        "gaps": [],
        "artifacts": {},
    })
    if hostile:
        dfd["elements"][0]["name"] += "\x00\x08\x1f"
    return dfd, tm, res


def test_render_tm7_structure_surfaces_mitigation_states_and_determinism() -> None:
    dfd, tm, res = _tm7_fixture()
    xml_text, gaps = render_tm7(dfd, tm, res, Limits())
    assert gaps == ()
    assert xml_text.startswith('<?xml version="1.0" encoding="utf-8"?>\n')

    # Byte-for-byte determinism with stable uuid5 GUIDs
    xml_again, _ = render_tm7(_reordered(dfd), _reordered(tm), _reordered(res), Limits())
    assert xml_text == xml_again

    root = ET.fromstring(xml_text.encode("utf-8"))
    assert root.tag == f"{{{MODEL_NS}}}ThreatModel"
    assert root.findtext(f"{{{MODEL_NS}}}Version") == "4.3"

    # MetaInformation contains roles, assumptions, external dependencies, and system description
    meta = root.find(f"{{{MODEL_NS}}}MetaInformation")
    assert meta is not None
    assumptions_text = meta.findtext(f"{{{MODEL_NS}}}Assumptions") or ""
    assert "Roles & Trust Levels:" in assumptions_text and "Authenticated buyer" in assumptions_text
    assert "Security Assumptions:" in assumptions_text and "unverified_static_scope" in assumptions_text
    ext_deps = meta.findtext(f"{{{MODEL_NS}}}ExternalDependencies") or ""
    assert "api caller" in ext_deps and "docs/architecture.md" in ext_deps

    # DrawingSurfaceList has System Overview + 1 per-piece surface
    surfaces = root.findall(f"./{{{MODEL_NS}}}DrawingSurfaceList/{{{MODEL_NS}}}DrawingSurfaceModel")
    assert len(surfaces) == 2
    surface_titles = [s.findtext(f"{{{MODEL_NS}}}Header") for s in surfaces]
    assert "System Overview" in surface_titles
    assert "Piece: Orders Core" in surface_titles

    # Verify GE.P, GE.DS, GE.EI, GE.TB.B borders and GE.DF lines exist on System Overview
    gen_types = {
        el.text
        for el in surfaces[0].findall(f".//{{{MODEL_NS}}}GenericTypeId")
        if el.text
    }
    assert gen_types == {"GE.P", "GE.DS", "GE.EI", "GE.TB.B", "GE.DF"}

    # ThreatInstances: check STRIDE labels and strict MitigationState -> TMT State mapping
    instances = root.findall(f"./{{{MODEL_NS}}}ThreatInstances/{{{ARRAYS_NS}}}KeyValueOfstringThreatpc_P0_PhOB")
    assert len(instances) == 6

    expected_categories = {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    }
    seen_categories: set[str] = set()
    mitigated_count = 0
    for entry in instances:
        val = entry.find(f"{{{ARRAYS_NS}}}Value")
        assert val is not None
        state = val.findtext(f"{{{MODEL_NS}}}State")
        assert state in {"Mitigated", "NeedsInvestigation", "NotStarted"}
        props = {
            kv.findtext(f"{{{ARRAYS_NS}}}Key"): kv.findtext(f"{{{ARRAYS_NS}}}Value")
            for kv in val.findall(f"./{{{MODEL_NS}}}Properties/{{{ARRAYS_NS}}}KeyValueOfstringstring")
        }
        seen_categories.add(props["UserThreatCategory"])
        state_info = props["StateInformation"]
        if state == "Mitigated":
            mitigated_count += 1
            assert state_info.startswith("mitigation_state=evidence_found"), "ONLY evidence_found may map to Mitigated"
        elif state_info.startswith(("mitigation_state=partially_mitigated", "mitigation_state=gap_identified")):
            assert state == "NeedsInvestigation"
        elif state_info.startswith(("mitigation_state=not_found_in_evidence", "mitigation_state=not_examined")):
            assert state == "NotStarted"
        assert "CWE-287" in props["CWE"]
        assert "V4.1" in props["OWASP_ASVS"]
        assert props["Priority"].startswith("priority_")
        assert props["Why this priority"] == "input from another machine (5)"

    assert seen_categories == expected_categories
    assert mitigated_count == 1

    # KnowledgeBase contains all 6 STRIDE categories and 5 standard element types
    kb_cats = root.findall(f"./{{{MODEL_NS}}}KnowledgeBase/{{{MODEL_NS}}}ThreatCategories/{{{MODEL_NS}}}ThreatCategory")
    kb_els = root.findall(f"./{{{MODEL_NS}}}KnowledgeBase/{{{MODEL_NS}}}StandardElements/{{{MODEL_NS}}}StandardElement")
    assert len(kb_cats) == 6 and len(kb_els) == 5


def test_render_tm7_enforces_max_tm7_threats_and_emits_producer_gap() -> None:
    dfd, tm, res = _tm7_fixture()
    xml_text, gaps = render_tm7(dfd, tm, res, Limits(max_tm7_threats=2), unit_id="publication.tm7")
    assert len(gaps) == 1
    assert gaps[0]["schema"] == "appsec-review/producer-gap/1"
    assert gaps[0]["unit_id"] == "publication.tm7"
    assert "max_tm7_threats=2" in gaps[0]["reason"]

    root = ET.fromstring(xml_text.encode("utf-8"))
    instances = root.findall(f"./{{{MODEL_NS}}}ThreatInstances/{{{ARRAYS_NS}}}KeyValueOfstringThreatpc_P0_PhOB")
    assert len(instances) == 2


def test_render_tm7_defends_against_xml_injection_and_illegal_control_chars() -> None:
    dfd, tm, res = _tm7_fixture(hostile=True)
    xml_text, _ = render_tm7(dfd, tm, res, Limits())
    assert "<script>" not in xml_text
    assert "\x00" not in xml_text and "\x08" not in xml_text
    root = ET.fromstring(xml_text.encode("utf-8"))
    assert root.tag == f"{{{MODEL_NS}}}ThreatModel"
