"""Unit tests for deterministic Sugiyama layout and SVG diagram generation (layout.py, svg.py)."""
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
from appsec_review.threat_model.layout import layout_dfd
from appsec_review.threat_model.svg import SVG_NS, render_svg_views
from tests.threat_model_support import SHA_A, record, span


def _ref(entity_id: str, basis: Basis = Basis.DECLARED, *, path: str = "src/server.c", line: int = 10):
    return cite(record("job_target_catalog", "build_units", "build_unit", entity_id, at=span(path, line)), basis, "rule")


def _plain(doc: Any) -> Any:
    return json.loads(contract.canonical(doc))


def _reordered(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _reordered(value[k]) for k in reversed(list(value))}
    return [_reordered(v) for v in value] if isinstance(value, list) else value


def _rich_fixture(*, hostile: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    ext_name = '<script>alert("xss")</script> & a--b ]]>' if hostile else "external client"
    ing_name = "api-gateway '--' \"q\"" if hostile else "api gateway"
    int_name = "auth-worker & <core>" if hostile else "auth worker"
    db_name = "users-db -- primary" if hostile else "users db"

    ext = Element(element_id("ext", "client"), ElementKind.EXTERNAL_ENTITY, ext_name, NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:ext"),))
    ing = Element(element_id("proc", "gateway"), ElementKind.PROCESS, ing_name, NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:ing"),))
    worker = Element(element_id("proc", "worker"), ElementKind.PROCESS, int_name, NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:wrk"),))
    store = Element(element_id("store", "users"), ElementKind.DATA_STORE, db_name, NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:db"),))

    tb_net = Boundary(element_id("tb", "dmz"), BoundaryKind.NETWORK, (ing.id, worker.id, store.id), Basis.DERIVED, (_ref("e:tb1"),), name="DMZ -- zone" if hostile else "DMZ network")
    tb_priv = Boundary(element_id("tb", "core"), BoundaryKind.PRIVILEGE, (worker.id, store.id), Basis.DERIVED, (_ref("e:tb2"),), name="Core enclave")

    f1 = Flow(element_id("flow", "f1"), ext.id, ing.id, Interaction.NETWORK_RECEIVE, Basis.OBSERVED_SYNTAX, (_ref("e:f1"),), (tb_net.id,))
    f2 = Flow(element_id("flow", "f2"), ing.id, worker.id, Interaction.LOCAL_IPC, Basis.OBSERVED_SYNTAX, (_ref("e:f2"),), (tb_priv.id,))
    f3 = Flow(element_id("flow", "f3"), worker.id, store.id, Interaction.DATASTORE_QUERY, Basis.OBSERVED_SYNTAX, (_ref("e:f3"),), ())

    ep = EntryPoint(element_id("ep", "https"), ing.id, Interaction.NETWORK_RECEIVE, "remote", "serve_https", Basis.VERIFIED_SEMANTIC, (_ref("e:ep"),))
    piece_id = element_id("piece", "auth")
    role = Role(
        id=element_id("role", "anon"),
        name="Remote caller",
        kind=RoleKind.UNAUTHENTICATED_EXTERNAL,
        trust_level=TrustLevel.UNTRUSTED,
        description="Unauthenticated internet client",
        actor_ids=(),
        allowed_entry_point_ids=(ep.id,),
        boundary_ids=(tb_net.id,),
        piece_ids=(piece_id,),
        basis=Basis.DERIVED,
        evidence=(_ref("e:role"),),
    )
    assumption = Assumption(
        id=element_id("assump", "tls"),
        category=AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
        state=AssumptionState.UNVERIFIED_STATIC_SCOPE,
        statement="TLS terminates cleanly at gateway.",
        rationale="Declared in ingress configuration.",
        impact_if_false="Credentials exposed in transit.",
        validation_guidance="Inspect reverse proxy config.",
        subject_ids=(ing.id,),
        piece_ids=(piece_id,),
        basis=Basis.DECLARED,
        evidence=(_ref("e:assump"),),
    )
    asset = Asset(
        id=element_id("asset", "creds"),
        name="Password hashes",
        held_by=(store.id,),
        basis=Basis.DERIVED,
        evidence=(_ref("e:asset"),),
        asset_kind=AssetKind.CREDENTIAL_SECRET,
        sensitivity=AssetSensitivity.RESTRICTED_SECRET,
        cia_concerns=(SecurityProperty.CONFIDENTIALITY, SecurityProperty.INTEGRITY),
    )
    t1 = Threat(
        id=element_id("threat", "spoof"),
        state=ThreatState.CANDIDATE,
        stride=Stride.SPOOFING,
        template_id="tpl.spoof",
        title="Spoofed caller at gateway",
        question="Is the caller authenticated?",
        element_ids=(ing.id,),
        flow_ids=(f1.id,),
        boundary_ids=(tb_net.id,),
        evidence=(_ref("e:t1"),),
        obligations=("mTLS",),
        mitigation=Mitigation(MitigationState.GAP_IDENTIFIED, (_ref("e:gap1"),)),
        related_controls=({"id": "ASVS-V2"},),
        priority=ThreatPriority.PRIORITY_1_IMMEDIATE,
        piece_ids=(piece_id,),
        role_ids=(role.id,),
        asset_ids=(asset.id,),
    )
    t2 = Threat(
        id=element_id("threat", "tamper"),
        state=ThreatState.CANDIDATE,
        stride=Stride.TAMPERING,
        template_id="tpl.tamper",
        title="Tampered IPC payload",
        question="Are IPC messages integrity-checked?",
        element_ids=(worker.id, store.id),
        flow_ids=(f2.id, f3.id),
        boundary_ids=(tb_priv.id,),
        evidence=(_ref("e:t2"),),
        obligations=(),
        mitigation=Mitigation(MitigationState.EVIDENCE_FOUND, (_ref("e:mit"),)),
        priority=ThreatPriority.PRIORITY_3_STANDARD,
        piece_ids=(piece_id,),
    )
    piece_with_threats = SystemPiece(
        id=piece_id,
        slug="auth-plane",
        kind=PieceKind.AUTHENTICATION,
        name="Auth <-- plane" if hostile else "Auth plane",
        summary="Handles authentication and user credential storage.",
        element_ids=(ing.id, worker.id, store.id),
        flow_ids=(f1.id, f2.id, f3.id),
        boundary_ids=(tb_net.id, tb_priv.id),
        entry_point_ids=(ep.id,),
        asset_ids=(asset.id,),
        role_ids=(role.id,),
        assumption_ids=(assumption.id,),
        threat_ids=(t1.id, t2.id),
        basis=Basis.DERIVED,
        evidence=(_ref("e:piece"),),
    )

    origin = Origin("run--svg" if hostile else "run-svg-1", "att-1", "snap--1234567890abcdef" if hostile else "snap-1234567890abcdef", {"interaction_catalog_sha256": SHA_A})
    dfd = _plain({
        "schema": contract.DFD_SCHEMA,
        "origin": origin,
        "elements": sorted_records((ext, ing, worker, store)),
        "flows": sorted_records((f1, f2, f3)),
        "boundaries": sorted_records((tb_net, tb_priv)),
        "unknowns": [],
    })
    tm = _plain({
        "schema": contract.THREAT_MODEL_SCHEMA,
        "origin": origin,
        "assets": [asset],
        "actors": [],
        "roles": [role],
        "assumptions": [assumption],
        "pieces": [piece_with_threats],
        "entry_points": [ep],
        "threats": sorted_records((t1, t2)),
        "supplied_documents": [],
        "unknowns": [],
    })
    if hostile:
        dfd["elements"][0]["name"] += "\x00\x07\x1f"
    return dfd, tm


def test_layout_dfd_assigns_four_ranks_without_overlaps_and_within_canvas() -> None:
    dfd, tm = _rich_fixture()
    limits = Limits(svg_canvas_max_width=1400, svg_canvas_max_height=900)
    graph = layout_dfd(dfd, tm, limits)

    assert 0 < graph.width <= limits.svg_canvas_max_width
    assert 0 < graph.height <= limits.svg_canvas_max_height
    assert graph.truncated_nodes == 0 and graph.truncated_edges == 0

    ranks_by_kind: dict[str, set[int]] = {}
    for node in graph.nodes:
        assert 0.0 <= node.x and node.x + node.width <= graph.width + 1e-6
        assert 0.0 <= node.y and node.y + node.height <= graph.height + 1e-6
        ranks_by_kind.setdefault(node.kind, set()).add(node.rank)

    assert ranks_by_kind["external_entity"] == {0}
    assert ranks_by_kind["process"] == {1, 2}, "ingress process gets rank 1 and internal worker gets rank 2"
    assert ranks_by_kind["data_store"] == {3}

    # Verify zero vertical overlaps within every rank
    for rank in range(4):
        in_rank = sorted((n for n in graph.nodes if n.rank == rank), key=lambda n: n.y)
        for first, second in zip(in_rank, in_rank[1:]):
            assert first.y + first.height <= second.y + 1e-6, f"overlap in rank {rank}: {first} vs {second}"

    # Piece scoping includes peer external entity needed as flow endpoint
    piece_id = tm["pieces"][0]["id"]
    piece_graph = layout_dfd(dfd, tm, limits, piece_id=piece_id)
    assert len(piece_graph.nodes) == 4
    assert len(piece_graph.edges) == 3


def test_render_svg_views_produces_valid_deterministic_xml_and_distinct_shapes() -> None:
    dfd, tm = _rich_fixture()
    limits = Limits()
    views, gaps = render_svg_views(dfd, tm, limits)
    assert gaps == ()
    assert sorted(views) == ["dfd.svg", "pieces/auth-plane.svg", "threat-model.svg"]

    # Byte-for-byte determinism even when input dicts have reversed key insertion order
    views_reordered, gaps_reordered = render_svg_views(_reordered(dfd), _reordered(tm), limits)
    assert views == views_reordered and gaps_reordered == ()

    dfd_sha = contract.canonical_sha256(dfd)
    tm_sha = contract.canonical_sha256(tm)

    for name, svg_text in views.items():
        assert f"source_dfd_sha256: {dfd_sha}" in svg_text
        assert f"source_tm_sha256: {tm_sha}" in svg_text
        assert "GENERATED UNTRUSTED VIEW" in svg_text
        root = ET.fromstring(svg_text)
        assert root.tag == f"{{{SVG_NS}}}svg"
        vb_parts = [int(x) for x in root.attrib["viewBox"].split()]
        assert vb_parts[0] == 0 and vb_parts[1] == 0
        assert vb_parts[2] <= limits.svg_canvas_max_width
        assert vb_parts[3] <= limits.svg_canvas_max_height

        # Distinct Yourdon-DeMarco shapes: rounded process rect, open-sided datastore lines, dashed boundary
        rects = root.findall(f".//{{{SVG_NS}}}rect")
        lines = root.findall(f".//{{{SVG_NS}}}line")
        assert any(r.attrib.get("rx") == "18" for r in rects), f"process rounded rect missing in {name}"
        assert any(r.attrib.get("stroke-dasharray") == "8,5" for r in rects), f"dashed trust boundary missing in {name}"
        assert len(lines) >= 2, f"datastore parallel top/bottom lines missing in {name}"

    # Threat-model views carry STRIDE legend & priority badges; architecture DFD does not
    assert 'class="legend-panel"' in views["threat-model.svg"]
    assert 'class="legend-panel"' in views["pieces/auth-plane.svg"]
    assert 'class="legend-panel"' not in views["dfd.svg"]
    assert "P1" in views["threat-model.svg"]


def test_svg_truncation_emits_banner_and_structured_producer_gaps() -> None:
    dfd, tm = _rich_fixture()
    tight = Limits(max_svg_nodes=2, max_svg_edges=1, svg_canvas_max_width=900, svg_canvas_max_height=700)
    views, gaps = render_svg_views(dfd, tm, tight, unit_id="publication.svg")

    assert len(gaps) >= 2
    assert all(
        gap["schema"] == "appsec-review/producer-gap/1" and gap["unit_id"] == "publication.svg"
        for gap in gaps
    )
    assert "TRUNCATED VIEW:" in views["dfd.svg"]
    assert "TRUNCATED VIEW:" in views["threat-model.svg"]
    for svg_text in views.values():
        ET.fromstring(svg_text)


def test_svg_adversarial_labels_and_comment_dashes_parse_cleanly() -> None:
    dfd, tm = _rich_fixture(hostile=True)
    views, _ = render_svg_views(dfd, tm, Limits())
    for name, svg_text in views.items():
        assert "<script>" not in svg_text, name
        # XML comments must never contain '--' inside comment body
        comment_body = svg_text.split("<!--", 1)[1].split("-->", 1)[0]
        assert "--" not in comment_body
        root = ET.fromstring(svg_text)
        assert root.tag == f"{{{SVG_NS}}}svg"
