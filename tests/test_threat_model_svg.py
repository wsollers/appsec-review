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


def test_layout_coextensive_and_partial_boundaries_have_zero_overlaps() -> None:
    ext_a = Element(element_id("ext", "caller_a"), ElementKind.EXTERNAL_ENTITY, "remote caller alpha", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:ea"),))
    ext_b = Element(element_id("ext", "caller_b"), ElementKind.EXTERNAL_ENTITY, "local cli operator", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:eb"),))
    ing = Element(element_id("proc", "ingress"), ElementKind.PROCESS, "ingress router", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:ing"),))
    wrk_a = Element(element_id("proc", "worker_a"), ElementKind.PROCESS, "token validator", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:wa"),))
    wrk_b = Element(element_id("proc", "worker_b"), ElementKind.PROCESS, "audit dispatcher", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:wb"),))
    db_a = Element(element_id("store", "session_db"), ElementKind.DATA_STORE, "session store", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:dba"),))
    db_b = Element(element_id("store", "audit_log"), ElementKind.DATA_STORE, "audit ledger", NameBasis.ARTIFACT_NAME, Basis.DECLARED, (_ref("e:dbb"),))

    boundaries = (
        Boundary(element_id("tb", "b_proc"), BoundaryKind.PROCESS, (ing.id,), Basis.DERIVED, (_ref("e:b1"),), name="Process isolation compartment for ingress router service"),
        Boundary(element_id("tb", "b_net"), BoundaryKind.NETWORK, (ing.id,), Basis.DERIVED, (_ref("e:b2"),), name="External TLS termination perimeter and listener"),
        Boundary(element_id("tb", "b_user"), BoundaryKind.LOCAL_USER, (ing.id,), Basis.DERIVED, (_ref("e:b3"),), name="Unprivileged service principal execution boundary"),
        Boundary(element_id("tb", "b_remote_path"), BoundaryKind.NETWORK, (ext_a.id, ing.id), Basis.DERIVED, (_ref("e:b4"),), name="Untrusted internet ingress channel"),
        Boundary(element_id("tb", "b_partial_1"), BoundaryKind.PRIVILEGE, (ing.id, wrk_a.id), Basis.DERIVED, (_ref("e:b5"),), name="Authentication token verification zone"),
        Boundary(element_id("tb", "b_partial_2"), BoundaryKind.FILE_CONTENT, (ing.id, wrk_b.id), Basis.DERIVED, (_ref("e:b6"),), name="Structured audit pipeline zone"),
    )
    flows = (
        Flow(element_id("flow", "fa"), ext_a.id, ing.id, Interaction.NETWORK_RECEIVE, Basis.OBSERVED_SYNTAX, (_ref("e:fa"),), (boundaries[1].id,)),
        Flow(element_id("flow", "fb"), ext_b.id, ing.id, Interaction.ARGUMENT_READ, Basis.OBSERVED_SYNTAX, (_ref("e:fb"),), (boundaries[2].id,)),
        Flow(element_id("flow", "fc"), ing.id, wrk_a.id, Interaction.LOCAL_IPC, Basis.OBSERVED_SYNTAX, (_ref("e:fc"),), (boundaries[4].id,)),
        Flow(element_id("flow", "fd"), ing.id, wrk_b.id, Interaction.LOCAL_IPC, Basis.OBSERVED_SYNTAX, (_ref("e:fd"),), (boundaries[5].id,)),
        Flow(element_id("flow", "fe"), wrk_a.id, db_a.id, Interaction.DATASTORE_QUERY, Basis.OBSERVED_SYNTAX, (_ref("e:fe"),), ()),
        Flow(element_id("flow", "ff"), ing.id, db_b.id, Interaction.FILE_WRITE, Basis.OBSERVED_SYNTAX, (_ref("e:ff"),), (boundaries[0].id,)),
    )
    origin = Origin("run-geo", "att-1", "snap-geo-1234", {"interaction_catalog_sha256": SHA_A})
    dfd = _plain({
        "schema": contract.DFD_SCHEMA,
        "origin": origin,
        "elements": sorted_records((ext_a, ext_b, ing, wrk_a, wrk_b, db_a, db_b)),
        "boundaries": sorted_records(boundaries),
        "flows": sorted_records(flows),
        "unknowns": [],
    })
    threats = tuple(
        Threat(
            id=element_id("threat", f"t_{idx}"),
            state=ThreatState.CANDIDATE,
            stride=Stride.TAMPERING if idx % 2 == 0 else Stride.SPOOFING,
            template_id=f"tpl.f{idx}",
            title=f"Flow threat {idx}",
            question=f"Is flow {idx} protected?",
            element_ids=(fl.source, fl.target),
            flow_ids=(fl.id,),
            boundary_ids=fl.crosses,
            evidence=(_ref(f"e:t{idx}"),),
            obligations=("auth",),
            mitigation=Mitigation(MitigationState.GAP_IDENTIFIED, (_ref(f"e:g{idx}"),)),
            related_controls=(),
            priority=ThreatPriority.PRIORITY_1_IMMEDIATE,
        )
        for idx, fl in enumerate(flows)
    )
    tm = _plain({"schema": contract.THREAT_MODEL_SCHEMA, "origin": origin, "threats": sorted_records(threats), "pieces": ()})

    lg = layout_dfd(dfd, tm, Limits())
    nodes_by_id = {n.id: n for n in lg.nodes}

    seen_rects = {(round(b.x, 1), round(b.y, 1), round(b.width, 1), round(b.height, 1)) for b in lg.boundaries}
    assert len(seen_rects) == len(lg.boundaries)
    assert any(len(b.header_lines) == 2 for b in lg.boundaries)
    for i, b1 in enumerate(lg.boundaries):
        for b2 in lg.boundaries[i + 1 :]:
            x_ov = min(b1.x + b1.width, b2.x + b2.width) - max(b1.x, b2.x)
            y_ov = min(b1.y + b1.header_height, b2.y + b2.header_height) - max(b1.y, b2.y)
            assert not (x_ov > 1.0 and y_ov > 1.0), (b1.id, b2.id)

    for b in lg.boundaries:
        members = set(b.member_ids)
        for nid, n in nodes_by_id.items():
            if nid in members:
                assert n.x >= b.x - 0.5 and n.x + n.width <= b.x + b.width + 0.5
                assert n.y >= b.y + b.header_height - 0.5 and n.y + n.height <= b.y + b.height + 0.5
            else:
                inside_x = min(n.x + n.width, b.x + b.width) - max(n.x, b.x) > 0.5
                inside_y = min(n.y + n.height, b.y + b.height) - max(n.y, b.y) > 0.5
                assert not (inside_x and inside_y), (b.id, nid)

    vert_segs: list[tuple[str, float, float, float]] = []
    for e in lg.edges:
        for (x1, y1), (x2, y2) in zip(e.points, e.points[1:]):
            assert abs(x1 - x2) < 0.05 or abs(y1 - y2) < 0.05, e.id
            if abs(x1 - x2) < 0.05 and abs(y2 - y1) > 1.0:
                vert_segs.append((e.id, x1, min(y1, y2), max(y1, y2)))
    for i, (e1, x1, a1, b1) in enumerate(vert_segs):
        for e2, x2, a2, b2 in vert_segs[i + 1 :]:
            if e1 != e2 and abs(x1 - x2) < 2.0:
                assert min(b1, b2) - max(a1, a2) <= 1.0, (e1, e2)

    for i, e1 in enumerate(lg.edges):
        for e2 in lg.edges[i + 1 :]:
            dx = abs(e1.label_x - e2.label_x) - (e1.callout_width + e2.callout_width) / 2.0
            dy = abs(e1.label_y - e2.label_y) - (e1.callout_height + e2.callout_height) / 2.0
            assert dx >= -0.5 or dy >= -0.5, (e1.id, e2.id)


def test_svg_scale_invariant_typography_and_system_subsystem_decluttering() -> None:
    dfd, tm = _rich_fixture()
    piece_id = tm["pieces"][0]["id"]
    piece_slug = tm["pieces"][0]["slug"]
    sub_tb = _plain(
        Boundary(
            element_id("tb", {"subsystem": piece_slug, "kind": "subsystem"}),
            BoundaryKind.SUBSYSTEM,
            tuple(tm["pieces"][0]["element_ids"]),
            Basis.DERIVED,
            (_ref("e:subtb"),),
            name="Auth subsystem",
        )
    )
    dfd_with_sub = {
        **dfd,
        "boundaries": sorted([*dfd["boundaries"], sub_tb], key=lambda item: item["id"]),
    }
    tm_with_sub = {
        **tm,
        "pieces": [{**tm["pieces"][0], "boundary_ids": sorted([*tm["pieces"][0]["boundary_ids"], sub_tb["id"]])} ],
    }

    sys_layout = layout_dfd(dfd_with_sub, tm_with_sub, Limits())
    piece_layout = layout_dfd(dfd_with_sub, tm_with_sub, Limits(), piece_id=piece_id)
    assert all(b.kind != "subsystem" for b in sys_layout.boundaries)
    assert any(b.kind == "subsystem" for b in piece_layout.boundaries)

    compact_limits = Limits(svg_canvas_max_width=520, svg_canvas_max_height=340)
    compact_layout = layout_dfd(dfd_with_sub, tm_with_sub, compact_limits)
    assert compact_layout.scale < 1.0
    views, _ = render_svg_views(dfd_with_sub, tm_with_sub, compact_limits)
    scaled_title_px = f"{11.5 * compact_layout.scale:.2f}".rstrip("0").rstrip(".")
    assert f"font-size: {scaled_title_px}px" in views["threat-model.svg"]
    for svg_text in views.values():
        ET.fromstring(svg_text)
