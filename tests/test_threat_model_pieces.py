"""Functional system-piece decomposition, threat linkage and piece projection tests (T-107)."""
from __future__ import annotations

from dataclasses import replace

from appsec_review.interchange import GapCode
from appsec_review.threat_model.assemble import Assembly, assemble
from appsec_review.threat_model.contract import (
    Basis, BoundaryKind, FactKind, Interaction, LaneResult, Limits, Origin, PieceKind, UnknownKind, canonical, element_id,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.pieces import (
    assign_pieces, link_piece_threats, project_piece_bundle, project_piece_documents,
)
from appsec_review.threat_model.schemas import validate_document
from appsec_review.threat_model.threats import enumerate_threats
from appsec_review.threat_model.validate import validate_documents
from tests.test_threat_model_assembly import LIMITS, built, hint_fact, process, reference, site


def _origin() -> Origin:
    return Origin("run-pieces", "attempt-1", "snap-1", dict(reference().sha256s))


def _multisubsystem_assembly(limits: Limits = LIMITS) -> Assembly:
    api = process("api-gateway", unit="u-api", roots=("services/api/",))
    auth = process("auth-service", unit="u-auth", roots=("services/auth/",))
    worker = process("plugin-worker", unit="u-worker", roots=("services/worker/",))
    cart = process("cart-calculator", unit="u-cart", roots=("domain/cart/",))
    pricing = process("pricing-calculator", unit="u-pricing", roots=("domain/pricing/",))
    db = hint_fact(
        FactKind.DATA_STORE, "primary-postgres", basis=Basis.OBSERVED_SYNTAX, store_type="sql",
        package="sqlalchemy", build_unit_id="u-api", path="services/api/repo.py",
    )
    vault = hint_fact(
        FactKind.DATA_STORE, "kms-secrets", basis=Basis.OBSERVED_SYNTAX, store_type="secret",
        build_unit_id="u-auth", path="services/auth/kms.py",
    )
    idp = hint_fact(
        FactKind.EXTERNAL_ENTITY, "okta-idp", basis=Basis.OBSERVED_SYNTAX, entity_type="idp",
        build_unit_id="u-auth", path="services/auth/oidc.py",
    )
    return built(
        api, auth, worker, cart, pricing, db, vault, idp,
        site(Interaction.HTTP_REQUEST_HANDLE, "services/api/routes.py", 15),
        site(Interaction.DATASTORE_QUERY, "services/api/repo.py", 42),
        site(Interaction.AUTH_VERIFY, "services/auth/oidc.py", 28),
        site(Interaction.SECRET_READ, "services/auth/kms.py", 11),
        site(Interaction.PROCESS_SPAWN, "services/worker/runner.py", 19),
        site(Interaction.CODE_LOAD, "services/worker/plugin.py", 33),
        limits=limits,
    )


def test_assign_pieces_decomposes_multisubsystem_architecture_and_core_fallback() -> None:
    raw = _multisubsystem_assembly()
    decomposed = assign_pieces(raw, reference(), LIMITS)

    by_kind = {p.kind: p for p in decomposed.pieces}
    assert {
        PieceKind.AUTHENTICATION,
        PieceKind.API_INGRESS,
        PieceKind.DATA_PERSISTENCE,
        PieceKind.CRYPTOGRAPHY_SECRETS,
        PieceKind.EXECUTION_PLUGINS,
        PieceKind.CORE_APPLICATION,
    } <= set(by_kind)

    # Every element in the architecture belongs to at least one piece (core-application covers unclaimed).
    for elem in decomposed.elements:
        assert elem.piece_ids
    for flow in decomposed.flows:
        assert flow.piece_ids

    subsystem_boundaries = [b for b in decomposed.boundaries if b.kind is BoundaryKind.SUBSYSTEM]
    assert len(subsystem_boundaries) == len(decomposed.pieces)
    b_ids = {b.id for b in subsystem_boundaries}
    for piece in decomposed.pieces:
        assert piece.element_ids and piece.evidence
        assert set(piece.boundary_ids) & b_ids


def test_emit_piece_models_false_and_empty_assembly_are_no_ops() -> None:
    raw = _multisubsystem_assembly()
    assert assign_pieces(raw, reference(), LIMITS, emit_piece_models=False) == raw

    empty = assemble((), reference(), LIMITS)
    assert assign_pieces(empty, reference(), LIMITS) == empty


def test_keyword_only_piece_emits_heuristic_unknown() -> None:
    # Two processes with auth keywords in paths/names but zero interactions, dependencies or boundaries.
    p1 = process("auth_portal", unit="u-1", paths=("src/auth/login.py",), roots=("src/auth/",))
    p2 = process("session_guard", unit="u-2", paths=("src/session/token.py",), roots=("src/session/",))
    raw = built(p1, p2)
    decomposed = assign_pieces(raw, reference(), Limits(min_piece_elements=2))

    auth_piece = next(p for p in decomposed.pieces if p.kind is PieceKind.AUTHENTICATION)
    heuristics = [
        u for u in decomposed.unknowns
        if u.kind is UnknownKind.PIECE_ASSIGNMENT_HEURISTIC and auth_piece.id in u.subject_ids
    ]
    assert len(heuristics) == 1


def test_piece_bounds_and_link_piece_threats_truncation() -> None:
    raw = _multisubsystem_assembly()
    capped = assign_pieces(raw, reference(), Limits(max_pieces=2, min_piece_elements=2))
    assert len(capped.pieces) == 2
    assert any(
        gap["code"] == GapCode.TRUNCATED.value and gap["scope_id"] == "assembly.max_pieces"
        for gap in capped.gaps
    )

    high_min = assign_pieces(raw, reference(), Limits(min_piece_elements=50))
    assert high_min.pieces == ()

    decomposed = assign_pieces(raw, reference(), LIMITS)
    threats, _ = enumerate_threats(decomposed, reference(), LIMITS)
    linked_asm, linked_threats, link_gaps = link_piece_threats(
        decomposed, threats, Limits(max_threats_per_piece=2),
    )
    assert all(len(p.threat_ids) <= 2 for p in linked_asm.pieces)
    assert any(
        g["code"] == GapCode.TRUNCATED.value and g["scope_id"] == "assembly.max_threats_per_piece"
        for g in link_gaps
    )
    threat_by_id = {t.id: t for t in linked_threats}
    for piece in linked_asm.pieces:
        for tid in piece.threat_ids:
            assert piece.id in threat_by_id[tid].piece_ids


def test_project_piece_documents_are_referentially_closed_and_schema_valid() -> None:
    decomposed = assign_pieces(_multisubsystem_assembly(), reference(), LIMITS)
    threats, threat_gaps = enumerate_threats(decomposed, reference(), LIMITS)
    linked_asm, linked_threats, link_gaps = link_piece_threats(decomposed, threats, LIMITS)

    docs = build_documents(
        _origin(), linked_asm, linked_threats, (), [*linked_asm.gaps, *threat_gaps, *link_gaps],
    )
    dfd, tm, ev, res = plain(docs.dfd), plain(docs.threat_model), plain(docs.evidence), plain(docs.result)
    validate_documents(dfd, tm, ev, res)

    for item in tm["threats"]:
        # The order is by relevance: a piece must not sort it by id.
        item["asset_ids"] = sorted(item["asset_ids"], reverse=True)
    listed = {item["id"]: (item["asset_ids"], item["relevant_asset_count"]) for item in tm["threats"]}
    assert any(len(ids) > 1 for ids, _ in listed.values())

    assert len(tm["pieces"]) >= 5
    for piece in tm["pieces"]:
        pid_str = piece["id"]
        piece_dfd, piece_tm = project_piece_documents(pid_str, dfd, tm)
        validate_document(piece_dfd)
        validate_document(piece_tm)
        assert [p["id"] for p in piece_tm["pieces"]] == [pid_str]
        for item in piece_tm["threats"]:
            assert (item["asset_ids"], item["relevant_asset_count"]) == listed[item["id"]]

        b_dfd, b_tm, b_ev, b_res = project_piece_bundle(pid_str, dfd, tm, result=res)
        assert canonical(b_dfd) == canonical(piece_dfd)
        assert canonical(b_tm) == canonical(piece_tm)
        for doc in (b_dfd, b_tm, b_ev, b_res):
            validate_document(doc)
        validate_documents(b_dfd, b_tm, b_ev, b_res)


def test_piece_subsystem_boundaries_do_not_leak_across_pieces() -> None:
    decomposed = assign_pieces(_multisubsystem_assembly(), reference(), LIMITS)
    threats, threat_gaps = enumerate_threats(decomposed, reference(), LIMITS)
    linked_asm, linked_threats, link_gaps = link_piece_threats(decomposed, threats, LIMITS)
    docs = build_documents(
        _origin(), linked_asm, linked_threats, (), [*linked_asm.gaps, *threat_gaps, *link_gaps],
    )
    dfd, tm = plain(docs.dfd), plain(docs.threat_model)

    all_sub_bids = {
        element_id("tb", {"subsystem": p["slug"], "kind": "subsystem"}): p["slug"]
        for p in tm["pieces"]
    }
    assert len(all_sub_bids) >= 5

    for piece in tm["pieces"]:
        own_sub_bid = element_id("tb", {"subsystem": piece["slug"], "kind": "subsystem"})
        foreign_sub_bids = set(all_sub_bids) - {own_sub_bid}

        assert not (set(piece["boundary_ids"]) & foreign_sub_bids), piece["slug"]
        piece_dfd, _ = project_piece_documents(piece["id"], dfd, tm)
        projected_bids = {b["id"] for b in piece_dfd["boundaries"]}
        assert not (projected_bids & foreign_sub_bids), piece["slug"]
        assert own_sub_bid in projected_bids, piece["slug"]
    assert any(
        any(b["kind"] != "subsystem" for b in project_piece_documents(p["id"], dfd, tm)[0]["boundaries"])
        for p in tm["pieces"]
    )


def test_authentication_piece_without_an_authentication_site_says_so() -> None:
    def pieces_of(assembly: Assembly):
        decomposed = assign_pieces(assembly, reference(), Limits(min_piece_elements=1))
        piece = next(p for p in decomposed.pieces if p.kind is PieceKind.AUTHENTICATION)
        return piece, [gap for gap in decomposed.gaps if gap["scope_id"] == "assembly.authentication_piece"]

    server = process("server", unit="u-1", roots=("src/",))
    piece, gaps = pieces_of(built(server, site(Interaction.SECRET_READ, "src/auth/keys.cpp", 11)))
    assert len(gaps) == 1 and gaps[0]["code"] == GapCode.LOCATION_UNRESOLVED.value
    assert piece.summary.startswith("No sign-in check was recognised; this lists only calls the catalog knows")

    piece, gaps = pieces_of(built(server, site(Interaction.AUTH_VERIFY, "src/auth/login.cpp", 11)))
    assert not gaps and not piece.summary.startswith("No sign-in check")

    shared_key = site(Interaction.AUTH_VERIFY, "src/auth/tls.cpp", 11)
    shared_key = replace(shared_key, attributes={**shared_key.attributes, "proves": "shared_key"})
    piece, gaps = pieces_of(built(server, shared_key))
    assert len(gaps) == 1 and "holds a shared key, not who the user is" in piece.summary
    assert "No sign-in check" not in piece.summary
