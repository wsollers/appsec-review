"""Unit tests for cross-file 1-hop Round-2 evidence fulfillment and selective package gating."""
from __future__ import annotations

from pathlib import Path
from collections.abc import Mapping
from typing import Any

import pytest

from appsec_review.graph.contract import (
    AUTHORITY,
    CATALOG_SCHEMA,
    CROSS_CHECK_RULE,
    GRAPH_FACT_SCHEMA,
    NORMALIZE_RULE,
    Family,
    GraphFact,
    admissibility as graph_admissibility,
    fact_identity,
)
from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
    fulfill_evidence_requests,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.adjudication import DecidingRow, PredicateOutcome, PredicateStatus, adjudicate
from appsec_review.review.cell_retrieval import bind_cell_core
from appsec_review.review.evidence_obligations import (
    FollowupPackageDecision,
    FollowupPackageInput,
    ObligationReasonCode,
    ObligationState,
    RequestSubmission,
    coalesce_obligations,
    pending_followup_requests,
    reconcile_obligations,
    select_packages_for_followup_round,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import (
    Admissibility,
    Claim,
    ClaimState,
    EvidenceRelation,
    Lane,
    Predicate,
    RelationKind,
    SecurityPredicate,
)
from appsec_review.storage import file_sha256

SNAPSHOT = "target-sha256:" + "8" * 64


def _cell_id(tag: str) -> str:
    return make_id("cell", 1, {"tag": tag})


def _req_id(claim_id: str, tag: str) -> str:
    return make_id("evidence_request", 1, {"claim_id": claim_id, "tag": tag})


def _make_claim(
    tag: str,
    entities: tuple[str, ...],
    *,
    package_id: str = "pkg-rpc",
    sec_pred: SecurityPredicate = SecurityPredicate.AUTHN_BYPASS,
    cwe: str = "CWE-345",
) -> Claim:
    claim_id = make_id("claim", 1, {"tag": tag, "package_id": package_id, "entities": list(entities)})
    return Claim(
        claim_id=claim_id,
        lane=Lane.LEAD,
        package_id=package_id,
        security_predicate=sec_pred,
        affected_entities=tuple(sorted(set(entities))),
        preconditions=("attacker_is_unauthenticated",),
        weakness_cwe=cwe,
        state=ClaimState.PROPOSED,
        origin_cell_ids=(_cell_id(f"origin-{tag}"),),
        statement=f"Potential weakness {tag}",
    )


def _make_relation(
    claim: Claim,
    *,
    predicate: Predicate,
    kind: RelationKind,
    entity_id: str,
    entity_kind: str = "symbol",
    tag: str = "rel",
) -> EvidenceRelation:
    return EvidenceRelation(
        relation_id=make_id(
            "evidence_relation",
            1,
            {"claim_id": claim.claim_id, "predicate": predicate.value, "kind": kind.value, "tag": tag},
        ),
        claim_id=claim.claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=entity_id,
        entity_kind=entity_kind,
        admissibility=Admissibility.DIRECT,
        shard_id="cpp-main",
        content_sha256=sha256_hex({"entity": entity_id, "tag": tag}),
        locator=f"src/handler.cpp:12:{predicate.value}",
        complete=True,
        producing_cell_id=_cell_id(f"prod-{tag}"),
        retrieval_receipt_sha256="a" * 64,
    )


@pytest.fixture
def multi_file_core(tmp_path: Path) -> tuple[RetrievalCore, dict[str, str], dict[str, str]]:
    """Real multi-file SQLite RetrievalCore with graph + source shards."""
    run_id = "2026-12-15-0008"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target_root = tmp_path / "target"

    handler_lines = [f"// header {i}" for i in range(1, 10)] + [
        "bool handle_rpc(const Packet& pkt) {",
        "    third_party_log(pkt.header);",
        "    if (!verify_hmac(pkt.body, pkt.mac)) { return false; }",
        "    return dispatch_command(pkt.body);",
        "}",
    ]
    hmac_lines = [f"// crypto preamble {i}" for i in range(1, 25)] + [
        "bool verify_hmac(Span<const uint8_t> body, Span<const uint8_t> mac) {",
        "    Digest expected = compute_hmac_sha256(body);",
        "    // Line 28 constant-time MAC check:",
        "    if (!constant_time_eq(expected, mac)) { return false; }",
        "    return true;",
        "}",
    ]
    third_party_lines = [
        "// vendored helper outside review scope",
        "void third_party_log(uint32_t hdr) {}",
        "bool verify_hmac(const void*, const void*) { return true; }",
    ]

    files: dict[str, tuple[Path, str]] = {}
    for rel_path, lines in (
        ("src/handler.cpp", handler_lines),
        ("crypto/hmac_guard.cpp", hmac_lines),
        ("third_party/helper.cpp", third_party_lines),
    ):
        fpath = target_root / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        text = "\n".join(lines) + "\n"
        fpath.write_text(text, encoding="utf-8")
        files[rel_path] = (fpath, file_sha256(fpath))

    def _loc(rel_path: str, start_line: int, end_line: int, native_tag: str) -> SourceLocation:
        fpath, fsha = files[rel_path]
        size = fpath.stat().st_size
        return SourceLocation(
            SNAPSHOT,
            rel_path,
            fsha,
            0,
            max(0, size - 1),
            start_line,
            end_line,
            1,
            1,
            {"native": native_tag},
            "fixture-exact",
            1.0,
            False,
        )

    scope_id = "codeql:c/c++:rpc:" + "2" * 16
    graph_fp = index_fingerprint(
        name="graph",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "1" * 64}],
        tool_identity={"tool": "codeql-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-main.sqlite"
    graph_builder = IndexBuilder(
        graph_db,
        name="graph",
        fingerprint=graph_fp,
        target_snapshot=SNAPSHOT,
        shard_id="cpp-main",
    )

    handler_ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/handler.cpp", "name": "handle_rpc"})
    verify_ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "crypto/hmac_guard.cpp", "name": "verify_hmac"})
    third_party_ident = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": "third_party/helper.cpp", "name": "verify_hmac"}
    )
    scanner_obs_ident = LogicalIdentity.derive(
        EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"rule": "sast/hmac", "path": "crypto/hmac_guard.cpp"}
    )

    guard_payload: dict[str, Any] = {
        "schema": GRAPH_FACT_SCHEMA,
        "family": Family.GUARD_FACT.value,
        "producer": {
            "name": "codeql-export",
            "tool_version": "2.27.0",
            "export_pack_sha256": "a" * 64,
            "catalog_version": CATALOG_SCHEMA,
            "rule_version": NORMALIZE_RULE,
        },
        "scope": {
            "scope_id": scope_id,
            "language": "c/c++",
            "build_unit_id": "rpc",
            "component_id": "component:rpc",
        },
        "exact": True,
        "coverage_status": "complete",
        "gaps": [],
        "cross_check": {"rule": CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
        "result": {
            "guard_state": "dominating",
            "polarity": "auth_or_role_check",
            "condition": {"display": "constant_time_eq(expected, mac)"},
            "comparison": None,
            "destination": {"object_bytes": 32},
        },
        "upstream": [],
        "authority": AUTHORITY,
    }
    guard_payload["admissibility"] = graph_admissibility(guard_payload)
    guard_ident = fact_identity(
        Family.GUARD_FACT,
        SNAPSHOT,
        {
            "scope_id": scope_id,
            "sink_identity": verify_ident.value,
            "condition_path": "crypto/hmac_guard.cpp",
            "condition_start_byte": 120,
            "condition_end_byte": 160,
        },
    )
    guard_entity = GraphFact(
        guard_ident,
        f"guard_fact:{guard_ident.value[-8:]}",
        guard_payload,
        _loc("crypto/hmac_guard.cpp", 28, 28, "hmac_guard_line_28"),
    ).to_entity()

    graph_builder.add_entity(
        EntityRecord(
            handler_ident,
            "handle_rpc",
            "rpc::handle_rpc",
            "handle_rpc",
            {"qualified_name": "rpc::handle_rpc", "resolution_tier": "hybrid_fused"},
            _loc("src/handler.cpp", 10, 14, "handle_rpc"),
        )
    )
    graph_builder.add_entity(
        EntityRecord(
            verify_ident,
            "verify_hmac",
            "crypto::verify_hmac",
            "verify_hmac",
            {"qualified_name": "crypto::verify_hmac", "guard_polarity": "auth_or_role_check", "resolution_tier": "hybrid_fused"},
            _loc("crypto/hmac_guard.cpp", 25, 30, "verify_hmac"),
        )
    )
    graph_builder.add_entity(guard_entity)
    graph_builder.add_entity(
        EntityRecord(
            third_party_ident,
            "verify_hmac",
            "third_party::verify_hmac",
            "verify_hmac",
            {"qualified_name": "third_party::verify_hmac"},
            _loc("third_party/helper.cpp", 1, 3, "third_party_verify_hmac"),
        )
    )
    graph_builder.add_entity(
        EntityRecord(
            scanner_obs_ident,
            "verify_hmac",
            "sast_obs",
            "sast_obs",
            {"rule_id": "sast/hmac"},
            _loc("crypto/hmac_guard.cpp", 28, 28, "scanner_obs"),
        )
    )

    graph_builder.add_relation(RelationRecord(IndexRelation.CALLS, handler_ident.value, verify_ident.value, True, 1.0))
    graph_builder.add_relation(RelationRecord(IndexRelation.CALLS, handler_ident.value, third_party_ident.value, True, 1.0))
    graph_builder.add_relation(RelationRecord(IndexRelation.GUARDS, guard_ident.value, verify_ident.value, True, 1.0))
    graph_builder.add_coverage("graph:cpp-main", "complete")
    graph_sha = graph_builder.build()
    graph_shard = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_sha,
        graph_fp,
        graph_db.relative_to(run_root).as_posix(),
        {"producer": "codeql"},
        (),
        "cpp-main",
    )

    source_fp = index_fingerprint(
        name="source",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "2" * 64}],
        tool_identity={"tool": "catalog-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    source_db = run_root / "data" / "indices" / "source" / "source-main.sqlite"
    source_builder = IndexBuilder(
        source_db,
        name="source",
        fingerprint=source_fp,
        target_snapshot=SNAPSHOT,
        shard_id="source-main",
    )
    hmac_span_ident = LogicalIdentity.derive(
        EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "crypto/hmac_guard.cpp", "lines": "25-30"}
    )
    third_party_span_ident = LogicalIdentity.derive(
        EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "third_party/helper.cpp", "lines": "1-3"}
    )
    source_builder.add_entity(
        EntityRecord(
            hmac_span_ident,
            "crypto/hmac_guard.cpp:25-30",
            "crypto/hmac_guard.cpp:25-30",
            "hmac_span",
            {},
            _loc("crypto/hmac_guard.cpp", 25, 30, "hmac_span"),
        )
    )
    source_builder.add_entity(
        EntityRecord(
            third_party_span_ident,
            "third_party/helper.cpp:1-3",
            "third_party/helper.cpp:1-3",
            "third_party_span",
            {},
            _loc("third_party/helper.cpp", 1, 3, "third_party_span"),
        )
    )
    source_builder.add_coverage("source:source-main", "complete")
    source_sha = source_builder.build()
    source_shard = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        source_sha,
        source_fp,
        source_db.relative_to(run_root).as_posix(),
        {"producer": "catalog"},
        (),
        "source-main",
    )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=[graph_shard, source_shard],
    )
    core = RetrievalCore(
        runs_dir,
        run_id,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    ids = {
        "handler": handler_ident.value,
        "verify_hmac": verify_ident.value,
        "hmac_guard": guard_ident.value,
        "hmac_span": hmac_span_ident.value,
        "third_party": third_party_ident.value,
        "third_party_span": third_party_span_ident.value,
        "scanner_obs": scanner_obs_ident.value,
    }
    shard_hashes = {"graph": graph_sha, "source": source_sha}
    return core, ids, shard_hashes


def _build_pending(
    claim: Claim,
    specs: list[tuple[str, tuple[str, ...], str, Predicate]],
) -> tuple[tuple[Any, ...], tuple[dict[str, Any], ...]]:
    submissions = [
        RequestSubmission(
            request_id=_req_id(claim.claim_id, f"r-{idx}"),
            claim_id=claim.claim_id,
            predicate=predicate,
            requested_kind=requested_kind,
            anchors=anchors,
            question=question,
            origin_cell_id=_cell_id("red-0"),
            round=0,
        )
        for idx, (question, anchors, requested_kind, predicate) in enumerate(specs)
    ]
    obligations = coalesce_obligations(
        submissions,
        claims_by_id={claim.claim_id: claim},
        scope_ceiling=f"package:{claim.package_id}",
    )
    pending, _cutoff = pending_followup_requests(obligations, max_requests=len(specs) + 1)
    return obligations, pending


def test_default_fulfill_evidence_requests_preserves_strict_package_isolation(
    multi_file_core: tuple[RetrievalCore, dict[str, str], dict[str, str]],
) -> None:
    core, ids, _shards = multi_file_core
    claim = _make_claim("strict-default", (ids["handler"],))
    _obs, pending = _build_pending(
        claim,
        [
            ("check verify_hmac at crypto/hmac_guard.cpp:28", (), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD),
            ("check verify_hmac at crypto/hmac_guard.cpp:28", (ids["handler"],), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD),
        ],
    )

    outcome = fulfill_evidence_requests(core, [ids["handler"]], pending)
    # First request has no in-package anchor and references only crypto/hmac_guard.cpp -> unfulfilled by default.
    # Second request only resolves the in-package anchor `handler`, never cross-file entities.
    assert (outcome.fulfilled_count, outcome.unfulfilled_count) == (1, 1)
    assert outcome.extra_entities == (ids["handler"],)
    cits = outcome.fulfilled_items[0]["resolved_citations"]
    assert [c["entity_id"] for c in cits] == [ids["handler"]]


def test_cross_file_one_hop_and_scope_fulfillment_resolves_first_party_and_rejects_out_of_scope(
    multi_file_core: tuple[RetrievalCore, dict[str, str], dict[str, str]],
) -> None:
    core, ids, shard_hashes = multi_file_core
    claim = _make_claim("cross-file-hmac", (ids["handler"],))
    admitted_scope = (
        ids["handler"],
        ids["verify_hmac"],
        ids["hmac_guard"],
        ids["hmac_span"],
        ids["scanner_obs"],
    )
    _obs, pending = _build_pending(
        claim,
        [
            (
                "check verify_hmac at crypto/hmac_guard.cpp:28",
                (ids["handler"],),
                "guard_fact",
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            ),
            (
                "check verify_hmac at third_party/helper.cpp:2",
                (),
                "symbol",
                Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            ),
        ],
    )

    outcome = fulfill_evidence_requests(
        core,
        package_entities=[ids["handler"]],
        pending_requests=pending,
        admitted_scope_entities=admitted_scope,
        enable_one_hop_expansion=True,
    )

    # First request fulfills across files; second request targeting third_party/helper.cpp fails closed!
    assert (outcome.fulfilled_count, outcome.unfulfilled_count) == (1, 1)
    item, = outcome.fulfilled_items
    resolved_by_id = {c["entity_id"]: c for c in item["resolved_citations"]}
    assert ids["handler"] in resolved_by_id
    assert ids["verify_hmac"] in resolved_by_id
    assert ids["hmac_guard"] in resolved_by_id
    assert ids["third_party"] not in resolved_by_id
    assert ids["third_party_span"] not in resolved_by_id
    assert ids["scanner_obs"] not in resolved_by_id
    assert all(not eid.startswith("asr:tool_observation:") for eid in outcome.extra_entities)
    assert set(outcome.extra_entities).issubset(set(admitted_scope))

    audits = [r for r in core.log.read()[0] if r["event_type"] == "RETRIEVAL_QUERY"]
    assert audits and all(
        r["job_id"] == "job_inference_security_review"
        and r["details"]["caller_kind"] == "evidence_fulfillment"
        for r in audits
    )

    for eid in (ids["verify_hmac"], ids["hmac_guard"]):
        expected_row, = core.find(identity=eid, limit=1)["results"]
        cit = resolved_by_id[eid]
        assert cit["shard_sha256"] == shard_hashes["graph"]
        assert cit["content_sha256"] == sha256_hex(expected_row)
        assert cit["index_manifest_sha256"] == core.manifest_sha256
        assert cit["guard_polarity"] == "auth_or_role_check"
        assert cit["location"]["path"] == "crypto/hmac_guard.cpp"


def test_pure_one_hop_neighborhood_and_source_shard_binding_and_scanner_blind_core(
    multi_file_core: tuple[RetrievalCore, dict[str, str], dict[str, str]],
) -> None:
    core, ids, shard_hashes = multi_file_core
    blind_core = bind_cell_core(core, scanner_blind=True)
    claim = _make_claim("one-hop-only", (ids["handler"],))

    # 1. Question without target symbol/path still discovers 1-hop CALLS neighbor within scope,
    #    while rejecting the 1-hop CALLS edge into out-of-scope third_party/helper.cpp.
    _obs_hop, pending_hop = _build_pending(
        claim,
        [("Does the downstream callee validate packet integrity?", (ids["handler"],), "symbol", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )
    hop_outcome = fulfill_evidence_requests(
        blind_core,
        package_entities=[ids["handler"], ids["scanner_obs"]],
        pending_requests=pending_hop,
        admitted_scope_entities=[ids["handler"], ids["verify_hmac"], ids["scanner_obs"]],
    )
    assert hop_outcome.fulfilled_count == 1
    hop_ids = [c["entity_id"] for c in hop_outcome.fulfilled_items[0]["resolved_citations"]]
    assert hop_ids == [ids["handler"], ids["verify_hmac"]]
    assert ids["third_party"] not in hop_ids
    assert ids["scanner_obs"] not in hop_ids

    # 2. Cross-file line-ref resolving an entity in the `source` shard binds to `source` shard's sha256.
    _obs_src, pending_src = _build_pending(
        claim,
        [("Inspect span at crypto/hmac_guard.cpp:28", (), "source_span", Predicate.AFFECTED_CONSTRUCT)],
    )
    src_outcome = fulfill_evidence_requests(
        blind_core,
        package_entities=[ids["handler"]],
        pending_requests=pending_src,
        admitted_scope_entities=[ids["handler"], ids["hmac_span"]],
    )
    assert src_outcome.fulfilled_count == 1
    src_cit, = src_outcome.fulfilled_items[0]["resolved_citations"]
    expected_span_row, = core.find(identity=ids["hmac_span"], limit=1)["results"]
    assert src_cit["entity_id"] == ids["hmac_span"]
    assert src_cit["index"] == "source"
    assert src_cit["shard_sha256"] == shard_hashes["source"]
    assert src_cit["shard_sha256"] != shard_hashes["graph"]
    assert src_cit["content_sha256"] == sha256_hex(expected_span_row)


def test_select_packages_for_followup_round_gates_ranks_and_caps(
    multi_file_core: tuple[RetrievalCore, dict[str, str], dict[str, str]],
) -> None:
    core, ids, _shards = multi_file_core
    ent = ids["handler"]

    # Package 1: Clean package (0 claims, 0 obligations) -> skipped.
    pkg_clean = FollowupPackageInput(package_id="pkg-01-clean")

    # Package 2: r5_confirmed-only package -> skipped even if a stale open obligation exists.
    claim_conf = _make_claim("confirmed", (ent,), package_id="pkg-02-confirmed")
    rels_conf = [
        _make_relation(claim_conf, predicate=p, kind=RelationKind.SUPPORTS, entity_id=ent, tag=f"c-{p.value}")
        for p in (
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        )
    ]
    adj_conf = adjudicate(claim_conf, rels_conf, verifier_independent=True, scope_entities={ent}, existing_claim_ids=())
    assert adj_conf.deciding_row is DecidingRow.CONFIRMED
    obs_conf, _ = _build_pending(
        claim_conf,
        [("Extra question?", (ent,), "symbol", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )

    # Package 3: r4_direct_contradiction package -> skipped.
    claim_contra = _make_claim("contradicted", (ent,), package_id="pkg-03-contradicted")
    rel_contra = _make_relation(
        claim_contra,
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.CONTRADICTS,
        entity_id=ent,
        tag="contra",
    )
    adj_contra = adjudicate(claim_contra, [rel_contra], verifier_independent=False, scope_entities={ent}, existing_claim_ids=())
    assert adj_contra.deciding_row is DecidingRow.DIRECT_CONTRADICTION
    obs_contra, _ = _build_pending(
        claim_contra,
        [("Guarded?", (ent,), "symbol", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )

    # Package 4: Multi-gap (>= 2 missing required predicates) unfulfilled package -> skipped.
    claim_multigap = _make_claim("multigap", (ent,), package_id="pkg-04-multigap")
    rel_one_only = _make_relation(
        claim_multigap,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ent,
        tag="mg-1",
    )
    adj_multigap = adjudicate(claim_multigap, [rel_one_only], verifier_independent=False, scope_entities={ent}, existing_claim_ids=())
    assert adj_multigap.deciding_row is DecidingRow.SUPPORTED
    obs_multigap, _ = _build_pending(
        claim_multigap,
        [("Check guard?", (ent,), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )

    # Package 5: 1-predicate r6_supported claim whose obligation is closed (UNSATISFIED) -> skipped.
    claim_closed_ob = _make_claim("closed-ob", (ent,), package_id="pkg-05-closed-ob")
    obs_closed_raw, _ = _build_pending(
        claim_closed_ob,
        [("Out of package?", (ids["third_party"],), "symbol", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )
    obs_closed = reconcile_obligations(
        obs_closed_raw,
        claims_by_id={claim_closed_ob.claim_id: claim_closed_ob},
        package_entities={ent},
        evaluated_round=0,
        terminal=False,
    )
    assert obs_closed[0].state is ObligationState.UNSATISFIED
    assert obs_closed[0].resolution.reason_code is ObligationReasonCode.OUTSIDE_PACKAGE

    # Package 6: Qualifying via single_predicate_supported_gap (missing 1 predicate + matching OPEN obligation).
    claim_gap_b = _make_claim("single-gap-b", (ent,), package_id="pkg-b-gap")
    rels_gap_b = [
        _make_relation(claim_gap_b, predicate=p, kind=RelationKind.SUPPORTS, entity_id=ent, tag=f"gb-{p.value}")
        for p in (
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
        )
    ]
    adj_gap_b = adjudicate(claim_gap_b, rels_gap_b, verifier_independent=False, scope_entities={ent}, existing_claim_ids=())
    assert adj_gap_b.deciding_row is DecidingRow.SUPPORTED
    obs_gap_b, _ = _build_pending(
        claim_gap_b,
        [("Is verify_hmac guard missing?", (ent,), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )

    # Package 7: Second single_predicate_supported_gap package (tie-breaker on package_id: pkg-a-gap < pkg-b-gap).
    claim_gap_a = _make_claim("single-gap-a", (ent,), package_id="pkg-a-gap")
    obs_gap_a, _ = _build_pending(
        claim_gap_a,
        [("Is guard ineffective?", (ent,), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )
    adj_gap_a_dict = {
        "claim_id": claim_gap_a.claim_id,
        "state": "supported",
        "deciding_row": "r6_supported",
        "missing_predicates": [Predicate.MISSING_OR_INEFFECTIVE_GUARD.value],
    }

    # Package 8: Qualifying via fulfilled_evidence_available (1 fulfilled item).
    claim_ful_1 = _make_claim("ful-1", (ent,), package_id="pkg-ful-1")
    obs_ful_1, pending_ful_1 = _build_pending(
        claim_ful_1,
        [("check verify_hmac at crypto/hmac_guard.cpp:28", (ent,), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD)],
    )
    ful_outcome_1 = fulfill_evidence_requests(
        core,
        package_entities=[ent],
        pending_requests=pending_ful_1,
        admitted_scope_entities=[ent, ids["verify_hmac"], ids["hmac_guard"]],
    )
    assert len(ful_outcome_1.fulfilled_items) == 1

    # Package 9: Qualifying via fulfilled_evidence_available (2 fulfilled items -> ranks FIRST!).
    claim_ful_2 = _make_claim("ful-2", (ent,), package_id="pkg-z-ful-2")
    obs_ful_2, pending_ful_2 = _build_pending(
        claim_ful_2,
        [
            ("check verify_hmac at crypto/hmac_guard.cpp:28", (ent,), "guard_fact", Predicate.MISSING_OR_INEFFECTIVE_GUARD),
            ("Inspect span at crypto/hmac_guard.cpp:28", (), "source_span", Predicate.AFFECTED_CONSTRUCT),
        ],
    )
    ful_outcome_2 = fulfill_evidence_requests(
        core,
        package_entities=[ent],
        pending_requests=pending_ful_2,
        admitted_scope_entities=[ent, ids["verify_hmac"], ids["hmac_guard"], ids["hmac_span"]],
    )
    assert len(ful_outcome_2.fulfilled_items) == 2

    inputs: list[Mapping[str, Any] | FollowupPackageInput] = [
        pkg_clean,
        {
            "package_id": "pkg-02-confirmed",
            "obligations": obs_conf,
            "fulfilled_items": ful_outcome_1.fulfilled_items,
            "claim_adjudications": [adj_conf],
        },
        {
            "package_id": "pkg-03-contradicted",
            "obligations": obs_contra,
            "fulfilled_items": (),
            "claim_adjudications": [adj_contra],
        },
        {
            "package_id": "pkg-04-multigap",
            "obligations": obs_multigap,
            "fulfilled_items": ({"obligation_id": obs_multigap[0].obligation_id, "resolved_citations": []},),
            "claim_adjudications": [adj_multigap],
        },
        {
            "package_id": "pkg-05-closed-ob",
            "obligations": obs_closed,
            "fulfilled_items": (),
            "claim_adjudications": [
                {
                    "claim_id": claim_closed_ob.claim_id,
                    "state": "supported",
                    "deciding_row": "r6_supported",
                    "predicates": [
                        PredicateStatus(Predicate.AFFECTED_CONSTRUCT, True, PredicateOutcome.SATISFIED, ("r1",), ()),
                        PredicateStatus(Predicate.MISSING_OR_INEFFECTIVE_GUARD, True, PredicateOutcome.UNRESOLVED, (), ()),
                    ],
                }
            ],
        },
        {
            "package_id": "pkg-b-gap",
            "obligations": obs_gap_b,
            "fulfilled_items": (),
            "claim_adjudications": [adj_gap_b],
        },
        {
            "package_id": "pkg-a-gap",
            "obligations": obs_gap_a,
            "fulfilled_items": (),
            "claim_adjudications": [adj_gap_a_dict],
        },
        {
            "package_id": "pkg-ful-1",
            "obligations": obs_ful_1,
            "fulfilled_items": ful_outcome_1.fulfilled_items,
            "claim_adjudications": [
                {"claim_id": claim_ful_1.claim_id, "state": "insufficient_evidence", "deciding_row": "r7_insufficient_evidence"}
            ],
        },
        {
            "package_id": "pkg-z-ful-2",
            "obligations": obs_ful_2,
            "fulfilled_items": ful_outcome_2.fulfilled_items,
            "claim_adjudications": (),
        },
    ]

    all_decisions = select_packages_for_followup_round(inputs, max_followup_packages=16)
    selected = [d for d in all_decisions if d.selected]
    assert [d.package_id for d in selected] == [
        "pkg-z-ful-2",
        "pkg-ful-1",
        "pkg-a-gap",
        "pkg-b-gap",
    ]
    by_pkg: dict[str, FollowupPackageDecision] = {d.package_id: d for d in all_decisions}
    assert by_pkg["pkg-z-ful-2"].reason == "fulfilled_evidence_available"
    assert by_pkg["pkg-z-ful-2"].fulfilled_count == 2
    assert by_pkg["pkg-ful-1"].reason == "fulfilled_evidence_available"
    assert by_pkg["pkg-ful-1"].fulfilled_count == 1
    assert by_pkg["pkg-a-gap"].reason == "single_predicate_supported_gap"
    assert by_pkg["pkg-b-gap"].reason == "single_predicate_supported_gap"

    assert by_pkg["pkg-01-clean"].selected is False and by_pkg["pkg-01-clean"].reason == "clean_package"
    assert by_pkg["pkg-02-confirmed"].selected is False and by_pkg["pkg-02-confirmed"].reason == "all_claims_confirmed"
    assert by_pkg["pkg-03-contradicted"].selected is False and by_pkg["pkg-03-contradicted"].reason == "claims_contradicted"
    assert by_pkg["pkg-04-multigap"].selected is False and by_pkg["pkg-04-multigap"].reason == "multi_predicate_unfulfilled_gap"
    assert by_pkg["pkg-05-closed-ob"].selected is False and by_pkg["pkg-05-closed-ob"].reason == "no_qualifying_followup_obligation"

    # Enforcing max_followup_packages=3 keeps the top 3 in deterministic rank order and caps the 4th.
    capped_decisions = select_packages_for_followup_round(inputs, max_followup_packages=3)
    assert [d.package_id for d in capped_decisions if d.selected] == [
        "pkg-z-ful-2",
        "pkg-ful-1",
        "pkg-a-gap",
    ]
    capped_map = {d.package_id: d for d in capped_decisions}
    assert capped_map["pkg-b-gap"].selected is False
    assert capped_map["pkg-b-gap"].reason == "max_followup_packages_cap"



def test_a_missing_machine_check_alone_selects_no_package() -> None:
    claim = _make_claim("machine-check", ("asr:symbol:" + "1" * 64,))
    guard, reach = Predicate.MISSING_OR_INEFFECTIVE_GUARD, Predicate.SOURCE_TO_SINK_REACHABILITY
    obligations, _ = _build_pending(claim, [
        ("Is the guard missing?", claim.affected_entities, "guard_fact", guard),
        ("Does the input reach the sink?", claim.affected_entities, "call_site", reach)])

    def selected(outcome: str | None, *missing: Predicate) -> bool:
        record: dict[str, Any] = {"claim_id": claim.claim_id, "state": "supported", "deciding_row": "r6_supported",
                                  "missing_predicates": [item.value for item in missing]}
        if outcome is not None:
            record["verifier_panel"] = {"outcome": outcome}
        decision, = select_packages_for_followup_round([{
            "package_id": claim.package_id, "obligations": obligations, "fulfilled_items": (),
            "claim_adjudications": [record]}], max_followup_packages=1)
        return decision.selected

    unchecked = "confirmed_without_machine_check"
    assert not selected(unchecked, guard)
    assert selected(unchecked, reach) and selected(unchecked, guard, reach)
    assert selected(None, guard) and selected("verifiers_disagree", guard)


def test_followup_gate_predicate_mismatch_and_validation_edges(
    multi_file_core: tuple[RetrievalCore, dict[str, str], dict[str, str]],
) -> None:
    from appsec_review.review.models import IntegrityError

    core, ids, _shards = multi_file_core
    ent = ids["handler"]
    claim = _make_claim("wrong-pred", (ent,), package_id="pkg-wrong-pred")

    # Obligation asks about ATTACKER_INPUT_CONTROL, whereas the single missing predicate is MISSING_OR_INEFFECTIVE_GUARD.
    obs_wrong_pred, pending = _build_pending(
        claim,
        [("Who controls input?", (ent,), "symbol", Predicate.ATTACKER_INPUT_CONTROL)],
    )
    decisions = select_packages_for_followup_round(
        {
            "pkg-wrong-pred": {
                "obligations": obs_wrong_pred,
                "fulfilled_items": (),
                "claim_adjudications": [
                    {
                        "claim_id": claim.claim_id,
                        "state": "supported",
                        "deciding_row": "r6_supported",
                        "missing_predicates": [Predicate.MISSING_OR_INEFFECTIVE_GUARD.value],
                    }
                ],
            }
        }
    )
    assert len(decisions) == 1
    assert decisions[0].selected is False
    assert decisions[0].reason == "no_qualifying_followup_obligation"

    # enable_one_hop_expansion=True with admitted_scope_entities=None expands 1-hop across accepted shards
    # while still stripping tool_observation entities.
    exp_outcome = fulfill_evidence_requests(
        core,
        package_entities=[ent],
        pending_requests=pending,
        admitted_scope_entities=None,
        enable_one_hop_expansion=True,
    )
    assert exp_outcome.fulfilled_count == 1
    assert all(not eid.startswith("asr:tool_observation:") for eid in exp_outcome.extra_entities)

    with pytest.raises(ValueError, match="non-negative"):
        select_packages_for_followup_round([], max_followup_packages=-1)

    with pytest.raises(IntegrityError, match="duplicate package_id"):
        select_packages_for_followup_round(
            [
                FollowupPackageInput(package_id="pkg-dup"),
                FollowupPackageInput(package_id="pkg-dup"),
            ]
        )
