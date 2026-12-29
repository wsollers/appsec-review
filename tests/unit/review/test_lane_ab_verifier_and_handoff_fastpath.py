"""Unit regressions for Lane A/B blind construct admissibility and accepted_handoff fast path."""
from __future__ import annotations

from collections.abc import Callable, Iterator
import hashlib
import os
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.graph.contract import Family
from appsec_review.indexing import store as indexing_store
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    TREE_SITTER_ACCEPTANCE,
    TREE_SITTER_AST,
    TREE_SITTER_TOOL_IO,
)
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.model import RelationKind as IndexRelation, canonical_json
from appsec_review.review.adjudication import DecidingRow, PredicateOutcome, adjudicate
from appsec_review.review.capability import CellCapability
from appsec_review.review.claims import normalize_claim
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    ClaimState,
    Lane,
    Predicate,
    RelationKind,
    Role,
)
from appsec_review.review.obligations import required_predicates_for
from appsec_review.runtime.artifacts import (
    artifact_output_dir,
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    seal_tree,
    unseal_tree,
    write_instance_status,
)
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.validation import remember_digest, validation_scope
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.review_warrants.test_optin_wiring import SNAPSHOT, _graph_entity, _loc

RUN_ID = "2026-12-15-9901"
RECEIPT_RED = "1" * 64
RECEIPT_VERIFIER = "2" * 64


@pytest.fixture
def seal_tracker() -> Iterator[Callable[[Path], None]]:
    sealed: list[Path] = []

    def _seal(path: Path) -> None:
        seal_tree(path)
        sealed.append(path)

    try:
        yield _seal
    finally:
        for path in reversed(sealed):
            if path.exists():
                unseal_tree(path)


def _write_sparse_file(path: Path, size_bytes: int, header: bytes = b"SQLite format 3\x00") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, header)
        os.ftruncate(fd, size_bytes)
    finally:
        os.close(fd)


def test_accepted_handoff_skips_100mb_shards_caches_and_invalidates_on_tamper_or_rotation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seal_tracker: Callable[[Path], None],
) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-fast"
    inst_dir = instance_root(run_root, "job_tree_sitter_ast", "default")
    attempt_id, attempt_1 = next_attempt_dir(inst_dir)

    # 100 MB .sqlite and .jsonl files alongside accepted-tree-sitter-ast.json in out/
    hundred_mb = 100 * 1024 * 1024
    sqlite_shard = artifact_output_dir(attempt_1, TREE_SITTER_AST) / "ast-0001.sqlite"
    jsonl_stream = artifact_output_dir(attempt_1, TREE_SITTER_TOOL_IO) / "parse-events.jsonl"
    bin_blob = artifact_output_dir(attempt_1, TREE_SITTER_TOOL_IO) / "raw-cache.bin"
    _write_sparse_file(sqlite_shard, hundred_mb, b"SQLite format 3\x00")
    _write_sparse_file(jsonl_stream, hundred_mb, b'{"event":"parse"}\n')
    _write_sparse_file(bin_blob, 16 * 1024 * 1024, b"\x00\x01\x02\x03")

    handoff_dir = artifact_output_dir(attempt_1, TREE_SITTER_ACCEPTANCE)
    handoff_dir.mkdir(parents=True, exist_ok=True)
    handoff_file = handoff_dir / "accepted-tree-sitter-ast.json"
    doc_v1 = {
        "schema": "appsec-review/tree-sitter-ast-handoff/1",
        "target_snapshot": "snap-v1",
        "revision": 1,
    }
    atomic_json(handoff_file, doc_v1)

    write_instance_status(
        attempt_1,
        run_id=run_root.name,
        job_id="job_tree_sitter_ast",
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint="snap-v1",
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:01Z",
        duration_ms=100,
    )
    # A file changed within the last clock ticks is compared by content; these were sealed a minute ago.
    for path in (handoff_file, attempt_1 / "status.json"):
        os.utime(path, (time.time() - 60, time.time() - 60))
    seal_tracker(attempt_1)
    flip_current_symlink(inst_dir, attempt_id)

    hashed_paths: list[str] = []
    real_sha256 = file_sha256

    def _spy_sha256(path: Path) -> str:
        hashed_paths.append(Path(path).name)
        if Path(path).suffix in {".sqlite", ".jsonl", ".bin"}:
            raise AssertionError(f"accepted_handoff must never hash {path}")
        return real_sha256(path)

    monkeypatch.setattr(indexing_store, "file_sha256", _spy_sha256)

    # Warm lookup: <10ms, zero .sqlite/.jsonl/.bin reads, exactly 1 hash of accepted-tree-sitter-ast.json
    t0 = time.perf_counter()
    first = accepted_handoff(run_root, "job_tree_sitter_ast")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert first is not None
    assert elapsed_ms < 10.0, f"accepted_handoff took {elapsed_ms:.2f}ms (>10ms)"
    assert hashed_paths == ["accepted-tree-sitter-ast.json"]
    expected_v1_sha = real_sha256(handoff_file)
    assert first.handoff["outputs"]["default.tree_sitter_acceptance.accepted-tree-sitter-ast.json"] == {
        "artifact": {
            "path": "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/accepted-tree-sitter-ast.json",
            "sha256": expected_v1_sha,
            "size_bytes": handoff_file.stat().st_size,
        }
    }

    # Repeated lookup hits stat-stamped memo without re-hashing the JSON file
    t1 = time.perf_counter()
    second = accepted_handoff(run_root, "job_tree_sitter_ast")
    repeat_ms = (time.perf_counter() - t1) * 1000.0
    assert second is not None
    assert repeat_ms < 10.0
    assert second.sha256 == first.sha256
    assert second.handoff == first.handoff
    assert hashed_paths == ["accepted-tree-sitter-ast.json"]

    # Mutating returned dict cannot corrupt cached memo state
    first.handoff["outputs"].clear()
    third = accepted_handoff(run_root, "job_tree_sitter_ast")
    assert third is not None and "default.tree_sitter_acceptance.accepted-tree-sitter-ast.json" in third.handoff["outputs"]
    assert hashed_paths == ["accepted-tree-sitter-ast.json"]

    # Immediate tamper detection (including same-byte-length in-place overwrite inside the same clock tick!)
    unseal_tree(attempt_1)
    tampered_bytes = canonical_json({
        "schema": "appsec-review/tree-sitter-ast-handoff/1",
        "target_snapshot": "snap-v1",
        "revision": 2,
    })
    handoff_file.write_bytes(tampered_bytes)
    seal_tree(attempt_1)

    after_tamper = accepted_handoff(run_root, "job_tree_sitter_ast")
    assert after_tamper is not None
    assert after_tamper.sha256 != second.sha256
    assert hashed_paths == ["accepted-tree-sitter-ast.json", "accepted-tree-sitter-ast.json"]
    assert (
        after_tamper.handoff["outputs"]["default.tree_sitter_acceptance.accepted-tree-sitter-ast.json"]["artifact"]["sha256"]
        == hashlib.sha256(tampered_bytes).hexdigest()
    )

    # Immediate detection of current -> attempt_0002 symlink rotation + ValidationContext digest reuse
    attempt_2_id, attempt_2 = next_attempt_dir(inst_dir)
    handoff_dir_2 = artifact_output_dir(attempt_2, TREE_SITTER_ACCEPTANCE)
    handoff_dir_2.mkdir(parents=True, exist_ok=True)
    handoff_file_2 = handoff_dir_2 / "accepted-tree-sitter-ast.json"
    doc_v3 = {
        "schema": "appsec-review/tree-sitter-ast-handoff/1",
        "target_snapshot": "snap-v3",
        "revision": 3,
    }
    atomic_json(handoff_file_2, doc_v3)
    write_instance_status(
        attempt_2,
        run_id=run_root.name,
        job_id="job_tree_sitter_ast",
        instance="default",
        attempt_id=attempt_2_id,
        terminal_status="SUCCEEDED",
        source_fingerprint="snap-v3",
        started_at="2026-12-15T00:00:02Z",
        completed_at="2026-12-15T00:00:03Z",
        duration_ms=100,
    )
    seal_tracker(attempt_2)
    flip_current_symlink(inst_dir, attempt_2_id)

    monkeypatch.setattr(indexing_store, "file_sha256", real_sha256)
    with validation_scope(run_root, use_run_snapshot=False):
        precomputed_sha = real_sha256(handoff_file_2)
        remember_digest(run_root, handoff_file_2, precomputed_sha)
        rotated = accepted_handoff(run_root, "job_tree_sitter_ast")
        assert rotated is not None
        assert rotated.get("attempt_id") == "attempt_0002"
        assert rotated.get("target_snapshot") == "snap-v3"
        assert rotated.sha256 != after_tamper.sha256
        assert (
            rotated.handoff["outputs"]["default.tree_sitter_acceptance.accepted-tree-sitter-ast.json"]["artifact"]["sha256"]
            == precomputed_sha
        )


@pytest.fixture
def blind_review_fixture(tmp_path: Path) -> tuple[RetrievalCore, dict[str, str]]:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    target = tmp_path / "target"
    target.mkdir(parents=True)

    py_src = (
        "def get_photo(request, photo_id):\n"
        "    owner = request.headers.get('X-Subject')\n"
        "    return load_blob(owner, photo_id)\n"
    )
    cpp_src = (
        "bool verify_tag(const uint8_t* msg, size_t n, uint32_t tag) {\n"
        "    return crc32_tag(msg, n) == tag;\n"
        "}\n"
        "void copy_pkt(char* dst, const char* src, size_t n) {\n"
        "    memcpy(dst, src, n);\n"
        "}\n"
    )
    py_file = target / "storage" / "service.py"
    py_file.parent.mkdir(parents=True)
    py_file.write_text(py_src, encoding="utf-8")
    py_sha = file_sha256(py_file)

    cpp_file = target / "src" / "auth.cpp"
    cpp_file.parent.mkdir(parents=True)
    cpp_file.write_text(cpp_src, encoding="utf-8")
    cpp_sha = file_sha256(cpp_file)

    del py_sha, cpp_sha
    loc_py_fn = _loc(py_file, "storage/service.py", "def get_photo(request, photo_id):")
    loc_py_hdr = _loc(py_file, "storage/service.py", "owner = request.headers.get('X-Subject')")
    loc_py_sink = _loc(py_file, "storage/service.py", "return load_blob(owner, photo_id)")

    loc_crc_fn = _loc(cpp_file, "src/auth.cpp", "bool verify_tag(const uint8_t* msg, size_t n, uint32_t tag)")
    loc_crc_cmp = _loc(cpp_file, "src/auth.cpp", "return crc32_tag(msg, n) == tag;")
    loc_cpy_fn = _loc(cpp_file, "src/auth.cpp", "void copy_pkt(char* dst, const char* src, size_t n)")
    loc_cpy_sink = _loc(cpp_file, "src/auth.cpp", "memcpy(dst, src, n);")

    ids: dict[str, str] = {}
    analysis_ents: list[EntityRecord] = []
    graph_ents: list[EntityRecord] = []
    graph_rels: list[RelationRecord] = []
    build_ents: list[EntityRecord] = []

    def _put(bucket: list[EntityRecord], key: str, rec: EntityRecord) -> str:
        bucket.append(rec)
        ids[key] = rec.identity.value
        return rec.identity.value

    _put(analysis_ents, "py_sym", EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": "py_sym"}),
        "py_sym", "get_photo", "def get_photo", {}, loc_py_fn,
    ))
    _put(analysis_ents, "py_ast_hdr", EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "py_ast_hdr"}),
        "py_ast_hdr", "call", "request.headers.get", {}, loc_py_hdr,
    ))
    _put(analysis_ents, "py_ast_sink", EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "py_ast_sink"}),
        "py_ast_sink", "call", "load_blob", {}, loc_py_sink,
    ))
    _put(analysis_ents, "crc_sym", EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": "crc_sym"}),
        "crc_sym", "verify_tag", "verify_tag", {}, loc_crc_fn,
    ))
    _put(analysis_ents, "crc_ast", EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "crc_ast"}),
        "crc_ast", "binary_expression", "crc32_tag(msg, n) == tag", {}, loc_crc_cmp,
    ))
    _put(analysis_ents, "cpy_sym", EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": "cpy_sym"}),
        "cpy_sym", "copy_pkt", "copy_pkt", {}, loc_cpy_fn,
    ))
    _put(analysis_ents, "cpy_ast", EntityRecord(
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"k": "cpy_ast"}),
        "cpy_ast", "call_expression", "memcpy(dst, src, n)", {}, loc_cpy_sink,
    ))

    sink_cpy = _put(graph_ents, "sink_cpy", _graph_entity(
        Family.SINK_SITE,
        {"path": "src/auth.cpp", "start_byte": loc_cpy_sink.start_byte, "end_byte": loc_cpy_sink.end_byte,
         "sink_class": "memory_write", "argument_index": 2},
        {"sink_class": "memory_write", "cwe_family": "CWE-120", "argument_index": 2},
        loc_cpy_sink,
    ))
    guard_none = _put(graph_ents, "guard_none", _graph_entity(
        Family.GUARD_FACT,
        {"sink_identity": sink_cpy, "condition_path": "src/auth.cpp",
         "condition_start_byte": 0, "condition_end_byte": 0},
        {"sink": {"sink_site": sink_cpy, "sink_class": "memory_write"},
         "guard_state": "none", "polarity": "unknown", "condition": None,
         "constrains_sink_operand": "unknown", "comparison": None,
         "destination": {"object_bytes": 32}},
        loc_cpy_sink,
    ))
    bad_call_ent = _graph_entity(
        Family.CALL_SITE,
        {"caller_symbol": ids["cpy_sym"], "path": "src/auth.cpp",
         "start_byte": loc_cpy_sink.start_byte, "end_byte": loc_cpy_sink.end_byte, "callee_name": "memcpy"},
        {"callee_name": "memcpy", "dispatch": "direct"},
        loc_cpy_sink,
    )
    bad_payload = dict(bad_call_ent.payload)
    bad_payload["cross_check"] = {"rule": "graph-cross-check/1", "state": "disagree", "producers": ["clangd"]}
    bad_payload["admissibility"] = {
        "rule": "graph-fact-admissibility/1",
        "direct_eligible": False,
        "ineligibility_reasons": ["cross_check_disagree"],
    }
    _put(graph_ents, "bad_call", EntityRecord(
        bad_call_ent.identity, bad_call_ent.native_id, bad_call_ent.name,
        bad_call_ent.text, bad_payload, bad_call_ent.location,
    ))
    graph_rels.append(RelationRecord(IndexRelation.GUARDS, guard_none, sink_cpy, True, 1.0))

    _put(build_ents, "build_act", EntityRecord(
        LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"k": "cc-auth"}),
        "cc-auth", "c++ -O2 src/auth.cpp", "compile auth.cpp", {"flags": ["-O2"]},
    ))

    identities: list[IndexIdentity] = []
    for name, shard, ents, rels in (
        ("analysis", "default", analysis_ents, []),
        ("graph", "cpp-debug", graph_ents, graph_rels),
        ("build", "default", build_ents, []),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"sha256": "a" * 64}],
            tool_identity={"tool": "fixture"},
            parser_identity="p/1",
            normalizer_identity="n/1",
            mapping_identity="m/1",
        )
        db = run_root / "data" / "indices" / name / shard / f"{fp}.sqlite"
        builder = IndexBuilder(db, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard)
        for ent in ents:
            builder.add_entity(ent)
        for rel in rels:
            builder.add_relation(rel)
        builder.add_coverage(f"{name}:{shard}", "complete", None)
        sha = builder.build()
        identities.append(IndexIdentity(
            name, "appsec-review/retrieval-index/2", sha, fp,
            db.relative_to(run_root).as_posix(), {"fixture": name}, (), shard,
        ))

    manifest = run_root / "data" / "indices" / "manifests" / "fixture.json"
    write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=identities)
    manifest_art = {
        "path": manifest.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest),
        "size_bytes": manifest.stat().st_size,
    }
    handoff = run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0001" / "handoff.json"
    handoff.parent.mkdir(parents=True, exist_ok=True)
    write_fixture_handoff(run_root, handoff, {
        "source_fingerprint": SNAPSHOT,
        "status": "ACCEPTED",
        "job_id": "fixture",
        "attempt_id": "attempt_0001",
        "artifacts": [manifest_art],
        "outputs": {},
    })
    atomic_json(run_root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1",
        "run_id": RUN_ID,
        "handoff_path": handoff.relative_to(run_root).as_posix(),
        "handoff_sha256": file_sha256(handoff),
        "manifest_path": manifest_art["path"],
        "manifest_sha256": manifest_art["sha256"],
    })
    return RetrievalCore(runs, RUN_ID), ids


def _make_cell(core: RetrievalCore, role: Role, cell_id: str, receipt: str, *, scanner_blind: bool = True) -> Any:
    cap = CellCapability.issue(
        run_id=RUN_ID,
        manifest_sha256=core.manifest_sha256,
        package_id="pkg-hunt-1",
        package_sha256="9" * 64,
        role=role,
        round=0,
        tools=("find", "read_excerpt"),
        indexes=("analysis", "graph"),
        max_queries=8,
        max_turns=4,
        page_size=20,
        max_depth=4,
        scanner_blind=scanner_blind,
    )
    return SimpleNamespace(
        cell_id=cell_id,
        spec=SimpleNamespace(role=role, provider="copilot-sdk", model="gpt-6.3-astra" if role is Role.INDEPENDENT_VERIFIER else "gemini-4-carbon"),
        capability=cap,
        record=CellRecord(
            cell_id=cell_id,
            lane=Lane.HUNT,
            package_id="pkg-hunt-1",
            role=role,
            persona="auth_session",
            stack_profile="python_service",
            task="blind_verifier" if role is Role.INDEPENDENT_VERIFIER else "boundary_in",
            claim_id=None,
            status=CellStatus.SUCCEEDED,
            attempts=1,
            receipt_sha256=receipt,
        ),
    )


def test_scanner_blind_authz_and_crypto_claims_confirm_while_numeric_cwe120_enforces_guardrail(
    blind_review_fixture: tuple[RetrievalCore, dict[str, str]],
) -> None:
    core, ids = blind_review_fixture
    ctx = SimpleNamespace(core=core, settings=SimpleNamespace(warrant_policy=SimpleNamespace(enabled=False)), rule_predicates={})
    seen_all = set(ids.values())

    hunter_cell = _make_cell(core, Role.HYPOTHESIS_HUNTER, "cell-" + "1" * 64, RECEIPT_RED, scanner_blind=True)
    verifier_cell = _make_cell(core, Role.INDEPENDENT_VERIFIER, "cell-" + "2" * 64, RECEIPT_VERIFIER, scanner_blind=True)
    red_actor = ActorRecord("actor-" + "1" * 64, "copilot-sdk", "gemini-4-carbon", hunter_cell.cell_id)
    ver_actor = ActorRecord("actor-" + "2" * 64, "copilot-sdk", "gpt-6.3-astra", verifier_cell.cell_id)

    # 1) Non-numeric Python CWE-639 authz_bypass reaches r5_confirmed via symbol/ast_node citations
    cwe639_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="pkg-hunt-1",
        affected_entities=[ids["py_sym"]],
        weakness_cwe="CWE-639",
        security_predicate="authz_bypass",
        preconditions=["attacker_controls_request_field"],
        statement="get_photo trusts X-Subject header to select blob owner without session binding.",
        accepted_cwe_ids={"CWE-639"},
        origin_cell_ids=(hunter_cell.cell_id,),
    ).claim
    authz_items = [
        {"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": ids["py_sym"]},
        {"predicate": Predicate.ATTACKER_INPUT_CONTROL.value, "kind": "supports", "entity_id": ids["py_ast_hdr"]},
        {"predicate": Predicate.SOURCE_TO_SINK_REACHABILITY.value, "kind": "supports", "entity_id": ids["py_ast_sink"]},
        {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids["py_sym"]},
    ]
    red_authz_rels, red_gaps = teams._relations(ctx, hunter_cell, cwe639_claim.claim_id, authz_items, seen_all, claim=cwe639_claim)
    ver_authz_rels, ver_gaps = teams._relations(ctx, verifier_cell, cwe639_claim.claim_id, authz_items, seen_all, claim=cwe639_claim)
    assert not red_gaps and not ver_gaps

    ind_639, ind_gaps_639 = verify_independence(
        ver_actor, [red_actor], b'{"clean":true}', ["get_photo trusts X-Subject"],
        ver_authz_rels, required_predicates_for(cwe639_claim), {RECEIPT_VERIFIER},
        claim_id=cwe639_claim.claim_id,
    )
    assert ind_639 is True and ind_gaps_639 == []
    dec_639 = adjudicate(cwe639_claim, [*red_authz_rels, *ver_authz_rels], ind_639, seen_all, ())
    assert dec_639.state is ClaimState.CONFIRMED
    assert dec_639.deciding_row is DecidingRow.CONFIRMED

    # 2) Non-numeric C++ CWE-327 crypto_weakness reaches r5_confirmed via symbol/ast_node citations
    cwe327_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="pkg-hunt-1",
        affected_entities=[ids["crc_sym"]],
        weakness_cwe="CWE-327",
        security_predicate="crypto_weakness",
        preconditions=[],
        statement="verify_tag authenticates frames with non-cryptographic CRC32 checksum.",
        accepted_cwe_ids={"CWE-327"},
        origin_cell_ids=(hunter_cell.cell_id,),
    ).claim
    crypto_items = [
        {"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": ids["crc_sym"]},
        {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids["crc_ast"]},
    ]
    red_crypto_rels, _ = teams._relations(ctx, hunter_cell, cwe327_claim.claim_id, crypto_items, seen_all, claim=cwe327_claim)
    ver_crypto_rels, _ = teams._relations(ctx, verifier_cell, cwe327_claim.claim_id, crypto_items, seen_all, claim=cwe327_claim)
    ind_327, ind_gaps_327 = verify_independence(
        ver_actor, [red_actor], b'{"clean":true}', ["verify_tag authenticates frames"],
        ver_crypto_rels, required_predicates_for(cwe327_claim), {RECEIPT_VERIFIER},
        claim_id=cwe327_claim.claim_id,
    )
    assert ind_327 is True and ind_gaps_327 == []
    dec_327 = adjudicate(cwe327_claim, [*red_crypto_rels, *ver_crypto_rels], ind_327, seen_all, ())
    assert dec_327.state is ClaimState.CONFIRMED
    assert dec_327.deciding_row is DecidingRow.CONFIRMED

    # 3) Numeric CWE-120 with uncited guard_fact enforces numeric-reasoning-guardrail/1 (stops at r6_supported!)
    cwe120_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="pkg-hunt-1",
        affected_entities=[ids["cpy_sym"]],
        weakness_cwe="CWE-120",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_request_field"],
        statement="copy_pkt copies n bytes into dst without checking destination capacity.",
        accepted_cwe_ids={"CWE-120"},
        origin_cell_ids=(hunter_cell.cell_id,),
    ).claim
    numeric_uncited_guard = [
        {"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": ids["sink_cpy"]},
        {"predicate": Predicate.ATTACKER_INPUT_CONTROL.value, "kind": "supports", "entity_id": ids["cpy_sym"]},
        {"predicate": Predicate.SOURCE_TO_SINK_REACHABILITY.value, "kind": "supports", "entity_id": ids["cpy_ast"]},
        # Cites ast_node instead of guard_fact on missing_or_ineffective_guard!
        {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids["cpy_ast"]},
    ]
    red_num_rels, _ = teams._relations(ctx, hunter_cell, cwe120_claim.claim_id, numeric_uncited_guard, seen_all, claim=cwe120_claim)
    ver_num_rels, _ = teams._relations(ctx, verifier_cell, cwe120_claim.claim_id, numeric_uncited_guard, seen_all, claim=cwe120_claim)

    guard_rels = [r for r in ver_num_rels if r.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD]
    assert len(guard_rels) == 1 and guard_rels[0].admissibility is Admissibility.ANALYST_ASSESSED

    ind_120_uncited, ind_gaps_120 = verify_independence(
        ver_actor, [red_actor], b'{"clean":true}', ["copy_pkt copies n bytes"],
        ver_num_rels, required_predicates_for(cwe120_claim), {RECEIPT_VERIFIER},
        claim_id=cwe120_claim.claim_id,
    )
    assert ind_120_uncited is False
    assert [(g.reason, g.predicate) for g in ind_gaps_120] == [
        ("verifier_lacks_independent_support", Predicate.MISSING_OR_INEFFECTIVE_GUARD)
    ]
    dec_120_uncited = adjudicate(cwe120_claim, [*red_num_rels, *ver_num_rels], ind_120_uncited, seen_all, ())
    assert dec_120_uncited.state is ClaimState.SUPPORTED
    assert dec_120_uncited.deciding_row is DecidingRow.SUPPORTED
    by_pred = {p.predicate: p.outcome for p in dec_120_uncited.predicates if p.required}
    assert by_pred[Predicate.MISSING_OR_INEFFECTIVE_GUARD] is PredicateOutcome.UNRESOLVED

    # When guard_fact (guard_state == "none") IS cited, CWE-120 reaches r5_confirmed!
    ver_guard_rels, _ = teams._relations(
        ctx, verifier_cell, cwe120_claim.claim_id,
        [*numeric_uncited_guard[:3], {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids["guard_none"]}],
        seen_all, claim=cwe120_claim,
    )
    ind_120_cited, _ = verify_independence(
        ver_actor, [red_actor], b'{"clean":true}', ["copy_pkt copies n bytes"],
        ver_guard_rels, required_predicates_for(cwe120_claim), {RECEIPT_VERIFIER},
        claim_id=cwe120_claim.claim_id,
    )
    assert ind_120_cited is True
    dec_120_cited = adjudicate(cwe120_claim, [*red_num_rels, *ver_guard_rels], ind_120_cited, seen_all, ())
    assert dec_120_cited.state is ClaimState.CONFIRMED
    assert dec_120_cited.deciding_row is DecidingRow.CONFIRMED

    # 4) Irrelevant build_action cited for taint/reachability stays INDIRECT even on blind verifier
    irrelevant_rels, _ = teams._relations(
        ctx, verifier_cell, cwe639_claim.claim_id,
        [{"predicate": Predicate.SOURCE_TO_SINK_REACHABILITY.value, "kind": "supports", "entity_id": ids["build_act"]}],
        seen_all, claim=cwe639_claim,
    )
    assert len(irrelevant_rels) == 1 and irrelevant_rels[0].admissibility is Admissibility.INDIRECT

    # 5) Symmetric falsification: blind verifier contradicting non-numeric CWE-639 construct refutes the claim
    contra_rels, _ = teams._relations(
        ctx, verifier_cell, cwe639_claim.claim_id,
        [{"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "contradicts", "entity_id": ids["py_sym"]}],
        seen_all, claim=cwe639_claim,
    )
    assert len(contra_rels) == 1
    assert contra_rels[0].kind is RelationKind.CONTRADICTS
    assert contra_rels[0].admissibility is Admissibility.DIRECT_FOR_MAPPED_PREDICATE
    dec_refuted = adjudicate(cwe639_claim, [red_authz_rels[0], *contra_rels], False, seen_all, ())
    assert dec_refuted.state is ClaimState.CONTRADICTED
    assert dec_refuted.deciding_row is DecidingRow.DIRECT_CONTRADICTION


def test_lane_a_blind_verifier_confirms_non_codeql_claim_and_rejects_ineligible_graph_construct(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seal_tracker: Callable[[Path], None],
    blind_review_fixture: tuple[RetrievalCore, dict[str, str]],
) -> None:
    core, ids = blind_review_fixture
    ctx = SimpleNamespace(
        core=core,
        settings=SimpleNamespace(warrant_policy=SimpleNamespace(enabled=False)),
        rule_predicates={},
    )
    seen_all = set(ids.values())

    # Lane A non-blind RED_TEAM_ANALYST + Lane A INDEPENDENT_VERIFIER (scanner_blind=False on capability)
    lead_red = _make_cell(core, Role.RED_TEAM_ANALYST, "cell-" + "3" * 64, RECEIPT_RED, scanner_blind=False)
    lead_ver = _make_cell(core, Role.INDEPENDENT_VERIFIER, "cell-" + "4" * 64, RECEIPT_VERIFIER, scanner_blind=False)

    lead_claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="pkg-lead-1",
        affected_entities=[ids["py_sym"]],
        weakness_cwe="CWE-639",
        security_predicate="authz_bypass",
        preconditions=["attacker_controls_request_field"],
        statement="Lead lane authz bypass confirmed by blind verifier via first-principles constructs.",
        accepted_cwe_ids={"CWE-639"},
        origin_cell_ids=(lead_red.cell_id,),
    ).claim

    items = [
        {"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": ids["py_sym"]},
        {"predicate": Predicate.ATTACKER_INPUT_CONTROL.value, "kind": "supports", "entity_id": ids["py_ast_hdr"]},
        {"predicate": Predicate.SOURCE_TO_SINK_REACHABILITY.value, "kind": "supports", "entity_id": ids["sink_cpy"]},
        {"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": ids["py_ast_sink"]},
    ]
    # Non-blind Lane A Red keeps ANALYST_ASSESSED on source constructs, while blind Verifier qualifies them
    red_rels, _ = teams._relations(ctx, lead_red, lead_claim.claim_id, items, seen_all, claim=lead_claim)
    ver_rels, _ = teams._relations(ctx, lead_ver, lead_claim.claim_id, items, seen_all, claim=lead_claim)

    assert [r.admissibility for r in red_rels if r.predicate is Predicate.ATTACKER_INPUT_CONTROL] == [
        Admissibility.ANALYST_ASSESSED
    ]
    assert all(
        r.admissibility in {Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE}
        for r in ver_rels
    )

    red_actor = ActorRecord("actor-" + "3" * 64, "copilot-sdk", "gemini-4-carbon", lead_red.cell_id)
    ver_actor = ActorRecord("actor-" + "4" * 64, "copilot-sdk", "gpt-6.3-astra", lead_ver.cell_id)
    ind, ind_gaps = verify_independence(
        ver_actor, [red_actor], b'{"clean":true}', ["Lead lane authz bypass"],
        ver_rels, required_predicates_for(lead_claim), {RECEIPT_VERIFIER},
        claim_id=lead_claim.claim_id,
    )
    assert ind is True and ind_gaps == []
    dec = adjudicate(lead_claim, [*red_rels, *ver_rels], ind, seen_all, ())
    assert dec.state is ClaimState.CONFIRMED
    assert dec.deciding_row is DecidingRow.CONFIRMED

    # Ineligible graph construct (cross_check_disagree) stays INDIRECT even on blind verifier
    inelig_rels, _ = teams._relations(
        ctx, lead_ver, lead_claim.claim_id,
        [{"predicate": Predicate.SOURCE_TO_SINK_REACHABILITY.value, "kind": "supports", "entity_id": ids["bad_call"]}],
        seen_all, claim=lead_claim,
    )
    assert len(inelig_rels) == 1 and inelig_rels[0].admissibility is Admissibility.INDIRECT

    # Oversized .json (>32 MiB) in out/ is skipped before file_sha256
    run_root = tmp_path / "runs" / "2026-12-15-oversized"
    inst_dir = instance_root(run_root, "job_tree_sitter_ast", "default")
    att_id, att = next_attempt_dir(inst_dir)
    out_acc = artifact_output_dir(att, TREE_SITTER_ACCEPTANCE)
    out_acc.mkdir(parents=True, exist_ok=True)
    atomic_json(out_acc / "accepted-tree-sitter-ast.json", {"schema": "ok", "small": True})
    _write_sparse_file(out_acc / "giant-dump.json", 40 * 1024 * 1024, b'{"huge":')
    write_instance_status(
        att,
        run_id=run_root.name,
        job_id="job_tree_sitter_ast",
        instance="default",
        attempt_id=att_id,
        terminal_status="SUCCEEDED",
        source_fingerprint="snap-giant",
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:01Z",
        duration_ms=50,
    )
    seal_tracker(att)
    flip_current_symlink(inst_dir, att_id)

    seen_hashes: list[str] = []
    real_sha = file_sha256
    monkeypatch.setattr(
        indexing_store,
        "file_sha256",
        lambda p: (seen_hashes.append(Path(p).name), real_sha(p))[1],
    )
    acc = accepted_handoff(run_root, "job_tree_sitter_ast")
    assert acc is not None
    assert seen_hashes == ["accepted-tree-sitter-ast.json"]
