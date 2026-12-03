"""Bounded-memory per-shard validation and cross-shard relation closure tests."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from types import SimpleNamespace

import pytest
import yaml

import appsec_review.retrieval.index as index_mod
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest
from appsec_review.runtime.contracts import EvidenceAuthority, InputRequirement, JobContract
from appsec_review.runtime.datasets import dataset_contract
from appsec_review.runtime.inputs import input_read_scope
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner, reference
from appsec_review.storage.validation import validation_scope
from tests.handoff_fixture import write_fixture_handoff

TREE_SITTER = "job_tree_sitter_ast"
CATALOG = "job_target_catalog"
HISTORY = "job_source_history_analysis"
SNAPSHOT = "target-sha256:" + "2" * 64


def _owner(root: Path, attempt: str = "attempt_0001") -> SharedArtifacts:
    from appsec_review.jobs.job_tree_sitter_ast.datasets import DATASETS

    attempt_root = root / "data/jobs" / TREE_SITTER / "attempts" / attempt
    actor = {
        "run_id": root.name,
        "job_id": TREE_SITTER,
        "attempt_id": attempt,
        "orchestration": {"system": "fixture"},
    }
    atomic_json(
        attempt_root / "claim.json",
        {
            **actor,
            "attempt_path": attempt_root.relative_to(root).as_posix(),
            "dataset_contract": dataset_contract(
                TREE_SITTER, ("load", "plan", "parse", "acceptance"), DATASETS
            ),
        },
    )
    return SharedArtifacts(
        root, attempt_root, {**actor, "claim": reference(root, attempt_root / "claim.json")}
    )


def _symbol(key: str) -> LogicalIdentity:
    return LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": key})


def _build_analysis_shard(
    root: Path,
    shard_id: str,
    entities: list[LogicalIdentity],
    relations: list[RelationRecord],
) -> IndexIdentity:
    fingerprint = hashlib.sha256(shard_id.encode("utf-8")).hexdigest()
    shard_path = root / "data/indices/analysis" / f"{fingerprint}.sqlite"
    builder = IndexBuilder(
        shard_path,
        name="analysis",
        fingerprint=fingerprint,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
    )
    for ident in entities:
        builder.add_entity(EntityRecord(ident, ident.value, ident.value, "symbol", {}))
    for rel in relations:
        builder.add_relation(rel)
    builder.add_coverage(shard_id, "complete")
    sha = builder.build()
    return IndexIdentity(
        "analysis",
        "appsec-review/retrieval-index/2",
        sha,
        fingerprint,
        shard_path.relative_to(root).as_posix(),
        {"job": TREE_SITTER},
        shard_id=shard_id,
    )


def test_multishard_manifest_resolves_relations_with_bounded_validation_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()

    ent_a = [_symbol(f"a-{idx}") for idx in range(6)]
    # Exceed _SQLITE_IN_CHUNK (900) to exercise multi-chunk SQLite IN resolution.
    ent_b = [_symbol(f"b-{idx}") for idx in range(960)]
    ent_c = [_symbol("c-0"), _symbol("c-1")]

    rel_a_intra = RelationRecord(RelationKind.CALLS, ent_a[0].value, ent_a[1].value, True, 1.0)
    rel_a_to_b = [
        RelationRecord(RelationKind.CALLS, ent_a[0].value, target_ent.value, True, 1.0)
        for target_ent in ent_b
    ]
    rel_b_intra = [
        RelationRecord(RelationKind.CONTAINS, ent_b[idx].value, ent_b[idx + 1].value, True, 1.0)
        for idx in range(20)
    ]
    # Both source and target live outside scope-c; plus an external self-relation.
    rel_c_both_external = RelationRecord(
        RelationKind.CALLS, ent_a[2].value, ent_b[5].value, True, 1.0
    )
    rel_c_self_external = RelationRecord(
        RelationKind.CALLS, ent_a[3].value, ent_a[3].value, True, 1.0
    )

    with publication_scope_for_owner(_owner(root)):
        shard_a = _build_analysis_shard(root, "scope-a", ent_a, [rel_a_intra, *rel_a_to_b])
        shard_b = _build_analysis_shard(root, "scope-b", ent_b, rel_b_intra)
        shard_c = _build_analysis_shard(
            root, "scope-c", ent_c, [rel_c_both_external, rel_c_self_external]
        )

    manifest_all = root / "data/indices/manifests/all.json"
    write_manifest(
        manifest_all,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_a, shard_b, shard_c],
    )
    sha_all = file_sha256(manifest_all)
    manifest_ab = root / "data/indices/manifests/ab.json"
    write_manifest(
        manifest_ab,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_a, shard_b],
    )
    sha_ab = file_sha256(manifest_ab)
    manifest_only_a = root / "data/indices/manifests/only-a.json"
    write_manifest(
        manifest_only_a,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_a],
    )
    sha_only_a = file_sha256(manifest_only_a)

    validate_calls = 0
    original_validate = index_mod._validate_payload_database

    def counting_validate(*args, **kwargs):
        nonlocal validate_calls
        validate_calls += 1
        return original_validate(*args, **kwargs)

    monkeypatch.setattr(index_mod, "_validate_payload_database", counting_validate)

    with validation_scope(root) as validation:
        doc, actual = load_verified_manifest(root, manifest_all, sha_all)
        assert actual == sha_all
        assert len(doc["indexes"]) == 3
        assert validate_calls == 3

        shard_records = [
            value
            for key, value in validation.records.items()
            if isinstance(key, tuple) and len(key) == 3 and key[0] == "shard"
        ]
        assert len(shard_records) == 3
        # Shard summaries cache ONLY external relations (never frozenset of shard entities
        # and never intra-shard relations); scope-b has 960 entities + 20 intra-shard relations -> ().
        assert any(record == () for record in shard_records)
        for record in shard_records:
            assert isinstance(record, tuple)
            for item in record:
                assert isinstance(item, tuple) and len(item) == 3

        # Re-loading the same manifest or a subset manifest reuses validation.records without re-validating SQLite.
        assert load_verified_manifest(root, manifest_all, sha_all) == (doc, sha_all)
        doc_ab, _ = load_verified_manifest(root, manifest_ab, sha_ab)
        assert len(doc_ab["indexes"]) == 2
        assert validate_calls == 3

        # Even on a shard-summary cache hit, omitting scope-b still catches missing cross-shard endpoints.
        with pytest.raises(ValueError, match=r"^relation closure mismatch: scope-a/rel:"):
            load_verified_manifest(root, manifest_only_a, sha_only_a)
        assert validate_calls == 3


@pytest.mark.parametrize("missing_side", ["target", "source"])
def test_dangling_intra_shard_relation_raises_closure_mismatch(
    tmp_path: Path, missing_side: str
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()

    present = _symbol("present")
    ghost = _symbol("ghost")
    dangling = (
        RelationRecord(RelationKind.CALLS, present.value, ghost.value, True, 1.0)
        if missing_side == "target"
        else RelationRecord(RelationKind.CALLS, ghost.value, present.value, True, 1.0)
    )

    with publication_scope_for_owner(_owner(root)):
        shard = _build_analysis_shard(root, "scope-intra", [present], [dangling])

    manifest = root / "data/indices/manifests/dangling-intra.json"
    write_manifest(
        manifest,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard],
    )
    sha = file_sha256(manifest)

    expected = rf"^relation closure mismatch: scope-intra/{re.escape(dangling.relation_id)}$"
    with pytest.raises(ValueError, match=expected):
        load_verified_manifest(root, manifest, sha)


def test_dangling_cross_shard_relation_raises_first_failing_relation_in_order(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()

    ent_a = _symbol("a-main")
    ent_b = _symbol("b-main")
    missing_c = _symbol("c-omitted")
    missing_d = _symbol("d-omitted")

    valid_cross = RelationRecord(RelationKind.CALLS, ent_a.value, ent_b.value, True, 1.0)
    bad_in_a = RelationRecord(RelationKind.CALLS, ent_a.value, missing_c.value, True, 1.0)
    bad_in_b = RelationRecord(RelationKind.CALLS, ent_b.value, missing_d.value, True, 1.0)

    with publication_scope_for_owner(_owner(root)):
        shard_a = _build_analysis_shard(root, "scope-a", [ent_a], [valid_cross, bad_in_a])
        shard_b = _build_analysis_shard(root, "scope-b", [ent_b], [bad_in_b])

    manifest = root / "data/indices/manifests/dangling-cross.json"
    write_manifest(
        manifest,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_a, shard_b],
    )
    sha = file_sha256(manifest)

    expected = rf"^relation closure mismatch: scope-a/{re.escape(bad_in_a.relation_id)}$"
    with pytest.raises(ValueError, match=expected):
        load_verified_manifest(root, manifest, sha)


def test_selected_view_enforces_cross_shard_endpoint_admission(tmp_path: Path) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()
    code = b"int check(void) { return 0; }\n"
    (target / "check.c").write_bytes(code)
    code_sha = hashlib.sha256(code).hexdigest()

    src_one = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "check.c"})
    src_two = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "other.c"})
    hist_target = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"commit": "abc"})

    intra_rel = RelationRecord(RelationKind.CONTAINS, src_one.value, src_two.value, True, 1.0)
    cross_rel = RelationRecord(RelationKind.DERIVED_FROM, src_one.value, hist_target.value, True, 1.0)

    src_path = root / "data/indices/source/default.sqlite"
    src_builder = IndexBuilder(
        src_path, name="source", fingerprint="a" * 64, target_snapshot=SNAPSHOT, shard_id="default"
    )
    for ident in (src_one, src_two):
        loc = SourceLocation(SNAPSHOT, "check.c", code_sha, 0, len(code), 1, 1, 1, 1, {}, "exact", 1.0)
        src_builder.add_entity(EntityRecord(ident, ident.value, ident.value, "file", {}, loc))
    src_builder.add_relation(intra_rel)
    src_builder.add_relation(cross_rel)
    src_builder.add_coverage("source", "complete")
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_builder.build(),
        "a" * 64,
        src_path.relative_to(root).as_posix(),
        {"job": CATALOG},
        shard_id="default",
    )

    hist_path = root / "data/indices/history/git-history.sqlite"
    hist_builder = IndexBuilder(
        hist_path, name="history", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="git-history"
    )
    hist_builder.add_entity(EntityRecord(hist_target, hist_target.value, hist_target.value, "obs", {}))
    hist_builder.add_coverage("history", "complete")
    hist_index = IndexIdentity(
        "history",
        "appsec-review/retrieval-index/2",
        hist_builder.build(),
        "b" * 64,
        hist_path.relative_to(root).as_posix(),
        {"job": HISTORY},
        shard_id="git-history",
    )

    manifest = root / "data/indices/manifests/selected.json"
    write_manifest(
        manifest,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[src_index, hist_index],
    )
    manifest_sha = file_sha256(manifest)

    pins: dict[str, str] = {}
    registry = builtin_registry()
    for producer, idx in ((CATALOG, src_index), (HISTORY, hist_index)):
        handoff = root / "data/jobs" / producer / "attempts/attempt_0001/handoff.json"
        job = registry.build(producer)
        atomic_json(
            handoff.with_name("claim.json"),
            {
                "dataset_contract": dataset_contract(
                    producer,
                    tuple(dict.fromkeys(item.step for item in job.datasets)),
                    job.datasets,
                )
            },
        )
        write_fixture_handoff(
            root,
            handoff,
            {
                "job_id": producer,
                "artifacts": [{"path": idx.relative_path, "sha256": idx.sha256}],
                "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}},
            },
            target_snapshot=SNAPSHOT,
        )
        pins[producer] = file_sha256(handoff)
        atomic_json(
            handoff.parent.parent.parent / "latest.json",
            {
                "schema": "appsec-review/job-latest/1",
                "run_id": root.name,
                "job_id": producer,
                "attempt_id": "attempt_0001",
                "handoff_path": handoff.relative_to(root).as_posix(),
                "handoff_sha256": pins[producer],
                "accepted_at": "2026-12-02T00:00:00Z",
                "terminal_status": "SUCCEEDED",
            },
        )

    contract = JobContract(
        inputs=(
            InputRequirement(
                CATALOG,
                "source_files",
                "appsec-review/retrieval-index/2",
                authority=EvidenceAuthority.PRODUCER_EVIDENCE,
            ),
            InputRequirement(
                HISTORY,
                "history_signals",
                "appsec-review/retrieval-index/2",
                authority=EvidenceAuthority.ROUTING_CONTEXT,
            ),
        ),
    )
    ctx = SimpleNamespace(
        run_root=root,
        config=SimpleNamespace(job_id="job_owasp_control_assessment"),
        upstream_handoffs=pins,
        contract=contract,
    )

    source_only = IndexSelection(((CATALOG, "source"),))
    both_selected = IndexSelection(((CATALOG, "source"), (HISTORY, "history")))

    expected = (
        rf"^selected relation endpoint unavailable or unadmitted: "
        rf"default/{re.escape(cross_rel.relation_id)}$"
    )
    with pytest.raises(ValueError, match=expected), input_read_scope(ctx):
        load_verified_manifest(root, manifest, manifest_sha, selection=source_only)

    with input_read_scope(ctx):
        doc, actual = load_verified_manifest(root, manifest, manifest_sha, selection=both_selected)
    assert actual == manifest_sha
    assert len(doc["indexes"]) == 2


def test_code_location_compose_memory_limit_is_8g() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    compose = yaml.safe_load((repo_root / "deploy/dagster/compose.yaml").read_text(encoding="utf-8"))
    code_location = compose["services"]["code-location"]
    assert code_location["mem_limit"] == "8g"
    assert code_location["memswap_limit"] == "8g"
