"""Bounded-memory per-shard validation and cross-shard relation closure tests."""

from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
import yaml

import appsec_review.retrieval.index as index_mod
from appsec_review.jobs.job_owasp_control_assessment import job as owasp_job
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
from appsec_review.retrieval import shard_counts, syntax_contract
from appsec_review.retrieval.core import RetrievalCore, RetrievalIntegrityError
from appsec_review.retrieval.index import IndexSelection, load_verified_manifest

from appsec_review.storage import FileLock, atomic_json, canonical_json, file_sha256, shard_receipts
from appsec_review.storage import validation as validation_mod
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner, reference
from appsec_review.storage.validation import observed_digest, validation_scope
from tests.handoff_fixture import write_fixture_handoff

TREE_SITTER = "job_tree_sitter_ast"
CATALOG = "job_target_catalog"
HISTORY = "job_source_history_analysis"
SNAPSHOT = "target-sha256:" + "2" * 64


def _owner(root: Path, attempt: str = "attempt_0001") -> SharedArtifacts:
    attempt_root = root / "jobs" / TREE_SITTER / "default" / attempt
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


def test_a_merged_manifest_with_other_producer_details_reuses_the_shard_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()
    with publication_scope_for_owner(_owner(root)):
        shard = _build_analysis_shard(root, "scope-a", [_symbol("a-0")], [])

    def publish(name: str, identity: IndexIdentity) -> tuple[Path, str]:
        path = root / "data/indices/manifests" / f"{name}.json"
        write_manifest(path, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target,
                       indexes=[identity])
        return path, file_sha256(path)

    first = publish("first", shard)
    merged = publish("merged", replace(
        shard, producer={**shard.producer, "attempt": "attempt_0002"}, gaps=("a run-wide gap",)))
    renamed = publish("renamed", replace(shard, shard_id="scope-other"))

    checked: list[str] = []
    original_validate = index_mod._validate_payload_database

    def recording_validate(run_root, database, identity, *args, **kwargs):
        checked.append(identity.shard_id)
        return original_validate(run_root, database, identity, *args, **kwargs)

    monkeypatch.setattr(index_mod, "_validate_payload_database", recording_validate)

    with validation_scope(root):
        load_verified_manifest(root, *first)
        load_verified_manifest(root, *merged)
        assert checked == ["scope-a"]
        # A manifest that misnames the same bytes is still checked, and refused.
        with pytest.raises(ValueError, match="index metadata mismatch"):
            load_verified_manifest(root, *renamed)
        assert checked == ["scope-a", "scope-other"]


def test_relations_to_one_outside_entity_are_kept_once(tmp_path: Path) -> None:
    root = tmp_path / "runs" / "2026-12-02-0011"
    artifact, facts = _symbol("artifact"), [_symbol(f"fact-{number}") for number in range(50)]
    shard = _build_analysis_shard(root, "facts", facts, [
        RelationRecord(RelationKind.DERIVED_FROM, fact.value, artifact.value, True, 1.0) for fact in facts])
    manifest = {"target_snapshot": SNAPSHOT}
    (_, _, outside), _ = index_mod._verified_shard_payload(
        root, asdict(shard), manifest, swift_enabled=False)
    assert [missing for _, missing, _ in outside] == [(artifact.value,)]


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


def test_selected_view_skips_unselected_cross_shard_endpoints_while_full_view_enforces_closure(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0004"
    target = tmp_path / "target"
    target.mkdir()
    code = b"int check(void) { return 0; }\n"
    (target / "check.c").write_bytes(code)
    code_sha = hashlib.sha256(code).hexdigest()

    src_one = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "check.c"})
    src_two = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "other.c"})
    hist_target = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"commit": "abc"})
    dangling_target = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"commit": "missing"})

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

    source_only = IndexSelection(((CATALOG, "source"),))
    both_selected = IndexSelection(((CATALOG, "source"), (HISTORY, "history")))

    doc, actual = load_verified_manifest(root, manifest, manifest_sha, selection=source_only)
    assert actual == manifest_sha
    assert len(doc["indexes"]) == 2

    doc_both, actual_both = load_verified_manifest(root, manifest, manifest_sha, selection=both_selected)
    assert actual_both == manifest_sha
    assert len(doc_both["indexes"]) == 2

    # Full manifest validation enforces cross-shard relation closure when an endpoint is missing.
    broken_hist_path = root / "data/indices/history/broken.sqlite"
    broken_builder = IndexBuilder(
        broken_hist_path, name="history", fingerprint="c" * 64, target_snapshot=SNAPSHOT, shard_id="git-history"
    )
    broken_builder.add_entity(EntityRecord(dangling_target, dangling_target.value, dangling_target.value, "obs", {}))
    broken_builder.add_coverage("history", "complete")
    broken_hist = IndexIdentity(
        "history",
        "appsec-review/retrieval-index/2",
        broken_builder.build(),
        "c" * 64,
        broken_hist_path.relative_to(root).as_posix(),
        {"job": HISTORY},
        shard_id="git-history",
    )
    broken_manifest = root / "data/indices/manifests/broken.json"
    write_manifest(
        broken_manifest,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[src_index, broken_hist],
    )
    broken_sha = file_sha256(broken_manifest)
    with pytest.raises(ValueError, match=rf"^relation closure mismatch: default/{re.escape(cross_rel.relation_id)}$"):
        load_verified_manifest(root, broken_manifest, broken_sha)


def _write_diamond_config(root: Path, run_root: Path, job_ids: tuple[str, ...]) -> None:
    from appsec_review.config import load_config
    from appsec_review.runtime.runner import JobRunner
    from tests.capture_fakes import build_capture_toml

    sections = ['[runtime]\nruns_dir = "runs"\ndata_dir = "data"']
    for job_id in (*job_ids, TREE_SITTER):
        sections.append(f'[jobs.{job_id}]\nname = "{job_id}"\nworkers = 1')
    sections.append(build_capture_toml())
    cfg = root / "appsec-review.toml"
    cfg.write_text("\n\n".join(sections) + "\n", encoding="utf-8")
    JobRunner(load_config(cfg))._bind_configuration(run_root)


def test_manifestless_handoff_diamond_hashes_and_decodes_each_ancestor_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    import appsec_review.retrieval.core as core_mod
    from appsec_review.retrieval.core import materialize_attempt_input_manifest

    depth = 5
    diamond_jobs = (
        "job_leaf",
        "job_mid_0",
        *(f"job_left_{lvl}" for lvl in range(1, depth + 1)),
        *(f"job_right_{lvl}" for lvl in range(1, depth + 1)),
    )
    root = tmp_path / "runs" / "2026-12-02-0004"
    _write_diamond_config(tmp_path, root, diamond_jobs)
    target = tmp_path / "target"
    target.mkdir()

    with publication_scope_for_owner(_owner(root)):
        leaf_shard = _build_analysis_shard(root, "diamond-leaf", [_symbol("leaf-0")], [])

    leaf_manifest = root / "data/indices/manifests/diamond-leaf.json"
    write_manifest(
        leaf_manifest,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[leaf_shard],
    )
    leaf_manifest_sha = file_sha256(leaf_manifest)
    leaf_manifest_rel = leaf_manifest.relative_to(root).as_posix()

    handoff_paths: dict[str, Path] = {}
    handoff_shas: dict[str, str] = {}

    def publish_handoff(job_id: str, upstream: dict[str, str], *, with_manifest: bool = False) -> str:
        path = root / "data/jobs" / job_id / "attempts/attempt_0001/handoff.json"
        output: dict[str, object] = {
            "terminal_status": "SUCCEEDED",
            "notes": f"{job_id}:" + ("p" * 2048),
        }
        artifacts: list[dict[str, str]] = []
        if with_manifest:
            artifacts = [
                {"path": leaf_shard.relative_path, "sha256": leaf_shard.sha256},
                {"path": leaf_manifest_rel, "sha256": leaf_manifest_sha},
            ]
            output["index_manifest"] = {"path": leaf_manifest_rel, "sha256": leaf_manifest_sha}
        write_fixture_handoff(
            root,
            path,
            {
                "job_id": job_id,
                "artifacts": artifacts,
                "outputs": {"test.publish": output},
                "upstream_handoff_sha256": upstream,
            },
            target_snapshot=SNAPSHOT,
        )
        digest = file_sha256(path)
        handoff_paths[job_id] = path.resolve()
        handoff_shas[job_id] = digest
        return digest

    publish_handoff("job_leaf", {}, with_manifest=True)
    publish_handoff("job_mid_0", {"job_leaf": handoff_shas["job_leaf"]})
    for lvl in range(1, depth + 1):
        upstream = (
            {"job_mid_0": handoff_shas["job_mid_0"]}
            if lvl == 1
            else {
                f"job_left_{lvl - 1}": handoff_shas[f"job_left_{lvl - 1}"],
                f"job_right_{lvl - 1}": handoff_shas[f"job_right_{lvl - 1}"],
            }
        )
        publish_handoff(f"job_left_{lvl}", upstream)
        publish_handoff(f"job_right_{lvl}", upstream)

    expected_handoff_set = set(handoff_paths.values())
    expected_total_handoff_bytes = sum(path.stat().st_size for path in expected_handoff_set)
    leaf_manifest_resolved = leaf_manifest.resolve()

    handoff_hash_counts: dict[Path, int] = {}
    handoff_bytes_hashed = 0
    real_sha256 = core_mod.file_sha256

    def counting_sha256(candidate: Path) -> str:
        nonlocal handoff_bytes_hashed
        resolved = Path(candidate).resolve()
        if resolved in expected_handoff_set:
            handoff_hash_counts[resolved] = handoff_hash_counts.get(resolved, 0) + 1
            handoff_bytes_hashed += resolved.stat().st_size
        return real_sha256(candidate)

    handoff_decode_counts: dict[str, int] = {}
    handoff_bytes_decoded = 0
    manifest_root_decodes = 0
    real_loads = core_mod.json.loads

    def counting_loads(payload, *args, **kwargs):
        nonlocal handoff_bytes_decoded, manifest_root_decodes
        raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        doc = real_loads(payload, *args, **kwargs)
        if isinstance(doc, dict) and doc.get("schema") == "appsec-review/job-handoff/2":
            jid = str(doc.get("job_id"))
            if jid in handoff_paths:
                handoff_decode_counts[jid] = handoff_decode_counts.get(jid, 0) + 1
                handoff_bytes_decoded += len(raw)
        elif isinstance(doc, dict) and doc.get("schema") == "appsec-review/index-manifest/1":
            manifest_root_decodes += 1
        return doc

    attempt_root = root / "data/jobs/job_consumer/attempts/attempt_0001"
    with monkeypatch.context() as patch:
        patch.setattr(core_mod, "file_sha256", counting_sha256)
        patch.setattr(core_mod.json, "loads", counting_loads)
        resolved_path, resolved_sha = materialize_attempt_input_manifest(
            run_root=root,
            attempt_root=attempt_root,
            run_id=root.name,
            target_snapshot=SNAPSHOT,
            target_root=target,
            upstream_handoffs={
                f"job_left_{depth}": handoff_shas[f"job_left_{depth}"],
                f"job_right_{depth}": handoff_shas[f"job_right_{depth}"],
            },
        )

    assert resolved_path == leaf_manifest_resolved
    assert resolved_sha == leaf_manifest_sha
    assert set(handoff_hash_counts) == expected_handoff_set
    assert all(count == 1 for count in handoff_hash_counts.values())
    assert handoff_bytes_hashed == expected_total_handoff_bytes
    assert set(handoff_decode_counts) == set(handoff_paths)
    assert all(count == 1 for count in handoff_decode_counts.values())
    assert handoff_bytes_decoded == expected_total_handoff_bytes
    assert manifest_root_decodes == 2


def test_manifestless_handoff_traversal_detects_cycles_and_isolates_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.retrieval.core as core_mod
    from appsec_review.retrieval.core import (
        RetrievalIntegrityError,
        _handoff_manifest_roots,
        materialize_attempt_input_manifest,
    )

    jobs = (
        "job_leaf_one",
        "job_leaf_two",
        "job_mid",
        "job_clean",
        "job_corrupt",
        "job_cycle_a",
        "job_cycle_b",
    )
    root = tmp_path / "runs" / "2026-12-02-0004"
    _write_diamond_config(tmp_path, root, jobs)
    target = tmp_path / "target"
    target.mkdir()

    with publication_scope_for_owner(_owner(root)):
        shard_one = _build_analysis_shard(root, "leaf-one", [_symbol("s-1")], [])
        shard_two = _build_analysis_shard(root, "leaf-two", [_symbol("s-2")], [])

    manifest_one = root / "data/indices/manifests/one.json"
    write_manifest(manifest_one, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[shard_one])
    sha_manifest_one = file_sha256(manifest_one)
    rel_one = manifest_one.relative_to(root).as_posix()

    manifest_two = root / "data/indices/manifests/two.json"
    write_manifest(manifest_two, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[shard_two])
    sha_manifest_two = file_sha256(manifest_two)
    rel_two = manifest_two.relative_to(root).as_posix()

    leaf_one_path = root / "data/jobs/job_leaf_one/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(
        root,
        leaf_one_path,
        {
            "job_id": "job_leaf_one",
            "artifacts": [
                {"path": shard_one.relative_path, "sha256": shard_one.sha256},
                {"path": rel_one, "sha256": sha_manifest_one},
            ],
            "outputs": {"test.publish": {"terminal_status": "SUCCEEDED", "index_manifest": {"path": rel_one, "sha256": sha_manifest_one}}},
        },
        target_snapshot=SNAPSHOT,
    )
    sha_leaf_one = file_sha256(leaf_one_path)

    leaf_two_path = root / "data/jobs/job_leaf_two/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(
        root,
        leaf_two_path,
        {
            "job_id": "job_leaf_two",
            "artifacts": [
                {"path": shard_two.relative_path, "sha256": shard_two.sha256},
                {"path": rel_two, "sha256": sha_manifest_two},
            ],
            "outputs": {"test.publish": {"terminal_status": "SUCCEEDED", "index_manifest": {"path": rel_two, "sha256": sha_manifest_two}}},
        },
        target_snapshot=SNAPSHOT,
    )
    sha_leaf_two = file_sha256(leaf_two_path)

    mid_a1 = root / "data/jobs/job_mid/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(
        root,
        mid_a1,
        {"job_id": "job_mid", "attempt_id": "attempt_0001", "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}}, "upstream_handoff_sha256": {"job_leaf_one": sha_leaf_one}},
        target_snapshot=SNAPSHOT,
    )
    sha_mid_a1 = file_sha256(mid_a1)

    mid_a2 = root / "data/jobs/job_mid/attempts/attempt_0002/handoff.json"
    write_fixture_handoff(
        root,
        mid_a2,
        {"job_id": "job_mid", "attempt_id": "attempt_0002", "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}}, "upstream_handoff_sha256": {"job_leaf_two": sha_leaf_two}},
        target_snapshot=SNAPSHOT,
    )
    sha_mid_a2 = file_sha256(mid_a2)

    # Cross-attempt isolation: attempt 1 and attempt 2 of job_mid resolve distinct manifests.
    assert materialize_attempt_input_manifest(
        run_root=root,
        attempt_root=root / "data/jobs/job_consumer/attempts/attempt_0001",
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        upstream_handoffs={"job_mid": sha_mid_a1},
    ) == (manifest_one.resolve(), sha_manifest_one)
    assert materialize_attempt_input_manifest(
        run_root=root,
        attempt_root=root / "data/jobs/job_consumer/attempts/attempt_0002",
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        upstream_handoffs={"job_mid": sha_mid_a2},
    ) == (manifest_two.resolve(), sha_manifest_two)

    # Missing handoff and tampered handoff bytes fail closed on subsequent traversals.
    with pytest.raises(RetrievalIntegrityError, match="expected exactly one accepted handoff for job_missing"):
        _handoff_manifest_roots(root, {"job_missing": "0" * 64})

    corrupt_path = root / "data/jobs/job_corrupt/attempts/attempt_0001/handoff.json"
    corrupt_path.parent.mkdir(parents=True, exist_ok=True)
    corrupt_path.write_text("{not-valid-json", encoding="utf-8")
    corrupt_sha = file_sha256(corrupt_path)
    with pytest.raises(RetrievalIntegrityError, match="invalid accepted handoff for job_corrupt"):
        _handoff_manifest_roots(root, {"job_corrupt": corrupt_sha})

    original_mid_bytes = mid_a1.read_bytes()
    mid_a1.write_bytes(original_mid_bytes + b" ")
    with pytest.raises(RetrievalIntegrityError, match="expected exactly one accepted handoff for job_mid"):
        _handoff_manifest_roots(root, {"job_mid": sha_mid_a1})
    mid_a1.write_bytes(original_mid_bytes)

    # Cycle detection: both direct cycle and a cycle reached alongside an already-resolved branch.
    clean_path = root / "data/jobs/job_clean/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(
        root,
        clean_path,
        {"job_id": "job_clean", "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}}, "upstream_handoff_sha256": {"job_mid": sha_mid_a1}},
        target_snapshot=SNAPSHOT,
    )
    sha_clean = file_sha256(clean_path)

    stub_sha_a = "a" * 64
    stub_sha_b = "b" * 64
    cycle_a_path = root / "data/jobs/job_cycle_a/attempts/attempt_0001/handoff.json"
    cycle_b_path = root / "data/jobs/job_cycle_b/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(
        root,
        cycle_a_path,
        {
            "job_id": "job_cycle_a",
            "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}},
            "upstream_handoff_sha256": {"job_clean": sha_clean, "job_cycle_b": stub_sha_b},
        },
        target_snapshot=SNAPSHOT,
    )
    write_fixture_handoff(
        root,
        cycle_b_path,
        {
            "job_id": "job_cycle_b",
            "outputs": {"test.publish": {"terminal_status": "SUCCEEDED"}},
            "upstream_handoff_sha256": {"job_cycle_a": stub_sha_a},
        },
        target_snapshot=SNAPSHOT,
    )

    real_sha = core_mod.file_sha256
    stub_map = {cycle_a_path.resolve(): stub_sha_a, cycle_b_path.resolve(): stub_sha_b}
    with monkeypatch.context() as patch:
        patch.setattr(core_mod, "file_sha256", lambda p: stub_map.get(Path(p).resolve()) or real_sha(p))
        with pytest.raises(RetrievalIntegrityError, match="accepted handoff dependency cycle"):
            _handoff_manifest_roots(root, {"job_cycle_a": stub_sha_a})
        with pytest.raises(RetrievalIntegrityError, match="accepted handoff dependency cycle"):
            _handoff_manifest_roots(root, {"job_clean": sha_clean, "job_cycle_a": stub_sha_a})


def test_multihop_ancestor_shards_resolve_on_validation_scope_cache_hit(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs" / "2026-12-07-0001"
    target = tmp_path / "target"
    target.mkdir()

    ent_a = _symbol("anc-a")
    ent_b = _symbol("anc-b")
    ent_c = _symbol("leaf-c")
    rel_c_to_a = RelationRecord(RelationKind.DERIVED_FROM, ent_c.value, ent_a.value, True, 1.0)

    with publication_scope_for_owner(_owner(root)):
        shard_a = _build_analysis_shard(root, "scope-a", [ent_a], [])
        shard_b = _build_analysis_shard(root, "scope-b", [ent_b], [])
        shard_c = _build_analysis_shard(root, "scope-c", [ent_c], [rel_c_to_a])

    manifest_a = root / "data/indices/manifests/m_a.json"
    write_manifest(
        manifest_a, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[shard_a]
    )
    sha_a = file_sha256(manifest_a)

    manifest_b = root / "data/indices/manifests/m_b.json"
    write_manifest(
        manifest_b,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_b],
        upstream_manifests=[{"path": manifest_a.relative_to(root).as_posix(), "sha256": sha_a}],
    )
    sha_b = file_sha256(manifest_b)

    manifest_c = root / "data/indices/manifests/m_c.json"
    write_manifest(
        manifest_c,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[shard_c],
        upstream_manifests=[{"path": manifest_b.relative_to(root).as_posix(), "sha256": sha_b}],
    )
    sha_c = file_sha256(manifest_c)

    with validation_scope(root):
        _, actual_b = load_verified_manifest(root, manifest_b, sha_b)
        assert actual_b == sha_b
        doc_c, actual_c = load_verified_manifest(root, manifest_c, sha_c)
        assert actual_c == sha_c
        assert len(doc_c["indexes"]) == 1


def _seal_instance_attempt(
    run_root: Path,
    job_id: str,
    instance: str = "default",
    attempt_id: str = "attempt_0001",
    terminal_status: str = "SUCCEEDED",
    result_payload: dict[str, object] | None = None,
) -> Path:
    from appsec_review.runtime.artifacts import flip_current_symlink, seal_tree, write_instance_status

    inst_root = run_root / "jobs" / job_id / instance
    attempt_dir = inst_root / attempt_id
    (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    if result_payload is not None:
        atomic_json(attempt_dir / "result.json", result_payload)
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        started_at="2026-12-07T00:00:00Z",
        completed_at="2026-12-07T00:00:01Z",
        duration_ms=10,
    )
    seal_tree(attempt_dir)
    flip_current_symlink(inst_root, attempt_id)
    return attempt_dir


def _restore_writable(root: Path) -> None:
    for entry in [root, *root.rglob("*")]:
        if not entry.is_symlink():
            entry.chmod(entry.stat().st_mode | 0o200)


def test_materialize_retrieval_manifest_preserves_upstream_shard_names_gaps_and_lineage(
    tmp_path: Path, request: pytest.FixtureRequest,
) -> None:
    request.addfinalizer(lambda: _restore_writable(tmp_path))
    from appsec_review.jobs.artifacts import NATIVE_ADVISORY_OBSERVATIONS
    from appsec_review.runtime.runner import _materialize_retrieval_manifest

    root = tmp_path / "runs" / "2026-12-07-0001"
    target = tmp_path / "target"
    target.mkdir()
    dep_job = "job_dependency_intelligence"
    attempt_dir = root / "jobs" / dep_job / "default" / "attempt_0001"
    inv_path = attempt_dir / "out" / "dependency_handoff" / "dep.sqlite"
    obs_path = attempt_dir / "out" / "native_advisory_observations" / "advisory.sqlite"

    dep_ent = _symbol("zlib-dep")
    obs_ent = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"adv": "CVE-0000"})
    obs_rel = RelationRecord(RelationKind.DERIVED_FROM, obs_ent.value, dep_ent.value, True, 1.0)

    inv_builder = IndexBuilder(
        inv_path,
        name="inventory",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="dependency-intelligence",
    )
    inv_builder.add_entity(EntityRecord(dep_ent, "zlib", "zlib", "pkg", {}))
    inv_builder.add_coverage("dependency-intelligence", "complete")
    inv_sha = inv_builder.build()

    obs_builder = IndexBuilder(
        obs_path,
        name="observations",
        fingerprint="2" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="native-advisory",
    )
    obs_builder.add_entity(EntityRecord(obs_ent, "CVE-0000", "CVE-0000", "advisory", {}))
    obs_builder.add_relation(obs_rel)
    obs_builder.add_coverage("native-advisory", "complete")
    obs_sha = obs_builder.build()

    inv_ident = IndexIdentity(
        "inventory",
        "appsec-review/retrieval-index/2",
        inv_sha,
        "1" * 64,
        inv_path.relative_to(root).as_posix(),
        {"job": dep_job, "tool": "syft"},
        shard_id="dependency-intelligence",
    )
    obs_ident = IndexIdentity(
        "observations",
        "appsec-review/retrieval-index/2",
        obs_sha,
        "2" * 64,
        obs_path.relative_to(root).as_posix(),
        {"job": dep_job, "tool": "osv"},
        gaps=("tools.disable_grype",),
        shard_id="native-advisory",
    )
    dep_manifest_path = attempt_dir / "out" / "index_manifest" / "dependency-manifest.json"
    write_manifest(
        dep_manifest_path,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[inv_ident, obs_ident],
    )
    dep_manifest_sha = file_sha256(dep_manifest_path)
    from dataclasses import asdict

    _seal_instance_attempt(
        root,
        dep_job,
        terminal_status="COMPLETED_WITH_GAPS",
        result_payload={"shards": [asdict(obs_ident), asdict(inv_ident)]},
    )

    consumer_attempt = root / "jobs" / "job_code_graph_index" / "default" / "attempt_0001"
    m_path, m_sha, snap = _materialize_retrieval_manifest(
        root,
        consumer_attempt,
        root.name,
        "none",
        None,
        (NATIVE_ADVISORY_OBSERVATIONS,),
    )
    assert m_path is not None and m_sha is not None
    assert snap == SNAPSHOT
    doc, verified_sha = load_verified_manifest(root, m_path, m_sha)
    assert verified_sha == m_sha
    by_key = {(ix["name"], ix["shard_id"]): ix for ix in doc["indexes"]}
    assert ("inventory", "dependency-intelligence") in by_key
    assert ("observations", "native-advisory") in by_key
    assert by_key[("observations", "native-advisory")]["gaps"] == ["tools.disable_grype"]
    assert doc["upstream_manifests"] == [
        {
            "path": dep_manifest_path.relative_to(root).as_posix(),
            "sha256": dep_manifest_sha,
        }
    ]


def test_document_navigation_manifest_selected_for_downstream_review_and_operator(
    tmp_path: Path, request: pytest.FixtureRequest,
) -> None:
    request.addfinalizer(lambda: _restore_writable(tmp_path))
    from appsec_review.jobs.artifacts import DOCUMENT_NAVIGATION, REVIEW_INDEX_MANIFEST
    from appsec_review.mcp.operator import OperatorMcpAdapter
    from appsec_review.retrieval.core import resolve_accepted_manifest, resolve_context_manifest
    from appsec_review.runtime.runner import _materialize_retrieval_manifest

    runs_dir = tmp_path / "runs"
    root = runs_dir / "2026-12-07-0001"
    target = tmp_path / "target"
    target.mkdir()

    idx_attempt = root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
    base_shard_path = idx_attempt / "out" / "shards" / "source.sqlite"
    base_ent = _symbol("base-sym")
    b1 = IndexBuilder(
        base_shard_path, name="source", fingerprint="3" * 64, target_snapshot=SNAPSHOT, shard_id="default"
    )
    b1.add_entity(EntityRecord(base_ent, "base", "base", "sym", {}))
    b1.add_coverage("default", "complete")
    base_ident = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        b1.build(),
        "3" * 64,
        base_shard_path.relative_to(root).as_posix(),
        {"job": "job_review_data_indexing"},
        shard_id="default",
    )
    m35_path = idx_attempt / "out" / "index_manifest" / "index-manifest.json"
    write_manifest(
        m35_path, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[base_ident]
    )
    m35_sha = file_sha256(m35_path)
    _seal_instance_attempt(root, "job_review_data_indexing")

    doc_attempt = root / "jobs" / "job_document_issue_analysis" / "default" / "attempt_0001"
    doc_shard_path = doc_attempt / "out" / "document_navigation" / "document-issues.sqlite"
    doc_ent = _symbol("doc-issue")
    b2 = IndexBuilder(
        doc_shard_path,
        name="precomputed",
        fingerprint="4" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="document-issues",
    )
    b2.add_entity(EntityRecord(doc_ent, "doc", "doc", "issue", {}))
    b2.add_coverage("document-issues", "complete")
    doc_ident = IndexIdentity(
        "precomputed",
        "appsec-review/retrieval-index/2",
        b2.build(),
        "4" * 64,
        doc_shard_path.relative_to(root).as_posix(),
        {"job": "job_document_issue_analysis"},
        shard_id="document-issues",
    )
    m37_path = doc_attempt / "out" / "document_navigation" / "retrieval-manifest.json"
    write_manifest(
        m37_path,
        run_id=root.name,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[base_ident, doc_ident],
        upstream_manifests=[{"path": m35_path.relative_to(root).as_posix(), "sha256": m35_sha}],
    )
    m37_sha = file_sha256(m37_path)
    _seal_instance_attempt(root, "job_document_issue_analysis")

    # Upstream consumer without DOCUMENT_NAVIGATION (e.g., job_review_package_assembly) gets M_35.
    p36, s36, _ = _materialize_retrieval_manifest(
        root, root / "jobs/job_review_package_assembly/default/attempt_0001", root.name, SNAPSHOT, target, (REVIEW_INDEX_MANIFEST,)
    )
    assert (p36, s36) == (m35_path.resolve(), m35_sha)

    # Downstream consumer with DOCUMENT_NAVIGATION (club & inference review) gets M_37.
    p39, s39, _ = _materialize_retrieval_manifest(
        root,
        root / "jobs/job_inference_security_review/default/attempt_0001",
        root.name,
        SNAPSHOT,
        target,
        (REVIEW_INDEX_MANIFEST, DOCUMENT_NAVIGATION),
    )
    assert (p39, s39) == (m37_path.resolve(), m37_sha)

    ctx_m35 = SimpleNamespace(run_root=root, consumes=(REVIEW_INDEX_MANIFEST,))
    ctx_m37 = SimpleNamespace(run_root=root, consumes=(REVIEW_INDEX_MANIFEST, DOCUMENT_NAVIGATION))
    assert resolve_context_manifest(ctx_m35) == (m35_path.resolve(), m35_sha)
    assert resolve_context_manifest(ctx_m37) == (m37_path.resolve(), m37_sha)
    assert resolve_accepted_manifest(root) == (m37_path.resolve(), m37_sha)

    reader = OperatorMcpAdapter(runs_dir, root.name)
    op_path, op_sha, op_gap = reader._resolve_index_manifest()
    assert (op_path, op_sha, op_gap) == (m37_path.resolve(), m37_sha, None)


@pytest.mark.parametrize("missing_index", [None, "relations_target", "entities_identity"])
def test_relation_endpoints_resolve_through_the_narrow_indexes_a_shard_has(
    tmp_path: Path, missing_index: str | None
) -> None:
    root = tmp_path / "runs" / "2026-12-02-0005"
    entities = [_symbol(f"e-{number}") for number in range(40)]
    outside = _symbol("outside")
    beyond = _symbol("beyond")
    relations = [
        RelationRecord(RelationKind.CALLS, left.value, right.value, True, 1.0)
        for left, right in [*zip(entities, [*entities[1:], outside]), (entities[0], outside),
                            (outside, entities[0]), (outside, beyond), (beyond, outside)]
    ]
    with publication_scope_for_owner(_owner(root)):
        identity = _build_analysis_shard(root, "scope", entities, relations)
    copy = tmp_path / "copy.sqlite"
    copy.write_bytes((root / identity.relative_path).read_bytes())
    statements: list[str] = []
    with closing(sqlite3.connect(copy)) as database:
        if missing_index:
            database.execute(f"DROP INDEX {missing_index}")
        database.set_trace_callback(statements.append)
        found = index_mod._validate_payload_database(
            root, database, identity, {"target_snapshot": SNAPSHOT}, swift_enabled=True
        )
        database.set_trace_callback(None)
        query = next(text for text in statements if "source_known" in text)
        plan = " | ".join(str(row[-1]) for row in database.execute(f"EXPLAIN QUERY PLAN {query}"))
    known = {entity.value for entity in entities}
    first: dict[tuple[str, ...], str] = {}
    for relation in sorted(relations, key=lambda item: item.relation_id):
        if absent := tuple(end for end in (relation.source_id, relation.target_id) if end not in known):
            first.setdefault(absent, relation.relation_id)
    assert found == tuple((relation_id, absent, "scope") for absent, relation_id in first.items())
    assert ("COVERING INDEX entities_identity" in plan) == (missing_index != "entities_identity"), plan
    assert ("SCAN relations USING COVERING INDEX relations_target" in plan) == (
        missing_index != "relations_target"), plan
    assert index_mod._resolve_external_endpoints(
        [copy], [("r", (entities[3].value, outside.value), "scope")]
    ) == {outside.value}


def _receipt_run(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    """A run with a manifest of one sealed shard: its root, the shard, the manifest and its digest."""
    root = tmp_path / "runs" / "2026-12-02-0020"
    (tmp_path / "target").mkdir()
    entities = [_symbol(f"receipt-{number}") for number in range(20)]
    shard = _build_analysis_shard(root, "scope-a", entities, [
        RelationRecord(RelationKind.DERIVED_FROM, left.value, right.value, True, 1.0)
        for left, right in zip(entities, entities[1:])])
    manifest = root / "data/indices/manifests/receipts.json"
    write_manifest(manifest, run_id=root.name, target_snapshot=SNAPSHOT, target_root=tmp_path / "target",
                   indexes=[shard])
    return root, root / shard.relative_path, manifest, file_sha256(manifest)


def _receipts(root: Path, kind: str) -> list[Path]:
    return sorted((root / shard_receipts.RECEIPT_DIRECTORY / kind).glob("*.json"))


@pytest.fixture
def full_checks(monkeypatch) -> list[str]:
    """Every full hash and full payload check of a shard. Each load without a scope is a fresh context."""
    monkeypatch.setattr(shard_receipts, "RECEIPT_MIN_BYTES", 0)
    monkeypatch.setattr(shard_receipts, "_SETTLED_NS", 0)
    done: list[str] = []
    hash_file, validate = validation_mod.file_sha256, index_mod._validate_payload_database

    def hashing(path):
        if Path(path).suffix == ".sqlite":
            done.append("sha256")
        return hash_file(path)

    def validating(*args, **kwargs):
        done.append("payload")
        return validate(*args, **kwargs)

    monkeypatch.setattr(validation_mod, "file_sha256", hashing)
    monkeypatch.setattr(index_mod, "_validate_payload_database", validating)
    return done


def _rewrite(path: Path, *, resign: bool, **changes) -> None:
    document = {**json.loads(path.read_bytes()), **changes}
    if resign:
        document.pop("content_sha256")
        document["content_sha256"] = hashlib.sha256(canonical_json(document)).hexdigest()
    path.write_bytes(canonical_json(document))


@pytest.mark.parametrize(("change", "repeated"), [
    ("nothing", []),
    ("touched", ["sha256", "payload"]),
    ("copied", ["sha256", "payload"]),
    ("writable", ["sha256", "payload"]),
    ("digest-validator", ["sha256"]),
    ("payload-validator", ["payload"]),
    ("earlier-payload-validator", []),
    ("earlier-payload-validator-other-code", ["payload"]),
    ("earlier-payload-validator-new-version", ["payload"]),
    ("hash-receipt-only", ["payload"]),
    ("hash-receipt-as-payload", ["payload"]),
    ("truncated", ["sha256", "payload"]),
    ("edited-result", ["payload"]),
    ("other-run", ["sha256", "payload"]),
    ("linked", ["sha256", "payload"]),
])
def test_a_shard_check_counts_for_the_run_until_anything_differs(
    tmp_path: Path, monkeypatch, full_checks: list[str], change: str, repeated: list[str]
) -> None:
    root, shard, manifest, sha = _receipt_run(tmp_path)
    accepted = load_verified_manifest(root, manifest, sha)
    assert full_checks == ["sha256", "payload"]
    (hashed,), (checked,) = _receipts(root, "sha256"), _receipts(root, "payload")

    if change == "touched":
        os.utime(shard, ns=(shard.stat().st_atime_ns, shard.stat().st_mtime_ns + 1))  # now may be the same clock tick
    elif change == "copied":
        shutil.copy2(shard, copy := shard.with_suffix(".copy"))
        os.replace(copy, shard)
    elif change == "writable":
        shard.chmod(0o644)
    elif change == "digest-validator":
        monkeypatch.setattr(validation_mod, "DIGEST_VALIDATOR", "sha256/other")
    elif change == "payload-validator":
        monkeypatch.setattr(index_mod, "_payload_validator", lambda: "payload/other")
    elif change.startswith("earlier-payload-validator"):
        ((earlier,),) = index_mod._EARLIER_PAYLOAD_VALIDATORS.values()
        if change.endswith("other-code"):
            earlier = earlier[:-1] + "0"
        _rewrite(checked, resign=True, validator=earlier)
        if change.endswith("new-version"):
            monkeypatch.setattr(index_mod, "PAYLOAD_CHECK_VERSION", index_mod.PAYLOAD_CHECK_VERSION + 1)
    elif change == "hash-receipt-only":
        checked.unlink()
    elif change == "hash-receipt-as-payload":
        shutil.copyfile(hashed, checked)
    elif change == "edited-result":
        _rewrite(checked, resign=False, result=[["rel", ["missing"], "scope-a"]])
    for receipt in (hashed, checked):
        if change == "truncated":
            receipt.write_bytes(receipt.read_bytes()[:-9])
        elif change == "other-run":
            _rewrite(receipt, resign=True, run_id="2026-12-02-0021")
        elif change == "linked":
            receipt.rename(moved := receipt.with_suffix(".moved"))
            receipt.symlink_to(moved)

    full_checks.clear()
    assert load_verified_manifest(root, manifest, sha) == accepted
    assert full_checks == repeated
    # The repeated check left a receipt that holds again, except for a file that can still be written.
    full_checks.clear()
    assert load_verified_manifest(root, manifest, sha) == accepted
    with validation_scope(root):
        assert observed_digest(root, shard) == accepted[0]["indexes"][0]["sha256"]
    assert full_checks == ([*repeated, "sha256"] if change == "writable" else [])


def test_a_failed_shard_check_leaves_no_receipt(tmp_path: Path, full_checks: list[str]) -> None:
    root, shard, manifest, sha = _receipt_run(tmp_path)
    document = json.loads(manifest.read_bytes())
    good = shard.read_bytes()

    misnamed = manifest.with_name("misnamed.json")
    write_manifest(misnamed, run_id=root.name, target_snapshot=SNAPSHOT, target_root=tmp_path / "target",
                   indexes=[IndexIdentity(**{**document["indexes"][0], "gaps": (), "shard_id": "scope-other"})])
    for _ in range(2):
        with pytest.raises(ValueError, match="index metadata mismatch"):
            load_verified_manifest(root, misnamed, file_sha256(misnamed))
    assert full_checks == ["sha256", "payload", "payload"] and not _receipts(root, "payload")

    load_verified_manifest(root, manifest, sha)
    status = shard.stat()
    for receipt in (*_receipts(root, "sha256"), *_receipts(root, "payload")):
        receipt.unlink()
    shard.chmod(0o644)
    shard.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    os.utime(shard, ns=(status.st_atime_ns, status.st_mtime_ns))
    shard.chmod(0o444)
    for _ in range(2):
        with pytest.raises(ValueError, match="mismatch"):
            load_verified_manifest(root, manifest, sha)
    assert not _receipts(root, "sha256") and not _receipts(root, "payload")


_LOAD_IN_A_PROCESS = """
import os, sys, time
from pathlib import Path
from appsec_review.retrieval import index
from appsec_review.storage import shard_receipts, validation
root, manifest, sha, log = sys.argv[1:]
shard_receipts.RECEIPT_MIN_BYTES = shard_receipts._SETTLED_NS = 0
out = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
def slow(name, check):
    def run(*args, **kwargs):
        if name == "payload" or Path(args[0]).suffix == ".sqlite":
            os.write(out, name.encode() + b" ")
            time.sleep(0.5)
        return check(*args, **kwargs)
    return run
validation.file_sha256 = slow("sha256", validation.file_sha256)
index._validate_payload_database = slow("payload", index._validate_payload_database)
print("ready", flush=True)
sys.stdin.readline()
index.load_verified_manifest(Path(root), Path(manifest), sha)
"""


def test_processes_that_load_an_index_together_check_it_once(tmp_path: Path) -> None:
    root, _, manifest, sha = _receipt_run(tmp_path)
    log = tmp_path / "checks.log"
    loaders = [subprocess.Popen([sys.executable, "-c", _LOAD_IN_A_PROCESS, str(root), str(manifest), sha, str(log)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(3)]
    for loader in loaders:
        assert loader.stdout.readline() == "ready\n"
    for loader in loaders:
        loader.stdin.write("\n")
        loader.stdin.flush()
    for loader in loaders:
        loader.communicate(timeout=8)
        assert loader.returncode == 0
    assert log.read_text().split() == ["sha256", "payload"]


def test_a_dead_or_hanging_check_does_not_block_the_next_one(
    tmp_path: Path, monkeypatch, full_checks: list[str]
) -> None:
    root, _, manifest, sha = _receipt_run(tmp_path)
    load_verified_manifest(root, manifest, sha)
    (hashed,), (checked,) = _receipts(root, "sha256"), _receipts(root, "payload")
    lock = hashed.with_name(hashed.name + ".lock")
    hashed.unlink()
    holder = subprocess.Popen(
        [sys.executable, "-c", "import sys, time; from pathlib import Path; from appsec_review.storage import FileLock\n"
         "FileLock(Path(sys.argv[1])).__enter__(); print('held', flush=True); time.sleep(60)", str(lock)],
        stdout=subprocess.PIPE, text=True)
    assert holder.stdout.readline() == "held\n"
    holder.kill()
    holder.communicate()
    full_checks.clear()
    started = time.monotonic()
    load_verified_manifest(root, manifest, sha)
    assert full_checks == ["sha256"] and time.monotonic() - started < 2

    # One that lives on without finishing is waited for only for a bounded time.
    monkeypatch.setattr(shard_receipts, "_WAIT_BASE_SECONDS", 0.3)
    checked.unlink()
    full_checks.clear()
    with FileLock(checked.with_name(checked.name + ".lock")):
        load_verified_manifest(root, manifest, sha)
    assert full_checks == ["payload"] and len(_receipts(root, "payload")) == 1


@pytest.fixture
def counted(monkeypatch, full_checks: list[str]) -> list[str]:
    """Every count of the rows of a shard."""
    done: list[str] = []
    count = shard_counts.count_rows

    def counting(database, shard):
        done.append(shard["name"])
        return count(database, shard)

    monkeypatch.setattr(shard_counts, "count_rows", counting)
    return done


def _warm(root: Path, manifest: Path, sha: str) -> tuple:
    """The counts a new step gets when it warms up its indexes."""
    with validation_scope(root), RetrievalCore(
            root.parent, root.name, manifest_path=manifest, manifest_sha256=sha) as core:
        core.warm_shard_digests()
        (cache,) = core._shard_cache.values()
        return cache.snapshot.kind_counts, cache.snapshot.projection_counts


_COUNTS = ((("symbol", 20),), (("cfg_function", 0), ("syntax", 0)))

_WARM_IN_A_PROCESS = """
import sys
from pathlib import Path
from appsec_review.retrieval import shard_counts
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.storage import shard_receipts
from appsec_review.storage.validation import validation_scope
shard_receipts.RECEIPT_MIN_BYTES = shard_receipts._SETTLED_NS = 0
def refuse(*_):
    raise AssertionError("counted again")
shard_counts.count_rows = refuse
root, manifest, sha = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
with validation_scope(root), RetrievalCore(root.parent, root.name, manifest_path=manifest, manifest_sha256=sha) as core:
    core.warm_shard_digests()
    (cache,) = core._shard_cache.values()
    print((cache.snapshot.kind_counts, cache.snapshot.projection_counts))
"""


def test_another_process_of_the_run_does_not_count_the_rows_again(tmp_path: Path, counted: list[str]) -> None:
    root, _, manifest, sha = _receipt_run(tmp_path)
    assert _warm(root, manifest, sha) == _COUNTS and counted == ["analysis"]
    done = subprocess.run([sys.executable, "-c", _WARM_IN_A_PROCESS, str(root), str(manifest), sha],
                          capture_output=True, text=True, timeout=9)
    assert (done.returncode, done.stdout.strip()) == (0, repr(_COUNTS)), done.stderr


@pytest.mark.parametrize("change", [
    "missing", "truncated", "edited", "malformed", "other-run", "other-shard", "other-code", "touched"])
def test_rows_are_counted_again_when_their_receipt_does_not_fit(
    tmp_path: Path, monkeypatch, counted: list[str], change: str
) -> None:
    root, shard, manifest, sha = _receipt_run(tmp_path)
    assert _warm(root, manifest, sha) == _COUNTS
    (receipt,) = _receipts(root, shard_counts.COUNTS)
    wrong = [[["symbol", 21]], [["cfg_function", 0], ["syntax", 0]]]
    if change == "missing":
        receipt.unlink()
    elif change == "truncated":
        receipt.write_bytes(receipt.read_bytes()[:-9])
    elif change == "edited":
        _rewrite(receipt, resign=False, result=wrong)
    elif change == "malformed":
        _rewrite(receipt, resign=True, result=[[["symbol", "20"]], []])
    elif change == "other-run":
        _rewrite(receipt, resign=True, result=wrong, run_id="2026-12-02-0021")
    elif change == "other-shard":
        _rewrite(receipt, resign=True, result=wrong, sha256="0" * 64, expected_sha256="0" * 64)
    elif change == "other-code":
        _rewrite(receipt, resign=True, result=wrong)
        (other := tmp_path / "syntax_contract.py").write_text("")
        monkeypatch.setattr(syntax_contract, "__file__", str(other))
        shard_counts._validator.cache_clear()
        monkeypatch.setattr(shard_counts, "_validator", shard_counts._validator.__wrapped__)
    else:
        os.utime(shard)
    counted.clear()
    assert _warm(root, manifest, sha) == _COUNTS and counted == ["analysis"]
    assert _warm(root, manifest, sha) == _COUNTS and counted == ["analysis"]


def test_a_count_receipt_does_not_cover_changed_shard_bytes(tmp_path: Path, counted: list[str]) -> None:
    root, shard, manifest, sha = _receipt_run(tmp_path)
    _warm(root, manifest, sha)
    status, good = shard.stat(), shard.read_bytes()
    shard.chmod(0o644)
    shard.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    os.utime(shard, ns=(status.st_atime_ns, status.st_mtime_ns))
    shard.chmod(0o444)
    with pytest.raises(RetrievalIntegrityError, match="mismatch"):
        _warm(root, manifest, sha)


def test_a_lookup_counts_for_itself_while_another_process_counts(tmp_path: Path, counted: list[str]) -> None:
    root, _, manifest, sha = _receipt_run(tmp_path)
    _warm(root, manifest, sha)
    (receipt,) = _receipts(root, shard_counts.COUNTS)
    receipt.unlink()
    counted.clear()
    with FileLock(receipt.with_name(receipt.name + ".lock")), validation_scope(root), RetrievalCore(
            root.parent, root.name, manifest_path=manifest, manifest_sha256=sha) as core:
        core.dataset_inventory(("analysis",))
    assert counted == ["analysis"]


def test_the_control_assessment_warms_up_without_counting(tmp_path: Path, counted: list[str]) -> None:
    root, _, manifest, sha = _receipt_run(tmp_path)
    with validation_scope(root), RetrievalCore(
            root.parent, root.name, manifest_path=manifest, manifest_sha256=sha) as core:
        owasp_job._warm_resolver(SimpleNamespace(core=core))
        (cache,) = core._shard_cache.values()
        assert cache.snapshot is not None and not counted
        # Whoever does ask for the inventory still gets the counts.
        core.dataset_inventory(("analysis",))
        assert cache.snapshot.kind_counts == _COUNTS[0] and counted == ["analysis"]
