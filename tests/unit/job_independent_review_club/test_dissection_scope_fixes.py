from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DISSECTION_INDEXES,
    EVALUATOR_ROOTS,
    _is_excluded_target_path,
    _AreaSymbols,
    _select_area_symbols_round_robin,
    assemble_dissection_board,
    audit_board_sast_leakage,
    is_dissection_admissible_shard,
    issue_area_capability,
    resolve_followup_anchor,
)
from appsec_review.jobs.job_independent_review_club.job import (
    _check_evaluator_isolation,
    _open_club_retrieval_core,
)
from appsec_review.review.models import IntegrityError
from appsec_review.jobs.job_independent_review_club.manager import _ClubCellCore
from appsec_review.observability import PipelineLog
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
from appsec_review.review.models import Role
from appsec_review.storage import canonical_json, file_sha256

SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64


def _loc(path: str, sha: str = "c" * 64) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT,
        path,
        sha,
        0,
        12,
        1,
        1,
        1,
        13,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


def _write_shard(
    run_root: Path,
    *,
    name: str,
    shard_id: str,
    producer: dict[str, Any],
    entities: list[EntityRecord] | None = None,
    relations: list[RelationRecord] | None = None,
) -> IndexIdentity:
    shard_path = run_root / "data" / "indices" / name / f"{shard_id}.sqlite"
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(
        shard_path,
        name=name,
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
    )
    for ent in entities or ():
        builder.add_entity(ent)
    for rel in relations or ():
        builder.add_relation(rel)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        FINGERPRINT,
        shard_path.relative_to(run_root).as_posix(),
        producer,
        (),
        shard_id,
    )


def _source_entity(path: str) -> EntityRecord:
    file_sha = hashlib.sha256(path.encode("utf-8")).hexdigest()
    ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path})
    return EntityRecord(
        ident,
        path,
        path,
        f"// source for {path}\nint gateway_entry() {{ return 0; }}\n",
        {"path": path, "sha256": file_sha},
        _loc(path, file_sha),
    )


def _component_entity(
    comp_id: str,
    *,
    root: str,
    manifest: str,
    ecosystem: str,
) -> EntityRecord:
    file_sha = hashlib.sha256(manifest.encode("utf-8")).hexdigest()
    ident = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": comp_id})
    return EntityRecord(
        ident,
        comp_id,
        comp_id,
        f"component {comp_id}",
        {
            "component_id": comp_id,
            "name": comp_id,
            "root": root,
            "manifest": manifest,
            "ecosystem": ecosystem,
        },
        _loc(manifest, file_sha),
    )


def _write_frozen_config(run_root: Path, dispositions: dict[str, list[str]]) -> None:
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {
            "jobs": {
                "job_inference_security_review": {
                    "settings": {"source_dispositions": dispositions}
                }
            }
        }
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    resolved_sha = hashlib.sha256(resolved_bytes).hexdigest()
    manifest_bytes = canonical_json(
        {
            "schema": "appsec-review/run-configuration/2",
            "resolved": {"path": "resolved.json", "sha256": resolved_sha},
            "resolved_sha256": resolved_sha,
        }
    )
    (cfg_dir / "manifest.json").write_bytes(manifest_bytes)


def test_root_component_subpartitions_subsystems_and_excludes_vendored_and_tests(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-05-0001"
    target_root = tmp_path / "target_repo"
    target_root.mkdir(parents=True)

    first_party_paths = (
        "CMakeLists.txt",
        "app/src/gateway.cpp",
        "app/identity.py",
        "src/common.cpp",
        "storage/service.py",
        "deploy/Dockerfile",
    )
    excluded_non_first_party = (
        "third_party/zlib/inflate.c",
        "third_party/cjson/cJSON.c",
        "tests/test_gateway.py",
        "custom_vendor/helper.c",
    )
    all_paths = (*first_party_paths, *excluded_non_first_party)
    for rel_path in all_paths:
        disk_file = target_root / rel_path
        disk_file.parent.mkdir(parents=True, exist_ok=True)
        disk_file.write_text(f"// {rel_path}\n", encoding="utf-8")

    _write_frozen_config(
        run_root,
        {
            "vendored": ["third_party/**", "custom_vendor/**"],
            "test": ["tests/**"],
            "generated": [],
        },
    )

    src_entities = [_source_entity(p) for p in all_paths]
    src_shard = _write_shard(
        run_root,
        name="source",
        shard_id="source-default",
        producer={"job": "job_target_catalog"},
        entities=src_entities,
    )
    comp_shard = _write_shard(
        run_root,
        name="components",
        shard_id="components-default",
        producer={"job": "job_target_catalog"},
        entities=[
            _component_entity(
                "component:0001",
                root=".",
                manifest="CMakeLists.txt",
                ecosystem="cpp",
            )
        ],
    )

    tag_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"i": idx}),
            f"tag-{idx}",
            "control:auth-verify",
            "token check",
            {"tag": "control:auth-verify", "path": p},
            _loc(p),
        )
        for idx, p in enumerate(("app/src/gateway.cpp", "third_party/zlib/inflate.c"))
    ]
    tag_shard = _write_shard(
        run_root,
        name="tags",
        shard_id="controls",
        producer={"job": "job_security_tagging", "family": "controls"},
        entities=tag_entities,
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard, comp_shard, tag_shard),
    )

    scope = assemble_dissection_board(
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )

    area_ids = [item.area_id for item in scope.board_items]
    assert area_ids == [
        "area:component:0001:app",
        "area:component:0001:deploy",
        "area:component:0001:root",
        "area:component:0001:src",
        "area:component:0001:storage",
    ]
    claimed_paths = {p for item in scope.board_items for p in item.source_paths}
    assert claimed_paths == set(first_party_paths)
    assert claimed_paths.isdisjoint(excluded_non_first_party)
    assert scope.withheld_items == ()
    assert scope.leaked_sast_fields == ()

    by_area = {item.area_id: item for item in scope.board_items}
    assert by_area["area:component:0001:app"].behavior_tags == ("control:auth-verify",)
    for item in scope.board_items:
        if item.area_id != "area:component:0001:app":
            assert item.behavior_tags == ()

    root_resolved = resolve_followup_anchor(scope, "component:0001")
    assert root_resolved is not None and root_resolved.area_id == "area:component:0001:root"
    area_prefix_resolved = resolve_followup_anchor(scope, "area:component:0001")
    assert (
        area_prefix_resolved is not None
        and area_prefix_resolved.area_id == "area:component:0001:root"
    )
    app_resolved = resolve_followup_anchor(scope, "app/src/gateway.cpp")
    assert app_resolved is not None and app_resolved.area_id == "area:component:0001:app"


def test_multi_component_explicit_subroots_and_multi_manifest_root_coexist_cleanly(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-05-0002"
    target_root = tmp_path / "polyglot_repo"
    target_root.mkdir(parents=True)

    paths = (
        "CMakeLists.txt",
        "pyproject.toml",
        "app/CMakeLists.txt",
        "app/server.cpp",
        "storage/pyproject.toml",
        "storage/store.py",
        "src/core.cpp",
        "tools/helper.cpp",
        "scripts/bootstrap.py",
        "deploy/Dockerfile",
        "third_party/lz4/lz4.c",
    )
    for rel_path in paths:
        f = target_root / rel_path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"# {rel_path}\n", encoding="utf-8")

    src_shard = _write_shard(
        run_root,
        name="source",
        shard_id="source-default",
        producer={"job": "job_target_catalog"},
        entities=[_source_entity(p) for p in paths],
    )
    comp_shard = _write_shard(
        run_root,
        name="components",
        shard_id="components-default",
        producer={"job": "job_target_catalog"},
        entities=[
            _component_entity(
                "component:cmake_root",
                root=".",
                manifest="CMakeLists.txt",
                ecosystem="cpp",
            ),
            _component_entity(
                "component:py_root",
                root=".",
                manifest="pyproject.toml",
                ecosystem="python",
            ),
            _component_entity(
                "component:app",
                root="app",
                manifest="app/CMakeLists.txt",
                ecosystem="cpp",
            ),
            _component_entity(
                "component:storage",
                root="storage",
                manifest="storage/pyproject.toml",
                ecosystem="python",
            ),
        ],
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard, comp_shard),
    )

    scope = assemble_dissection_board(
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )

    assert scope.withheld_items == ()
    by_area = {item.area_id: set(item.source_paths) for item in scope.board_items}
    assert by_area["area:component:app"] == {"app/CMakeLists.txt", "app/server.cpp"}
    assert by_area["area:component:storage"] == {"storage/pyproject.toml", "storage/store.py"}
    assert by_area["area:component:cmake_root"] == {"CMakeLists.txt"}
    assert by_area["area:component:py_root"] == {"pyproject.toml", "scripts/bootstrap.py"}
    assert by_area["area:partition:src"] == {"src/core.cpp"}
    assert by_area["area:partition:tools"] == {"tools/helper.cpp"}
    assert by_area["area:partition:deploy"] == {"deploy/Dockerfile"}
    assert all(
        "third_party/lz4/lz4.c" not in item.source_paths for item in scope.board_items
    )


def test_sast_blind_ci_shards_and_non_dissection_priority_indexes_excluded(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-05-0003"
    target_root = tmp_path / "ci_repo"
    target_root.mkdir(parents=True)
    (target_root / "app").mkdir()
    (target_root / "app" / "main.py").write_text("print('ok')\n", encoding="utf-8")

    src_shard = _write_shard(
        run_root,
        name="source",
        shard_id="source-default",
        producer={"job": "job_target_catalog"},
        entities=[_source_entity("app/main.py")],
    )
    ci_findings_shard = _write_shard(
        run_root,
        name="evidence",
        shard_id="ci_findings",
        producer={"job": "job_ci_configuration_analysis", "kind": "ci_findings"},
    )
    ci_zizmor_shard = _write_shard(
        run_root,
        name="evidence",
        shard_id="ci_github_zizmor",
        producer={"job": "job_ci_configuration_analysis", "tool": "zizmor"},
    )
    ci_actionlint_shard = _write_shard(
        run_root,
        name="evidence",
        shard_id="ci_github_actionlint",
        producer={"job": "job_ci_configuration_analysis", "tool": "actionlint"},
    )
    ci_checkov_shard = _write_shard(
        run_root,
        name="evidence",
        shard_id="ci_github_checkov",
        producer={"job": "job_ci_configuration_analysis", "tool": "checkov"},
    )
    priority_shard = _write_shard(
        run_root,
        name="priority",
        shard_id="priority-default",
        producer={"job": "job_review_data_indexing"},
    )
    scanner_corr_shard = _write_shard(
        run_root,
        name="precomputed",
        shard_id="qs-scanner_correlation",
        producer={
            "job": "job_review_data_indexing",
            "query_set": "scanner_correlation",
        },
    )

    assert not is_dissection_admissible_shard(
        {
            "name": "evidence",
            "shard_id": "ci-exact-correlator",
            "producer": {"job": "job_ci_configuration_analysis"},
        }
    )
    assert is_dissection_admissible_shard(
        {
            "name": "evidence",
            "shard_id": "ci_github_schema",
            "producer": {"job": "job_ci_configuration_analysis", "kind": "workflow_schema"},
        }
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(
            src_shard,
            ci_findings_shard,
            ci_zizmor_shard,
            ci_actionlint_shard,
            ci_checkov_shard,
            priority_shard,
            scanner_corr_shard,
        ),
    )

    scope = assemble_dissection_board(
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )

    assert scope.leaked_sast_fields == ()
    assert all(
        idx in DISSECTION_INDEXES for _, idx in scope.index_selection.producer_indexes
    )
    assert (
        "job_ci_configuration_analysis",
        "evidence",
    ) not in scope.index_selection.producer_indexes
    assert ("job_review_data_indexing", "priority") not in scope.index_selection.producer_indexes
    assert (
        "job_review_data_indexing",
        "precomputed",
    ) not in scope.index_selection.producer_indexes

    leaks = audit_board_sast_leakage(
        scope.board_items,
        index_selection=scope.index_selection,
        available_sources=scope.available_sources,
        behavior_tag_cloud=scope.behavior_tag_cloud,
        admitted_shards=[
            {
                "name": "evidence",
                "shard_id": "ci_findings",
                "producer": {"job": "job_ci_configuration_analysis"},
            }
        ],
    )
    assert "admitted_shards[ci_findings]" in leaks


def test_evaluator_roots_and_club_retrieval_cross_index_relations(
    tmp_path: Path,
) -> None:
    assert "appsec-review-smoke-guide" in EVALUATOR_ROOTS
    assert _is_excluded_target_path("appsec-review-smoke-guide/scoring.md")

    guide_target = tmp_path / "appsec-review-smoke-guide"
    guide_target.mkdir()
    guide_run = tmp_path / "2026-12-05-0004"
    guide_src = _write_shard(
        guide_run,
        name="source",
        shard_id="source-default",
        producer={"job": "job_target_catalog"},
        entities=[],
    )
    guide_manifest = guide_run / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        guide_manifest,
        run_id=guide_run.name,
        target_snapshot=SNAPSHOT,
        target_root=guide_target,
        indexes=(guide_src,),
    )
    with pytest.raises(IntegrityError, match="evaluator root"):
        _check_evaluator_isolation(guide_manifest)
    with pytest.raises(IntegrityError, match="evaluator root"):
        assemble_dissection_board(
            run_root=guide_run,
            manifest_path=guide_manifest,
            manifest_sha256=file_sha256(guide_manifest),
        )

    # Verify _open_club_retrieval_core + _ClubCellCore when graph/tags link to unadmitted observations
    run_root = tmp_path / "2026-12-05-0005"
    target_root = tmp_path / "app_repo"
    (target_root / "app").mkdir(parents=True)
    (target_root / "app" / "gateway.cpp").write_text(
        "int gateway_entry() { return 0; }\n", encoding="utf-8"
    )

    src_ent = _source_entity("app/gateway.cpp")
    obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"rule": "r1"})
    obs_ent = EntityRecord(
        obs_id,
        "semgrep-1",
        "semgrep rule",
        "scanner alert",
        {"tool": "semgrep"},
        _loc("app/gateway.cpp"),
    )
    sink_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "sink_fn"})
    sink_ent = EntityRecord(
        sink_id,
        "sink_fn",
        "sink_fn",
        "void sink_fn()",
        {"scope_id": "codeql:cpp:unit1", "path": "app/gateway.cpp"},
        _loc("app/gateway.cpp"),
    )
    sink_rel = RelationRecord(
        RelationKind.DERIVED_FROM,
        sink_id.value,
        obs_id.value,
        True,
        1.0,
        None,
        {},
    )
    ci_doc_id = LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, SNAPSHOT, {"ci": "1"})
    ci_finding_ent = EntityRecord(
        ci_doc_id,
        "zizmor-finding",
        "unpinned action",
        "zizmor finding text",
        {"job_id": "job_ci_configuration_analysis", "record_type": "ci_finding", "tool": "zizmor"},
        _loc("app/gateway.cpp"),
    )
    code_fact_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"cf": "1"}),
        "cf-1",
        "code:http-handler",
        "http handler",
        {"tag": "code:http-handler", "path": "app/gateway.cpp"},
        _loc("app/gateway.cpp"),
    )
    gap_tag_id = LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"gap": "1"})
    gap_tag_ent = EntityRecord(
        gap_tag_id,
        "gap-1",
        "gap:missing-auth",
        "gap tag",
        {"tag": "gap:missing-auth", "path": "app/gateway.cpp"},
        _loc("app/gateway.cpp"),
    )
    gap_rel = RelationRecord(
        RelationKind.OBSERVED_AT,
        gap_tag_id.value,
        obs_id.value,
        True,
        1.0,
        None,
        {},
    )

    shards = (
        _write_shard(
            run_root,
            name="source",
            shard_id="source-default",
            producer={"job": "job_target_catalog"},
            entities=[src_ent],
        ),
        _write_shard(
            run_root,
            name="observations",
            shard_id="semgrep-obs",
            producer={"job": "job_semgrep_scanning"},
            entities=[obs_ent],
        ),
        _write_shard(
            run_root,
            name="graph",
            shard_id="graph-codeql-unit1-sink_site",
            producer={"job": "job_code_graph_index", "scope_id": "codeql:cpp:unit1"},
            entities=[sink_ent],
            relations=[sink_rel],
        ),
        _write_shard(
            run_root,
            name="evidence",
            shard_id="ci_findings",
            producer={"job": "job_ci_configuration_analysis", "kind": "ci_findings"},
            entities=[ci_finding_ent],
        ),
        _write_shard(
            run_root,
            name="tags",
            shard_id="code-facts",
            producer={"job": "job_security_tagging", "family": "code-facts"},
            entities=[code_fact_ent],
        ),
        _write_shard(
            run_root,
            name="tags",
            shard_id="gap",
            producer={"job": "job_security_tagging", "family": "gap"},
            entities=[gap_tag_ent],
            relations=[gap_rel],
        ),
        _write_shard(
            run_root,
            name="precomputed",
            shard_id="qs-dependency_advisories",
            producer={
                "job": "job_review_data_indexing",
                "query_set": "dependency_advisories",
            },
        ),
        _write_shard(
            run_root,
            name="links",
            shard_id="links-package-advisory",
            producer={
                "job": "job_review_data_indexing",
                "link_family": "package_advisory",
            },
        ),
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=shards,
    )

    scope = assemble_dissection_board(
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    dummy_unit = SimpleNamespace(job=SimpleNamespace(run_root=run_root, run_id=run_root.name))
    core = _open_club_retrieval_core(dummy_unit, scope, log=PipelineLog(tmp_path))
    assert core.view_identity == scope.read_view_sha256
    assert "observations" not in core.indexes
    assert "evidence" not in core.indexes
    assert [s["shard_id"] for s in core.indexes.get("tags", ())] == ["code-facts"]
    assert "precomputed" not in core.indexes
    assert "links" not in core.indexes

    cap = issue_area_capability(
        scope,
        scope.board_items[0],
        role=Role.CLUB_OUTSIDE_IN_REVIEWER,
        round_num=1,
        max_queries=20,
        max_turns=4,
        page_size=10,
        max_depth=2,
        max_result_bytes=32768,
    )
    cell_core = _ClubCellCore(core, scope=scope, capability=cap)
    ci_res = cell_core.query_ci_configuration()
    assert ci_res["status"] == "ok" and ci_res["results"] == []
    found = cell_core.find(identity=src_ent.identity.value)
    assert found["status"] == "ok" and len(found["results"]) == 1
    assert json.loads(json.dumps(found["results"][0]))["identity"] == src_ent.identity.value
def test_publish_club_artifacts_converts_wal_sqlite_for_sealed_readonly_open_and_shares_validation_scope(
    tmp_path: Path, monkeypatch
) -> None:
    import os
    import sqlite3
    import appsec_review.storage.validation as validation_mod
    from appsec_review.jobs.job_independent_review_club.publication import (
        CLUB_RUN_STATE_SCHEMA,
        publish_club_artifacts,
    )
    from appsec_review.review.independent_club import (
        BOARD_SCHEMA,
        COHORT_ACCOUNTING_SCHEMA,
        METRICS_SCHEMA,
        TIMELINE_SCHEMA,
    )
    from appsec_review.storage.shared import PublicationThreadPoolExecutor
    from appsec_review.storage.validation import validation_scope

    run_root = (tmp_path / "runs" / "2026-12-07-0099").resolve()
    target_root = tmp_path / "target"
    (target_root / "src").mkdir(parents=True)
    src_file = target_root / "src" / "app.cpp"
    src_file.write_text("int main() { return 0; }\n", encoding="utf-8")
    src_sha = file_sha256(src_file)

    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/app.cpp", "sha256": src_sha}),
        "src/app.cpp",
        "app.cpp",
        "int main() { return 0; }",
        {"path": "src/app.cpp", "ownership": "first_party"},
        _loc("src/app.cpp", src_sha),
    )
    cat_shard = _write_shard(
        run_root,
        name="inventory",
        shard_id="default",
        producer={"job": "job_target_catalog"},
        entities=[src_ent],
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(cat_shard,),
    )
    m_sha = file_sha256(manifest_path)

    hash_calls: list[str] = []
    real_sha = validation_mod.file_sha256

    def track_sha(path: Path) -> str:
        if path.suffix == ".sqlite":
            hash_calls.append(path.name)
        return real_sha(path)

    monkeypatch.setattr(validation_mod, "file_sha256", track_sha)

    with validation_scope(run_root):
        scope = assemble_dissection_board(
            run_root=run_root,
            manifest_path=manifest_path,
            manifest_sha256=m_sha,
        )
        hash_calls_after_board = list(hash_calls)
        assert len(hash_calls_after_board) == 1
        dummy_unit = SimpleNamespace(job=SimpleNamespace(run_root=run_root, run_id=run_root.name))
        core = _open_club_retrieval_core(dummy_unit, scope, log=PipelineLog(tmp_path))
        names = tuple(sorted(core.indexes))
        with PublicationThreadPoolExecutor(max_workers=4) as pool:
            pops = list(pool.map(lambda _: core.dataset_inventory(names), range(4)))
        assert hash_calls == hash_calls_after_board
        assert all(p == pops[0] for p in pops[1:])

    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    coord_dir = attempt_root / "coordination"
    coord_dir.mkdir(parents=True)
    wal_db = coord_dir / "club_board.sqlite3"
    with sqlite3.connect(str(wal_db)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE component_board(area_id TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO component_board VALUES ('area:root')")
        conn.commit()
    assert tuple(wal_db.read_bytes()[18:20]) == (2, 2)

    accounting_dict = {
        "schema": COHORT_ACCOUNTING_SCHEMA,
        "run_id": run_root.name,
        "attempt_id": "attempt_0001",
        "target_snapshot": SNAPSHOT,
        "manifest_sha256": m_sha,
        "read_view_sha256": scope.read_view_sha256,
        "areas_closed": 1,
        "sast_blind": True,
        "leaked_sast_fields": [],
    }
    state_doc = {
        "schema": CLUB_RUN_STATE_SCHEMA,
        "run_id": run_root.name,
        "attempt_id": "attempt_0001",
        "target_snapshot": SNAPSHOT,
        "manifest_sha256": m_sha,
        "read_view_sha256": scope.read_view_sha256,
        "board_document": {**scope.to_dict(), "schema": BOARD_SCHEMA},
        "sealed_observations": [],
        "reconciliations": [],
        "blue_challenges": [],
        "followup_records": [],
        "verifier_propositions": [],
        "verifier_views": [],
        "accounting": accounting_dict,
        "metrics_document": {"schema": METRICS_SCHEMA, "run_id": run_root.name},
        "timeline_document": {"schema": TIMELINE_SCHEMA, "run_id": run_root.name, "events": []},
        "producer_gaps": [],
    }
    publish_club_artifacts(run_root=run_root, attempt_root=attempt_root, state_doc=state_doc)
    published_db = attempt_root / "out" / "club_coordination_store" / "club_board.sqlite"
    assert published_db.is_file()
    assert tuple(published_db.read_bytes()[18:20]) == (1, 1)

    store_dir = published_db.parent
    os.chmod(published_db, 0o444)
    os.chmod(store_dir, 0o555)
    try:
        with sqlite3.connect(f"file:{published_db}?mode=ro", uri=True) as ro_conn:
            assert ro_conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert ro_conn.execute("SELECT count(*) FROM component_board").fetchone()[0] == 1
    finally:
        os.chmod(store_dir, 0o755)
        os.chmod(published_db, 0o644)


@pytest.mark.parametrize("seed", range(6))
def test_symbols_kept_while_reading_a_large_area_give_the_selection_of_the_whole_list(seed: int) -> None:
    rng = random.Random(seed)
    symbols: dict[str, list[tuple[int, int, str]]] = {}
    nodes: dict[str, list[tuple[int, str]]] = {}
    kept = _AreaSymbols()
    tiers = [(1, 2, 3), (2, 3), (3,)][seed % 3]
    for number in range(6000):
        path = f"src/f{int(rng.paretovariate(1)) % 300:03d}.c"
        tier, line = rng.choice(tiers), rng.randrange(1, 4000)
        symbols.setdefault(path, []).append((tier, line, f"s{number}"))
        kept.add_symbol(path, tier, line, f"s{number}")
        node_path = f"src/n{int(rng.paretovariate(1)) % 300:03d}.c"
        nodes.setdefault(node_path, []).append((line, f"n{number}"))
        kept.add_callable_node(node_path, line, f"n{number}")

    assert kept.selected() == _select_area_symbols_round_robin(symbols, nodes)
    held = [*kept._symbols.values(), kept._callable_nodes]
    assert all(group._count <= 2 * group._limit for group in held)
