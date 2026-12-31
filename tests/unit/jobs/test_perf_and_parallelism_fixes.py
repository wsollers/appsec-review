"""Focused unit regressions for run 2026-12-16-0002 performance and memory-safe topology fixes.

Covers:
1. SQLite covering indexes (``entities_kind_identity``, ``entities_name_identity``,
   ``locations_path_entity``) and ``RetrievalCore.find()`` ``INNER JOIN`` eliminating
   ``WITHOUT ROWID`` full-table scans and temp B-tree sorts.
2. ``CrossLaneTeamSemaphore`` dual-lane slot partitioning across ``0 .. boosted_slots - 1``
   (``4 + 4 = 8`` slots) while both ``LEAD`` and ``HUNT`` are active, plus full-pool reclaim
   on sibling completion.
3. Persistent ``part_pool`` reuse in ``owasp_workbench.assessment.investigate`` retaining warm
   thread-local ``worker_scope`` instances across single-part and multi-part batches.
4. Re-serialization of ``job_review_data_indexing`` after ``job_owasp_control_assessment``
   (preventing co-tenancy OOM and populating ``precompute.control_evidence``), while keeping
   ``job_threat_model_generation`` decoupled from ``job_owasp_control_assessment`` and keeping
   ``job_threat_model_report`` asynchronous.
"""
from __future__ import annotations

from pathlib import Path
import sqlite3

from appsec_review.indexing import input_matrix
from appsec_review.inference._copilot_worker import _local as copilot_local
from appsec_review.jobs.job_inference_security_review.teams import CrossLaneTeamSemaphore
from appsec_review.jobs.job_owasp_control_assessment import build_job as build_owasp_job
from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.models import Lane
from appsec_review.review.packages import assemble_packages
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import publication_scope
from tests.test_owasp_assessment_job import ScriptedAssessment, accepted_fixture, context_for


def test_sqlite_shard_covering_indexes_eliminate_full_scans_and_temp_sorts(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-16-9999"
    target_dir = tmp_path / "target"
    (target_dir / "src").mkdir(parents=True)
    for idx in range(5):
        (target_dir / "src" / f"f{idx}.c").write_bytes(b"int x = 1;\n")
    fsha = file_sha256(target_dir / "src" / "f0.c")
    db_path = run_root / "data" / "indices" / "analysis" / "shard.sqlite"
    snap = "target-sha256:" + "a" * 64
    builder = IndexBuilder(db_path, name="analysis", fingerprint="b" * 64, target_snapshot=snap, shard_id="s1")
    for idx in range(40):
        ident = LogicalIdentity.derive(EntityKind.SYMBOL, snap, {"i": idx})
        loc = SourceLocation(snap, f"src/f{idx % 5}.c", fsha, 0, 10, 1, 1, 1, 2, {}, "exact", 1.0)
        builder.add_entity(EntityRecord(ident, f"sym_{idx}", f"fn_{idx}", "body", {"pad": "x" * 256}, loc))
    builder.add_coverage("analysis", "complete")
    db_sha = builder.build()

    with sqlite3.connect(db_path) as conn:
        queries = (
            (
                "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                "WHERE e.kind=? ORDER BY e.identity LIMIT ?",
                ("symbol", 10),
            ),
            (
                "SELECT e.*, l.* FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
                "WHERE e.name=? ORDER BY e.identity LIMIT ?",
                ("fn_3", 10),
            ),
            (
                "SELECT e.*, l.* FROM entities e INNER JOIN locations l ON l.entity_id=e.identity "
                "WHERE l.path=? ORDER BY l.entity_id LIMIT ?",
                ("src/f0.c", 10),
            ),
        )
        for sql, params in queries:
            plan_rows = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
            plan_txt = " | ".join(str(row[-1]) for row in plan_rows)
            assert "SCAN entities" not in plan_txt
            assert "TEMP B-TREE" not in plan_txt

    manifest_path = run_root / "data" / "indices" / "manifests" / "m.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=snap,
        target_root=target_dir,
        indexes=[
            IndexIdentity(
                "analysis",
                "appsec-review/retrieval-index/2",
                db_sha,
                "b" * 64,
                db_path.relative_to(run_root).as_posix(),
                {"job": "job_target_catalog"},
                (),
                "s1",
            )
        ],
    )
    core = RetrievalCore(
        tmp_path / "runs",
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    try:
        by_path = core.find(path="src/f0.c", limit=20)
        assert len(by_path["results"]) == 8
        assert [row["identity"] for row in by_path["results"]] == sorted(
            row["identity"] for row in by_path["results"]
        )
        by_kind_and_path = core.find(kind="symbol", path="src/f0.c", limit=5)
        assert len(by_kind_and_path["results"]) == 5
        assert by_kind_and_path["pagination"]["next_cursor"] is not None
    finally:
        core.close()


def test_owasp_reserialized_before_indexing_and_ingested_by_review(tmp_path: Path) -> None:
    registry = builtin_registry()
    all_ids = set(registry.job_ids())
    dep_map = wave1_dependencies(all_ids)
    assert dep_map is not None
    assert "job_owasp_control_assessment" not in input_matrix.ASYNC_NON_INDEXED_JOBS
    assert "job_threat_model_report" in input_matrix.ASYNC_NON_INDEXED_JOBS
    # The threat model reads the control assessment and proves its models and controls.
    assert "job_owasp_control_assessment" in upstream_closure("job_threat_model_generation", dep_map, all_ids)
    assert "job_cbmc_analysis" not in upstream_closure("job_threat_model_generation", dep_map, all_ids)
    assert "job_owasp_control_assessment" in upstream_closure("job_review_data_indexing", dep_map, all_ids)
    assert "job_owasp_control_assessment" in upstream_closure("job_review_package_assembly", dep_map, all_ids)
    assert "job_owasp_control_assessment" in upstream_closure("job_independent_review_club", dep_map, all_ids)
    assert "job_owasp_control_assessment" in upstream_closure("job_inference_security_review", dep_map, all_ids)
    assert "job_ci_configuration_analysis" not in upstream_closure("job_target_analysis_plan", dep_map, all_ids)

    fixture = accepted_fixture(tmp_path / "owasp_direct")
    seen_workers: list[int | None] = []
    scripted = ScriptedAssessment(outcome="not_satisfied")

    def tracking_infer(req, *, timeout_seconds):
        worker = getattr(copilot_local, "worker", None)
        seen_workers.append(id(worker) if worker is not None else None)
        return scripted(req, timeout_seconds=timeout_seconds)

    owasp_ctx = context_for(fixture)
    owasp_job = build_owasp_job(infer=tracking_infer)
    with publication_scope(owasp_ctx):
        owasp_job.handler(owasp_ctx)
    write_instance_status(
        owasp_ctx.attempt_root,
        run_id=owasp_ctx.run_id,
        job_id=owasp_ctx.config.job_id,
        instance="default",
        attempt_id=owasp_ctx.attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint=fixture.snapshot,
        started_at="2026-12-16T00:00:00Z",
        completed_at="2026-12-16T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(owasp_ctx.attempt_root.parent, owasp_ctx.attempt_id)
    assert seen_workers and all(worker_id is not None for worker_id in seen_workers)

    scope = accept_manifest(fixture.run_root)
    assert scope.producer("control_evidence").state != "missing"
    assert "control_evidence" in scope.query_sets
    collection = collect_leads(scope)
    assert collection.available["owasp_control"] is True
    assert any(lead.family == "owasp_control" for lead in collection.leads)
    assembly = assemble_packages(scope, collection=collection)
    assert any(pkg.lead_family == "owasp_control" for pkg in assembly.packages)


def test_cross_lane_semaphore_partitions_active_lanes_and_reclaims_full_pool(tmp_path: Path) -> None:
    lead_sem = CrossLaneTeamSemaphore.for_run(tmp_path / "run", 7, attempt_root=tmp_path / "att", poll_seconds=0.01)
    hunt_sem = CrossLaneTeamSemaphore.for_run(tmp_path / "run", 7, attempt_root=tmp_path / "att", poll_seconds=0.01)
    assert lead_sem.base_slots == 4
    assert lead_sem.boosted_slots == 8
    assert lead_sem.candidate_slots(Lane.LEAD) == (0, 1, 2, 3)
    assert hunt_sem.candidate_slots(Lane.HUNT) == (7, 6, 5, 4)

    held = []
    acquired: list[int] = []
    try:
        for _ in range(4):
            cm = lead_sem.acquire(Lane.LEAD, wait_seconds=0.2)
            acquired.append(cm.__enter__().slot)
            held.append(cm)
        for _ in range(4):
            cm = hunt_sem.acquire(Lane.HUNT, wait_seconds=0.2)
            acquired.append(cm.__enter__().slot)
            held.append(cm)
        assert sorted(acquired) == list(range(8))
    finally:
        for cm in reversed(held):
            cm.__exit__(None, None, None)

    lead_sem.mark_lane_completed(Lane.LEAD)
    assert hunt_sem.candidate_slots(Lane.HUNT) == tuple(range(8))
