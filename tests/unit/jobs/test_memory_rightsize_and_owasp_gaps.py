"""Focused unit tests for Stream 2 memory/concurrency right-sizing, RDI streaming, OWASP gap indexing,
Tree-sitter third_party slimming, and Compose/WSL host slice alignment.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import threading
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from appsec_review.config import load_config
from appsec_review.config.owasp import AssessmentMode, OwaspSettings, ReviewFlow
from appsec_review.indexing import input_matrix
from appsec_review.indexing.derive import Derived
from appsec_review.indexing.store import (
    ShardSet,
    _HANDOFF_MEMO,
    _LEGACY_HANDOFF_MEMO,
    _MAX_HANDOFF_MEMO_BYTES,
    _MAX_HANDOFF_MEMO_ENTRIES,
    _read_tracked_small_json,
    clear_handoff_memo,
)
from appsec_review.inference import ModelResult
from appsec_review.inference._copilot_worker import _local as copilot_local
from appsec_review.inference.errors import ModelTokenCapExceeded, PromptLimitExceeded
from appsec_review.jobs.job_inference_security_review.teams import (
    MAX_CROSS_LANE_REVIEW_TEAMS,
    MAX_DUAL_LANE_BASE_TEAMS,
    CrossLaneTeamSemaphore,
    boosted_review_teams,
)
from appsec_review.jobs.job_owasp_control_assessment.job import (
    DEFAULT_DAGSTER_CELL_MAX_WORKERS,
)
from appsec_review.jobs.job_review_data_indexing import job as rdi_job
from appsec_review.jobs.job_tree_sitter_ast.model import (
    GrammarLock,
    Scope,
    is_vendor_source_path,
    plan_scopes,
)
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope
from appsec_review.owasp_workbench import assessment as owasp_assessment
from appsec_review.owasp_workbench.engine import DEFAULT_MAX_WORKERS, review_batches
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
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.review.models import Lane
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("sent", [True, False], ids=["over-cap-reply", "refused-before-sending"])
def test_owasp_worker_caps_warm_reuse_and_token_cap_compaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sent: bool
) -> None:
    assert DEFAULT_MAX_WORKERS == 6
    assert DEFAULT_DAGSTER_CELL_MAX_WORKERS == 3
    assert owasp_assessment.MAX_PART_WORKERS == 4
    assert owasp_assessment.COPILOT_SDK_MAX_OBLIGATIONS_PER_PART == 8

    # Standalone review_batches enters worker_scope even for 1 batch and caps reduced concurrency to <= 2.
    monkeypatch.setenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", "1")
    seen_worker_ids: list[int | None] = []
    active_lock = threading.Lock()
    active_now = 0
    peak_active = 0

    def fake_reviewer(batch: dict[str, Any]) -> dict[str, Any]:
        nonlocal active_now, peak_active
        worker = getattr(copilot_local, "worker", None)
        with active_lock:
            seen_worker_ids.append(id(worker) if worker is not None else None)
            active_now += 1
            peak_active = max(peak_active, active_now)
        try:
            return {**batch, "reviewed": True}
        finally:
            with active_lock:
                active_now -= 1

    batches = [
        {"batch_id": f"b-{idx}", "worker": {"status": "succeeded", "proposal": {"results": []}}}
        for idx in range(5)
    ]
    out = review_batches(batches, reviewer=fake_reviewer, max_workers=6, use_worker_scope=True)
    assert len(out) == 5 and all(item["reviewed"] for item in out)
    assert all(wid is not None for wid in seen_worker_ids)
    assert len(set(seen_worker_ids)) <= 2
    assert peak_active <= 2

    # When use_worker_scope=False (used with review_part_pool), outer threads hold zero worker_scope instances.
    outer_workers: list[int | None] = []
    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    review_batches(
        batches[:3],
        reviewer=lambda b: (outer_workers.append(getattr(copilot_local, "worker", None)), dict(b))[1],
        max_workers=3,
        use_worker_scope=False,
    )
    assert outer_workers == [None, None, None]

    # Runtime ModelTokenCapExceeded(dimension="input") compacts oversized context and succeeds on retry.
    monkeypatch.setattr(
        owasp_assessment,
        "_guidance",
        lambda *_args, **_kw: ({"bundle_sha256": "a" * 64}, "pinned-guidance"),
    )
    settings = OwaspSettings(
        True,
        AssessmentMode.ASSESSMENT,
        "reviewer",
        10,
        50,
        4,
        4,
        2,
        2,
        review_flow=ReviewFlow.DIRECT,
    )
    resolver = SimpleNamespace(
        scope=SimpleNamespace(run_id="2026-12-17-0001"),
        metrics={"attempts": 0, "denials": 0, "truncations": 0, "missing": 0},
    )
    pkg = {
        "row_id": "row-01",
        "package_id": "pkg-01",
        "control": {"identity": "ASVS:5.0.0:V1.2.4", "id": "V1.2.4", "title": "SQLi", "text": "Parameterize"},
        "component": {"component_id": "comp-api", "roles": ["application_api_server"], "evidence": []},
        "routing_context": [{"tag": f"route-{i}", "blob": "R" * 600} for i in range(16)],
        "graph_context": [{"kind": "sink_site", "identity": f"g-{i}", "blob": "G" * 600} for i in range(16)],
        # Routing and graph context never reach the prompt, so only source that no question cites can be left out.
        "evidence_references": [
            {
                "evidence_id": f"ev-{number}",
                "excerpt": "SELECT * FROM users WHERE name = " + ("X" * 4000),
                "reference": {
                    "source_identity": f"src-{number}",
                    "locator": {"kind": "source", "path": f"src/db{number}.py", "file_sha256": str(number) * 64,
                                "lines": [1, 5]},
                },
            }
            for number in range(1, 5)
        ],
        "proof_obligations": [
            {
                "obligation_id": "row-01:primary",
                "subject_id": "subj-1",
                "supported": True,
                "evidence_mode": "static_source",
                "evidence_ids": ["ev-1"],
            }
        ],
    }
    call_estimates: list[int] = []

    def dense_infer(req, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        call_estimates.append(len(json.dumps(req.task_input)))
        reply = ModelResult(
            {
                "schema": owasp_assessment.TURN_SCHEMA,
                "action": "final",
                "results": [
                    {
                        "row_id": "row-01",
                        "obligations": [
                            {
                                "obligation_id": "row-01:primary",
                                "subject_id": "subj-1",
                                "outcome": "cannot_verify",
                                "rationale": "Compacted prompt evaluated cleanly.",
                                "supporting": [],
                                "contradictory": [],
                                "assumptions": [],
                                "evidence_requests": [],
                                "hypotheses": [],
                                "limitations": [],
                            }
                        ],
                    }
                ],
            }
        )
        if len(call_estimates) == 1:
            if not sent:
                raise PromptLimitExceeded(tokens=240_000, cap=200_000)
            raise ModelTokenCapExceeded(reply, tokens=240_000, cap=200_000, dimension="input")
        return reply

    with PublicationThreadPoolExecutor(max_workers=1, thread_name_prefix="test-owasp-pool") as pool:
        res = owasp_assessment.investigate(
            repository_root=tmp_path,
            run_root=tmp_path,
            batch={"batch_id": "batch-1", "assignment": {"persona": "api_web"}},
            packages=[pkg],
            role="independent_reviewer",
            profile={
                "provider": "copilot-sdk",
                "model": "gpt-6.3-astra",
                "reasoning": "high",
                "max_input_tokens": 200_000,
                "max_output_tokens": 32_768,
                "timeout_seconds": 30,
                "retries": 0,
            },
            settings=settings,
            resolver=resolver,
            infer=dense_infer,
            part_pool=pool,
            attempt_id="attempt_0001",
            unit_id="verification.independent_review",
        )
    assert res["status"] == "succeeded"
    assert len(call_estimates) == 2
    assert call_estimates[1] < call_estimates[0]
    assert res["attempts"][0]["outcome"] == "model_token_cap"
    assert res["attempts"][1]["outcome"] == "succeeded"


def test_rdi_reserializes_owasp_and_indexes_all_verified_not_satisfied_gaps(tmp_path: Path) -> None:
    assert "job_owasp_control_assessment" not in input_matrix.ASYNC_NON_INDEXED_JOBS
    assert "job_threat_model_report" in input_matrix.ASYNC_NON_INDEXED_JOBS
    assert "job_owasp_control_assessment" in rdi_job._UPSTREAM_REVIEW_JOBS
    assert "job_owasp_control_assessment" in rdi_job.SCHEDULE_AFTER

    run_root = tmp_path / "runs" / "2026-12-17-0002"
    target_dir = tmp_path / "target"
    (target_dir / "src").mkdir(parents=True)
    src_file = target_dir / "src" / "auth.py"
    src_file.write_bytes(b"def login(q): return db.exec(q)\n")
    fsha = file_sha256(src_file)
    snap = "target-sha256:" + "b" * 64

    comp_db = run_root / "data" / "indices" / "components" / "comp.sqlite"
    comp_id = LogicalIdentity.derive(EntityKind.COMPONENT, snap, {"id": "comp:api"})
    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snap, {"path": "src/auth.py", "sha256": fsha})
    c_builder = IndexBuilder(comp_db, name="components", fingerprint="1" * 64, target_snapshot=snap, shard_id="c1")
    c_builder.add_entity(EntityRecord(comp_id, "comp:api", "comp:api", "api component", {"roles": ["api"]}))
    c_builder.add_coverage("components", "complete")
    comp_sha = c_builder.build()

    src_db = run_root / "data" / "indices" / "source" / "src.sqlite"
    s_builder = IndexBuilder(src_db, name="source", fingerprint="2" * 64, target_snapshot=snap, shard_id="s1")
    s_builder.add_entity(
        EntityRecord(
            src_id,
            "src/auth.py",
            "src/auth.py",
            "def login",
            {"language": "Python", "sha256": fsha},
            SourceLocation(snap, "src/auth.py", fsha, 0, 32, 1, 1, 1, 32, {}, "exact", 1.0),
        )
    )
    s_builder.add_coverage("source", "complete")
    src_sha = s_builder.build()

    gap_path = (
        run_root
        / "jobs"
        / "job_owasp_control_assessment"
        / "default"
        / "attempt_0001"
        / "out"
        / "owasp_control_gaps"
        / "owasp-control-gaps.json"
    )
    gap_doc = {
        "schema": "appsec-review/owasp-control-gap/1",
        "run_id": run_root.name,
        "assessment_mode": "assessment",
        "controls_assessed": 2,
        "verified_gaps_indexed": 2,
        "gaps_by_verdict": {"not_satisfied": 2},
        "control_gaps": [
            {
                "gap_id": "owasp-gap:row-lead-true",
                "row_id": "row-lead-true",
                "component_id": "comp:api",
                "control_identity": "ASVS:5.0.0:V1.2.4",
                "asvs_id": "V1.2.4",
                "verdict": "not_satisfied",
                "control_status": "not_satisfied",
                "verification_status": "independently_assessed",
                "lead_eligible": True,
                "cwe_ids": ["CWE-89"],
                "mechanisms": ["Unparameterized SQL query"],
                "subject_spans": [
                    {
                        "citation_type": "source",
                        "ref": src_id.value,
                        "path": "src/auth.py",
                        "start_line": 1,
                        "end_line": 1,
                        "evidence_reference": {
                            "source_identity": src_id.value,
                            "locator": {"kind": "source", "path": "src/auth.py", "file_sha256": fsha, "lines": [1, 1]},
                        },
                    }
                ],
            },
            {
                "gap_id": "owasp-gap:row-lead-false",
                "row_id": "row-lead-false",
                "component_id": "comp:api",
                "control_identity": "ASVS:5.0.0:V8.2.1",
                "asvs_id": "V8.2.1",
                "verdict": "not_satisfied",
                "control_status": "not_satisfied",
                "verification_status": "independently_assessed",
                "lead_eligible": False,
                "cwe_ids": ["CWE-862"],
                "mechanisms": ["Missing explicit authorization guard"],
                "subject_spans": [
                    {
                        "citation_type": "source",
                        "ref": src_id.value,
                        "path": "src/auth.py",
                        "start_line": 1,
                        "end_line": 1,
                        "evidence_reference": {
                            "source_identity": src_id.value,
                            "locator": {"kind": "source", "path": "src/auth.py", "file_sha256": fsha, "lines": [1, 1]},
                        },
                    }
                ],
            },
        ],
        "coverage_gaps": [],
        "telemetry": {"owasp.controls_assessed": 2, "owasp.verified_gaps_indexed": 2},
    }
    atomic_json(gap_path, gap_doc)
    gap_ref = {
        "path": gap_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(gap_path),
        "size_bytes": gap_path.stat().st_size,
    }

    comp_shard = {
        "name": "components",
        "schema": "appsec-review/retrieval-index/2",
        "sha256": comp_sha,
        "fingerprint": "1" * 64,
        "relative_path": comp_db.relative_to(run_root).as_posix(),
        "producer": {"job": "job_target_catalog"},
        "gaps": [],
        "shard_id": "c1",
    }
    src_shard = {
        "name": "source",
        "schema": "appsec-review/retrieval-index/2",
        "sha256": src_sha,
        "fingerprint": "2" * 64,
        "relative_path": src_db.relative_to(run_root).as_posix(),
        "producer": {"job": "job_target_catalog"},
        "gaps": [],
        "shard_id": "s1",
    }
    store = ShardSet(run_root, [comp_shard, src_shard])
    base = Derived(coverage=[("control_evidence", "unavailable", "control evidence is unavailable: none")])
    supplemented = rdi_job._supplement_control_evidence(
        base,
        run_root=run_root,
        snapshot=snap,
        version="control-evidence/7",
        max_facts=100,
        store=store,
        owasp_doc={"status": "unavailable"},
        gap_artifact=gap_ref,
    )
    assert len(supplemented.entities) == 2

    pre_db = run_root / "data" / "indices" / "precomputed" / "qs-control_evidence.sqlite"
    p_builder = IndexBuilder(
        pre_db, name="precomputed", fingerprint="3" * 64, target_snapshot=snap, shard_id="qs-control_evidence"
    )
    for ent in supplemented.entities:
        p_builder.add_entity(ent)
    for rel in supplemented.relations:
        p_builder.add_relation(rel)
    for area, status, gap_txt in supplemented.coverage:
        p_builder.add_coverage(area, status, gap_txt)
    pre_sha = p_builder.build()

    manifest_path = run_root / "data" / "indices" / "manifests" / "index.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=snap,
        target_root=target_dir,
        indexes=[
            IndexIdentity("components", "appsec-review/retrieval-index/2", comp_sha, "1" * 64, comp_shard["relative_path"], {"job": "job_target_catalog"}, (), "c1"),
            IndexIdentity("source", "appsec-review/retrieval-index/2", src_sha, "2" * 64, src_shard["relative_path"], {"job": "job_target_catalog"}, (), "s1"),
            IndexIdentity("precomputed", "appsec-review/retrieval-index/2", pre_sha, "3" * 64, pre_db.relative_to(run_root).as_posix(), {"job": "job_review_data_indexing", "query_set": "control_evidence"}, (), "qs-control_evidence"),
        ],
    )
    core = RetrievalCore(
        tmp_path / "runs",
        run_root.name,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    try:
        queried = core.query_owasp_gaps(limit=20)
        by_control = {item["payload"]["result"]["control_identity"]: item["payload"]["result"] for item in queried["results"]}
        assert set(by_control) == {"ASVS:5.0.0:V1.2.4", "ASVS:5.0.0:V8.2.1"}
        assert by_control["ASVS:5.0.0:V1.2.4"]["lead_eligible"] is True
        assert by_control["ASVS:5.0.0:V8.2.1"]["lead_eligible"] is False
    finally:
        core.close()


def test_club_profiles_and_isr_semaphore_right_sizing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for profile_name, expected_inflight in (
        ("copilot-prod-neon", 14),
        ("copilot-prod-neon-no-build", 14),
        ("copilot-prod-hybrid", 14),
        ("copilot-prod-neon-hydrogen", 12),
    ):
        from appsec_review.config.host_pins import HostPins, host_pins_path, serialize_host_pins
        from tests.host_pins_support import fixture_bindings, fixture_preinstalled
        pins = HostPins(host_pins_path(REPO_ROOT), serialize_host_pins(fixture_bindings(), fixture_preinstalled()))
        cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=profile_name, host_pins=pins)
        club_settings = cfg.job("job_independent_review_club").settings
        assert club_settings["teams"] == 6
        assert club_settings["concurrency"]["max_concurrent_inflight_calls"] == expected_inflight

    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    assert MAX_CROSS_LANE_REVIEW_TEAMS == 8
    assert MAX_DUAL_LANE_BASE_TEAMS == 4
    assert boosted_review_teams(7) == 8
    sem = CrossLaneTeamSemaphore.for_run(tmp_path / "normal", 7, attempt_root=tmp_path / "att1", poll_seconds=0.01)
    assert sem.base_slots == 4 and sem.boosted_slots == 8
    assert sem.candidate_slots(Lane.LEAD) == (0, 1, 2, 3)
    assert sem.candidate_slots(Lane.HUNT) == (7, 6, 5, 4)

    monkeypatch.setenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", "1")
    assert boosted_review_teams(7) == 2
    sem_red = CrossLaneTeamSemaphore.for_run(tmp_path / "reduced", 7, attempt_root=tmp_path / "att2", poll_seconds=0.01)
    assert sem_red.base_slots == 1 and sem_red.boosted_slots == 2
    assert sem_red.candidate_slots(Lane.LEAD) == (0,)
    assert sem_red.candidate_slots(Lane.HUNT) == (1,)
    sem_red.mark_lane_completed(Lane.LEAD)
    assert sem_red.candidate_slots(Lane.HUNT) == (0, 1)


def test_store_first_party_priority_memo_bounds_and_streaming_sha256(tmp_path: Path) -> None:
    assert _MAX_HANDOFF_MEMO_ENTRIES == 8
    assert _MAX_HANDOFF_MEMO_BYTES == 4 * 1024 * 1024

    small_json = tmp_path / "small.json"
    small_json.write_text('{"ok": true}\n', encoding="utf-8")
    loaded, guard = _read_tracked_small_json(small_json)
    assert loaded == {"ok": True}
    assert guard is not None and guard.guard_bytes is None and guard.sha256 == file_sha256(small_json)
    clear_handoff_memo()
    assert len(_HANDOFF_MEMO) == 0 and len(_LEGACY_HANDOFF_MEMO) == 0

    blob = tmp_path / "feed.bin"
    payload = (b"0123456789abcdef" * 40_000) + b"tail"
    blob.write_bytes(payload)
    assert rdi_job._streaming_file_sha256(blob) == hashlib.sha256(payload).hexdigest()

    run_root = tmp_path / "run_store"
    snap = "target-sha256:" + "c" * 64
    fsha = "d" * 64

    # Shard 01 contains only third_party entities; Shard 02 contains first-party entities.
    db_tp = run_root / "data" / "indices" / "analysis" / "01_tp.sqlite"
    b_tp = IndexBuilder(db_tp, name="analysis", fingerprint="4" * 64, target_snapshot=snap, shard_id="01-tp")
    symbols = lambda count: enumerate(sorted(       # a store returns the entities of one shard by identity
        (LogicalIdentity.derive(EntityKind.SYMBOL, snap, {"number": number}) for number in range(count)),
        key=lambda ident: ident.value))
    for idx, ident in symbols(5):
        loc = SourceLocation(snap, f"third_party/zlib/f{idx}.c", fsha, 0, 10, 1, 1, 1, 2, {}, "exact", 1.0)
        b_tp.add_entity(EntityRecord(ident, f"tp_{idx}", f"tp_{idx}", "tp", {}, loc))
    b_tp.add_coverage("analysis", "complete")
    sha_tp = b_tp.build()

    db_fp = run_root / "data" / "indices" / "analysis" / "02_fp.sqlite"
    b_fp = IndexBuilder(db_fp, name="analysis", fingerprint="5" * 64, target_snapshot=snap, shard_id="02-fp")
    for idx, ident in symbols(2):
        loc = SourceLocation(snap, f"src/core/f{idx}.c", fsha, 0, 10, 1, 1, 1, 2, {}, "exact", 1.0)
        b_fp.add_entity(EntityRecord(ident, f"fp_{idx}", f"fp_{idx}", "fp", {}, loc))
    b_fp.add_coverage("analysis", "complete")
    sha_fp = b_fp.build()

    shards = [
        {"name": "analysis", "shard_id": "01-tp", "sha256": sha_tp, "relative_path": db_tp.relative_to(run_root).as_posix(), "producer": {"job": "job_target_catalog"}},
        {"name": "analysis", "shard_id": "02-fp", "sha256": sha_fp, "relative_path": db_fp.relative_to(run_root).as_posix(), "producer": {"job": "job_target_catalog"}},
    ]
    store = ShardSet(run_root, shards)
    top_two = list(store.entities(shards, kinds=("symbol",), limit=2))
    assert [row["location"]["path"] for row in top_two] == ["src/core/f0.c", "src/core/f1.c"]
    top_three = list(store.entities(shards, kinds=("symbol",), limit=3))
    assert [row["location"]["path"] for row in top_three] == [
        "src/core/f0.c",
        "src/core/f1.c",
        "third_party/zlib/f0.c",
    ]


def test_tree_sitter_vendor_slimming_preserves_first_party_ast_and_cfg(tmp_path: Path) -> None:
    assert is_vendor_source_path("third_party/cjson/cJSON.c") is True
    assert is_vendor_source_path("services/api/node_modules/pkg/index.js") is True
    assert is_vendor_source_path("native/vendor/zlib/inflate.c") is True
    assert is_vendor_source_path("@generated/unit1/third_party/gen.c") is True
    assert is_vendor_source_path("src/vendor_client.py") is False
    assert is_vendor_source_path("src/auth/login.py") is False

    fp_code = b"def check(x):\n    if x > 0:\n        return x\n    return 0\n"
    tp_code = b"def vendored_helper(y):\n    return y + 1\n"
    fp_sha = hashlib.sha256(fp_code).hexdigest()
    tp_sha = hashlib.sha256(tp_code).hexdigest()

    catalog = {
        "files": [
            {"path": "src/check.py", "sha256": fp_sha, "size_bytes": len(fp_code), "language": "Python"},
            {"path": "third_party/lib/helper.py", "sha256": tp_sha, "size_bytes": len(tp_code), "language": "Python"},
        ],
        "components": [{"component_id": "comp:01", "root": "."}],
    }
    dispositions = SourceDispositions(vendored=("**/third_party/**",))
    slimmed_scopes = plan_scopes(catalog, dispositions=dispositions, skip_vendor_files=True)
    assert len(slimmed_scopes) == 1
    assert [f["path"] for f in slimmed_scopes[0].files] == ["src/check.py"]

    mixed_scope = Scope(
        "scope-mixed",
        "comp:01",
        ".",
        "source:comp:01",
        ".",
        "Python",
        tuple(catalog["files"]),
    )
    grammar = GrammarLock("Python", "python", "https://example.invalid/py", "a" * 40, "MIT", "py.so", "b" * 64)
    output = {
        "schema": "appsec-review/tree-sitter-container-output/1",
        "scope_id": "scope-mixed",
        "language": "Python",
        "records": [
            {
                "path": "src/check.py",
                "sha256": fp_sha,
                "status": "SUCCEEDED",
                "grammar": "python",
                "bytes": len(fp_code),
                "nodes": [
                    {
                        "ordinal_path": [],
                        "type": "module",
                        "named": True,
                        "start_byte": 0,
                        "end_byte": len(fp_code),
                        "start_point": [0, 0],
                        "end_point": [4, 0],
                    }
                ],
            },
            {
                "path": "third_party/lib/helper.py",
                "sha256": tp_sha,
                "status": "SUCCEEDED",
                "grammar": "python",
                "bytes": len(tp_code),
                "nodes": [
                    {
                        "ordinal_path": [],
                        "type": "module",
                        "named": True,
                        "start_byte": 0,
                        "end_byte": len(tp_code),
                        "start_point": [0, 0],
                        "end_point": [2, 0],
                    }
                ],
            },
        ],
    }
    art_path = tmp_path / "out.jsonl"
    idx_path = tmp_path / "out.sqlite"
    _, identity, counts = normalize_scope(
        run_root=tmp_path,
        target_snapshot="e" * 64,
        scope=mixed_scope,
        grammar=grammar,
        fingerprint="f" * 64,
        container_output=output,
        producer={"job": "job_tree_sitter_ast", "scope_id": "scope-mixed"},
        artifact_path=art_path,
        index_path=idx_path,
        source_bytes={"src/check.py": fp_code, "third_party/lib/helper.py": tp_code},
        dispositions=dispositions,
        skip_vendor_ast=True,
    )
    assert identity.gaps == ()
    assert counts["files_parsed"] == 1
    assert counts["dispositions"]["excluded_files"] == {"vendored": 1}
    emitted_paths = {
        json.loads(line)["path"]
        for line in art_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    assert emitted_paths == {"src/check.py"}


def test_compose_limits_and_wsl_slices_provisioner_idempotence(tmp_path: Path) -> None:
    compose = yaml.safe_load((REPO_ROOT / "deploy" / "dagster" / "compose.yaml").read_text(encoding="utf-8"))
    services = compose["services"]
    code_loc = services["code-location"]
    assert float(code_loc["cpus"]) == 12.0
    assert code_loc["mem_limit"] == "${APPSEC_REVIEW_CODE_LOCATION_MEMORY:-14g}"
    assert code_loc["memswap_limit"] == "${APPSEC_REVIEW_CODE_LOCATION_MEMORY:-14g}"
    assert code_loc["pids_limit"] == 12288

    def _gib(raw: str) -> float:
        s = str(raw).strip().rpartition(":-")[2].rstrip("}").lower()
        if s.endswith("g"):
            return float(s[:-1])
        if s.endswith("m"):
            return float(s[:-1]) / 1024.0
        raise ValueError(f"unexpected memory unit: {raw}")

    total_ram_gib = sum(_gib(svc["mem_limit"]) for svc in services.values())
    total_cpus = sum(float(svc["cpus"]) for svc in services.values())
    total_pids = sum(int(svc["pids_limit"]) for svc in services.values())
    assert total_ram_gib == 17.5 and total_ram_gib < 20.0
    assert total_cpus == 14.5 and total_cpus < 16.0
    assert total_pids < 16384

    unit_dir = tmp_path / "systemd-units"
    script = REPO_ROOT / "scripts" / "configure-wsl-slices.sh"
    first = subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--no-reload"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "updated:" in first.stdout
    second = subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--no-reload"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "unchanged:" in second.stdout and "updated:" not in second.stdout
    subprocess.run(
        ["bash", str(script), "--env-file", "/dev/null", "--unit-dir", str(unit_dir), "--check"],
        capture_output=True,
        text=True,
        check=True,
    )
    root_slice = (unit_dir / "appsecreview.slice").read_text(encoding="utf-8")
    svc_slice = (unit_dir / "appsecreview-services.slice").read_text(encoding="utf-8")
    assert "MemoryMax=28G" in root_slice and "CPUQuota=2400%" in root_slice and "TasksMax=20480" in root_slice
    assert "MemoryMax=20G" in svc_slice and "CPUQuota=1600%" in svc_slice and "TasksMax=16384" in svc_slice
