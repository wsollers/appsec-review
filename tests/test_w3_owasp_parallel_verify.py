"""Wave 3 focused unit regressions for 4-cell pipelined OWASP verification and reviewer part caps."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import threading
from types import MappingProxyType, SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config import TaskConfig, load_config
from appsec_review.config.owasp import OwaspSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTokenCapExceeded
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.artifacts import (
    OWASP_CONTROL_GAPS,
    OWASP_DOCUMENTS,
    OWASP_MODEL_RECEIPTS,
    OWASP_WORKBENCH,
)
from appsec_review.jobs.job_owasp_control_assessment import build_job, job as owasp_job, sharing
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.orchestration.dagster.adapter import _build_dagster_graph, _pool_for
from appsec_review.owasp_workbench import (
    build_applicability,
    build_finding_packages,
    classify_components,
    control_records,
    load_catalogs,
    select_profiles,
    standards_manifest,
    target_class_ledger,
)
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import (
    COPILOT_SDK_MAX_OBLIGATIONS_PER_PART,
    DEFAULT_REVIEWER_MAX_OBLIGATIONS_PER_PART,
    GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION,
    GEMINI_MAX_OBLIGATIONS_PER_PART,
    GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART,
    REVIEWER_DENSE_OUTPUT_TOKENS_PER_OBLIGATION,
    REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION,
    TURN_SCHEMA,
    _effective_max_obligations_per_part,
    investigate,
)
from appsec_review.owasp_workbench.batching import Part, assemble, estimate_tokens, halve_part
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime import JobContext, JobRunner, Unit, UnitContext, UnitExecutor, plan_jobs
from appsec_review.storage import atomic_json

ROOT = Path(__file__).resolve().parents[1]
PRODUCES = (OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH, OWASP_DOCUMENTS, OWASP_CONTROL_GAPS)


@lru_cache(maxsize=1)
def _cached_app_cfg():
    return load_config(ROOT / "appsec-review.toml")


@lru_cache(maxsize=1)
def _cached_catalogs():
    standards_cfg = _cached_app_cfg().job("job_owasp_control_assessment").settings["standards"]
    cats = load_catalogs(ROOT, standards_cfg)
    return (
        cats,
        standards_manifest(cats),
        select_profiles(cats, asvs_level=2, masvs_profile="L2"),
        control_records(cats, asvs_level=2, masvs_profile="L2"),
    )


_APPLICABILITY_CACHE: dict[int, tuple[Any, Any]] = {}


def _make_boundary(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    component_count: int,
    functions_per_file: int = 1,
) -> SimpleNamespace:
    snapshot = "target-sha256:" + "b" * 64
    run_id = "2026-12-18-9999"
    components: list[Component] = []
    rows: list[dict[str, Any]] = []
    entities: dict[str, dict[str, Any]] = {}
    files: list[SourceFile] = []
    encoded: dict[str, bytes] = {}

    for idx in range(component_count):
        cid = f"api_{idx:02d}"
        croot = f"svc_{idx:02d}"
        comp_identity = f"asr:component:{idx + 1:064x}"
        comp = Component(cid, croot, comp_identity)
        components.append(comp)
        comp_row = {
            "identity": comp.identity,
            "kind": "component",
            "index": "components",
            "shard_id": "default",
            "payload": {"root": croot, "component_id": cid},
            "location": None,
        }
        rows.append(comp_row)
        entities[comp.identity] = comp_row

        path = f"{croot}/mod.py"
        fn_blocks = [
            f"def query_{idx:02d}_{fidx:02d}(cursor, user_input):\n"
            f"    sql = 'SELECT id FROM account_{idx:02d}_{fidx:02d} WHERE name = ' + user_input\n"
            f"    return cursor.execute(sql)\n"
            for fidx in range(functions_per_file)
        ]
        raw = "\n".join(fn_blocks).encode("utf-8")
        encoded[path] = raw
        file_sha = sha256(raw).hexdigest()
        identity = LogicalIdentity.derive(
            EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": file_sha}
        ).value
        location = {
            "path": path,
            "file_sha256": file_sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": len(raw.splitlines()),
            "producer_location": None,
        }
        src_row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": "Python", "component_id": cid},
            "location": location,
        }
        rows.append(src_row)
        entities[identity] = src_row
        files.append(SourceFile(path, identity, "Python"))

    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "c" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(selected_shards: Any, *, kinds: Any = (), limit: int = 1000) -> Any:
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in selected_shards}
        matched = [
            row
            for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed
            and (not kinds or row["kind"] in kinds)
        ]
        matched.sort(key=lambda row: (row["index"], str(row.get("shard_id", "default")), row["identity"]))
        return iter(matched[:limit])

    scope = SimpleNamespace(
        run_id=run_id,
        run_root=run_root,
        manifest_sha256="d" * 64,
        target_snapshot=snapshot,
        components=tuple(components),
        build_units=(),
        shards=shards,
        source_files=tuple(files),
        store=SimpleNamespace(entities=indexed),
        verify=lambda: None,
        manifest_path=run_root / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id,
        run_root=run_root,
        target_root=run_root / "target",
        manifest_sha256=scope.manifest_sha256,
        manifest={"target_snapshot": snapshot},
    )
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=400)

    def lookup_entity(identity: str) -> dict[str, Any]:
        if identity not in entities:
            raise ValueError("outside accepted original records")
        return deepcopy(entities[identity])

    def read_bytes(
        root: Path, target: Path, *, target_snapshot: str, path: str, sha256: str, native: Any, limit: int
    ) -> bytes:
        assert target_snapshot == snapshot
        return encoded[path]

    monkeypatch.setattr(resolver, "_entity", lookup_entity)
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", read_bytes)
    return SimpleNamespace(
        resolver=resolver, files=files, components=components, run_id=run_id, snapshot=snapshot
    )


def _compact_guidance(monkeypatch: pytest.MonkeyPatch, run_root: Path, batch_id: str) -> dict[str, dict[str, str]]:
    from appsec_review.guidance import compose as shared_compose

    monkeypatch.setattr(shared_compose, "governing_rules", lambda _root: "Follow bounded OWASP rules.\n")
    out: dict[str, dict[str, str]] = {}
    for role in ("control_assessor", "independent_reviewer"):
        sections = [
            {"name": "role", "id": role, "text": f"Bounded {role}."},
            {
                "name": "task",
                "id": batch_id,
                "text": "Assess named obligations.",
                "input": {
                    "task_id": batch_id,
                    "question": "Assess named obligations.",
                    "proof_obligations": ["owasp-proof-obligations/3"],
                    "prohibited_claims": ["component-wide safety"],
                },
                "response_schema": TURN_SCHEMA,
                "citation_contract": "owasp_typed_reference",
            },
            {"name": "procedures", "items": []},
        ]
        bundle = shared_compose.compose_selected_bundle(
            ROOT, job="job_owasp_control_assessment", role=role, sections=sections
        )
        out[role] = shared_compose.pin_bundle(run_root, bundle)
    return out


def _prepare_fixture(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    batch_count: int = 8,
    functions_per_file: int = 1,
    orchestration: Mapping[str, Any] | None = None,
) -> tuple[JobContext, dict[str, Any], list[dict[str, Any]], SimpleNamespace]:
    run_root.mkdir(parents=True, exist_ok=True)
    boundary = _make_boundary(
        monkeypatch, run_root, component_count=batch_count, functions_per_file=functions_per_file
    )
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    app_cfg = _cached_app_cfg()
    base_job_cfg = app_cfg.job("job_owasp_control_assessment")
    settings = deepcopy(dict(base_job_cfg.settings))
    settings["mode"] = "assessment"
    settings["review_flow"] = "direct"
    settings["max_turns"] = 2
    settings["max_queries"] = 4
    settings["max_batches"] = 64
    settings["model"] = {
        **dict(settings["model"]),
        "provider": "openai-compatible",
        "enabled": True,
        "retries": 0,
        "timeout_seconds": 10,
    }
    reviewer_key = settings["reviewer_profile"]
    settings["models"] = {
        **dict(settings["models"]),
        reviewer_key: {
            **dict(settings["models"][reviewer_key]),
            "provider": "openai-compatible",
            "model": "claude-sonnet-5-5",
            "enabled": True,
            "retries": 0,
            "timeout_seconds": 10,
        },
    }
    job_cfg = replace(base_job_cfg, settings=settings)

    resolved_bytes = app_cfg.resolved_json
    resolved_sha = sha256(resolved_bytes).hexdigest()
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    atomic_json(cfg_dir / "manifest.json", {"resolved_sha256": resolved_sha})

    catalogs, manifest, selection, controls = _cached_catalogs()
    raw_comps = []
    for pos, comp in enumerate(boundary.components):
        comp_ref = boundary.resolver.materialize(comp.identity, component_id=comp.component_id)["reference"]
        routing = [
            {
                "identity": f"asr:tag_assignment:{pos * 10 + idx:064x}",
                "kind": "tag_assignment",
                "index": "tags",
                "name": tag,
                "tag": tag,
                "basis": "derived" if tag.startswith("target:") else "declared",
                "subject": {"kind": "component", "logical_id": comp.component_id, "assignment_id": f"tag:{tag}"},
                "usage": "routing_only",
            }
            for idx, tag in enumerate(("target:web-api", "mechanism:http", "role:auth", "role:storage"))
        ]
        raw_comps.append(
            {
                "target_id": boundary.snapshot,
                "project_id": "project-1",
                "component_id": comp.component_id,
                "paths": [boundary.files[pos].path],
                "languages": ["Python"],
                "frameworks": [],
                "tags": [],
                "evidence": [comp_ref],
                "routing_context": routing,
                "source_support": {"languages": ["python"], "supported_files": 1},
            }
        )

    cache_key = batch_count * 100 + functions_per_file
    if cache_key not in _APPLICABILITY_CACHE:
        cls = classify_components(raw_comps, assessment_mode="assessment")
        rows = build_applicability(catalogs, cls, selection, assessment_mode="assessment")
        _APPLICABILITY_CACHE[cache_key] = (cls, rows)
    classifications, all_rows = deepcopy(_APPLICABILITY_CACHE[cache_key])

    sql_rows_by_comp = {
        row["component_id"]: row
        for row in all_rows
        if row["outcome"] == "applicable" and row["control_id"] == "V1.2.4"
    }
    selected_rows = [sql_rows_by_comp[comp.component_id] for comp in boundary.components]
    na_sample = next(row for row in all_rows if row["outcome"] == "not_applicable")
    matrix_rows = [*selected_rows, {**na_sample, "gaps": []}]

    typed_settings = owasp_job.parse_settings(settings)
    all_evidence: list[dict[str, Any]] = []
    for pos, comp in enumerate(boundary.components):
        comp_ev, _ = owasp_evidence.component_evidence(
            boundary.resolver, comp.component_id, [boundary.files[pos]], typed_settings
        )
        all_evidence.extend(comp_ev)

    batches: list[dict[str, Any]] = []
    packages_by_batch: dict[str, list[dict[str, Any]]] = {}
    for pos, row in enumerate(selected_rows):
        cid = row["component_id"]
        bid = f"batch-{pos:02d}"
        batch = {
            "batch_id": bid,
            "domain": f"D-{pos:02d}",
            "component_ids": [cid],
            "row_ids": [row["row_id"]],
            "required_tools": row["required_tools"],
            "fingerprint": sha256(f"{bid}:{row['row_id']}".encode("utf-8")).hexdigest(),
            "assignment": {"role": "control_assessor", "persona": "api_web"},
        }
        pkgs = list(
            build_finding_packages(
                batch,
                matrix_rows,
                controls,
                classifications,
                all_evidence,
                retrieval_manifest={"manifest_sha256": boundary.resolver.scope.manifest_sha256},
                assessment_mode="assessment",
                max_subjects=16,
                max_evidence=60,
                max_evidence_bytes=65536,
            )
        )
        guidance_by_role = _compact_guidance(monkeypatch, run_root, bid)
        for pkg in pkgs:
            pkg["guidance"] = guidance_by_role["control_assessor"]
            pkg["guidance_by_role"] = guidance_by_role
        batches.append(batch)
        packages_by_batch[bid] = pkgs

    attempt_id = "attempt_0001"
    attempt_root = run_root / "jobs" / "job_owasp_control_assessment" / "default" / attempt_id
    (attempt_root / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(
        attempt_root / "claim.json",
        {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": boundary.run_id,
            "job_id": "job_owasp_control_assessment",
            "instance": "default",
            "attempt_id": attempt_id,
            "attempt_path": attempt_root.relative_to(run_root).as_posix(),
            "source_fingerprint": boundary.snapshot,
            "evidence_target_snapshot": boundary.snapshot,
        },
    )
    event_log = EventLog(
        attempt_root / "events.jsonl",
        pipeline=PipelineLog(run_root),
        base={"run_id": boundary.run_id, "job_id": "job_owasp_control_assessment", "attempt_id": attempt_id},
    )
    ctx = JobContext(
        run_id=boundary.run_id,
        attempt_id=attempt_id,
        trigger="unit-test",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=attempt_root / "metadata",
        orchestration=dict(orchestration or {"system": "unit"}),
        config=job_cfg,
        events=event_log,
        target_root=run_root / "target",
        source_fingerprint=boundary.snapshot,
        evidence_target_snapshot=boundary.snapshot,
        produces=PRODUCES,
        consumes=owasp_job.CONSUMES,
    )
    outputs: dict[str, Any] = {
        "standards_selection.ingest_catalogs": {"manifest": manifest},
        "standards_selection.select_profiles": {"selection": selection},
        "characterization.load_inputs": {
            "gaps": [],
            "limitations": [],
            "retrieval_manifest": {"manifest_sha256": boundary.resolver.scope.manifest_sha256},
        },
        "characterization.classify_components": {"classifications": classifications},
        "applicability.build_matrix": {
            "rows": matrix_rows,
            "ledger": target_class_ledger(classifications, matrix_rows),
        },
        "batching.partition_work": {"work": {"batches": batches}},
        "batching.build_packages": {"packages": packages_by_batch, "non_dispatch_dispositions": [],
                                    "earlier_failures": {"found": [], "unread": []}},
    }
    return ctx, outputs, batches, boundary


def _make_unit(ctx: JobContext, unit_id: str, outputs: Mapping[str, Any]) -> UnitContext:
    step_id, task_id = unit_id.split(".", 1)
    unit_root = ctx.attempt_root / task_id / step_id
    unit_root.mkdir(parents=True, exist_ok=True)
    return UnitContext(
        job=ctx,
        unit_id=unit_id,
        step_id=step_id,
        task_id=task_id,
        unit_root=unit_root,
        outputs=outputs,
    )


def _turn_response(request: Any, *, outcome_by_batch: Mapping[str, str] | None = None) -> ModelResult:
    parts = str(request.cell_id).split(":")
    batch_id = parts[1]
    chosen_outcome = (outcome_by_batch or {}).get(batch_id, "not_satisfied")
    packages = request.task_input.get("packages", ())
    evidence_by_id = request.task_input.get("evidence") or {}
    results = []
    for pkg in packages:
        obligations = []
        for ob in pkg.get("proof_obligations", ()):
            if not ob.get("supported"):
                continue
            refs = [
                deepcopy(evidence_by_id[eid]["reference"])
                for eid in ob.get("evidence_ids", ())
                if eid in evidence_by_id and "reference" in evidence_by_id[eid]
            ]
            adverse = chosen_outcome == "not_satisfied"
            obligations.append(
                {
                    "obligation_id": ob["obligation_id"],
                    "subject_id": ob["subject_id"],
                    "outcome": chosen_outcome,
                    "rationale": f"{request.role} conclusion for {batch_id}:{ob['obligation_id']}.",
                    "supporting": refs[:1] if chosen_outcome == "satisfied" else [],
                    "contradictory": refs[:1] if adverse else [],
                    "assumptions": [],
                    "evidence_requests": ["Need runtime proof."] if chosen_outcome == "cannot_verify" else [],
                    "hypotheses": (
                        [
                            {
                                "mechanism": f"String-concatenated SQL in {batch_id}",
                                "severity": "high",
                                "ship_blocking": True,
                            }
                        ]
                        if adverse
                        else []
                    ),
                    "limitations": ["Static source subject only."],
                }
            )
        results.append({"row_id": pkg["row_id"], "obligations": obligations})
    return ModelResult(
        {"schema": TURN_SCHEMA, "action": "final", "results": results},
        input_tokens=120,
        output_tokens=60,
        served_model=request.model,
        served_provider=request.provider,
    )


def test_w3_owasp_4cell_pipelined_dag_and_dagster_pool_routing() -> None:
    """P1: verification.cell_01..04 depend ONLY on matching validation.cell_01..04 and merge into independent_review."""
    job = build_job()
    assert job.produces == owasp_job.PRODUCES
    assert job.consumes == owasp_job.CONSUMES
    assert job.schedule_after == owasp_job.SCHEDULE_AFTER
    assert owasp_job.TOPOLOGY["verification"] == (
        "cell_01",
        "cell_02",
        "cell_03",
        "cell_04",
        "independent_review",
    )
    assert owasp_job.DEFAULT_VERIFY_CELL_MAX_WORKERS == 4
    assert owasp_job.REDUCED_VERIFY_CELL_MAX_WORKERS == 2

    units = {unit.unit_id: unit for unit in job.units}
    val_cells = tuple(f"validation.{cell}" for cell in owasp_job.CELLS)
    ver_cells = tuple(f"verification.{cell}" for cell in owasp_job.CELLS)
    assert set(val_cells) <= set(units)
    assert set(ver_cells) <= set(units)
    assert "verification.independent_review" in units

    for cell in owasp_job.CELLS:
        val_uid = f"validation.{cell}"
        ver_uid = f"verification.{cell}"
        assert units[val_uid].dependencies == ("batching.partition_work", "batching.build_packages")
        assert units[ver_uid].dependencies == (
            "batching.partition_work",
            "batching.build_packages",
            val_uid,
        )
        other_val_cells = {f"validation.{other}" for other in owasp_job.CELLS if other != cell}
        assert not (set(units[ver_uid].dependencies) & other_val_cells)
        assert _pool_for(val_uid, job.job_id) == "owasp_validator"
        assert _pool_for(ver_uid, job.job_id) == "owasp_verification"

    assert units["verification.independent_review"].dependencies == ver_cells
    assert _pool_for("verification.independent_review", job.job_id) == "owasp_verification"
    assert units["join.deterministic_join"].dependencies == (
        "applicability.build_matrix",
        "verification.independent_review",
    )
    assert "verification.independent_review" in units["publication.publish_indexes"].dependencies
    assert "verification.independent_review" in units["publication.publish_handoff"].dependencies

    base_cfg = _cached_app_cfg()
    owasp_cfg = base_cfg.job("job_owasp_control_assessment")
    ver_step = owasp_cfg.step("verification")
    updated_ver_step = replace(
        ver_step,
        workers=4,
        tasks=MappingProxyType(
            {
                task_id: TaskConfig(task_id=task_id, workers=1, settings=MappingProxyType({}))
                for task_id in owasp_job.VERIFICATION_TASKS
            }
        ),
    )
    updated_owasp_cfg = replace(
        owasp_cfg,
        steps=MappingProxyType({**dict(owasp_cfg.steps), "verification": updated_ver_step}),
    )
    updated_app_cfg = replace(
        base_cfg,
        jobs=MappingProxyType({**dict(base_cfg.jobs), "job_owasp_control_assessment": updated_owasp_cfg}),
        dagster=replace(
            base_cfg.dagster,
            pool_limits=MappingProxyType({**dict(base_cfg.dagster.pool_limits), "owasp_verification": 4}),
        ),
    )
    plan = plan_jobs((job,), updated_app_cfg)
    for cell in owasp_job.CELLS:
        node = plan.node(f"job_owasp_control_assessment.verification.{cell}")
        assert node.dependencies == (
            "job_owasp_control_assessment.batching.partition_work",
            "job_owasp_control_assessment.batching.build_packages",
            f"job_owasp_control_assessment.validation.{cell}",
        )
    merge_node = plan.node("job_owasp_control_assessment.verification.independent_review")
    assert merge_node.dependencies == tuple(
        f"job_owasp_control_assessment.verification.{cell}" for cell in owasp_job.CELLS
    )

    dagster_job = _build_dagster_graph(
        "owasp_control_assessment",
        (job,),
        updated_app_cfg,
        lambda cfg: JobRunner(cfg),
        node_namespace="standalone",
        job_dependencies={"job_owasp_control_assessment": ()},
    )
    dep_struct = dagster_job.graph.dependency_structure

    def upstream_ops(op_name: str) -> set[str]:
        mapping = dep_struct.input_to_upstream_outputs_for_node(op_name)
        return {out.node_name for outs in mapping.values() for out in outs}

    for cell in owasp_job.CELLS:
        ver_op = f"standalone__owasp_control_assessment__verification__{cell}"
        val_op = f"standalone__owasp_control_assessment__validation__{cell}"
        assert val_op in upstream_ops(ver_op)
        for other in owasp_job.CELLS:
            if other != cell:
                assert f"standalone__owasp_control_assessment__validation__{other}" not in upstream_ops(ver_op)
    merge_op = "standalone__owasp_control_assessment__verification__independent_review"
    assert {
        f"standalone__owasp_control_assessment__verification__{cell}" for cell in owasp_job.CELLS
    } <= upstream_ops(merge_op)
    assert merge_op in upstream_ops("standalone__owasp_control_assessment__join__deterministic_join")


def test_w3_owasp_pipelined_cells_start_before_slow_validation_cell_and_match_single_cell_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1: Fast verification.cell_01 starts before slow validation.cell_04 finishes, with 100% byte parity."""
    outcomes_map = {
        "batch-00": "not_satisfied",
        "batch-01": "satisfied",
        "batch-02": "cannot_verify",
        "batch-03": "not_satisfied",
        "batch-04": "satisfied",
        "batch-05": "not_satisfied",
        "batch-06": "satisfied",
        "batch-07": "not_satisfied",
    }

    pipe_root = tmp_path / "pipelined_4cell"
    pipe_ctx, base_outputs, _, pipe_boundary = _prepare_fixture(monkeypatch, pipe_root, batch_count=8)
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=pipe_boundary.resolver: _r)
    cell01_verifier_started = threading.Event()
    cell04_val_released_after_verifier = False
    merge_model_calls = 0
    in_merge = threading.Event()

    def pipelined_infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal cell04_val_released_after_verifier, merge_model_calls
        if in_merge.is_set():
            merge_model_calls += 1
        bid = str(request.cell_id).split(":")[1]
        if request.role == "independent_reviewer" and bid in {"batch-00", "batch-04"}:
            cell01_verifier_started.set()
        if request.role == "control_assessor" and bid in {"batch-03", "batch-07"}:
            if cell01_verifier_started.wait(timeout=2.0):
                cell04_val_released_after_verifier = True
        return _turn_response(request, outcome_by_batch=outcomes_map)

    built_pipe = build_job(infer=pipelined_infer, max_workers=4)
    by_id = {u.unit_id: u for u in built_pipe.units}

    def _static_handler(uid: str):
        return lambda _u: base_outputs[uid]

    def _no_spool_val_handler(cell_name: str):
        orig = by_id[f"validation.{cell_name}"].handler

        def _wrapped(u: UnitContext) -> Mapping[str, Any]:
            detached_job = SimpleNamespace(
                **{
                    k: getattr(u.job, k)
                    for k in (
                        "run_id",
                        "attempt_id",
                        "repository_root",
                        "run_root",
                        "config",
                        "events",
                        "output_file",
                    )
                },
                attempt_root=None,
                orchestration={"system": "unit"},
            )
            return orig(
                UnitContext(
                    job=detached_job,  # type: ignore[arg-type]
                    unit_id=u.unit_id,
                    step_id=u.step_id,
                    task_id=u.task_id,
                    unit_root=u.unit_root,
                    outputs=u.outputs,
                )
            )

        return _wrapped

    orig_merge = by_id["verification.independent_review"].handler

    def _tracked_merge(u: UnitContext) -> Mapping[str, Any]:
        in_merge.set()
        try:
            return orig_merge(u)
        finally:
            in_merge.clear()

    pipelined_units = tuple(
        Unit(u.unit_id, _static_handler(u.unit_id), u.dependencies)
        if u.unit_id in base_outputs
        else Unit(u.unit_id, _no_spool_val_handler(u.task_id), u.dependencies)
        if u.step_id == "validation"
        else Unit(u.unit_id, _tracked_merge, u.dependencies)
        if u.unit_id == "verification.independent_review"
        else u
        for u in built_pipe.units
    )
    from appsec_review.storage.shared import publication_scope

    with publication_scope(pipe_ctx):
        exec_res = UnitExecutor(pipelined_units, workers=8).execute(pipe_ctx)
    assert not exec_res["failed_units"], f"unexpected failed units: {exec_res['failed_units']}"
    assert cell01_verifier_started.is_set()
    assert cell04_val_released_after_verifier is True
    assert merge_model_calls == 0

    pipe_outs = exec_res["outputs"]

    mono_root = tmp_path / "monolithic_1cell"
    mono_ctx, mono_outs, _, mono_boundary = _prepare_fixture(monkeypatch, mono_root, batch_count=8)
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=mono_boundary.resolver: _r)
    built_mono = build_job(
        infer=lambda req, **_kw: _turn_response(req, outcome_by_batch=outcomes_map),
        max_workers=1,
    )
    mono_handlers = {u.unit_id: u.handler for u in built_mono.units}
    with publication_scope(mono_ctx):
        for cell in owasp_job.CELLS:
            val_uid = f"validation.{cell}"
            mono_outs[val_uid] = mono_handlers[val_uid](_make_unit(mono_ctx, val_uid, mono_outs))
        for uid in (
            "verification.independent_review",
            "join.deterministic_join",
            "publication.publish_indexes",
            "publication.publish_handoff",
        ):
            mono_outs[uid] = mono_handlers[uid](_make_unit(mono_ctx, uid, mono_outs))

    for doc_name in ("verified-results.json", "control-results.json", "owasp-workbench-manifest.json"):
        assert (
            pipe_ctx.output_file(OWASP_DOCUMENTS, doc_name).read_bytes()
            == mono_ctx.output_file(OWASP_DOCUMENTS, doc_name).read_bytes()
        )
    assert (
        pipe_ctx.output_file(OWASP_CONTROL_GAPS, "owasp-control-gaps.json").read_bytes()
        == mono_ctx.output_file(OWASP_CONTROL_GAPS, "owasp-control-gaps.json").read_bytes()
    )

    with sqlite3.connect(pipe_ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")) as c1, sqlite3.connect(
        mono_ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")
    ) as c2:
        rows_pipe = c1.execute(
            "SELECT family, shard_id, fingerprint, sha256, record_count FROM owasp_shards ORDER BY family, shard_id"
        ).fetchall()
        rows_mono = c2.execute(
            "SELECT family, shard_id, fingerprint, sha256, record_count FROM owasp_shards ORDER BY family, shard_id"
        ).fetchall()
    assert rows_pipe == rows_mono

    assert [b["batch_id"] for b in pipe_outs["verification.independent_review"]["batch_results"]] == [
        b["batch_id"] for b in mono_outs["verification.independent_review"]["batch_results"]
    ]
    assert pipe_outs["verification.independent_review"]["verified_results"] == (
        mono_outs["verification.independent_review"]["verified_results"]
    )
    assert pipe_outs["join.deterministic_join"]["joined"] == mono_outs["join.deterministic_join"]["joined"]

    pipe_result_doc = json.loads(
        pipe_ctx.output_file(OWASP_DOCUMENTS, "owasp-workbench-result.json").read_text(encoding="utf-8")
    )
    mono_result_doc = json.loads(
        mono_ctx.output_file(OWASP_DOCUMENTS, "owasp-workbench-result.json").read_text(encoding="utf-8")
    )
    for key in ("schema", "assessment_mode", "accounting", "coverage", "gaps", "coverage_disposition"):
        assert pipe_result_doc[key] == mono_result_doc[key]


def test_w3_owasp_multiprocess_verification_spool_steals_straggler_batches_and_propagates_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1: Dagster multiprocess verification spool steals ready batches without duplicate calls and propagates gaps."""
    run_root = tmp_path / "dagster_mp_run"
    ctx, outputs, batches, boundary = _prepare_fixture(
        monkeypatch, run_root, batch_count=6, orchestration={"system": "dagster"}
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)

    call_lock = threading.Lock()
    reviewer_calls: list[str] = []

    def mp_infer(request: Any, **_kwargs: Any) -> ModelResult:
        if request.role == "provider-health":
            return ModelResult(request.task_input)
        bid = str(request.cell_id).split(":")[1]
        if request.role == "independent_reviewer":
            with call_lock:
                reviewer_calls.append(bid)
            if bid == "batch-02":
                raise TimeoutError("simulated reviewer timeout on batch-02")
        return _turn_response(request)

    built = build_job(infer=mp_infer, max_workers=4)
    handlers = {u.unit_id: u.handler for u in built.units}

    from appsec_review.storage.shared import publication_scope

    with publication_scope(ctx):
        for cell in owasp_job.CELLS:
            val_uid = f"validation.{cell}"
            outputs[val_uid] = handlers[val_uid](_make_unit(ctx, val_uid, outputs))

        for cell in owasp_job.CELLS:
            ver_uid = f"verification.{cell}"
            outputs[ver_uid] = handlers[ver_uid](_make_unit(ctx, ver_uid, outputs))

        # Only the batch that got no answer is asked once more.
        assert sorted(reviewer_calls) == sorted([*(b["batch_id"] for b in batches), "batch-02"])

        synthetic_cell_gap = "cell_04 degraded retry fault synthetic gap"
        outputs["verification.cell_04"] = {
            **dict(outputs["verification.cell_04"]),
            "gaps": [
                *outputs["verification.cell_04"]["gaps"],
                producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    synthetic_cell_gap,
                    unit_id="verification.cell_04",
                ),
            ],
            "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS,
        }

        cell03_gap_reasons = {g["reason"] for g in outputs["verification.cell_03"]["gaps"]}
        assert "reviewer: timeout" in cell03_gap_reasons
        assert outputs["verification.cell_03"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS

        merge_out = handlers["verification.independent_review"](
            _make_unit(ctx, "verification.independent_review", outputs)
        )
        outputs["verification.independent_review"] = merge_out
        merge_gap_reasons = {g["reason"] for g in merge_out["gaps"]}
        assert "reviewer: timeout" in merge_gap_reasons
        assert synthetic_cell_gap in merge_gap_reasons
        assert merge_out["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS

        outputs["join.deterministic_join"] = handlers["join.deterministic_join"](
            _make_unit(ctx, "join.deterministic_join", outputs)
        )
        outputs["publication.publish_indexes"] = handlers["publication.publish_indexes"](
            _make_unit(ctx, "publication.publish_indexes", outputs)
        )
        pub_out = handlers["publication.publish_handoff"](
            _make_unit(ctx, "publication.publish_handoff", outputs)
        )
        pub_gap_reasons = {g["reason"] for g in pub_out["gaps"]}
        assert "reviewer: timeout" in pub_gap_reasons
        assert pub_out["coverage_disposition"] == "partial"
        assert pub_out["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS


def _run_cells(job: Any, ctx: JobContext, outputs: dict[str, Any], step: str) -> None:
    from appsec_review.storage.shared import publication_scope

    handlers = {u.unit_id: u.handler for u in job.units}
    with publication_scope(ctx):
        for cell in owasp_job.CELLS:
            uid = f"{step}.{cell}"
            outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))


def test_calls_in_flight_follow_the_shared_capacity_up_and_down_without_losing_a_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, outputs, batches, boundary = _prepare_fixture(
        monkeypatch, tmp_path / "run", batch_count=20, orchestration={"system": "dagster"}
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)
    monkeypatch.setattr(sharing, "_JOIN_SECONDS", 0)  # The cells run one after the other here.
    allowed = 14
    monkeypatch.setattr(owasp_job, "model_slots", lambda _live, _waiting: allowed)
    lock, full = threading.Lock(), threading.Event()
    calls: list[tuple[str, str]] = []
    active = peak = after_shrink = 0

    def infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal active, peak, allowed, after_shrink
        with lock:
            calls.append((request.role, str(request.cell_id)))
            shrunk = allowed == 2
            active += 1
            peak = max(peak, active)
            if shrunk:
                after_shrink = max(after_shrink, active)
            if active == 14:
                allowed = 2  # as after a refusal by the provider
                full.set()
        full.wait(timeout=2.0)
        with lock:
            active -= 1
        return _turn_response(request)

    job = build_job(infer=infer)
    _run_cells(job, ctx, outputs, "validation")
    _run_cells(job, ctx, outputs, "verification")
    assert peak == 14
    assert after_shrink <= 13  # nothing starts until fewer than two of the fourteen are left
    assert len(calls) == len(set(calls))
    assert {cell.split(":")[1] for role, cell in calls if role == "control_assessor"} == {
        batch["batch_id"] for batch in batches
    }
    verified = [row for cell in owasp_job.CELLS for row in outputs[f"verification.{cell}"]["verified_results"]]
    assert len(verified) == sum(len(batch["row_ids"]) for batch in batches)
    assert not any(row["gaps"] for row in verified)


def test_a_batch_is_reviewed_as_soon_as_its_own_first_pass_is_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, outputs, batches, boundary = _prepare_fixture(
        monkeypatch, tmp_path / "early", batch_count=6, orchestration={"system": "dagster"}
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)
    lock, review_started = threading.Lock(), threading.Event()
    reviewed: list[str] = []  # by a model call
    reviews: list[str] = []
    review_before_last_first_pass = False

    def infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal review_before_last_first_pass
        batch_id = str(request.cell_id).split(":")[1]
        if request.role == "independent_reviewer":
            assert "control_assessor conclusion" not in json.dumps(request.task_input, default=str)
            with lock:
                reviewed.append(batch_id)
            review_started.set()
        elif batch_id == "batch-05":
            review_before_last_first_pass = review_started.wait(timeout=2.0)
        return _turn_response(request)

    lose_first = {"batch-03"}
    real_review = owasp_job._independent_review

    def review(*args: Any, **kwargs: Any) -> dict[str, Any]:
        with lock:
            reviews.append(kwargs["batch"]["batch_id"])
        if kwargs["batch"]["batch_id"] in lose_first:
            lose_first.clear()
            raise RuntimeError("the early review broke")
        return real_review(*args, **kwargs)

    monkeypatch.setattr(owasp_job, "_independent_review", review)
    job = build_job(infer=infer)
    _run_cells(job, ctx, outputs, "validation")
    assert review_before_last_first_pass
    ids = {batch["batch_id"] for batch in batches}
    assert sorted(reviewed) == sorted(ids - {"batch-03"})
    spool = next((ctx.attempt_root / "metadata" / "verification-spool").iterdir())
    assert not list((spool / "claims").iterdir())

    # A review of another first pass is not accepted.
    stale = spool / "batches" / "batch_000001.json"
    document = json.loads(stale.read_text(encoding="utf-8"))
    document["result"]["worker"]["receipts"] = ["other"]
    stale.unlink()
    atomic_json(stale, document)
    reviews.clear()
    _run_cells(job, ctx, outputs, "verification")
    assert sorted(reviews) == ["batch-01", "batch-03"]
    assert sorted(reviewed) == sorted(ids)  # the receipts of this attempt answer the repeated review

    plain_ctx, plain_outputs, _, plain_boundary = _prepare_fixture(monkeypatch, tmp_path / "plain", batch_count=6)
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=plain_boundary.resolver: _r)
    plain = build_job(infer=lambda request, **_kwargs: _turn_response(request), max_workers=1)
    for step in ("validation", "verification"):
        _run_cells(plain, plain_ctx, plain_outputs, step)

    def rows(values: dict[str, Any]) -> list[Any]:
        # The rows of the repeated review say that a receipt answered them.
        repeated = {row_id for batch in batches if batch["batch_id"] == "batch-01" for row_id in batch["row_ids"]}
        return [row for cell in owasp_job.CELLS for row in values[f"verification.{cell}"]["verified_results"]
                if row["row_id"] not in repeated]

    assert len(rows(outputs)) == 5
    assert json.dumps(rows(outputs), sort_keys=True) == json.dumps(rows(plain_outputs), sort_keys=True)


def test_w3_owasp_independent_reviewer_tightened_cap_and_halve_part_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2: independent_reviewer obligation cap lowered ~33% (<24k output budget) while keeping halve_part fallback."""
    cfg = _cached_app_cfg()
    typed_12: OwaspSettings = replace(
        cfg.job("job_owasp_control_assessment").typed_settings,
        max_obligations_per_part=12,
    )
    typed_10: OwaspSettings = replace(typed_12, max_obligations_per_part=10)
    typed_16: OwaspSettings = replace(typed_12, max_obligations_per_part=16)

    assert COPILOT_SDK_MAX_OBLIGATIONS_PER_PART == 8
    assert GEMINI_MAX_OBLIGATIONS_PER_PART == 4
    assert GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART == 3
    assert DEFAULT_REVIEWER_MAX_OBLIGATIONS_PER_PART == 8
    assert REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 5_400
    assert REVIEWER_DENSE_OUTPUT_TOKENS_PER_OBLIGATION == 6_144
    assert GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 10_000

    cli_high_out = {
        "provider": "claude-cli",
        "model": "claude-sonnet-5-5",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 64_000,
    }
    assert _effective_max_obligations_per_part(cli_high_out, typed_12, role="control_assessor") == 12
    assert _effective_max_obligations_per_part(cli_high_out, typed_12, role="independent_reviewer") == 8
    assert _effective_max_obligations_per_part(cli_high_out, typed_10, role="independent_reviewer") == 6

    copilot_32k = {
        "provider": "copilot-sdk",
        "model": "gpt-5.6-luna",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
    }
    assert _effective_max_obligations_per_part(
        copilot_32k, typed_16, role="control_assessor", persona="api_web"
    ) == 8
    dense_cap = _effective_max_obligations_per_part(
        copilot_32k, typed_16, role="independent_reviewer", persona="api_web"
    )
    general_cap = _effective_max_obligations_per_part(
        copilot_32k, typed_16, role="independent_reviewer", persona="general"
    )
    assert dense_cap == 5
    assert general_cap == 6
    assert dense_cap * 4_096 < 24_000
    assert general_cap * 3_600 < 24_000

    gemini_high_32k = {
        "provider": "copilot-sdk",
        "model": "gemini-4-neon",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
    }
    assert _effective_max_obligations_per_part(
        gemini_high_32k, typed_16, role="independent_reviewer", persona="api_web"
    ) == 4
    assert _effective_max_obligations_per_part(
        gemini_high_32k, typed_16, role="independent_reviewer", persona="authentication_session"
    ) == 4

    gemini_256k = {
        "provider": "copilot-sdk",
        "model": "gemini-4-carbon",
        "reasoning": "high",
        "max_input_tokens": 800_000,
        "max_output_tokens": 256_000,
    }
    assert _effective_max_obligations_per_part(
        gemini_256k, typed_16, role="control_assessor", persona="api_web"
    ) == 4
    assert _effective_max_obligations_per_part(
        gemini_256k, typed_16, role="independent_reviewer", persona="api_web"
    ) == 4

    run_root = tmp_path / "halve_fallback_run"
    ctx, outputs, batches, boundary = _prepare_fixture(
        monkeypatch, run_root, batch_count=1, functions_per_file=4
    )
    batch = batches[0]
    packages = outputs["batching.build_packages"]["packages"][batch["batch_id"]]
    supported_ids = [
        ob["obligation_id"]
        for pkg in packages
        for ob in pkg["proof_obligations"]
        if ob.get("supported")
    ]
    assert len(supported_ids) == 4

    reviewer_profile = {
        "enabled": True,
        "provider": "copilot-sdk",
        "model": "gpt-5.6-luna",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 30,
        "retries": 0,
    }
    seen_cell_ids: list[str] = []

    def cap_then_split_infer(request: Any, **_kwargs: Any) -> ModelResult:
        seen_cell_ids.append(str(request.cell_id))
        req_obs = [
            ob["obligation_id"]
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        ]
        if len(req_obs) > 2:
            raise ModelTokenCapExceeded(
                "output token cap exceeded",
                dimension="output",
                tokens=34_828,
                cap=32_768,
            )
        return _turn_response(request)

    from appsec_review.storage.shared import publication_scope

    with publication_scope(ctx):
        inv = investigate(
            repository_root=ROOT,
            run_root=run_root,
            batch=batch,
            packages=packages,
            role="independent_reviewer",
            profile=reviewer_profile,
            settings=owasp_job.parse_settings(ctx.config.settings),
            resolver=boundary.resolver,
            infer=cap_then_split_infer,
            attempt_id=ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv["status"] == "succeeded"
    assert any(".0" in cid for cid in seen_cell_ids)
    assert any(".1" in cid for cid in seen_cell_ids)
    assert len(inv["receipts"]) == 2
    merged_obs = [
        item["obligation_id"]
        for row in inv["proposal"]["results"]
        for item in row["obligations"]
    ]
    assert merged_obs == supported_ids

    one_ob_pkg = {
        **packages[0],
        "proof_obligations": [
            next(ob for ob in packages[0]["proof_obligations"] if ob.get("supported"))
        ],
    }
    one_view = assemble((one_ob_pkg,))
    one_part = Part((one_ob_pkg,), one_view, estimate_tokens(one_view), True)
    assert halve_part(one_part, estimate=estimate_tokens, budget=150_000) is None
