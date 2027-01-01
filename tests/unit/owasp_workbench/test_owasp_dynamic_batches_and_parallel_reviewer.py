"""Focused unit regressions for OWASP dynamic validation batch work-stealing and parallel independent review."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.config import load_config
from appsec_review.inference import ModelResult
from appsec_review.jobs.artifacts import OWASP_CONTROL_GAPS, OWASP_DOCUMENTS, OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH
from appsec_review.jobs.job_owasp_control_assessment import job as owasp_job
from appsec_review.jobs.job_owasp_control_assessment import sharing as owasp_sharing
from appsec_review.observability.events import EventLog, PipelineLog
from appsec_review.owasp_workbench import (
    build_applicability,
    build_finding_packages,
    control_records,
    classify_components,
    load_catalogs,
    select_profiles,
    standards_manifest,
    target_class_ledger,
)
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA, prepare_guidance
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from appsec_review.owasp_workbench.stages import STAGE_SCHEMA
from appsec_review.owasp_workbench.standards import digest
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.storage import atomic_json

ROOT = Path(__file__).resolve().parents[3]

from functools import lru_cache


@lru_cache(maxsize=1)
def _CACHED_APP_CFG():
    return load_config(ROOT / "appsec-review.toml")


_APPLICABILITY_CACHE: dict[int, tuple[Any, Any]] = {}


def _CACHED_APPLICABILITY(batch_count: int, raw_comps: list[dict[str, Any]], catalogs: Any, selection: Any):
    if batch_count not in _APPLICABILITY_CACHE:
        cls = classify_components(raw_comps, assessment_mode="assessment")
        rows = build_applicability(catalogs, cls, selection, assessment_mode="assessment")
        _APPLICABILITY_CACHE[batch_count] = (cls, rows)
    cls, rows = _APPLICABILITY_CACHE[batch_count]
    return deepcopy(cls), deepcopy(rows)

_CATALOG_CACHE: dict[str, tuple[Any, ...]] = {}


def _CACHED_CATALOGS(standards_cfg: Mapping[str, Any]):
    key = json.dumps(dict(standards_cfg), sort_keys=True)
    if key not in _CATALOG_CACHE:
        cats = load_catalogs(ROOT, standards_cfg)
        man = standards_manifest(cats)
        sel = select_profiles(cats, asvs_level=2, masvs_profile="L2")
        ctrls = control_records(cats, asvs_level=2, masvs_profile="L2")
        _CATALOG_CACHE[key] = (cats, man, sel, ctrls)
    return _CATALOG_CACHE[key]

PRODUCES = (OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH, OWASP_DOCUMENTS, OWASP_CONTROL_GAPS)

def _make_boundary(monkeypatch: pytest.MonkeyPatch, run_root: Path, *, component_count: int) -> SimpleNamespace:
    snapshot = "target-sha256:" + "a" * 64
    run_id = "2026-12-15-8888"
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
        raw = (
            f"def query_{idx:02d}(cursor, user_input):\n"
            f"    sql = 'SELECT id FROM account_{idx:02d} WHERE name = ' + user_input\n"
            f"    return cursor.execute(sql)\n"
        ).encode("utf-8")
        encoded[path] = raw
        file_sha = sha256(raw).hexdigest()
        identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": file_sha}).value
        location = {
            "path": path,
            "file_sha256": file_sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": len(raw.splitlines()),
            "producer_location": None,
        }
        row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": "Python", "component_id": cid},
            "location": location,
        }
        rows.append(row)
        entities[identity] = row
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
            if (row["index"], str(row.get("shard_id", "default"))) in allowed and (not kinds or row["kind"] in kinds)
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
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=200)

    def lookup_entity(identity: str) -> dict[str, Any]:
        if identity not in entities:
            raise ValueError("outside accepted original records")
        return deepcopy(entities[identity])

    def read_bytes(root: Path, target: Path, *, target_snapshot: str, path: str, sha256: str, native: Any, limit: int) -> bytes:
        assert target_snapshot == snapshot
        raw = encoded[path]
        if len(raw) > limit:
            raise ValueError("source exceeds excerpt verification bound")
        return raw

    monkeypatch.setattr(resolver, "_entity", lookup_entity)
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", read_bytes)
    return SimpleNamespace(resolver=resolver, files=files, components=components, run_id=run_id, snapshot=snapshot)


def _compact_guidance(monkeypatch: pytest.MonkeyPatch, run_root: Path, batch_id: str, flow_value: str) -> dict[str, dict[str, str]]:
    from appsec_review.guidance import compose as shared_compose
    monkeypatch.setattr(shared_compose, "governing_rules", lambda _root: "Follow bounded OWASP rules.\n")
    staged = flow_value == "staged"
    final_schema = TURN_SCHEMA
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
                "response_schema": {"intermediate": STAGE_SCHEMA, "conclude": final_schema} if staged else final_schema,
                "citation_contract": "owasp_typed_reference",
            },
            {"name": "procedures", "items": []},
        ]
        bundle = shared_compose.compose_selected_bundle(
            ROOT,
            job="job_owasp_control_assessment",
            role=role,
            sections=sections,
            identity={"review_flow": flow_value} if staged else None,
        )
        out[role] = shared_compose.pin_bundle(run_root, bundle)
    return out


def _prepare_batches_and_context(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    batch_count: int,
    review_flow: str = "direct",
    orchestration: Mapping[str, Any] | None = None,
    compact_guidance: bool = False,
) -> tuple[JobContext, dict[str, Any], list[dict[str, Any]], SimpleNamespace]:
    run_root.mkdir(parents=True, exist_ok=True)
    boundary = _make_boundary(monkeypatch, run_root, component_count=batch_count)

    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)
    app_cfg = _CACHED_APP_CFG()
    base_job_cfg = app_cfg.job("job_owasp_control_assessment")
    settings = deepcopy(dict(base_job_cfg.settings))
    settings["mode"] = "assessment"
    settings["review_flow"] = review_flow
    settings["max_turns"] = 4
    settings["max_queries"] = 8
    settings["max_batches"] = 64
    settings["model"] = {**dict(settings["model"]), "provider": "openai-compatible", "enabled": True, "retries": 0, "timeout_seconds": 10}
    reviewer_key = settings["reviewer_profile"]
    settings["models"] = {
        **dict(settings["models"]),
        reviewer_key: {**dict(settings["models"][reviewer_key]), "provider": "openai-compatible", "model": "claude-sonnet-5-5", "enabled": True, "retries": 0, "timeout_seconds": 10},
    }
    job_cfg = replace(base_job_cfg, settings=settings)

    # Write immutable resolved configuration identity required by publish_indexes.
    resolved_bytes = app_cfg.resolved_json
    resolved_sha = sha256(resolved_bytes).hexdigest()
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    atomic_json(cfg_dir / "manifest.json", {"resolved_sha256": resolved_sha})
    assert resolved_configuration_identity(run_root) == resolved_sha

    catalogs, manifest, selection, controls = _CACHED_CATALOGS(settings["standards"])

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
        raw_comps.append({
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
        })
    classifications, all_rows = _CACHED_APPLICABILITY(batch_count, raw_comps, catalogs, selection)
    class_by_id = {c["component_id"]: c for c in classifications}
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
    flow_enum = owasp_job.parse_settings(settings).review_flow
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
                max_subjects=8,
                max_evidence=60,
                max_evidence_bytes=65536,
            )
        )
        assert len(pkgs) == 1 and any(item.get("supported") for item in pkgs[0]["proof_obligations"])
        guidance_by_role = (
            _compact_guidance(monkeypatch, run_root, bid, flow_enum.value)
            if compact_guidance
            else prepare_guidance(ROOT, run_root, batch, flow_enum)
        )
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


def _build_turn_response(request: Any, *, outcome_by_batch: Mapping[str, str]) -> ModelResult:
    # Extract batch_id from cell_id = "owasp:<batch_id>:<role>:<turn>:<retry>"
    parts = str(request.cell_id).split(":")
    batch_id = parts[1]
    chosen_outcome = outcome_by_batch.get(batch_id, "not_satisfied")
    stage = request.task_input.get("review_stage")
    packages = request.task_input.get("packages", ())
    evidence_by_id = request.task_input.get("evidence") or {}

    if stage == "consider":
        return ModelResult({
            "schema": STAGE_SCHEMA,
            "action": "consider",
            "questions": {pkg["row_id"]: f"Check SQL parameterization for {batch_id}?" for pkg in packages},
        })
    if stage == "elaborate":
        return ModelResult({
            "schema": STAGE_SCHEMA,
            "action": "elaborate",
            "criteria": {pkg["row_id"]: "Require parameterized query execution." for pkg in packages},
            "requests": [],
        })
    if stage == "assess":
        assessments: dict[str, Any] = {}
        for pkg in packages:
            row_obs: dict[str, Any] = {}
            for ob in pkg.get("proof_obligations", ()):
                if not ob.get("supported"):
                    continue
                eids = [eid for eid in ob.get("evidence_ids", ()) if eid in evidence_by_id]
                row_obs[ob["obligation_id"]] = {
                    "outcome": chosen_outcome,
                    "basis": f"{request.role} stage basis for {batch_id}.",
                    "evidence_ids": eids[:1],
                }
            assessments[pkg["row_id"]] = row_obs
        return ModelResult({"schema": STAGE_SCHEMA, "action": "assess", "assessments": assessments})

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
            obligations.append({
                "obligation_id": ob["obligation_id"],
                "subject_id": ob["subject_id"],
                "outcome": chosen_outcome,
                "rationale": f"{request.role} conclusion for {batch_id}.",
                "supporting": refs[:1] if chosen_outcome == "satisfied" else [],
                "contradictory": refs[:1] if adverse else [],
                "assumptions": [],
                "evidence_requests": ["Need runtime proof."] if chosen_outcome == "cannot_verify" else [],
                "hypotheses": (
                    [{"mechanism": f"String-concatenated SQL in {batch_id}", "severity": "high", "ship_blocking": True}]
                    if adverse else []
                ),
                "limitations": ["Static source subject only."],
            })
        results.append({"row_id": pkg["row_id"], "obligations": obligations})
    return ModelResult(
        {"schema": TURN_SCHEMA, "action": "final", "results": results},
        input_tokens=120,
        output_tokens=60,
        served_model=request.model,
        served_provider=request.provider,
    )


def test_independent_review_parallel_execution_and_byte_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """6 skewed reviewer batches ([0.25, 0.25, 0.04, 0.04, 0.04, 0.04]s) run concurrently and match max_workers=1 bytes."""
    reviewer_delays = {
        "batch-00": 0.25,
        "batch-01": 0.25,
        "batch-02": 0.04,
        "batch-03": 0.04,
        "batch-04": 0.04,
        "batch-05": 0.04,
    }
    outcome_by_batch = {
        "batch-00": "not_satisfied",
        "batch-01": "satisfied",
        "batch-02": "not_satisfied",
        "batch-03": "cannot_verify",
        "batch-04": "satisfied",
        "batch-05": "not_satisfied",
    }

    def _run_pipeline(sub_name: str, *, workers: int) -> dict[str, Any]:
        run_root = tmp_path / sub_name
        emitted_events: list[dict[str, Any]] = []
        ev_lock = threading.Lock()

        def _capture_log(self_log: PipelineLog, event_type: str, **kwargs: Any) -> dict[str, Any]:
            rec = {"event_type": event_type, **kwargs}
            with ev_lock:
                emitted_events.append(rec)
            return rec

        monkeypatch.setattr(PipelineLog, "write", _capture_log)
        ctx, outputs, batches, boundary = _prepare_batches_and_context(
            monkeypatch, run_root, batch_count=6, review_flow="direct", compact_guidance=True,
        )
        monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)

        counter_lock = threading.Lock()
        in_flight_reviewer = 0
        max_conc_reviewer = 0

        def infer(request: Any, **_kwargs: Any) -> ModelResult:
            nonlocal in_flight_reviewer, max_conc_reviewer
            batch_id = str(request.cell_id).split(":")[1]
            if request.role == "independent_reviewer":
                with counter_lock:
                    in_flight_reviewer += 1
                    if in_flight_reviewer > max_conc_reviewer:
                        max_conc_reviewer = in_flight_reviewer
                try:
                    time.sleep(reviewer_delays[batch_id])
                    return _build_turn_response(request, outcome_by_batch=outcome_by_batch)
                finally:
                    with counter_lock:
                        in_flight_reviewer -= 1
            return _build_turn_response(request, outcome_by_batch=outcome_by_batch)

        built = owasp_job.build_job(infer=infer, max_workers=workers)
        handlers = {u.unit_id: u.handler for u in built.units}

        for cell in owasp_job.CELLS:
            uid = f"validation.{cell}"
            outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))

        t0 = time.monotonic()
        outputs["verification.independent_review"] = handlers["verification.independent_review"](
            _make_unit(ctx, "verification.independent_review", outputs)
        )
        verify_elapsed = time.monotonic() - t0

        outputs["join.deterministic_join"] = handlers["join.deterministic_join"](
            _make_unit(ctx, "join.deterministic_join", outputs)
        )
        outputs["publication.publish_indexes"] = handlers["publication.publish_indexes"](
            _make_unit(ctx, "publication.publish_indexes", outputs)
        )

        verified_ref = outputs["verification.independent_review"]["artifact"]
        control_ref = outputs["join.deterministic_join"]["artifact"]
        manifest_ref = outputs["publication.publish_indexes"]["manifest"]
        sqlite_path = ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")
        with sqlite3.connect(sqlite_path) as conn:
            sqlite_rows = conn.execute(
                "SELECT family, shard_id, fingerprint, sha256, record_count FROM owasp_shards ORDER BY rowid"
            ).fetchall()
        manifest_doc = json.loads((run_root / manifest_ref["path"]).read_text(encoding="utf-8"))
        shard_bytes = {
            (s["family"], s["shard_id"]): (run_root / s["path"]).read_bytes()
            for s in manifest_doc["shards"]
        }
        ver_done = [e for e in emitted_events if e["event_type"] == "OWASP_VERIFICATION_COMPLETED"]
        assert len(ver_done) == 1 and ver_done[0]["details"]["result_count"] == 6
        return {
            "verify_elapsed": verify_elapsed,
            "max_conc_reviewer": max_conc_reviewer,
            "verified_bytes": (run_root / verified_ref["path"]).read_bytes(),
            "control_bytes": (run_root / control_ref["path"]).read_bytes(),
            "manifest_bytes": (run_root / manifest_ref["path"]).read_bytes(),
            "shard_bytes": shard_bytes,
            "sqlite_rows": sqlite_rows,
            "batch_ids": [b["batch_id"] for b in outputs["verification.independent_review"]["batch_results"]],
        }

    parallel = _run_pipeline("parallel_w6", workers=6)
    serial = _run_pipeline("serial_w1", workers=1)

    assert parallel["max_conc_reviewer"] >= 3
    assert parallel["verify_elapsed"] < 0.45, f"expected <0.45s parallel verification, got {parallel['verify_elapsed']:.3f}s"
    assert serial["max_conc_reviewer"] == 1
    assert serial["verify_elapsed"] >= 0.64

    assert parallel["batch_ids"] == serial["batch_ids"]
    assert parallel["verified_bytes"] == serial["verified_bytes"]
    assert parallel["control_bytes"] == serial["control_bytes"]
    assert parallel["manifest_bytes"] == serial["manifest_bytes"]
    assert parallel["shard_bytes"] == serial["shard_bytes"]
    assert parallel["sqlite_rows"] == serial["sqlite_rows"]


@pytest.mark.parametrize("review_flow", ["direct", "staged"])
def test_dynamic_validation_work_stealing_eliminates_modulo_stragglers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, review_flow: str,
) -> None:
    """4 slow (0.20s) batches all on position % 4 == 0 steal across workers (<0.40s vs 0.80s) in direct & staged flows."""
    slow_batches = {"batch-00", "batch-04", "batch-08", "batch-12"}
    outcome_by_batch = {
        f"batch-{pos:02d}": ("not_satisfied" if pos % 3 == 0 else "satisfied" if pos % 3 == 1 else "cannot_verify")
        for pos in range(16)
    }

    # 1. Exact 16-batch straggler stopwatch ([0.20s x 4 on pos % 4 == 0, 0.01s x 12 others] -> <0.40s vs 0.80s static % 4)
    def _run_16_batch_straggler_schedule(sub_name: str, *, workers: int, apply_sleep: bool) -> dict[str, Any]:
        run_root = tmp_path / f"{review_flow}_{sub_name}"
        emitted_events: list[dict[str, Any]] = []
        events_lock = threading.Lock()

        def _fast_log_write(self_log: PipelineLog, event_type: str, **kwargs: Any) -> dict[str, Any]:
            rec = {"event_type": event_type, **kwargs}
            with events_lock:
                emitted_events.append(rec)
            return rec

        monkeypatch.setattr(PipelineLog, "write", _fast_log_write)
        ctx, outputs, batches, boundary = _prepare_batches_and_context(
            monkeypatch, run_root, batch_count=16, review_flow=review_flow, compact_guidance=True,
        )
        monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)

        counter_lock = threading.Lock()
        in_flight_slow = 0
        max_conc_slow = 0

        def _fast_batch_runner(**kwargs: Any) -> dict[str, Any]:
            nonlocal in_flight_slow, max_conc_slow
            assert kwargs["settings"].review_flow.value == review_flow
            batch = kwargs["batch"]
            bid = batch["batch_id"]
            pkgs = kwargs["packages"]
            is_reviewer_pass = kwargs.get("worker_result") is not None
            if apply_sleep and not is_reviewer_pass:
                is_slow = bid in slow_batches
                if is_slow:
                    with counter_lock:
                        in_flight_slow += 1
                        if in_flight_slow > max_conc_slow:
                            max_conc_slow = in_flight_slow
                try:
                    time.sleep(0.20 if is_slow else 0.01)
                finally:
                    if is_slow:
                        with counter_lock:
                            in_flight_slow -= 1
            chosen = outcome_by_batch[bid]
            results = []
            for pkg in pkgs:
                ev_ref = deepcopy(pkg["evidence_references"][0]["reference"])
                gaps = ["material obligations remain unresolved; no safe/unsafe conclusion"] if chosen == "cannot_verify" else []
                results.append({
                    "row_id": pkg["row_id"],
                    "package_id": pkg["package_id"],
                    "status": chosen,
                    "execution_completion": "succeeded",
                    "verification_status": "independently_assessed" if (is_reviewer_pass and chosen != "cannot_verify") else ("unresolved" if is_reviewer_pass else "pending"),
                    "coverage_completeness": "partial" if chosen == "cannot_verify" else "scoped",
                    "assessment_mode": "assessment",
                    "obligations": [],
                    "observations": [],
                    "disagreements": [],
                    "worker_attempt_count": 1,
                    "reviewer_attempt_count": 1 if is_reviewer_pass else 0,
                    "evidence_used": [ev_ref],
                    "gaps": gaps,
                    "limitations": list(pkg.get("limitations", ())),
                    "lead_eligible": chosen == "not_satisfied" and is_reviewer_pass,
                })
            return {
                "schema": "appsec-review/validator-batch-result/1",
                "batch_id": bid,
                "fingerprint": batch["fingerprint"],
                "terminal_state": "succeeded",
                "results": results,
                "worker": {
                    "status": "succeeded",
                    "review_flow": review_flow,
                    "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": []},
                    "attempts": [{"dispatched": True}],
                    "guidance": pkgs[0]["guidance_by_role"]["control_assessor"],
                },
                "independent_review": (
                    {
                        "status": "succeeded",
                        "review_flow": review_flow,
                        "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": []},
                        "attempts": [{"dispatched": True}],
                        "guidance": pkgs[0]["guidance_by_role"]["independent_reviewer"],
                    }
                    if is_reviewer_pass
                    else {"status": "not_dispatched", "proposal": None, "attempts": []}
                ),
                "metrics": {"model_calls": 2 if is_reviewer_pass else 1, "retrieval": {"attempts": 0, "denials": 0, "truncations": 0, "missing": 0}},
            }

        monkeypatch.setattr(owasp_job, "run_batch", _fast_batch_runner)
        built = owasp_job.build_job(max_workers=workers)
        handlers = {u.unit_id: u.handler for u in built.units}

        t0 = time.monotonic()
        for cell in owasp_job.CELLS:
            uid = f"validation.{cell}"
            outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))
        validation_elapsed = time.monotonic() - t0

        for cell_idx, cell in enumerate(owasp_job.CELLS):
            expected_ids = [batches[pos]["batch_id"] for pos in range(16) if pos % 4 == cell_idx]
            actual_ids = [b["batch_id"] for b in outputs[f"validation.{cell}"]["batch_results"]]
            assert actual_ids == expected_ids

        spool_root = ctx.attempt_root / "metadata" / "validation-spool"
        stamps = list(spool_root.glob("*/stamp.json"))
        assert len(stamps) == 1
        assert len(json.loads(stamps[0].read_text(encoding="utf-8"))["records"]) == 16
        assert not list(spool_root.rglob("*.tmp-*.json"))

        outputs["verification.independent_review"] = handlers["verification.independent_review"](
            _make_unit(ctx, "verification.independent_review", outputs)
        )
        outputs["join.deterministic_join"] = handlers["join.deterministic_join"](
            _make_unit(ctx, "join.deterministic_join", outputs)
        )

        worker_completed = [e for e in emitted_events if e["event_type"] == "OWASP_WORKER_COMPLETED"]
        assert len(worker_completed) == 16
        assert {e["task_id"] for e in worker_completed} == set(owasp_job.CELLS)
        return {
            "validation_elapsed": validation_elapsed,
            "max_conc_slow": max_conc_slow,
            "cell_results_payload": {
                cell: [b["results"] for b in outputs[f"validation.{cell}"]["batch_results"]]
                for cell in owasp_job.CELLS
            },
            "verified_bytes": (run_root / outputs["verification.independent_review"]["artifact"]["path"]).read_bytes(),
            "control_bytes": (run_root / outputs["join.deterministic_join"]["artifact"]["path"]).read_bytes(),
        }

    orig_run_batch = owasp_job.run_batch
    dynamic = _run_16_batch_straggler_schedule("dynamic_w6", workers=6, apply_sleep=True)
    serial_oracle = _run_16_batch_straggler_schedule("serial_w1", workers=1, apply_sleep=False)
    monkeypatch.setattr(owasp_job, "run_batch", orig_run_batch)

    assert dynamic["max_conc_slow"] == 4
    assert dynamic["validation_elapsed"] < 0.40, (
        f"expected <0.40s dynamic validation for {review_flow}, got {dynamic['validation_elapsed']:.3f}s"
    )
    assert dynamic["cell_results_payload"] == serial_oracle["cell_results_payload"]
    assert dynamic["verified_bytes"] == serial_oracle["verified_bytes"]
    assert dynamic["control_bytes"] == serial_oracle["control_bytes"]

    # 2. Full unstubbed run_batch + StagedReview/direct turn engine byte-identity & concurrent cell_01 batch check
    def _run_real_engine(sub_name: str, *, workers: int, sync_cell01_pair: bool) -> dict[str, Any]:
        run_root = tmp_path / f"{review_flow}_real_{sub_name}"
        ctx, outputs, batches, boundary = _prepare_batches_and_context(
            monkeypatch, run_root, batch_count=8, review_flow=review_flow, compact_guidance=True,
        )
        monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)
        conc_lock = threading.Lock()
        in_flight_cell01 = 0
        max_conc_cell01 = 0
        cell01_barrier = threading.Barrier(2, timeout=2.0) if sync_cell01_pair else None

        def infer(request: Any, **_kwargs: Any) -> ModelResult:
            nonlocal in_flight_cell01, max_conc_cell01
            parts = str(request.cell_id).split(":")
            bid, turn_idx = parts[1], int(parts[3])
            if cell01_barrier is not None and request.role == "control_assessor" and turn_idx == 0 and bid in {"batch-00", "batch-04"}:
                with conc_lock:
                    in_flight_cell01 += 1
                    if in_flight_cell01 > max_conc_cell01:
                        max_conc_cell01 = in_flight_cell01
                try:
                    cell01_barrier.wait()
                finally:
                    with conc_lock:
                        in_flight_cell01 -= 1
            return _build_turn_response(request, outcome_by_batch=outcome_by_batch)

        built = owasp_job.build_job(infer=infer, max_workers=workers)
        handlers = {u.unit_id: u.handler for u in built.units}
        for cell in owasp_job.CELLS:
            uid = f"validation.{cell}"
            outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))
        outputs["verification.independent_review"] = handlers["verification.independent_review"](
            _make_unit(ctx, "verification.independent_review", outputs)
        )
        outputs["join.deterministic_join"] = handlers["join.deterministic_join"](
            _make_unit(ctx, "join.deterministic_join", outputs)
        )
        return {
            "max_conc_cell01": max_conc_cell01,
            "verified_bytes": (run_root / outputs["verification.independent_review"]["artifact"]["path"]).read_bytes(),
            "control_bytes": (run_root / outputs["join.deterministic_join"]["artifact"]["path"]).read_bytes(),
            "shards": {
                cell: [b["results"] for b in outputs[f"validation.{cell}"]["batch_results"]]
                for cell in owasp_job.CELLS
            },
        }

    real_par = _run_real_engine("w6", workers=6, sync_cell01_pair=True)
    real_ser = _run_real_engine("w1", workers=1, sync_cell01_pair=False)
    assert real_par["max_conc_cell01"] == 2
    assert real_par["shards"] == real_ser["shards"]
    assert real_par["verified_bytes"] == real_ser["verified_bytes"]
    assert real_par["control_bytes"] == real_ser["control_bytes"]


def test_concurrent_cells_and_dagster_spool_work_stealing_evaluate_each_batch_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent cell_01..cell_04 invocations (both in-process and Dagster spool mode) evaluate each batch once."""
    outcome_by_batch = {f"batch-{pos:02d}": "not_satisfied" for pos in range(12)}

    for mode_name, orchestration in (
        ("inproc_threads", {"system": "unit"}),
        ("dagster_spool", {"system": "dagster"}),
    ):
        run_root = tmp_path / mode_name
        ctx, outputs, batches, boundary = _prepare_batches_and_context(
            monkeypatch, run_root, batch_count=12, review_flow="direct", orchestration=orchestration, compact_guidance=True,
        )
        monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)

        call_lock = threading.Lock()
        assessor_calls: list[str] = []

        def infer(request: Any, **_kwargs: Any) -> ModelResult:
            batch_id = str(request.cell_id).split(":")[1]
            if request.role == "control_assessor":
                with call_lock:
                    assessor_calls.append(batch_id)
                time.sleep(0.06 if int(batch_id.split("-")[1]) % 4 == 0 else 0.005)
            return _build_turn_response(request, outcome_by_batch=outcome_by_batch)

        built = owasp_job.build_job(infer=infer, max_workers=6)
        handlers = {u.unit_id: u.handler for u in built.units}
        cell_outputs: dict[str, Any] = {}
        errors: list[BaseException] = []

        def _run_cell(cell_name: str) -> None:
            uid = f"validation.{cell_name}"
            try:
                res = handlers[uid](_make_unit(ctx, uid, outputs))
                with call_lock:
                    cell_outputs[uid] = res
            except BaseException as exc:  # noqa: BLE001
                with call_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_run_cell, args=(cell,)) for cell in owasp_job.CELLS]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)

        assert not errors, f"unexpected cell errors in {mode_name}: {errors}"
        assert sorted(assessor_calls) == [f"batch-{pos:02d}" for pos in range(12)]
        spool_root = ctx.attempt_root / "metadata" / "validation-spool"
        assert not list(spool_root.rglob("*.tmp-*.json"))
        assert not list(spool_root.rglob("*.claim"))
        if mode_name == "dagster_spool":
            assert len(list(spool_root.glob("*/batches/batch_*.json"))) == 12
        for cell_idx, cell in enumerate(owasp_job.CELLS):
            expected_ids = [batches[pos]["batch_id"] for pos in range(12) if pos % 4 == cell_idx]
            actual_ids = [b["batch_id"] for b in cell_outputs[f"validation.{cell}"]["batch_results"]]
            assert actual_ids == expected_ids


def _run_cells(ctx: JobContext, outputs: Mapping[str, Any], infer: Any, cells: Any, *, max_workers: int | None) -> dict[str, Any]:
    """Run each validation cell in its own process, as Dagster does; the result by cell, or its exit code."""
    fork = multiprocessing.get_context("fork")
    results = ctx.run_root / "cell-results"
    results.mkdir(exist_ok=True)

    def cell_process(cell: str) -> None:
        built = owasp_job.build_job(infer=infer, max_workers=max_workers)
        handler = next(unit.handler for unit in built.units if unit.unit_id == f"validation.{cell}")
        atomic_json(results / f"{cell}.json", handler(_make_unit(ctx, f"validation.{cell}", outputs)))

    processes = {cell: fork.Process(target=cell_process, args=(cell,)) for cell in cells}
    for process in processes.values():
        process.start()
    for process in processes.values():
        process.join(timeout=8)
        assert process.exitcode is not None
    return {cell: json.loads((results / f"{cell}.json").read_bytes()) if process.exitcode == 0 else process.exitcode
            for cell, process in processes.items()}


def _logged_infer(log: Path, *, delay: float, die_on: str | None = None) -> Any:
    def infer(request: Any, **_kwargs: Any) -> ModelResult:
        batch_id = str(request.cell_id).split(":")[1]
        if request.role == "control_assessor":
            with log.open("a", encoding="ascii") as stream:
                stream.write(f"{os.getpid()} {batch_id}\n")
            if batch_id == die_on and log.with_suffix(".died").exists() is False:
                log.with_suffix(".died").touch()
                os._exit(9)
            time.sleep(delay)
        return _build_turn_response(request, outcome_by_batch={})
    return infer


def _without_durations(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _without_durations(item) for key, item in value.items() if key != "duration_ms"}
    return [_without_durations(item) for item in value] if isinstance(value, list) else value


@pytest.mark.skipif(not hasattr(os, "fork"), reason="cells run in forked processes")
def test_cell_processes_share_the_batches_and_give_the_same_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results, logs = {}, {}
    for name, max_workers in (("one", 6), ("several", None)):
        run_root = tmp_path / name
        ctx, outputs, _batches, boundary = _prepare_batches_and_context(
            monkeypatch, run_root, batch_count=12, orchestration={"system": "dagster"}, compact_guidance=True)
        monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)
        monkeypatch.setattr(owasp_sharing.Team, "open_batches", lambda self: 1 if max_workers is None else 24)
        results[name] = _run_cells(
            ctx, outputs, _logged_infer(run_root / "calls", delay=0.1), owasp_job.CELLS, max_workers=max_workers)
        logs[name] = [line.split() for line in (run_root / "calls").read_text().splitlines()]
        assert sorted(batch for _pid, batch in logs[name]) == [f"batch-{pos:02d}" for pos in range(12)]
        spool = ctx.attempt_root / "metadata" / "validation-spool"
        assert not [*spool.rglob("*.claim*"), *spool.rglob("leader*.lock*"), *spool.rglob("*.tmp-*")]
    # A fixed number of parts keeps the work in one process.
    assert len({pid for pid, _batch in logs["one"]}) == 1
    assert len({pid for pid, _batch in logs["several"]}) > 1
    assert _without_durations(results["several"]) == _without_durations(results["one"])


@pytest.mark.skipif(not hasattr(os, "fork"), reason="cells run in forked processes")
def test_the_batches_of_a_cell_that_dies_are_done_by_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, outputs, batches, boundary = _prepare_batches_and_context(
        monkeypatch, tmp_path / "run", batch_count=12, orchestration={"system": "dagster"}, compact_guidance=True)
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u: boundary.resolver)
    monkeypatch.setattr(owasp_sharing.Team, "open_batches", lambda self: 1)
    log = tmp_path / "calls"
    infer = _logged_infer(log, delay=0.05, die_on="batch-05")
    results = _run_cells(ctx, outputs, infer, owasp_job.CELLS, max_workers=None)
    dead = [cell for cell, result in results.items() if result == 9]
    assert len(dead) == 1
    calls = [line.split()[1] for line in log.read_text().splitlines()]
    assert calls.count("batch-05") == 2 and len(calls) == 13 and len(set(calls)) == 12

    results |= _run_cells(ctx, outputs, infer, dead, max_workers=None)
    assert len(log.read_text().splitlines()) == 13  # The new try of the cell finds every batch done.
    assert [[item["batch_id"] for item in results[cell]["batch_results"]] for cell in owasp_job.CELLS] == [
        [batches[pos]["batch_id"] for pos in range(index, 12, 4)] for index in range(4)]


@pytest.mark.parametrize("step", ("validation", "verification"))
@pytest.mark.parametrize("isolated", (True, False))
def test_a_cell_worker_limits_its_heaps_before_it_does_anything_else(
    monkeypatch: pytest.MonkeyPatch, step: str, isolated: bool,
) -> None:
    limits: list[int] = []
    monkeypatch.setattr(owasp_job, "in_isolated_worker", lambda: isolated)
    monkeypatch.setattr(owasp_job, "limit_malloc_arenas", limits.append)

    class Reached(Exception):
        pass

    def reached(_units: Any) -> None:
        raise Reached

    monkeypatch.setattr(owasp_job, "share_answers_with", reached)
    handler = next(unit.handler for unit in owasp_job.build_job().units if unit.unit_id == f"{step}.{owasp_job.CELLS[0]}")
    with pytest.raises(Reached):
        handler(SimpleNamespace())
    assert limits == ([2] if isolated else [])


def test_verify_results_direct_api_ineligible_passthrough_and_error_propagation() -> None:
    """verify_results skips ineligible batches from pool, propagates exceptions, and validates max_workers."""
    from appsec_review.owasp_workbench.engine import verify_results

    for bad in (0, -1, True, False, "6"):
        with pytest.raises(ValueError, match="max_workers must be a positive integer"):
            verify_results([], assessment_mode="assessment", reviewer=lambda b: b, max_workers=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_workers must be a positive integer"):
            owasp_job.build_job(max_workers=bad)  # type: ignore[arg-type]

    batches = [
        {"batch_id": "b-not-disp", "worker": {"status": "not_dispatched", "proposal": None}, "results": [{"row_id": "r-3"}]},
        {"batch_id": "b-elig-1", "worker": {"status": "succeeded", "proposal": {"ok": 1}}, "results": [{"row_id": "r-2"}]},
        {"batch_id": "b-failed", "terminal_state": "failed", "results": [{"row_id": "r-4"}]},
        {"batch_id": "b-elig-2", "worker": {"status": "succeeded", "proposal": {"ok": 2}}, "results": [{"row_id": "r-1"}]},
    ]
    seen_threads: dict[str, int] = {}
    lock = threading.Lock()

    def reviewer(batch: Mapping[str, Any]) -> Mapping[str, Any]:
        with lock:
            seen_threads[str(batch["batch_id"])] = threading.get_ident()
        if batch["batch_id"].startswith("b-elig-"):
            time.sleep(0.05)
        return {**dict(batch), "results": [{**dict(r), "reviewed": True} for r in batch["results"]]}

    main_tid = threading.get_ident()
    verified = verify_results(batches, assessment_mode="assessment", reviewer=reviewer, max_workers=6)
    assert [item["row_id"] for item in verified] == ["r-1", "r-2", "r-3", "r-4"]
    assert all(item["reviewed"] is True for item in verified)
    # Ineligible batches pass through inline on the main thread without consuming worker pool slots.
    assert seen_threads["b-not-disp"] == main_tid
    assert seen_threads["b-failed"] == main_tid
    assert seen_threads["b-elig-1"] != main_tid and seen_threads["b-elig-2"] != main_tid

    # Fatal worker exception cancels remaining queue and propagates cleanly.
    def failing_reviewer(batch: Mapping[str, Any]) -> Mapping[str, Any]:
        if batch["batch_id"] == "b-elig-1":
            raise RuntimeError("injected reviewer transport error")
        time.sleep(0.05)
        return dict(batch)

    with pytest.raises(RuntimeError, match="injected reviewer transport error"):
        verify_results(batches, assessment_mode="assessment", reviewer=failing_reviewer, max_workers=4)
