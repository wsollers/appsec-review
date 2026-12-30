"""Wave-6 Stream 5 focused unit regressions for dynamic 10-worker OWASP pool,
high-reasoning multi-subject batch/part packing, and #06 empty-CI fast path.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
from typing import Any, Mapping, Sequence

import pytest

from appsec_review.config import load_config
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTokenCapExceeded
from appsec_review.jobs.artifacts import (
    OWASP_CONTROL_GAPS,
    OWASP_DOCUMENTS,
    OWASP_MODEL_RECEIPTS,
    OWASP_WORKBENCH,
)
from appsec_review.jobs.job_ci_configuration_analysis import job as ci_job
from appsec_review.jobs.job_owasp_control_assessment import build_job, job as owasp_job
from appsec_review.observability.events import EventLog, PipelineLog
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
from appsec_review.owasp_workbench import assessment as owasp_assessment, evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import (
    COPILOT_GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION,
    COPILOT_GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART,
    COPILOT_MAX_PART_WORKERS,
    DYNAMIC_POOL_MAX_WORKERS,
    GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION,
    GEMINI_MAX_OBLIGATIONS_PER_PART,
    GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART,
    MAX_PART_WORKERS,
    TURN_SCHEMA,
    _effective_max_obligations_per_part,
    _effective_part_workers,
    _plan_packed_parts,
    investigate,
)
from appsec_review.owasp_workbench.stages import STAGE_SCHEMA
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import publication_scope
from tests.unit.job_ci_configuration_analysis.support import (
    FakeExecutor,
    attempt_scope,
    make_unit_context,
    zizmor_finding,
)

ROOT = Path(__file__).resolve().parents[3]
PRODUCES = (OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH, OWASP_DOCUMENTS, OWASP_CONTROL_GAPS)


@lru_cache(maxsize=1)
def _cached_app_cfg():
    return load_config(ROOT / "appsec-review.toml")


@lru_cache(maxsize=1)
def _cached_neon_hydrogen_cfg():
    return load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen")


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


def _make_boundary(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    functions_per_component: Sequence[int],
) -> SimpleNamespace:
    snapshot = "target-sha256:" + "d" * 64
    run_id = "2026-12-20-0605"
    components: list[Component] = []
    rows: list[dict[str, Any]] = []
    entities: dict[str, dict[str, Any]] = {}
    files: list[SourceFile] = []
    encoded: dict[str, bytes] = {}

    for idx, fn_count in enumerate(functions_per_component):
        cid = f"api_{idx:02d}"
        croot = f"svc_{idx:02d}"
        comp = Component(cid, croot, f"asr:component:{idx + 1:064x}")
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
            for fidx in range(fn_count)
        ]
        raw = "\n".join(fn_blocks).encode("utf-8")
        encoded[path] = raw
        file_sha = sha256(raw).hexdigest()
        identity = LogicalIdentity.derive(
            EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": file_sha}
        ).value
        src_row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": "Python", "component_id": cid},
            "location": {
                "path": path,
                "file_sha256": file_sha,
                "start_byte": 0,
                "end_byte": len(raw),
                "start_line": 1,
                "end_line": len(raw.splitlines()),
                "producer_location": None,
            },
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
        manifest_sha256="e" * 64,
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
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=800)
    monkeypatch.setattr(resolver, "_entity", lambda ident: deepcopy(entities[ident]))
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", lambda *_a, path, **_kw: encoded[path])
    return SimpleNamespace(
        resolver=resolver, files=files, components=components, run_id=run_id, snapshot=snapshot
    )


def _compact_guidance(
    monkeypatch: pytest.MonkeyPatch, run_root: Path, batch_id: str, *, review_flow: str = "direct"
) -> dict[str, dict[str, str]]:
    from appsec_review.guidance import compose as shared_compose

    staged = review_flow == "staged"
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
                "response_schema": {"intermediate": STAGE_SCHEMA, "conclude": TURN_SCHEMA} if staged else TURN_SCHEMA,
                "citation_contract": "owasp_typed_reference",
            },
            {"name": "procedures", "items": []},
        ]
        bundle = shared_compose.compose_selected_bundle(
            ROOT,
            job="job_owasp_control_assessment",
            role=role,
            sections=sections,
            identity={"review_flow": review_flow} if staged else None,
        )
        out[role] = shared_compose.pin_bundle(run_root, bundle)
    return out


def _prepare_fixture(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    functions_per_component: Sequence[int],
    max_subjects: int = 32,
    orchestration: Mapping[str, Any] | None = None,
) -> tuple[JobContext, dict[str, Any], list[dict[str, Any]], SimpleNamespace]:
    run_root.mkdir(parents=True, exist_ok=True)
    boundary = _make_boundary(monkeypatch, run_root, functions_per_component=functions_per_component)
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.jobs.job_owasp_control_assessment.sharing.timed_fsync", lambda _fd: None)

    app_cfg = _cached_app_cfg()
    base_job_cfg = app_cfg.job("job_owasp_control_assessment")
    settings = deepcopy(dict(base_job_cfg.settings))
    settings["mode"] = "assessment"
    settings["review_flow"] = "direct"
    settings["max_turns"] = 2
    settings["max_queries"] = 4
    settings["max_batches"] = 64
    settings["max_subjects_per_control"] = max_subjects
    settings["model"] = {
        **dict(settings["model"]),
        "provider": "openai-compatible",
        "model": "gemini-4-neon",
        "enabled": True,
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "retries": 0,
        "timeout_seconds": 10,
    }
    reviewer_key = settings["reviewer_profile"]
    settings["models"] = {
        **dict(settings["models"]),
        reviewer_key: {
            **dict(settings["models"][reviewer_key]),
            "provider": "openai-compatible",
            "model": "gemini-4-neon",
            "enabled": True,
            "reasoning": "high",
            "max_input_tokens": 200_000,
            "max_output_tokens": 32_768,
            "retries": 0,
            "timeout_seconds": 10,
        },
    }
    job_cfg = replace(base_job_cfg, settings=settings)

    resolved_bytes = app_cfg.resolved_json
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    atomic_json(cfg_dir / "manifest.json", {"resolved_sha256": sha256(resolved_bytes).hexdigest()})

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

    classifications = classify_components(raw_comps, assessment_mode="assessment")
    all_rows = build_applicability(catalogs, classifications, selection, assessment_mode="assessment")
    sql_rows_by_comp = {
        row["component_id"]: row
        for row in all_rows
        if row["outcome"] == "applicable" and row["control_id"] == "V1.2.4"
    }
    selected_rows = [sql_rows_by_comp[comp.component_id] for comp in boundary.components]
    na_sample = next(row for row in all_rows if row["outcome"] == "not_applicable")
    matrix_rows = sorted([*selected_rows, {**na_sample, "gaps": []}], key=lambda item: item["row_id"])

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
                max_subjects=max_subjects,
                max_evidence=120,
                max_evidence_bytes=131072,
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
        events=EventLog(
            attempt_root / "events.jsonl",
            pipeline=PipelineLog(run_root),
            base={"run_id": boundary.run_id, "job_id": "job_owasp_control_assessment", "attempt_id": attempt_id},
        ),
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


def _turn_response(request: Any, *, chosen_outcome: str = "not_satisfied") -> ModelResult:
    batch_id = str(request.cell_id).split(":")[1]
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
                    "rationale": f"{request.role}:{request.reasoning} conclusion for {batch_id}.",
                    "supporting": refs[:1] if chosen_outcome == "satisfied" else [],
                    "contradictory": refs[:1] if adverse else [],
                    "assumptions": [],
                    "evidence_requests": ["Need runtime proof."] if chosen_outcome == "cannot_verify" else [],
                    "hypotheses": (
                        [{"mechanism": f"SQL concat in {batch_id}", "severity": "high", "ship_blocking": True}]
                        if adverse
                        else []
                    ),
                    "limitations": ["Static source subject only."],
                }
            )
        results.append({"row_id": pkg["row_id"], "obligations": obligations})
    return ModelResult(
        {"schema": TURN_SCHEMA, "action": "final", "results": results},
        input_tokens=160,
        output_tokens=3_200,
        served_model=request.model,
        served_provider=request.provider,
    )


def test_w6_dynamic_10_worker_pool_single_leader_and_deterministic_ordering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """10-worker dynamic OWASP pool saturates 10 slots, warms resolver once per phase, and matches serial bytes."""
    assert DYNAMIC_POOL_MAX_WORKERS == 10
    assert COPILOT_MAX_PART_WORKERS == 10
    assert owasp_job.DEFAULT_DYNAMIC_POOL_WORKERS == 10
    assert MAX_PART_WORKERS == 4
    assert owasp_job.DEFAULT_DAGSTER_CELL_MAX_WORKERS == 3
    assert owasp_job.DEFAULT_VERIFY_CELL_MAX_WORKERS == 4
    assert _effective_part_workers({"provider": "copilot-sdk"}) == 10
    assert _effective_part_workers({"provider": "claude-cli"}) == 4

    # 1. Standalone investigate() on a 30-obligation batch (10 parts of 3) executes all 10 parts concurrently
    # and reassembles obligations in exact deterministic 0..29 order despite reversed completion timing.
    part_root = tmp_path / "ten_way_parts"
    p_ctx, p_outputs, p_batches, p_boundary = _prepare_fixture(
        monkeypatch, part_root, functions_per_component=(30,), max_subjects=32
    )
    batch_30 = p_batches[0]
    pkgs_30 = p_outputs["batching.build_packages"]["packages"][batch_30["batch_id"]]
    expected_ob_ids = [
        ob["obligation_id"]
        for pkg in pkgs_30
        for ob in pkg["proof_obligations"]
        if ob.get("supported")
    ]
    assert len(expected_ob_ids) == 30

    ten_barrier = threading.Barrier(10, timeout=2.0)
    active_lock = threading.Lock()
    active_now = 0
    peak_active = 0

    def ten_part_infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal active_now, peak_active
        with active_lock:
            active_now += 1
            peak_active = max(peak_active, active_now)
        try:
            ten_barrier.wait()
            part_tag = str(request.cell_id).rsplit(":part", 1)[-1]
            part_num = int(part_tag) if part_tag.isdigit() else 0
            time.sleep((9 - part_num) * 0.002)
            return _turn_response(request)
        finally:
            with active_lock:
                active_now -= 1

    reviewer_32k = {
        "enabled": True,
        "provider": "openai-compatible",
        "model": "gemini-4-neon",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 30,
        "retries": 0,
    }
    with publication_scope(p_ctx):
        inv_30 = investigate(
            repository_root=ROOT,
            run_root=part_root,
            batch=batch_30,
            packages=pkgs_30,
            role="independent_reviewer",
            profile=reviewer_32k,
            settings=owasp_job.parse_settings(p_ctx.config.settings),
            resolver=p_boundary.resolver,
            infer=ten_part_infer,
            max_part_workers=10,
            attempt_id=p_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert peak_active == 10
    assert len(inv_30["parts"]) == 10
    assert [ob["obligation_id"] for ob in inv_30["proposal"]["results"][0]["obligations"]] == expected_ob_ids

    # 2. Concurrent 4-cell Dagster execution shares the batches between the cells and elects 1 verification leader
    # (one resolver per working cell, not per batch) and produces byte-identical artifacts to max_workers=1.
    skewed_counts = (6, 1, 5, 1, 7, 2)

    def _run_dagster_cells(sub_name: str, *, workers: int | None, concurrent_cells: bool) -> dict[str, Any]:
        sub_root = tmp_path / sub_name
        ctx, outputs, _batches, boundary = _prepare_fixture(
            monkeypatch,
            sub_root,
            functions_per_component=skewed_counts,
            max_subjects=32,
            orchestration={"system": "dagster"},
        )
        resolver_opens = 0
        open_lock = threading.Lock()

        def counted_resolver(_u: Any) -> Any:
            nonlocal resolver_opens
            with open_lock:
                resolver_opens += 1
            return boundary.resolver

        monkeypatch.setattr(owasp_job, "_resolver", counted_resolver)

        def cell_infer(request: Any, **_kwargs: Any) -> ModelResult:
            bid = str(request.cell_id).split(":")[1]
            if concurrent_cells and bid in {"batch-00", "batch-04"}:
                time.sleep(0.01)
            return _turn_response(request)

        built = build_job(infer=cell_infer, max_workers=workers)
        handlers = {u.unit_id: u.handler for u in built.units}

        with publication_scope(ctx):
            if concurrent_cells:
                for step_prefix in ("validation", "verification"):
                    errs: list[BaseException] = []
                    step_res: dict[str, Any] = {}

                    def _exec_cell(c_name: str, prefix: str = step_prefix) -> None:
                        uid = f"{prefix}.{c_name}"
                        try:
                            res = handlers[uid](_make_unit(ctx, uid, outputs))
                            with open_lock:
                                step_res[uid] = res
                        except BaseException as exc:  # noqa: BLE001
                            with open_lock:
                                errs.append(exc)

                    threads = [threading.Thread(target=_exec_cell, args=(c,)) for c in owasp_job.CELLS]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=10.0)
                    assert not errs, f"errors in {step_prefix}: {errs}"
                    outputs.update(step_res)
            else:
                for c in owasp_job.CELLS:
                    uid = f"validation.{c}"
                    outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))
                for c in owasp_job.CELLS:
                    uid = f"verification.{c}"
                    outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))

            for uid in (
                "verification.independent_review",
                "join.deterministic_join",
                "publication.publish_indexes",
                "publication.publish_handoff",
            ):
                outputs[uid] = handlers[uid](_make_unit(ctx, uid, outputs))

        meta_root = ctx.attempt_root / "metadata"
        assert not list(meta_root.rglob("*.claim"))
        assert not list(meta_root.rglob("*.tmp-*.json"))
        assert not list(meta_root.rglob("leader*.lock"))
        with sqlite3.connect(ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")) as conn:
            sqlite_rows = conn.execute(
                "SELECT family, shard_id, fingerprint, sha256, record_count FROM owasp_shards ORDER BY family, shard_id"
            ).fetchall()
        return {
            "resolver_opens": resolver_opens,
            "verified_bytes": ctx.output_file(OWASP_DOCUMENTS, "verified-results.json").read_bytes(),
            "control_bytes": ctx.output_file(OWASP_DOCUMENTS, "control-results.json").read_bytes(),
            "manifest_bytes": ctx.output_file(OWASP_DOCUMENTS, "owasp-workbench-manifest.json").read_bytes(),
            "sqlite_rows": sqlite_rows,
        }

    dynamic_par = _run_dagster_cells("dagster_par_10", workers=None, concurrent_cells=True)
    serial_ref = _run_dagster_cells("dagster_ser_1", workers=1, concurrent_cells=False)

    # Each validation cell opens one, the verification leader another, publication the last.
    assert dynamic_par["resolver_opens"] <= len(owasp_job.CELLS) + 2
    assert dynamic_par["verified_bytes"] == serial_ref["verified_bytes"]
    assert dynamic_par["control_bytes"] == serial_ref["control_bytes"]
    assert dynamic_par["manifest_bytes"] == serial_ref["manifest_bytes"]
    assert dynamic_par["sqlite_rows"] == serial_ref["sqlite_rows"]


def test_w6_high_reasoning_multi_subject_batch_and_part_packing_with_cap_stepdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """High-reasoning Copilot profiles pack 4 rows/batch and 3-4 obligations/part while preserving halve & step-down."""
    neon_settings = _cached_neon_hydrogen_cfg().job("job_owasp_control_assessment").settings
    assert int(neon_settings["max_subjects_per_control"]) == 32
    assert owasp_job._effective_max_batch_size(neon_settings) == 4

    cli_base = deepcopy(dict(_cached_app_cfg().job("job_owasp_control_assessment").settings))
    cli_base["model"] = {**dict(cli_base["model"]), "reasoning": "high", "max_output_tokens": 32_000}
    cli_base["models"] = {
        **dict(cli_base["models"]),
        "reviewer": {**dict(cli_base["models"]["reviewer"]), "reasoning": "high", "max_output_tokens": 32_000},
    }
    assert owasp_job._effective_max_batch_size(cli_base) == 3

    assert GEMINI_MAX_OBLIGATIONS_PER_PART == 4
    assert GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART == 3
    assert GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 10_000

    def _synthetic_pkg(row_id: str, n_sup: int) -> dict[str, Any]:
        obs = [
            {"obligation_id": f"{row_id}:ob-{i:02d}", "subject_id": f"sub-{i:02d}", "supported": True}
            for i in range(n_sup)
        ]
        obs.append({"obligation_id": f"{row_id}:cov", "subject_id": "comp", "supported": False})
        return {
            "row_id": row_id,
            "component": {"component_id": "comp:01"},
            "control": {"control_id": "V1.2.4", "standard": "ASVS", "version": "5.0.0"},
            "procedure": {"procedure_id": "proc-1"},
            "subjects": [{"subject_id": f"sub-{i:02d}"} for i in range(n_sup)],
            "proof_obligations": obs,
            "evidence_references": [],
            "expansion_identities": [],
        }

    parts_32_rev = _plan_packed_parts(
        [_synthetic_pkg("r32", 32)],
        estimate=lambda _v: 2_000,
        budget=150_000,
        max_supported_obligations=3,
    )
    sizes_32_rev = [
        sum(1 for p in part.packages for o in p["proof_obligations"] if o.get("supported"))
        for part in parts_32_rev
    ]
    assert len(parts_32_rev) == 11
    assert sizes_32_rev == [3] * 10 + [2]

    parts_28_val = _plan_packed_parts(
        [_synthetic_pkg("r28", 28)],
        estimate=lambda _v: 2_000,
        budget=150_000,
        max_supported_obligations=4,
    )
    assert [
        sum(1 for p in part.packages for o in p["proof_obligations"] if o.get("supported"))
        for part in parts_28_val
    ] == [4] * 7

    four_rows = [_synthetic_pkg(f"r{i}", 1) for i in range(4)]
    assert len(_plan_packed_parts(four_rows, estimate=lambda _v: 2_000, budget=150_000, max_supported_obligations=4)) == 1
    rev_four = _plan_packed_parts(four_rows, estimate=lambda _v: 2_000, budget=150_000, max_supported_obligations=3)
    assert [
        sum(1 for p in part.packages for o in p["proof_obligations"] if o.get("supported"))
        for part in rev_four
    ] == [3, 1]

    cap_root = tmp_path / "cap_halve_and_stepdown"
    c_ctx, c_outputs, c_batches, c_boundary = _prepare_fixture(
        monkeypatch, cap_root, functions_per_component=(4,), max_subjects=8
    )
    c_batch = c_batches[0]
    c_pkgs = c_outputs["batching.build_packages"]["packages"][c_batch["batch_id"]]
    seen_calls: list[tuple[int, str]] = []

    def cap_then_stepdown_infer(request: Any, **_kwargs: Any) -> ModelResult:
        obs_count = sum(
            1
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        )
        seen_calls.append((obs_count, str(request.reasoning)))
        if obs_count >= 2 or (obs_count == 1 and request.reasoning == "high"):
            raise ModelTokenCapExceeded(
                "output cap hit",
                dimension="output",
                tokens=32_768,
                cap=32_768,
            )
        return _turn_response(request)

    assessor_high_32k = {
        "enabled": True,
        "provider": "openai-compatible",
        "model": "gemini-4-neon",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 30,
        "retries": 0,
    }
    with publication_scope(c_ctx):
        cap_inv = investigate(
            repository_root=ROOT,
            run_root=cap_root,
            batch=c_batch,
            packages=c_pkgs,
            role="control_assessor",
            profile=assessor_high_32k,
            settings=owasp_job.parse_settings(c_ctx.config.settings),
            resolver=c_boundary.resolver,
            infer=cap_then_stepdown_infer,
            attempt_id=c_ctx.attempt_id,
            unit_id="validation.cell_01",
        )

    assert cap_inv["status"] == "succeeded"
    assert len(cap_inv["proposal"]["results"][0]["obligations"]) == 4
    assert (4, "high") in seen_calls
    assert (1, "medium") in seen_calls


def test_w6_ci_configuration_analysis_empty_and_unsupported_fast_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M2-06: 0-CI and unsupported-CI targets skip external containers while publishing schema-valid outputs."""
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    def _forbid_executor(_unit: Any) -> Any:
        raise AssertionError("external ContainerExecutor must not be instantiated when 0 eligible CI files exist")

    u_zero, _, zero_events = make_unit_context(
        tmp_path / "zero_ci",
        run_id="2026-12-20-0001",
        target_files={
            "src/main.cpp": "int main() { return 0; }\n",
            "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(smoke)\n",
        },
    )
    job_zero = ci_job.build_job(executor_factory=_forbid_executor)
    with attempt_scope(u_zero):
        job_zero.input_validators[0](u_zero.job, None)
        res_zero = job_zero.handler(u_zero.job)

    out_zero = res_zero["outputs"]
    assert out_zero["ci_discovery.discover_definitions"]["terminal_status"] == "NOT_APPLICABLE"
    assert out_zero["ci_discovery.classify_providers"]["zero_ci_definitions"] is True
    assert out_zero["ci_discovery.classify_providers"]["zero_eligible_external_definitions"] is True
    assert all(
        out_zero[f"ci_analysis.{spec.key}_scan"]["terminal_status"] == "NOT_APPLICABLE"
        and out_zero[f"ci_analysis.{spec.key}_scan"].get("zero_ci_fast_skip") is True
        for spec in ci_job.SPECS
    )
    pub_zero = out_zero["ci_coverage.publish_handoff"]
    assert pub_zero["schema"] == "appsec-review/ci-configuration-analysis-handoff/1"
    assert pub_zero["terminal_status"] == "SUCCEEDED"
    assert pub_zero["finding_count"] == 0
    assert pub_zero["gap_count"] == 0
    assert pub_zero["coverage_status"] == "complete"
    load_verified_manifest(
        u_zero.job.run_root,
        u_zero.job.run_root / pub_zero["index_manifest"]["path"],
        pub_zero["index_manifest"]["sha256"],
    )
    zero_core = RetrievalCore(
        u_zero.job.run_root.parent,
        u_zero.job.run_id,
        manifest_path=u_zero.job.run_root / pub_zero["index_manifest"]["path"],
        manifest_sha256=pub_zero["index_manifest"]["sha256"],
    )
    try:
        assert zero_core.query_ci_configuration(shard="ci_findings")["results"] == []
    finally:
        zero_core.close()
    zero_event_names = [name for name, _ in zero_events]
    assert "CI_DEFINITIONS_DISCOVERED" in zero_event_names
    assert zero_event_names.count("CI_TOOL_SCANNED") == len(ci_job.SPECS)
    assert "CI_ANALYSIS_PUBLISHED" in zero_event_names

    u_unsup, _, _ = make_unit_context(
        tmp_path / "unsup_ci",
        run_id="2026-12-20-0002",
        target_files={".github/actions/setup/action.yml": "name: setup\nruns:\n  using: composite\n"},
        settings_override={"providers": {"github": {"tools": ["checkov", "actionlint", "schema"]}}},
    )
    with attempt_scope(u_unsup):
        job_zero.input_validators[0](u_unsup.job, None)
        res_unsup = job_zero.handler(u_unsup.job)
    out_unsup = res_unsup["outputs"]
    for key in ("github_actionlint", "github_checkov"):
        scan_u = out_unsup[f"ci_analysis.{key}_scan"]
        assert scan_u["terminal_status"] == "NOT_APPLICABLE"
        assert scan_u["coverage_disposition"] == "SKIPPED_NA"
        assert scan_u.get("zero_ci_fast_skip") is True
    assert out_unsup["ci_coverage.publish_handoff"]["terminal_status"] == "SUCCEEDED"

    wf_path = ".github/workflows/ci.yml"
    wf_body = (
        "name: ci\n"
        "on:\n"
        "  pull_request_target:\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  b:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
    )
    u_real, _, _ = make_unit_context(tmp_path / "with_ci", run_id="2026-12-20-0003", target_files={wf_path: wf_body})
    calls: list[tuple[str, tuple[str, ...]]] = []
    ziz_payload = json.dumps(
        [
            zizmor_finding(
                path=wf_path,
                row=8,
                column=8,
                offset=wf_body.index("uses:"),
                feature="uses: actions/checkout@v4",
            )
        ]
    ).encode("utf-8")
    job_real = ci_job.build_job(
        executor_factory=lambda u: FakeExecutor(
            ROOT,
            u.job.run_root,
            calls,
            stdout={
                "tool-zizmor": ziz_payload,
                "tool-checkov": b'{"results":{"failed_checks":[]}}',
                "tool-actionlint": b"[]",
            },
        )
    )
    with attempt_scope(u_real):
        job_real.input_validators[0](u_real.job, None)
        res_real = job_real.handler(u_real.job)
    assert {tool_id for tool_id, _ in calls} == {"tool-zizmor", "tool-checkov", "tool-actionlint"}
    assert res_real["outputs"]["ci_coverage.publish_handoff"]["finding_count"] >= 2


def test_w7_copilot_prod_neon_hydrogen_owasp_reviewer_routing_and_4_per_part_packing() -> None:
    """W7-S1: copilot-prod-neon-hydrogen routes OWASP reviewer to gemini-4-hydrogen@high and packs 4 obligations/part."""
    assert COPILOT_GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART == 4
    assert COPILOT_GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 8_000
    assert GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART == 3
    assert GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 10_000

    nh_job = _cached_neon_hydrogen_cfg().job("job_owasp_control_assessment")
    nh_settings = nh_job.settings
    nh_typed = nh_job.typed_settings

    worker = nh_settings["model"]
    reviewer = nh_settings["models"][nh_settings["reviewer_profile"]]
    assert (
        worker["provider"],
        worker["model"],
        worker["reasoning"],
        worker["max_input_tokens"],
        worker["max_output_tokens"],
        worker["timeout_seconds"],
        worker["retries"],
    ) == ("copilot-sdk", "gemini-4-neon", "medium", 200_000, 32_768, 360, 2)
    assert (
        reviewer["provider"],
        reviewer["model"],
        reviewer["reasoning"],
        reviewer["max_input_tokens"],
        reviewer["max_output_tokens"],
        reviewer["timeout_seconds"],
        reviewer["retries"],
    ) == ("copilot-sdk", "gemini-4-hydrogen", "high", 200_000, 32_768, 360, 2)
    assert worker["model"] != reviewer["model"]

    for persona in ("api_web", "authentication_session", "general", ""):
        assert (
            _effective_max_obligations_per_part(
                worker,
                nh_typed,
                role="control_assessor",
                persona=persona,
            )
            == 4
        )
        assert (
            _effective_max_obligations_per_part(
                reviewer,
                nh_typed,
                role="independent_reviewer",
                persona=persona,
            )
            == 4
        )
        assert (
            _effective_max_obligations_per_part(
                {**reviewer, "model": "gemini-4-neon"},
                nh_typed,
                role="independent_reviewer",
                persona=persona,
            )
            == 4
        )

    # Legacy non-copilot-sdk and smaller max_output_tokens caps remain preserved.
    non_copilot_reviewer = {**reviewer, "provider": "openai-compatible"}
    assert (
        _effective_max_obligations_per_part(
            non_copilot_reviewer,
            nh_typed,
            role="independent_reviewer",
            persona="api_web",
        )
        == 3
    )
    small_out_reviewer = {**reviewer, "max_output_tokens": 16_384}
    assert (
        _effective_max_obligations_per_part(
            small_out_reviewer,
            nh_typed,
            role="independent_reviewer",
            persona="api_web",
        )
        == 1
    )
    assert (
        _effective_max_obligations_per_part(
            reviewer,
            replace(nh_typed, max_obligations_per_part=2),
            role="independent_reviewer",
            persona="api_web",
        )
        == 2
    )


def test_w7_output_token_cap_salvages_valid_reply_and_falls_back_to_halve_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W7-S1: valid exc.result on output ModelTokenCapExceeded is salvaged without halve_part; None/invalid splits."""
    real_halve_part = owasp_assessment.halve_part
    halve_calls = 0

    def spy_halve_part(*args: Any, **kwargs: Any) -> Any:
        nonlocal halve_calls
        halve_calls += 1
        return real_halve_part(*args, **kwargs)

    monkeypatch.setattr(owasp_assessment, "halve_part", spy_halve_part)

    copilot_hydrogen_reviewer = {
        "enabled": True,
        "provider": "copilot-sdk",
        "model": "gemini-4-hydrogen",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 30,
        "retries": 0,
    }

    # 1. Valid ModelResult exceeding max_output_tokens (34,500 > 32,768) is salvaged in 1 call without halve_part.
    salvage_root = tmp_path / "salvage_valid_model_result"
    s_ctx, s_outputs, s_batches, s_boundary = _prepare_fixture(
        monkeypatch, salvage_root, functions_per_component=(4,), max_subjects=8
    )
    s_batch = s_batches[0]
    s_pkgs = s_outputs["batching.build_packages"]["packages"][s_batch["batch_id"]]
    expected_ids = [
        ob["obligation_id"]
        for pkg in s_pkgs
        for ob in pkg["proof_obligations"]
        if ob.get("supported")
    ]
    assert len(expected_ids) == 4
    s_settings = owasp_job.parse_settings(s_ctx.config.settings)

    valid_calls = 0

    def over_cap_valid_infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal valid_calls
        valid_calls += 1
        base = _turn_response(request)
        return replace(base, output_tokens=34_500)

    with publication_scope(s_ctx):
        inv_valid = investigate(
            repository_root=ROOT,
            run_root=salvage_root,
            batch=s_batch,
            packages=s_pkgs,
            role="independent_reviewer",
            profile=copilot_hydrogen_reviewer,
            settings=s_settings,
            resolver=s_boundary.resolver,
            infer=over_cap_valid_infer,
            attempt_id=s_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv_valid["status"] == "succeeded"
    assert valid_calls == 1
    assert halve_calls == 0
    assert len(inv_valid["parts"]) == 1
    assert [ob["obligation_id"] for ob in inv_valid["proposal"]["results"][0]["obligations"]] == expected_ids
    assert inv_valid["attempts"][0]["outcome"] == "succeeded"
    assert inv_valid["attempts"][0]["output_cap_salvaged"] is True
    assert inv_valid["attempts"][0]["output_tokens"] == 34_500
    pipeline_records = [
        json.loads(line)
        for line in (salvage_root / "data" / "logs" / "pipeline.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    salvaged_events = [r for r in pipeline_records if r.get("event_type") == "OWASP_OUTPUT_CAP_SALVAGED"]
    assert len(salvaged_events) == 1
    assert salvaged_events[0]["details"]["observed_output_tokens"] == 34_500
    assert salvaged_events[0]["details"]["max_output_tokens"] == 32_768

    # 2. Direct ModelTokenCapExceeded carrying a raw parsed Mapping payload also salvages without halve_part.
    payload_root = tmp_path / "salvage_parsed_mapping"
    p_ctx, p_outputs, p_batches, p_boundary = _prepare_fixture(
        monkeypatch, payload_root, functions_per_component=(4,), max_subjects=8
    )
    p_batch = p_batches[0]
    p_pkgs = p_outputs["batching.build_packages"]["packages"][p_batch["batch_id"]]
    mapping_calls = 0

    def over_cap_mapping_infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal mapping_calls
        mapping_calls += 1
        raise ModelTokenCapExceeded(
            _turn_response(request).proposal,
            tokens=35_100,
            cap=32_768,
            dimension="output",
        )

    with publication_scope(p_ctx):
        inv_mapping = investigate(
            repository_root=ROOT,
            run_root=payload_root,
            batch=p_batch,
            packages=p_pkgs,
            role="independent_reviewer",
            profile=copilot_hydrogen_reviewer,
            settings=owasp_job.parse_settings(p_ctx.config.settings),
            resolver=p_boundary.resolver,
            infer=over_cap_mapping_infer,
            attempt_id=p_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv_mapping["status"] == "succeeded"
    assert mapping_calls == 1
    assert halve_calls == 0
    assert inv_mapping["attempts"][0]["output_cap_salvaged"] is True
    assert inv_mapping["attempts"][0]["output_tokens"] == 35_100

    # 3. Missing exc.result (None) falls back to halve_part and completes via split sub-parts.
    none_root = tmp_path / "fallback_none_result"
    n_ctx, n_outputs, n_batches, n_boundary = _prepare_fixture(
        monkeypatch, none_root, functions_per_component=(4,), max_subjects=8
    )
    n_batch = n_batches[0]
    n_pkgs = n_outputs["batching.build_packages"]["packages"][n_batch["batch_id"]]
    none_calls: list[int] = []

    def over_cap_none_infer(request: Any, **_kwargs: Any) -> ModelResult:
        obs_count = sum(
            1
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        )
        none_calls.append(obs_count)
        if obs_count == 4:
            raise ModelTokenCapExceeded(None, tokens=35_200, cap=32_768, dimension="output")
        return _turn_response(request)

    with publication_scope(n_ctx):
        inv_none = investigate(
            repository_root=ROOT,
            run_root=none_root,
            batch=n_batch,
            packages=n_pkgs,
            role="independent_reviewer",
            profile=copilot_hydrogen_reviewer,
            settings=owasp_job.parse_settings(n_ctx.config.settings),
            resolver=n_boundary.resolver,
            infer=over_cap_none_infer,
            attempt_id=n_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv_none["status"] == "succeeded"
    assert halve_calls == 1
    assert none_calls[0] == 4
    assert sorted(none_calls[1:]) == [2, 2]
    assert len(inv_none["proposal"]["results"][0]["obligations"]) == 4

    # 4. Invalid exc.result (omits obligations) rejects salvage and falls back to halve_part.
    halve_calls = 0
    invalid_root = tmp_path / "fallback_invalid_result"
    i_ctx, i_outputs, i_batches, i_boundary = _prepare_fixture(
        monkeypatch, invalid_root, functions_per_component=(4,), max_subjects=8
    )
    i_batch = i_batches[0]
    i_pkgs = i_outputs["batching.build_packages"]["packages"][i_batch["batch_id"]]
    invalid_calls: list[int] = []

    def over_cap_invalid_infer(request: Any, **_kwargs: Any) -> ModelResult:
        obs_count = sum(
            1
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        )
        invalid_calls.append(obs_count)
        if obs_count == 4:
            broken = deepcopy(_turn_response(request).proposal)
            broken["results"][0]["obligations"] = broken["results"][0]["obligations"][:2]
            return ModelResult(
                broken,
                input_tokens=160,
                output_tokens=36_100,
                served_model=request.model,
                served_provider=request.provider,
            )
        return _turn_response(request)

    with publication_scope(i_ctx):
        inv_invalid = investigate(
            repository_root=ROOT,
            run_root=invalid_root,
            batch=i_batch,
            packages=i_pkgs,
            role="independent_reviewer",
            profile=copilot_hydrogen_reviewer,
            settings=owasp_job.parse_settings(i_ctx.config.settings),
            resolver=i_boundary.resolver,
            infer=over_cap_invalid_infer,
            attempt_id=i_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv_invalid["status"] == "succeeded"
    assert halve_calls == 1
    assert invalid_calls[0] == 4
    assert sorted(invalid_calls[1:]) == [2, 2]
    assert len(inv_invalid["proposal"]["results"][0]["obligations"]) == 4
