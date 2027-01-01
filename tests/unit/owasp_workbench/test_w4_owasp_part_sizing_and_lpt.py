"""Wave-4 focused unit regressions for OWASP Gemini 3-ob part sizing, LPT batch ordering, and 1-row output-cap step-down."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import sqlite3
import threading
from types import SimpleNamespace
from typing import Any, Mapping, Sequence

import pytest

from appsec_review.config import load_config
from appsec_review.config.owasp import OwaspSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTokenCapExceeded
from appsec_review.jobs.artifacts import (
    OWASP_CONTROL_GAPS,
    OWASP_DOCUMENTS,
    OWASP_MODEL_RECEIPTS,
    OWASP_WORKBENCH,
)
from appsec_review.jobs.job_owasp_control_assessment import build_job, job as owasp_job, sharing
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
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import (
    GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION,
    GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART,
    MAX_PART_WORKERS,
    TURN_SCHEMA,
    _effective_max_obligations_per_part,
    investigate,
    run_batch,
)
from appsec_review.owasp_workbench.stages import STAGE_SCHEMA
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.storage import atomic_json
from appsec_review.storage.shared import publication_scope

ROOT = Path(__file__).resolve().parents[3]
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


def _make_boundary(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    functions_per_component: Sequence[int],
) -> SimpleNamespace:
    snapshot = "target-sha256:" + "d" * 64
    run_id = "2026-12-19-0400"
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
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=400)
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


def _prepare_skewed_fixture(
    monkeypatch: pytest.MonkeyPatch,
    run_root: Path,
    *,
    functions_per_component: Sequence[int],
    review_flow: str = "direct",
    orchestration: Mapping[str, Any] | None = None,
) -> tuple[JobContext, dict[str, Any], list[dict[str, Any]], SimpleNamespace]:
    run_root.mkdir(parents=True, exist_ok=True)
    boundary = _make_boundary(monkeypatch, run_root, functions_per_component=functions_per_component)
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    app_cfg = _cached_app_cfg()
    base_job_cfg = app_cfg.job("job_owasp_control_assessment")
    settings = deepcopy(dict(base_job_cfg.settings))
    settings["mode"] = "assessment"
    settings["review_flow"] = review_flow
    settings["max_turns"] = 4 if review_flow == "staged" else 2
    settings["max_queries"] = 4
    settings["max_batches"] = 64
    settings["model"] = {
        **dict(settings["model"]),
        "provider": "openai-compatible",
        "enabled": True,
        "reasoning": "high",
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
                max_subjects=16,
                max_evidence=60,
                max_evidence_bytes=65536,
            )
        )
        guidance_by_role = _compact_guidance(monkeypatch, run_root, bid, review_flow=review_flow)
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
    stage = request.task_input.get("review_stage")
    packages = request.task_input.get("packages", ())
    evidence_by_id = request.task_input.get("evidence") or {}

    if stage == "consider":
        return ModelResult(
            {
                "schema": STAGE_SCHEMA,
                "action": "consider",
                "questions": {pkg["row_id"]: f"Check SQL parameterization in {batch_id}?" for pkg in packages},
            }
        )
    if stage == "elaborate":
        return ModelResult(
            {
                "schema": STAGE_SCHEMA,
                "action": "elaborate",
                "criteria": {pkg["row_id"]: "Require parameterized query execution." for pkg in packages},
                "requests": [],
            }
        )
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
            obligations.append(
                {
                    "obligation_id": ob["obligation_id"],
                    "subject_id": ob["subject_id"],
                    "outcome": chosen_outcome,
                    "rationale": f"{request.role} conclusion for {batch_id}.",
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
        input_tokens=160,
        output_tokens=4_800,
        served_model=request.model,
        served_provider=request.provider,
    )


def test_w4_gemini_high_reviewer_packs_3_obligations_per_part_and_preserves_halve_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BN-W4-03a: max_output_tokens=32768 with Gemini high reviewer packs 3 obligations/part (10k reserve) and halves on cap."""
    assert GEMINI_HIGH_REVIEWER_OUTPUT_TOKENS_PER_OBLIGATION == 10_000
    assert GEMINI_REVIEWER_MAX_OBLIGATIONS_PER_PART == 3
    assert MAX_PART_WORKERS == 4
    assert owasp_job.MAX_PART_WORKERS == 4
    assert owasp_job.DEFAULT_DAGSTER_CELL_MAX_WORKERS == 3

    typed_12: OwaspSettings = replace(
        _cached_app_cfg().job("job_owasp_control_assessment").typed_settings,
        max_obligations_per_part=12,
    )
    gemini_high_32k = {
        "enabled": True,
        "provider": "copilot-sdk",
        "model": "gemini-4-neon",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 30,
        "retries": 0,
    }
    for persona in ("api_web", "authentication_session", "general", ""):
        assert (
            _effective_max_obligations_per_part(
                gemini_high_32k,
                typed_12,
                role="independent_reviewer",
                persona=persona,
            )
            == 4
        )

    run_root = tmp_path / "gemini_3_per_part"
    ctx, outputs, batches, boundary = _prepare_skewed_fixture(
        monkeypatch, run_root, functions_per_component=(6,)
    )
    batch = batches[0]
    packages = outputs["batching.build_packages"]["packages"][batch["batch_id"]]
    supported_ids = [
        ob["obligation_id"]
        for pkg in packages
        for ob in pkg["proof_obligations"]
        if ob.get("supported")
    ]
    assert len(supported_ids) == 6

    dispatched_part_sizes: list[int] = []
    size_lock = threading.Lock()

    def record_3_per_part_infer(request: Any, **_kwargs: Any) -> ModelResult:
        obs = [
            ob["obligation_id"]
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        ]
        with size_lock:
            dispatched_part_sizes.append(len(obs))
        return _turn_response(request)

    with publication_scope(ctx):
        inv = investigate(
            repository_root=ROOT,
            run_root=run_root,
            batch=batch,
            packages=packages,
            role="independent_reviewer",
            profile=gemini_high_32k,
            settings=owasp_job.parse_settings(ctx.config.settings),
            resolver=boundary.resolver,
            infer=record_3_per_part_infer,
            attempt_id=ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert inv["status"] == "succeeded"
    assert sorted(dispatched_part_sizes) == [3, 3]  # one row over the limit of 4 is cut into even parts
    assert [
        ob["obligation_id"]
        for row in inv["proposal"]["results"]
        for ob in row["obligations"]
    ] == supported_ids

    # Preserve halve_part() automatic splitting when a 3-obligation Gemini high part hits output token cap.
    split_root = tmp_path / "gemini_3_halve_on_cap"
    split_ctx, split_outputs, split_batches, split_boundary = _prepare_skewed_fixture(
        monkeypatch, split_root, functions_per_component=(3,)
    )
    split_batch = split_batches[0]
    split_packages = split_outputs["batching.build_packages"]["packages"][split_batch["batch_id"]]
    split_cell_ids: list[str] = []

    def cap_3_then_split_infer(request: Any, **_kwargs: Any) -> ModelResult:
        split_cell_ids.append(str(request.cell_id))
        obs = [
            ob["obligation_id"]
            for pkg in request.task_input.get("packages", ())
            for ob in pkg.get("proof_obligations", ())
            if ob.get("supported")
        ]
        if len(obs) >= 3:
            raise ModelTokenCapExceeded(
                "output token cap exceeded",
                dimension="output",
                tokens=33_100,
                cap=32_768,
            )
        return _turn_response(request)

    with publication_scope(split_ctx):
        split_inv = investigate(
            repository_root=ROOT,
            run_root=split_root,
            batch=split_batch,
            packages=split_packages,
            role="independent_reviewer",
            profile=gemini_high_32k,
            settings=owasp_job.parse_settings(split_ctx.config.settings),
            resolver=split_boundary.resolver,
            infer=cap_3_then_split_infer,
            attempt_id=split_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert split_inv["status"] == "succeeded"
    assert any(".0" in cid for cid in split_cell_ids)
    assert any(".1" in cid for cid in split_cell_ids)
    assert len(split_inv["proposal"]["results"][0]["obligations"]) == 3


def test_w4_lpt_descending_batch_ordering_and_deterministic_publication_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BN-W4-03b: LPT descending order dispatches heaviest batches first while keeping canonical output order."""
    synth_batches = [
        {"batch_id": "batch-00", "row_ids": ["r0"]},
        {"batch_id": "batch-01", "row_ids": ["r1", "r2", "r3"]},
        {"batch_id": "batch-02", "row_ids": ["r4"]},
        {"batch_id": "batch-03", "row_ids": ["r5", "r6"]},
        {"batch_id": "batch-04", "row_ids": ["r7", "r8"]},
    ]
    synth_pkgs = {
        "batch-00": [{"proof_obligations": [{"supported": True}]}],
        "batch-01": [
            {"proof_obligations": [{"supported": True}]},
            {"proof_obligations": [{"supported": True}]},
            {"proof_obligations": [{"supported": False}]},
        ],
        "batch-02": [{"proof_obligations": [{"supported": True} for _ in range(5)]}],
        "batch-03": [
            {"proof_obligations": [{"supported": True}]},
            {"proof_obligations": [{"supported": True}]},
        ],
        "batch-04": [
            {"proof_obligations": [{"supported": True}]},
            {"proof_obligations": [{"supported": True}]},
        ],
    }
    ordered = owasp_job.lpt_order_batches(synth_batches, synth_pkgs)
    assert [b["batch_id"] for b in ordered] == [
        "batch-02",  # (5 supported, 1 row, -2)
        "batch-01",  # (2 supported, 3 rows, -1)
        "batch-03",  # (2 supported, 2 rows, -3)
        "batch-04",  # (2 supported, 2 rows, -4) -> deterministic tie-break after batch-03
        "batch-00",  # (1 supported, 1 row, 0)
    ]

    skewed_counts = (1, 1, 1, 1, 5, 4, 2, 3)
    expected_lpt_ids = [
        "batch-04",  # 5 obligations
        "batch-05",  # 4 obligations
        "batch-07",  # 3 obligations
        "batch-06",  # 2 obligations
        "batch-00",  # 1 obligation (index 0)
        "batch-01",  # 1 obligation (index 1)
        "batch-02",  # 1 obligation (index 2)
        "batch-03",  # 1 obligation (index 3)
    ]

    serial_root = tmp_path / "lpt_serial_dagster"
    serial_ctx, serial_outputs, _serial_batches, serial_boundary = _prepare_skewed_fixture(
        monkeypatch,
        serial_root,
        functions_per_component=skewed_counts,
        orchestration={"system": "dagster"},
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=serial_boundary.resolver: _r)
    assessor_order: list[str] = []
    reviewer_order: list[str] = []

    def serial_infer(request: Any, **_kwargs: Any) -> ModelResult:
        bid = str(request.cell_id).split(":")[1]
        if request.role == "control_assessor" and bid not in assessor_order:
            assessor_order.append(bid)
        if request.role == "independent_reviewer" and bid not in reviewer_order:
            reviewer_order.append(bid)
        return _turn_response(request)

    built_serial = build_job(infer=serial_infer, max_workers=1)
    serial_handlers = {u.unit_id: u.handler for u in built_serial.units}
    with publication_scope(serial_ctx):
        for cell in owasp_job.CELLS:
            val_uid = f"validation.{cell}"
            serial_outputs[val_uid] = serial_handlers[val_uid](_make_unit(serial_ctx, val_uid, serial_outputs))
        for cell in owasp_job.CELLS:
            ver_uid = f"verification.{cell}"
            serial_outputs[ver_uid] = serial_handlers[ver_uid](_make_unit(serial_ctx, ver_uid, serial_outputs))
        for uid in (
            "verification.independent_review",
            "join.deterministic_join",
            "publication.publish_indexes",
            "publication.publish_handoff",
        ):
            serial_outputs[uid] = serial_handlers[uid](_make_unit(serial_ctx, uid, serial_outputs))

    assert assessor_order == expected_lpt_ids
    assert reviewer_order == expected_lpt_ids

    # Parallel Dagster mode (max_workers=None -> DEFAULT_DAGSTER_CELL_MAX_WORKERS == 3 concurrent validation workers).
    par_root = tmp_path / "lpt_parallel_dagster"
    par_ctx, par_outputs, par_batches, par_boundary = _prepare_skewed_fixture(
        monkeypatch,
        par_root,
        functions_per_component=skewed_counts,
        orchestration={"system": "dagster"},
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=par_boundary.resolver: _r)
    monkeypatch.setattr(sharing, "_JOIN_SECONDS", 0)  # The cells run one after the other here.
    val_barrier = threading.Barrier(3, timeout=2.0)
    peak_val_lock = threading.Lock()
    active_val = 0
    peak_val = 0
    top3_heavy = {"batch-04", "batch-05", "batch-07"}
    entered_top3: set[str] = set()

    def par_infer(request: Any, **_kwargs: Any) -> ModelResult:
        nonlocal active_val, peak_val
        bid = str(request.cell_id).split(":")[1]
        if request.role == "control_assessor" and bid in top3_heavy:
            should_wait = False
            with peak_val_lock:
                active_val += 1
                peak_val = max(peak_val, active_val)
                if bid not in entered_top3:
                    entered_top3.add(bid)
                    should_wait = True
            try:
                if should_wait:
                    val_barrier.wait()
            finally:
                with peak_val_lock:
                    active_val -= 1
        return _turn_response(request)

    built_par = build_job(infer=par_infer, max_workers=None)
    par_handlers = {u.unit_id: u.handler for u in built_par.units}
    with publication_scope(par_ctx):
        for cell in owasp_job.CELLS:
            val_uid = f"validation.{cell}"
            par_outputs[val_uid] = par_handlers[val_uid](_make_unit(par_ctx, val_uid, par_outputs))
        for cell in owasp_job.CELLS:
            ver_uid = f"verification.{cell}"
            par_outputs[ver_uid] = par_handlers[ver_uid](_make_unit(par_ctx, ver_uid, par_outputs))
        for uid in (
            "verification.independent_review",
            "join.deterministic_join",
            "publication.publish_indexes",
            "publication.publish_handoff",
        ):
            par_outputs[uid] = par_handlers[uid](_make_unit(par_ctx, uid, par_outputs))

    assert entered_top3 == top3_heavy
    assert peak_val >= 3

    canonical_batch_ids = [b["batch_id"] for b in par_batches]
    assert [
        b["batch_id"] for b in par_outputs["verification.independent_review"]["batch_results"]
    ] == canonical_batch_ids
    verified_rows = par_outputs["verification.independent_review"]["verified_results"]
    assert [r["row_id"] for r in verified_rows] == sorted(r["row_id"] for r in verified_rows)
    joined_rows = par_outputs["join.deterministic_join"]["joined"]["results"]
    assert [r["row_id"] for r in joined_rows] == sorted(r["row_id"] for r in joined_rows)

    for doc_name in ("verified-results.json", "control-results.json", "owasp-workbench-manifest.json"):
        assert (
            par_ctx.output_file(OWASP_DOCUMENTS, doc_name).read_bytes()
            == serial_ctx.output_file(OWASP_DOCUMENTS, doc_name).read_bytes()
        )
    with sqlite3.connect(par_ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")) as c1, sqlite3.connect(
        serial_ctx.output_file(OWASP_WORKBENCH, "owasp_workbench.sqlite")
    ) as c2:
        q = "SELECT family, shard_id, fingerprint, sha256, record_count FROM owasp_shards ORDER BY family, shard_id"
        assert c1.execute(q).fetchall() == c2.execute(q).fetchall()


@pytest.mark.parametrize("review_flow", ["direct", "staged"])
def test_w4_single_row_output_token_cap_steps_down_reasoning_with_zero_lost_obligations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, review_flow: str
) -> None:
    """M2-09: len(row_ids)==1 hitting output ModelTokenCapExceeded at high steps down to medium (-> low) with 0 lost obligations."""
    med_root = tmp_path / f"{review_flow}_high_to_medium"
    med_ctx, med_outputs, med_batches, med_boundary = _prepare_skewed_fixture(
        monkeypatch, med_root, functions_per_component=(1,), review_flow=review_flow
    )
    batch = med_batches[0]
    packages = med_outputs["batching.build_packages"]["packages"][batch["batch_id"]]
    assert len(packages) == 1
    reviewer_reasonings: list[str] = []

    def cap_high_succeed_medium(request: Any, **_kwargs: Any) -> ModelResult:
        stage = request.task_input.get("review_stage")
        if request.role == "independent_reviewer" and stage in (None, "conclude"):
            reviewer_reasonings.append(str(request.reasoning))
            if str(request.reasoning) == "high":
                raise ModelTokenCapExceeded(
                    "output token cap exceeded at high reasoning",
                    dimension="output",
                    tokens=32_768,
                    cap=32_768,
                )
        return _turn_response(request, chosen_outcome="not_satisfied")

    settings = owasp_job.parse_settings(med_ctx.config.settings)
    worker_profile = med_ctx.config.settings["model"]
    reviewer_profile = med_ctx.config.settings["models"][settings.reviewer_profile]

    with publication_scope(med_ctx):
        batch_res = run_batch(
            repository_root=ROOT,
            run_root=med_root,
            batch=batch,
            packages=packages,
            settings=settings,
            worker_profile=worker_profile,
            reviewer_profile=reviewer_profile,
            fallback_profile=reviewer_profile,
            resolver=med_boundary.resolver,
            infer=cap_high_succeed_medium,
            attempt_id=med_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert reviewer_reasonings == ["high", "medium"]
    assert batch_res["terminal_state"] == "succeeded"
    assert batch_res["independent_review"]["status"] == "succeeded"
    row_res = batch_res["results"][0]
    assert row_res["verification_status"] == "independently_assessed"
    assert row_res["gaps"] == []
    assert all(
        ob["disposition"] == "independently_assessed"
        for ob in row_res["obligations"]
        if ob["obligation"].get("supported")
    )

    # Double step-down: xhigh -> medium -> low succeeds with 0 lost obligations.
    low_root = tmp_path / f"{review_flow}_xhigh_to_low"
    low_ctx, low_outputs, low_batches, low_boundary = _prepare_skewed_fixture(
        monkeypatch, low_root, functions_per_component=(1,), review_flow=review_flow
    )
    xhigh_profile = {**dict(reviewer_profile), "reasoning": "xhigh", "retries": 0}
    ladder_seen: list[str] = []

    def cap_until_low(request: Any, **_kwargs: Any) -> ModelResult:
        stage = request.task_input.get("review_stage")
        if stage in (None, "conclude"):
            ladder_seen.append(str(request.reasoning))
            if str(request.reasoning) in {"xhigh", "medium"}:
                raise ModelTokenCapExceeded(
                    "output token cap exceeded",
                    dimension="output",
                    tokens=32_768,
                    cap=32_768,
                )
        return _turn_response(request, chosen_outcome="satisfied")

    with publication_scope(low_ctx):
        low_inv = investigate(
            repository_root=ROOT,
            run_root=low_root,
            batch=low_batches[0],
            packages=low_outputs["batching.build_packages"]["packages"][low_batches[0]["batch_id"]],
            role="independent_reviewer",
            profile=xhigh_profile,
            settings=owasp_job.parse_settings(low_ctx.config.settings),
            resolver=low_boundary.resolver,
            infer=cap_until_low,
            attempt_id=low_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert ladder_seen == ["xhigh", "medium", "low"]
    assert low_inv["status"] == "succeeded"
    assert low_inv["row_gaps"] == {}
    assert len(low_inv["proposal"]["results"][0]["obligations"]) == 1

    # Exhausting low terminates cleanly after 3 attempts and records the model_token_cap gap.
    exhaust_root = tmp_path / f"{review_flow}_exhaust_low"
    ex_ctx, ex_outputs, ex_batches, ex_boundary = _prepare_skewed_fixture(
        monkeypatch, exhaust_root, functions_per_component=(1,), review_flow=review_flow
    )
    ex_seen: list[str] = []

    def always_cap(request: Any, **_kwargs: Any) -> ModelResult:
        stage = request.task_input.get("review_stage")
        if stage in (None, "conclude"):
            ex_seen.append(str(request.reasoning))
            raise ModelTokenCapExceeded(
                "output token cap exceeded",
                dimension="output",
                tokens=32_768,
                cap=32_768,
            )
        return _turn_response(request)

    with publication_scope(ex_ctx):
        ex_inv = investigate(
            repository_root=ROOT,
            run_root=exhaust_root,
            batch=ex_batches[0],
            packages=ex_outputs["batching.build_packages"]["packages"][ex_batches[0]["batch_id"]],
            role="independent_reviewer",
            profile=reviewer_profile,
            settings=owasp_job.parse_settings(ex_ctx.config.settings),
            resolver=ex_boundary.resolver,
            infer=always_cap,
            attempt_id=ex_ctx.attempt_id,
            unit_id="verification.cell_01",
        )

    assert ex_seen == ["high", "medium", "low"]
    assert ex_inv["status"] == "model_token_cap"
    assert ex_inv["proposal"] is None
    assert any(
        "ModelTokenCapExceeded" in gap
        for gaps in ex_inv["row_gaps"].values()
        for gap in gaps
    )
