"""Sanitizer publication through canonical admission, indexing and bounded retrieval; no execution."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_review_data_indexing import job as indexing
from appsec_review.jobs.job_sanitizer_build import job as sanitizer
from appsec_review.observability import EventLog
from appsec_review.retrieval import RetrievalCore, write_manifest
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import GapStreamWriter, ProducerGap, unlink_current_symlink
from appsec_review.runtime.registry import builtin_jobs
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff
from tests.sanitizer_support import ASAN_UNDEFINED, ET_REL, UBSAN_UNDEFINED, DockerFake, elf_with_symbols
from .test_handlers import _synthetic_fixture


def _project(run_root: Path, snapshot: str, job_id: str, attempt_id: str, outputs: dict, *, pins=None):
    attempt = run_root / "jobs" / job_id / "default" / attempt_id
    dispositions = [str(output.get("terminal_status")) for output in outputs.values()
                    if output.get("terminal_status") is not None]
    all_na = bool(dispositions) and all(value in {"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"} for value in dispositions)
    has_gaps = any(value not in {"SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
                   for value in dispositions) or any(bool(output.get("gaps")) for output in outputs.values())
    completion = "COMPLETED_WITH_GAPS" if has_gaps else ("NOT_APPLICABLE" if all_na else "SUCCEEDED")
    raw_gaps = [gap for output in outputs.values() for gap in (output.get("gaps") or ())]
    outcomes_doc = {
        "coverage": {
            "disposition": "partial" if has_gaps else ("not_applicable" if all_na else "complete"),
            "gap_count": len(raw_gaps),
            "retry_required": False,
        },
        "gaps": raw_gaps,
    }
    projected_outputs = {
        key: {k: v for k, v in value.items() if k != "units"}
        for key, value in outputs.items()
    }
    gaps_for_status = [
        ProducerGap(gap_id=f"{idx:064x}", code="producer_reported_gap", unit_id="build.units",
                    scope_id=None, reason=str(g), retryable=False)
        for idx, g in enumerate(raw_gaps, 1)
    ]
    path = write_fixture_handoff(run_root, attempt / "handoff.json", {
        "job_id": job_id,
        "attempt_id": attempt_id,
        "completion_status": completion,
        "outputs": projected_outputs,
        "outcomes": outcomes_doc["coverage"],
        "upstream_handoff_sha256": pins or {},
    }, target_snapshot=snapshot)
    if gaps_for_status:
        writer = GapStreamWriter(attempt / "gaps.jsonl", job_id=job_id)
        for g in gaps_for_status:
            writer.write(g)
        writer.close()
    atomic_json(attempt / "outcomes.json", outcomes_doc)
    return path, json.loads(path.read_bytes())


def publish_sanitizer(base, *, mode="honor_env", receipts_mode="built", omit_second=False, mutate_summary=None):
    config, target, snapshot, root, receipt, ctx = _synthetic_fixture(base)
    root = root.rename(base / "2026-11-20-5182")
    ctx.job.run_root = root
    ctx.job.run_id = root.name
    JobRunner(config)._bind_configuration(root, target_root=target, source_fingerprint=snapshot)
    private = root / "jobs/job_language_build/unit-1/attempt_0001/out/build_workspaces"
    private.mkdir(parents=True, exist_ok=True)
    shutil.move(str(root / "data/jobs/job_language_build/protected"), str(private / "protected"))
    shutil.move(str(root / "data/language_build"), str(private / "normal"))
    for command in receipt["commands"]:
        command["protected_argv"]["path"] = command["protected_argv"]["path"].replace(
            "data/jobs/job_language_build/protected",
            "jobs/job_language_build/unit-1/attempt_0001/out/build_workspaces/protected",
        )
    for artifact in receipt["artifacts"]:
        artifact["path"] = artifact["path"].replace(
            "data/language_build",
            "jobs/job_language_build/unit-1/attempt_0001/out/build_workspaces/normal",
        )
    receipt.update(build_outcome="built", terminal_status="COMPLETED_WITH_GAPS",
                   gaps=["provenance unavailable"])
    receipts = [receipt]
    if receipts_mode == "mixed":
        receipts += [{**deepcopy(receipt), "build_unit_id": "unit-2"},
                     {**deepcopy(receipt), "build_unit_id": "unit-jvm", "family": "jvm"}]
    elif receipts_mode == "nonnative":
        receipts = [{**receipt, "family": "jvm"}]
    elif receipts_mode == "skipped_secondary":
        secondary = {
            "build_unit_id": "unit-0-secondary", "family": "native", "root": ".",
            "build_system": "autotools", "terminal_status": "SKIPPED_NA", "build_outcome": "not_run",
            "fingerprint": None, "workspace": None, "gaps": [],
            "processing_decisions": [{"reason_code": "CAPTURE_AUTHORITY_SECONDARY"}],
        }
        receipts = [secondary, receipt]
    elif receipts_mode == "skipped_only":
        receipts = [
            {"build_unit_id": "unit-0-secondary", "family": "native", "root": ".",
             "build_system": "autotools", "terminal_status": "SKIPPED_NA", "build_outcome": "not_run",
             "fingerprint": None, "workspace": None, "gaps": [],
             "reason_code": "CAPTURE_AUTHORITY_SECONDARY"},
            {**receipt, "build_unit_id": "unit-jvm", "family": "jvm"},
        ]
    import sqlite3
    lb_attempt = root / "jobs/job_language_build/default/attempt_0001"
    atomic_json(lb_attempt / "out/topology_refinement_inputs/topology-refinement.json",
                {"schema": "appsec-review/topology-refinement/1", "units": []})
    ba_db = lb_attempt / "out/build_actions/build-actions.sqlite"
    ba_db.parent.mkdir(parents=True, exist_ok=True)
    sqlite3.connect(ba_db).close()
    manifest = lb_attempt / "publish_handoff/acceptance/language-build-attempt_0001.json"
    write_manifest(manifest, run_id=root.name, target_snapshot=snapshot, target_root=target, indexes=[])
    document = lb_attempt / "out/language_build_receipts/accepted-language-builds.json"
    atomic_json(document, {"schema": "appsec-review/language-build-handoff/2",
                          "source_fingerprint": snapshot, "receipts": receipts})
    upstream, _ = _project(root, snapshot, "job_language_build", "attempt_0001", {
        "acceptance.publish_handoff": {"artifact": sanitizer._artifact(root, document),
                                       "index_manifest": sanitizer._artifact(root, manifest)}})

    class SingleSanitizerBuild(DockerFake):
        def _build(self, build_root, environment):
            symbols = ASAN_UNDEFINED if mode == "address_only" else UBSAN_UNDEFINED
            (build_root / "single-sanitizer").write_bytes(elf_with_symbols(undefined=symbols))
            if mode == "undefined_truncated":
                (build_root / "second-output").write_bytes(elf_with_symbols(undefined=symbols))
            elif mode == "undefined_unknown":
                (build_root / "unknown.o").write_bytes(elf_with_symbols(ET_REL, symbol_tables=False))
            elif mode == "undefined_manifest_limit":
                for number in range(12):
                    (build_root / f"build-metadata-{number}.txt").write_text("inert build metadata\n")

    build_fake = SingleSanitizerBuild if mode == "address_only" or mode.startswith("undefined_") else DockerFake
    job = sanitizer.build_job(executor_factory=lambda _u, p: build_fake(
        p, mode=mode, fail_ordinal=1 if mode == "missing_runtime" else None).executor())
    ctx.job.config.job_id = sanitizer.JOB_ID
    ctx.job.attempt_root = root / "jobs" / sanitizer.JOB_ID / "default" / "attempt_0001"
    upstream_pins = {"job_language_build": file_sha256(upstream.parent / "status.json")}
    outputs = {}
    for unit in job.units:
        step, task = unit.unit_id.split(".")
        directory = ctx.job.attempt_root / task / step
        directory.mkdir(parents=True, exist_ok=True)
        outputs[unit.unit_id] = unit.handler(UnitContext(ctx.job, unit.unit_id, step, task, directory, outputs))
        if unit.unit_id == "load.accepted_native" and omit_second and len(outputs[unit.unit_id]["planned"]) > 1:
            loaded_out = outputs[unit.unit_id]
            outputs[unit.unit_id] = {
                **loaded_out,
                "planned": [loaded_out["planned"][0]],
                "omitted": list(loaded_out["planned"][1:]),
            }
    if mutate_summary is not None:
        published = outputs["acceptance.publish_handoff"]
        path = root / published["artifact"]["path"]
        doc = json.loads(path.read_bytes())
        mutate_summary(doc)
        atomic_json(path, doc)
        published["artifact"] = sanitizer._artifact(root, path)
    path, projected = _project(root, snapshot, sanitizer.JOB_ID, "attempt_0001", outputs, pins=upstream_pins)
    assert "units" not in projected["outputs"]["build.units"]
    assert projected["outputs"]["acceptance.publish_handoff"]["artifact"] == outputs[
        "acceptance.publish_handoff"]["artifact"]
    return SimpleNamespace(config=config, root=root, target=target, snapshot=snapshot,
                           manifest=manifest, handoff=path, upstream=upstream, outputs=outputs)


def readiness_core(base, *, supplied=True, **kwargs):
    case = publish_sanitizer(base, **kwargs)
    if not supplied:
        unlink_current_symlink(case.root / "jobs" / sanitizer.JOB_ID / "default")
    repository = base / "repository"
    repository.mkdir()
    attempt = case.root / f"jobs/{indexing.JOB_ID}/default/attempt_0001"
    cfg = case.config.job(indexing.JOB_ID)
    cfg = replace(cfg, workers=2, settings={**cfg.settings, "fts_image_validation": "disabled"})
    context = JobContext(
        run_id=case.root.name, attempt_id=attempt.name, trigger="unit", repository_root=repository,
        run_root=case.root, attempt_root=attempt, metadata_root=base / "metadata",
        orchestration={"system": "unit", "run_id": "sanitizer-readiness"}, config=cfg,
        events=EventLog(attempt / "logs/events.jsonl"), target_root=case.target,
        source_fingerprint=case.snapshot, input_manifest_path=case.manifest,
        input_manifest_sha256=file_sha256(case.manifest),
        produces=indexing.PRODUCES, consumes=indexing.CONSUMES,
    )
    from unittest.mock import patch
    from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
    builtin_jobs()  # load every job before the patch, or some would keep the patched artifact
    with patch("appsec_review.jobs.artifacts.CODEQL_PLAN_AND_SUMMARY", replace(CODEQL_PLAN_AND_SUMMARY, optional=True)):
        result = indexing.build_job().handler(context)
    assert "publish.inventory_index" in result["outputs"], result
    output = result["outputs"]["publish.inventory_index"]
    pins = {"job_language_build": file_sha256(case.upstream.parent / "status.json"),
            **({sanitizer.JOB_ID: file_sha256(case.handoff.parent / "status.json")} if supplied else {})}
    path, _ = _project(case.root, case.snapshot, indexing.JOB_ID, attempt.name, result["outputs"], pins=pins)
    atomic_json(case.root / "data/indices/accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": case.root.name,
        "handoff_path": path.relative_to(case.root).as_posix(), "handoff_sha256": file_sha256(path),
        "manifest_path": output["index_manifest"]["path"], "manifest_sha256": output["index_manifest"]["sha256"]})
    case.indexing_result = result
    return RetrievalCore(case.root.parent, case.root.name), case


def test_real_sanitizer_publication_reaches_per_unit_query(tmp_path, monkeypatch):
    core, case = readiness_core(tmp_path)
    original = Path.read_bytes
    workspace_dir = case.root / "jobs" / sanitizer.JOB_ID / "unit-1"

    def no_protected_reads(path):
        assert workspace_dir not in path.parents
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", no_protected_reads)
    response = core.query_sanitizer_readiness(build_unit="unit-1", sanitizer="asan")
    assert len(response["results"]) == 1
    row = response["results"][0]["payload"]
    assert row["status"] == "ready"
    assert row["output_count"] == 2
    assert row["runtime_referenced_output_count"] == 2
    assert row["runtime_verification"] == "not_performed"
    assert row["source_fingerprint"] == case.snapshot
    assert row["run_id"] == case.root.name and row["attempt_id"] == "attempt_0001"
    from appsec_review.indexing.store import accepted_handoff
    assert row["handoff_sha256"] == accepted_handoff(case.root, sanitizer.JOB_ID).sha256
    assert row["summary_reference"]["sha256"] == case.outputs["acceptance.publish_handoff"]["artifact"]["sha256"]
    assert row["language_build_handoff_sha256"] == accepted_handoff(case.root, "job_language_build").sha256
    assert row["receipt_fingerprint"] == "1" * 64
    assert row["image_id"] == "sha256:" + "b" * 64
    loaded_inputs = json.loads(
        (case.root / case.indexing_result["outputs"]["load.accepted_inputs"]["artifact"]["path"]).read_bytes()
    )
    assert loaded_inputs["sanitizer"]["status"] == "accepted"
    assert "protected-commands" not in json.dumps(response)
    assert "CXXFLAGS" not in json.dumps(response)
    assert not core.query_sanitizer_readiness(build_unit="foreign-unit")["results"]
    assert not core.query_sanitizer_readiness(sanitizer="a")["results"]
    assert len(core.query_sanitizer_readiness(sanitizer="UBSAN", status="ready")["results"]) == 1


@pytest.mark.parametrize("mode,status,count,referenced", [
    ("ignore_env", "partial", 2, 0),
    ("stripped", "partial", 2, None),
    ("missing_runtime", "unavailable", None, None),
    ("no_binaries", "partial", 0, 0),
])
def test_incomplete_builds_keep_measured_zero_distinct_from_unknown(tmp_path, mode, status, count, referenced):
    core, _ = readiness_core(tmp_path, mode=mode)
    response = core.query_sanitizer_readiness(build_unit="unit-1", sanitizer="address", status=status)
    row, = response["results"]
    assert row["payload"]["output_count"] == count
    assert row["payload"]["runtime_referenced_output_count"] == referenced
    assert row["payload"]["instrumented"] is False
    assert row["payload"]["gaps"] and response["coverage_gaps"]
    assert not core.query_sanitizer_readiness(status="ready")["results"]


def test_omitted_and_nonnative_units_survive_pagination_and_projection_bounds(tmp_path):
    from appsec_review.indexing.products import sanitizer_readiness

    core, case = readiness_core(tmp_path, receipts_mode="mixed", omit_second=True)
    rows = []
    cursor = None
    for _ in range(7):
        response = core.query_sanitizer_readiness(limit=1, cursor=cursor)
        rows.extend(response["results"])
        cursor = response["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert cursor is None
    assert len(rows) == 6 and len({row["identity"] for row in rows}) == 6
    assert {row["payload"]["record_type"] for row in rows} == {"sanitizer_readiness"}
    omitted, = core.query_sanitizer_readiness(build_unit="unit-2", sanitizer="asan")["results"]
    assert omitted["payload"]["status"] == "unavailable"
    assert omitted["payload"]["output_count"] is None and omitted["payload"]["gaps"]
    nonnative, = core.query_sanitizer_readiness(build_unit="unit-jvm", sanitizer="asan")["results"]
    assert nonnative["payload"]["status"] == "not_applicable"
    assert nonnative["payload"]["output_count"] is None and not nonnative["payload"]["gaps"]
    load = case.indexing_result["outputs"]["load.accepted_inputs"]["artifact"]
    accepted = json.loads((case.root / load["path"]).read_bytes())["sanitizer"]
    bounded = sanitizer_readiness(case.snapshot, accepted, 1)
    assert len(bounded.entities) == 1
    assert bounded.counts["rows"] == 1
    events = [json.loads(line) for line in (case.root /
              "jobs/job_review_data_indexing/default/attempt_0001/logs/events.jsonl").read_text().splitlines()]
    telemetry = next(event["metrics"] for event in events if event["event"] == "INDEXING_TELEMETRY_RECORDED")
    assert telemetry["build_security.sanitizer_readiness_indexed"] == 6
    first = core.query_sanitizer_readiness(limit=1)
    with pytest.raises(ValueError, match="cursor"):
        core.query_sanitizer_readiness(limit=1, sanitizer="asan", cursor=first["pagination"]["next_cursor"])
    sample = core.query_sanitizer_readiness(limit=3)
    bound = (len(canonical_json(first)) + len(canonical_json(sample))) // 2
    core.limits = replace(core.limits, max_response_bytes=bound)
    paged, cursor = [], None
    for _ in range(7):
        response = core.query_sanitizer_readiness(limit=3, cursor=cursor)
        assert len(canonical_json(response)) <= bound
        paged.extend(row["identity"] for row in response["results"])
        cursor = response["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert cursor is None and paged == [row["identity"] for row in rows]


def test_unsupplied_sanitizer_does_not_turn_generic_inventory_into_readiness(tmp_path):
    core, case = readiness_core(tmp_path, supplied=False)
    response = core.query_sanitizer_readiness()
    assert not response["results"]
    assert any("no admitted sanitizer" in gap for gap in response["coverage_gaps"])
    loaded = json.loads(
        (case.root / case.indexing_result["outputs"]["load.accepted_inputs"]["artifact"]["path"]).read_bytes()
    )
    assert loaded["sanitizer"]["status"] == "unavailable"


def test_optional_sanitizer_is_not_ready_merely_because_required_evidence_succeeded(tmp_path):
    core, case = readiness_core(tmp_path, mode="address_only")
    assert case.outputs["acceptance.publish_handoff"]["terminal_status"] == "SUCCEEDED"
    address, = core.query_sanitizer_readiness(sanitizer="asan")["results"]
    undefined, = core.query_sanitizer_readiness(sanitizer="ubsan")["results"]
    assert address["payload"]["status"] == "ready" and address["payload"]["required"] is True
    assert undefined["payload"]["status"] == "partial" and undefined["payload"]["required"] is False
    assert undefined["payload"]["runtime_referenced_output_count"] == 0
    assert undefined["payload"]["gaps"]


def test_optional_sanitizer_can_be_ready_when_required_evidence_fails(tmp_path):
    core, case = readiness_core(tmp_path, mode="undefined_only")
    assert case.outputs["build.units"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert case.outputs["acceptance.publish_handoff"]["terminal_status"] == "SUCCEEDED"
    assert case.outputs["acceptance.publish_handoff"]["gaps"] == []
    assert json.loads(case.handoff.read_bytes())["completion_status"] == "COMPLETED_WITH_GAPS"
    outcomes = json.loads((case.handoff.parent / "outcomes.json").read_bytes())
    assert outcomes["coverage"] == {"disposition": "partial", "gap_count": 1, "retry_required": False}
    assert len(outcomes["gaps"]) == 1
    address, = core.query_sanitizer_readiness(sanitizer="asan")["results"]
    assert address["payload"]["status"] == "partial" and address["payload"]["required"] is True
    assert address["payload"]["runtime_referenced_output_count"] == 0
    response = core.query_sanitizer_readiness(build_unit="unit-1", sanitizer="ubsan", status="ready")
    undefined, = response["results"]
    payload = undefined["payload"]
    assert payload["required"] is False
    assert payload["runtime_referenced_output_count"] == payload["output_count"] == 1
    assert payload["instrumented"] is False
    assert payload["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert payload["gaps"] == []
    assert any("no address sanitizer runtime reference" in gap for gap in payload["unit_gaps"])
    assert response["coverage_gaps"]
    assert {row["payload"]["sanitizer"] for row in core.query_sanitizer_readiness(status="ready")["results"]} == {
        "undefined"}


@pytest.mark.parametrize("mode,mutator,reason", [
    ("undefined_truncated", lambda doc: doc["units"][0].update(catalog_complete=False, readiness_blockers=["catalog truncated"]), "truncated"),
    ("undefined_manifest_limit", lambda doc: doc["units"][0].update(workspace_manifest=None), "manifest"),
    ("undefined_unknown", None, "unknown"),
], ids=["catalog-bound", "workspace-bound", "unknown-evidence"])
def test_optional_evidence_requires_complete_catalog_workspace_and_counts(tmp_path, mode, mutator, reason):
    core, _ = readiness_core(tmp_path, mode=mode, mutate_summary=mutator)
    assert not core.query_sanitizer_readiness(sanitizer="ubsan", status="ready")["results"]
    row, = core.query_sanitizer_readiness(sanitizer="ubsan")["results"]
    assert row["payload"]["status"] == "partial"
    assert row["payload"]["instrumented"] is False
    assert any(reason in gap for gap in row["payload"]["gaps"])


def test_readiness_fixture_never_discovers_host_feeds(tmp_path, monkeypatch):
    original = indexing._verify_and_record_feed_current
    reads = {}

    def private_feed_only(root, feed, **kwargs):
        assert root.is_relative_to(tmp_path / "repository"), f"host feed read attempted: {root}"
        reads[feed] = root
        return original(root, feed, **kwargs)

    monkeypatch.setattr(indexing, "_verify_and_record_feed_current", private_feed_only)
    core, case = readiness_core(tmp_path)
    assert set(reads) == set(indexing.FEED_STEPS)
    loaded = case.indexing_result["outputs"]["load.accepted_inputs"]["artifact"]
    inputs = json.loads((case.root / loaded["path"]).read_bytes())
    assert all(value["status"] == "unavailable" for value in inputs["feeds"].values())
    assert inputs["sanitizer"]["status"] == "accepted"
    row, = core.query_sanitizer_readiness(build_unit="unit-1", sanitizer="asan", status="ready")["results"]
    assert row["payload"]["output_count"] == 2


def test_skipped_na_native_receipt_routes_to_not_applicable_without_gaps_or_slot_consumption(tmp_path):
    core, case = readiness_core(tmp_path / "secondary", receipts_mode="skipped_secondary")
    loaded = case.outputs["load.accepted_native"]
    assert [row["build_unit_id"] for row in loaded["planned"]] == ["unit-1"]
    assert loaded["omitted"] == []
    assert len(loaded["not_applicable"]) == 1
    assert loaded["not_applicable"][0]["build_unit_id"] == "unit-0-secondary"
    assert loaded["not_applicable"][0]["disposition"] == "SKIPPED_NA"
    assert "CAPTURE_AUTHORITY_SECONDARY" in loaded["not_applicable"][0]["reason"]
    outcomes = json.loads((case.handoff.parent / "outcomes.json").read_bytes())
    assert outcomes["coverage"] == {"disposition": "complete", "gap_count": 0, "retry_required": False}
    assert outcomes["gaps"] == []

    skipped = core.query_sanitizer_readiness(build_unit="unit-0-secondary")
    assert skipped["coverage_gaps"] == []
    assert {row["payload"]["sanitizer"] for row in skipped["results"]} == {"address", "undefined"}
    for row in skipped["results"]:
        assert row["payload"]["status"] == "not_applicable"
        assert "CAPTURE_AUTHORITY_SECONDARY" in row["payload"]["reason"]
        assert row["payload"]["gaps"] == []
        assert row["payload"]["unit_gaps"] == []
    assert len(core.query_sanitizer_readiness(build_unit="unit-1", status="ready")["results"]) == 2

    only_na = publish_sanitizer(tmp_path / "only-skipped", receipts_mode="skipped_only")
    assert only_na.outputs["load.accepted_native"]["terminal_status"] == "NOT_APPLICABLE"
    assert only_na.outputs["build.units"]["terminal_status"] == "NOT_APPLICABLE"
    assert only_na.outputs["acceptance.publish_handoff"]["terminal_status"] == "NOT_APPLICABLE"
    only_na_outcomes = json.loads((only_na.handoff.parent / "outcomes.json").read_bytes())
    assert only_na_outcomes["coverage"] == {"disposition": "not_applicable", "gap_count": 0, "retry_required": False}
