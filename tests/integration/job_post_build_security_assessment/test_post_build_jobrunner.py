from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import struct

import pytest

from appsec_review.config import AppConfig, load_config
from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.job_post_build_security_assessment import build_job
from appsec_review.jobs.job_post_build_security_assessment.assessment import INFERENCE_PROPOSAL_SCHEMA
from appsec_review.observability import aggregate_run_metrics
from appsec_review.retrieval import RetrievalCore, write_manifest
from appsec_review.runtime import Job, JobRunner
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.capture_fakes import build_capture_toml
from tests.integration.conftest import write_isolated_repo_config

RUN_ID = "2026-10-08-9001"

BLOCKED_GAP = (
    "unit-blocked (projects/native/blocked): C/C++ analysis unavailable because the native "
    "build failed upstream in job_language_build (BLOCKED)"
)


def _elf64(path: Path, *, executable: bool = True) -> None:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    header = struct.pack(
        "<HHIQQQIHHHHHH", 2 if executable else 1, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0
    )
    stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16)
    path.write_bytes(ident + header + stack)


def _archive(path: Path) -> None:
    payload = b"object"
    header = (
        "member.o/".ljust(16)
        + "0".ljust(12)
        + "0".ljust(6)
        + "0".ljust(6)
        + "100644".ljust(8)
        + str(len(payload)).ljust(10)
        + "`\n"
    ).encode("ascii")
    path.write_bytes(b"!<arch>\n" + header + payload)


def _post_build_config(root: Path, *, model_enabled: bool = False) -> Path:
    import re

    cfg_root = root / "cfg"
    config = write_isolated_repo_config(
        cfg_root,
        runs_dir=(root / "runs").as_posix(),
        data_dir=(root / "data").as_posix(),
        metadata_dir=(root / "runs" / "metadata").as_posix(),
    )
    text = config.read_text(encoding="utf-8")
    model_flag = "true" if model_enabled else "false"
    text = re.sub(
        r"(\[jobs\.job_post_build_security_assessment\.settings\.model\]\r?\n(?:[^\[]*\n)*)",
        (
            "[jobs.job_post_build_security_assessment.settings.model]\n"
            f"enabled = {model_flag}\n"
            'provider = "fixture"\n'
            'model = "fixture"\n'
            'reasoning = "medium"\n'
            "max_input_tokens = 32000\n"
            "max_output_tokens = 1000\n"
            "timeout_seconds = 10\n"
            "retries = 0\n\n"
        ),
        text,
        count=1,
    )
    if build_capture_toml().strip() not in text:
        text = text.rstrip() + "\n\n" + build_capture_toml() + "\n"
    config.write_text(text, encoding="utf-8")
    return config


def _job(*, infer=None) -> Job:
    base = build_job(infer=infer) if infer is not None else build_job()
    return replace(
        base,
        consumes=tuple(
            item if item.job == "job_cpp_compiled_analysis" else replace(item, optional=True)
            for item in base.consumes
        ),
    )


def _manifest_from_result(run_root: Path, outcome: dict) -> Path:
    rel = outcome["result"]["outputs"]["publication.publish_handoff"]["index_manifest"]["path"]
    return run_root / rel


def _accepted_cpp_fixture(
    tmp_path: Path,
    *,
    colliding_object_names: bool = False,
    worker_config: AppConfig | None = None,
    blocked_case: bool = False,
) -> tuple[Path, Path]:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    (run_root / "jobs").mkdir(parents=True, exist_ok=True)
    (run_root / "data" / "configuration").mkdir(parents=True, exist_ok=True)
    (run_root / "data" / "logs").mkdir(parents=True, exist_ok=True)
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)

    attempt = run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0001"
    for art in ARTIFACTS_BY_JOB["job_cpp_compiled_analysis"]:
        (attempt / "out" / art.name).mkdir(parents=True, exist_ok=True)

    case_root = attempt / "out" / "cpp_case_material" / "unit-a"
    (case_root / "build").mkdir(parents=True, exist_ok=True)
    (case_root / "source").mkdir(parents=True, exist_ok=True)
    source = case_root / "source" / "main.cpp"
    source.write_text("int main(){return 0;}\n", encoding="utf-8")
    binary = case_root / "build" / "app"
    _elf64(binary)
    object_file = case_root / "build" / "app.o"
    _elf64(object_file, executable=False)
    archive = case_root / "build" / "libapp.a"
    _archive(archive)
    link_dir = case_root / "build" / "CMakeFiles" / "app.dir"
    link_dir.mkdir(parents=True, exist_ok=True)
    archive_inputs = str(object_file)
    if colliding_object_names:
        for directory in ("variant_alpha", "variant_beta"):
            duplicate = case_root / "build" / directory / "profile.cpp.o"
            duplicate.parent.mkdir(parents=True, exist_ok=True)
            _elf64(duplicate, executable=False)
            archive_inputs += f" {duplicate}"
    (link_dir / "link.txt").write_text(
        f"llvm-ar rcs {archive} {archive_inputs}\nclang++ {object_file} -Wl,-z,relro,-z,now -pie -o {binary}\n",
        encoding="utf-8",
    )
    (case_root / "analysis" / "binary").mkdir(parents=True, exist_ok=True)
    records_payload = [
        {
            "path": "build/app",
            "kind": "executable",
            "sha256": file_sha256(binary),
            "symbols": ["main T 0 1"],
            "metadata": "ELF fixture metadata",
        }
    ]
    (case_root / "analysis" / "binary" / "records.json").write_text(
        json.dumps(records_payload), encoding="utf-8"
    )
    atomic_json(attempt / "out" / "cpp_binary_symbols" / "unit-a.json", records_payload)
    exact = [
        "clang++",
        "-c",
        str(source),
        "-o",
        "app.o",
        "-fstack-protector-strong",
        "-fPIE",
        "-DAPI_TOKEN=super-secret",
    ]
    (case_root / "build" / "compile_commands.json").write_text(
        json.dumps([{"directory": str(case_root / "build"), "file": str(source), "arguments": exact}]),
        encoding="utf-8",
    )

    outputs: dict = {
        "catalog.projects": {
            "projects": {
                "unit-a": {
                    "terminal_status": "SUCCEEDED",
                    "mapping": {"root": "projects/cpp/case-001", "build_system": "cmake"},
                    "outputs": [
                        {
                            "path": "build/app",
                            "kind": "executable",
                            "sha256": file_sha256(binary),
                            "size_bytes": binary.stat().st_size,
                        },
                        {
                            "path": "build/app.o",
                            "kind": "object",
                            "sha256": file_sha256(object_file),
                            "size_bytes": object_file.stat().st_size,
                        },
                        {
                            "path": "build/libapp.a",
                            "kind": "library",
                            "sha256": file_sha256(archive),
                            "size_bytes": archive.stat().st_size,
                        },
                    ],
                    "image_id": "sha256:" + "1" * 64,
                }
            }
        }
    }
    if blocked_case:
        outputs["catalog.projects"]["projects"]["unit-blocked"] = {
            "terminal_status": "COMPLETED_WITH_GAPS",
            "gaps": [BLOCKED_GAP],
        }
        atomic_json(
            attempt / "out" / "cpp_blocked_branches" / "unit-blocked.json",
            {"gaps": [BLOCKED_GAP]},
        )

    # Ensure placeholder files exist for non-empty required CPP artifacts
    for art_name, fname, payload in (
        ("clang_ast", "unit-a.json", {"kind": "TranslationUnitDecl", "inner": []}),
        ("llvm_ir", "unit-a.ll", "; fixture\n"),
        ("infer_observations", "unit-a.json", {"observations": []}),
    ):
        dest = attempt / "out" / art_name / fname
        if fname.endswith(".json"):
            atomic_json(dest, payload)
        else:
            dest.write_text(str(payload), encoding="utf-8")

    import sqlite3

    shard = attempt / "out" / "cpp_build_graph" / "unit-a.sqlite"
    with sqlite3.connect(shard) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")

    fixture_config = worker_config or load_config(_post_build_config(tmp_path))
    JobRunner(fixture_config)._bind_configuration(run_root)

    manifest_path = attempt / "out" / "cpp_plan_and_summary" / "index-manifest.json"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot="snapshot",
        target_root=target,
        indexes=(),
    )
    manifest_artifact = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
    }
    outputs["acceptance.publish_handoff"] = {"index_manifest": manifest_artifact}
    atomic_json(
        attempt / "out" / "cpp_plan_and_summary" / "summary.json",
        {"schema": "appsec-review/cpp-compiled-analysis/1", "projects": 1},
    )
    result = {
        "schema": "appsec-review/unit-execution/2",
        "status": "SUCCEEDED",
        "steps": {},
        "units": {},
        "outputs": outputs,
        "failed_units": [],
        "skipped_units": [],
    }
    atomic_json(attempt / "result.json", result)
    (attempt / "gaps.jsonl").write_text("", encoding="utf-8")
    write_instance_status(
        attempt,
        run_id=RUN_ID,
        job_id="job_cpp_compiled_analysis",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        started_at="2026-10-08T00:00:00Z",
        completed_at="2026-10-08T00:00:01Z",
        duration_ms=1,
        source_fingerprint="snapshot",
    )
    flip_current_symlink(attempt.parent, "attempt_0001")
    return runs, target


def _context_inference(request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
    assert request.schema == INFERENCE_PROPOSAL_SCHEMA
    assert (request.provider, request.model) == ("fixture", "fixture") and timeout_seconds == 10
    assert request.guidance and request.summary["schema"] == "appsec-review/build-security-inference-request/1"
    action = request.summary["actions"][0]
    artifact = request.summary["artifacts"][0]
    return ModelResult(
        {
            "schema": INFERENCE_PROPOSAL_SCHEMA,
            "observations": [
                {
                    "claim": "stack protection is missing",
                    "check_id": "gnu.stack_protector",
                    "evidence_ids": [action["build_action_id"]],
                },
                {
                    "claim": "the non-PIE executable contradicts release posture",
                    "check_id": "elf.pie",
                    "evidence_ids": [artifact["sha256"]],
                },
            ]
        },
        input_tokens=21,
        output_tokens=8,
        cache_tokens=3,
    )


def test_job_consumes_accepted_handoff_logs_gaps_and_reuses_immutable_shards(tmp_path: Path) -> None:
    config = load_config(_post_build_config(tmp_path))
    runs, target = _accepted_cpp_fixture(tmp_path, worker_config=config)
    runner, job = JobRunner(config), _job()
    first = runner.run(job, run_id=RUN_ID, target_root=target, source_fingerprint="snapshot")
    assert first["status"]["status"] == "COMPLETED_WITH_GAPS"

    attempt_1 = Path(first["attempt_root"])
    protected = list(attempt_1.rglob("protected-commands/*.json"))
    assert any("super-secret" in item.read_text(encoding="utf-8") for item in protected)

    log_path = runs / RUN_ID / "data" / "logs" / "pipeline.jsonl"
    assert "super-secret" not in log_path.read_text(encoding="utf-8")
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert any(item["event_type"] == "BUILD_COMMAND_PROVENANCE_CAPTURED" for item in events)
    assert any(item["event_type"] == "BUILD_SECURITY_CHECKS_COMPLETED" for item in events)
    assert any(item["event_type"] == "BUILD_SECURITY_INFERENCE_COMPLETED" for item in events)
    assert any(item["event_type"] == "POST_BUILD_SECURITY_ASSESSMENT_COMPLETED" for item in events)

    inspection = first["result"]["outputs"]["inspection.native_units"]["projects"]["unit-a"]["records"][0]
    assert inspection["pinned_tool_observation"]["tool"].startswith("tool-native-cpp:1.0.0")
    assert inspection["symbols"]["defined_names"] == ["main"]

    metrics = aggregate_run_metrics(runs / RUN_ID)
    assert metrics["event_counts"]["TASK_STARTED"] >= 7
    assert metrics["domain_counts"]["inspected_count"] == 3
    assert metrics["domain_counts"]["check_count"] > 0

    second = runner.run(
        job,
        run_id=RUN_ID,
        target_root=target,
        source_fingerprint="snapshot",
    )
    reused = second["result"]["outputs"]["index.native_units"]["projects"]
    assert len(reused) == 1
    manifest_file = _manifest_from_result(runs / RUN_ID, second)
    assert "attempt_0002" in manifest_file.as_posix()

    core = RetrievalCore(runs, RUN_ID, manifest_path=manifest_file)
    library = core.find(name="libapp.a", indexes=("build_security",))["results"][0]
    membership = core.trace(identity=library["identity"], relations=("CONTAINS",), depth=1)
    assert membership["results"] and all(item["exact"] for item in membership["results"])
    object_entity = core.find(name="app.o", indexes=("build_security",))["results"][0]
    linked = core.trace(identity=object_entity["identity"], relations=("LINKS_INTO",), depth=1)
    assert linked["results"] and all(item["exact"] for item in linked["results"])


def test_index_resolves_colliding_object_basenames_by_build_relative_path(tmp_path: Path) -> None:
    config = load_config(_post_build_config(tmp_path))
    runs, target = _accepted_cpp_fixture(tmp_path, colliding_object_names=True, worker_config=config)
    result = JobRunner(config).run(
        _job(), run_id=RUN_ID, target_root=target, source_fingerprint="snapshot"
    )
    assert result["status"]["status"] == "COMPLETED_WITH_GAPS"

    core = RetrievalCore(runs, RUN_ID, manifest_path=_manifest_from_result(runs / RUN_ID, result))
    duplicates = core.find(name="profile.cpp.o", indexes=("build_security",))["results"]
    assert len(duplicates) == 2
    links = [
        core.trace(identity=item["identity"], relations=("LINKS_INTO",), depth=1)
        for item in duplicates
    ]
    assert all(len(value["results"]) == 1 for value in links)
    assert {value["results"][0]["target_id"] for value in links} == {
        core.find(name="libapp.a", indexes=("build_security",))["results"][0]["identity"]
    }


def test_job_rejects_target_drift_after_cpp_acceptance(tmp_path: Path) -> None:
    config = load_config(_post_build_config(tmp_path))
    runs, target = _accepted_cpp_fixture(tmp_path, worker_config=config)
    with pytest.raises((RuntimeError, ValueError), match="post-build target snapshot differs from accepted build"):
        JobRunner(config).run(
            _job(),
            run_id=RUN_ID,
            target_root=target,
            source_fingerprint="changed-after-cpp-acceptance",
        )
    receipt = json.loads(
        (
            runs
            / RUN_ID
            / "jobs"
            / "job_post_build_security_assessment"
            / "default"
            / "attempt_0001"
            / "status.json"
        ).read_text(encoding="utf-8")
    )
    assert (receipt.get("status") or receipt.get("terminal_status")) == "FAILED"
    assert not (
        runs / RUN_ID / "jobs" / "job_post_build_security_assessment" / "default" / "current"
    ).exists()


def test_a_case_whose_build_was_blocked_upstream_completes_with_gaps_and_no_model_call(
    tmp_path: Path,
) -> None:
    config = load_config(_post_build_config(tmp_path, model_enabled=True))
    runs, target = _accepted_cpp_fixture(tmp_path, blocked_case=True, worker_config=config)
    outcome = JobRunner(config).run(
        _job(infer=_context_inference),
        run_id=RUN_ID,
        target_root=target,
        source_fingerprint="snapshot",
    )
    assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS"
    outputs = outcome["result"]["outputs"]
    run_root = runs / RUN_ID
    expected_blocked_status = {
        "provenance": "COMPLETED_WITH_GAPS",
        "inspection": "SUCCEEDED",
        "deterministic": "SUCCEEDED",
        "inference": "COMPLETED_WITH_GAPS",
    }
    for stage, expected_status in expected_blocked_status.items():
        blocked = outputs[f"{stage}.native_units"]["projects"]["unit-blocked"]
        assert blocked["terminal_status"] == expected_status, stage
        assert file_sha256(run_root / blocked["artifact"]["path"]) == blocked["artifact"]["sha256"], stage
    provenance = outputs["provenance.native_units"]["projects"]["unit-blocked"]
    assert provenance["actions"] == [] and provenance["artifacts"] == [] and provenance["gaps"] == [BLOCKED_GAP]
    inference = outputs["inference.native_units"]["projects"]["unit-blocked"]
    assert inference["model_calls"] == 0 and inference["observations"] == []
    assert any("inference was not run" in gap for gap in inference["gaps"])
    assert outputs["inference.native_units"]["projects"]["unit-a"]["model_calls"] == 1


def test_bounded_inference_records_tokens_and_validates_observations(tmp_path: Path) -> None:
    config = load_config(_post_build_config(tmp_path, model_enabled=True))
    runs, target = _accepted_cpp_fixture(tmp_path, worker_config=config)
    outcome = JobRunner(config).run(
        _job(infer=_context_inference),
        run_id=RUN_ID,
        target_root=target,
        source_fingerprint="snapshot",
    )
    inference = outcome["result"]["outputs"]["inference.native_units"]["projects"]["unit-a"]
    assert inference["model_calls"] == 1
    assert inference["confirmed_count"] == 1 and inference["refuted_count"] == 1
    assert {item["validation"] for item in inference["observations"]} == {"CONFIRMED", "REFUTED"}
    metrics = aggregate_run_metrics(runs / RUN_ID)
    assert metrics["model_tokens"] == {"cache_tokens": 3, "input_tokens": 21, "output_tokens": 8}
    assert metrics["domain_counts"]["confirmed_count"] == 1
    assert metrics["domain_counts"]["refuted_count"] == 1
