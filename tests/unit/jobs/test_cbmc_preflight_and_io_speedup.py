"""Focused unit tests for Wave-9 Chunk 26:
- Pre-container / pre-staging C++ standard & compile preflight rejection.
- validation_scope mode+stat-guarded single-hash reuse and tamper fail-closed checks.
- Zero-copy os.link read-only source staging with copyfile fallback.
- Cross-build-unit deduplication of identical (source_sha256, normalized_compile_flags) CBMC checks
  and deduplicated gap publication across CBMC_PLAN, CBMC_RESULTS, CBMC_COVERAGE, and CBMC_SUMMARY.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, replace
import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.cbmc import CbmcSettings
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.artifacts import (
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    STATIC_TOOL_OBSERVATIONS,
)
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_cbmc_analysis import analysis as analysis_mod
from appsec_review.jobs.job_cbmc_analysis import job as cbmc_job
from appsec_review.jobs.job_cbmc_analysis.analysis import (
    Analysis,
    _artifact_identity,
    _observed_file_digest,
    _verified_file_digest,
    _verify_artifact_identity,
    stage_source,
)
from appsec_review.jobs.job_cbmc_analysis.job import build_job
from appsec_review.jobs.job_cbmc_analysis.protocol import (
    CompileRejected,
    compile_argv,
    preflight_compile_row,
)
from appsec_review.retrieval import (
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.review.bounded_analysis import BoundedAnalysisContext
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import ArtifactIntegrityError, atomic as atomic_mod
from appsec_review.storage import atomic_json, file_sha256, run_artifact
from appsec_review.storage import validation as val_mod
from appsec_review.storage.validation import validation_scope
from tests.capture_fakes import build_capture_toml
from tests.host_pins_support import write_host_pins
from tests.release_support import write_release

IMAGE = "sha256:" + "c" * 64
SNAPSHOT = "f" * 64


def _settings(**overrides: Any) -> CbmcSettings:
    return CbmcSettings(image_id=IMAGE, **{"enabled": True, **overrides})


def _goto_functions_text(fn_name: str, *, container_file: str, start_line: int = 1, end_line: int = 4) -> bytes:
    sep = "^" * 44
    lines = [
        "Reading GOTO program from '/inputs/unit.goto'",
        sep,
        "",
        f"{fn_name} /* {fn_name} */",
        f"        // 0 file {container_file} line {start_line} function {fn_name}",
        "        SKIP",
        f"        // 1 file {container_file} line {end_line} function {fn_name}",
        "        END_FUNCTION",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _cbmc_json_outcome(
    fn_name: str,
    *,
    container_file: str,
    line: int = 2,
    failure: bool = False,
) -> tuple[int, list[dict[str, Any]]]:
    if failure:
        return 10, [
            {
                "result": [
                    {
                        "property": f"{fn_name}.pointer_dereference.1",
                        "description": "dereference failure: pointer NULL",
                        "status": "FAILURE",
                        "sourceLocation": {"file": container_file, "line": str(line)},
                        "trace": [
                            {
                                "stepType": "assignment",
                                "lhs": "p",
                                "value": "NULL",
                                "sourceLocation": {"file": container_file, "line": str(line)},
                            },
                            {
                                "stepType": "failure",
                                "sourceLocation": {"file": container_file, "line": str(line)},
                            },
                        ],
                    }
                ]
            },
            {"cProverStatus": "failure"},
        ]
    return 0, [
        {
            "result": [
                {
                    "property": f"{fn_name}.pointer_dereference.1",
                    "description": "dereference check",
                    "status": "SUCCESS",
                    "sourceLocation": {"file": container_file, "line": str(line)},
                }
            ]
        },
        {"cProverStatus": "success"},
    ]


class _SourceAwareFakeExecutor:
    def __init__(self, run_root: Path, *, fn_by_source: dict[str, tuple[str, bool]]) -> None:
        self.run_root = run_root
        self.fn_by_source = fn_by_source
        self.requests: list[Any] = []
        self._goto_source_by_path: dict[Path, str] = {}

    def execute(self, request: Any) -> ExecutionResult:
        self.requests.append(request)
        cmd = request.argv[4]
        if cmd == "/usr/bin/goto-cc":
            src_arg = request.argv[-3]
            goto_out = request.scratch_root / "unit.goto"
            goto_out.write_bytes(f"GOTO:{src_arg}".encode("utf-8") * 64)
            self._goto_source_by_path[goto_out.resolve()] = src_arg
            code, payload = 0, b""
        elif cmd == "/usr/bin/goto-instrument":
            mounted_goto = request.extra_mounts[0].source.resolve()
            src_arg = self._goto_source_by_path[mounted_goto]
            fn_name, _fail = self._lookup(src_arg)
            code, payload = 0, _goto_functions_text(fn_name, container_file=src_arg)
        else:
            mounted_goto = request.extra_mounts[0].source.resolve()
            src_arg = self._goto_source_by_path[mounted_goto]
            fn_name, fail = self._lookup(src_arg)
            code, doc = _cbmc_json_outcome(fn_name, container_file=src_arg, line=2, failure=fail)
            payload = json.dumps(doc).encode("utf-8")

        stdout = request.scratch_root / "stdout.bin"
        stderr = request.scratch_root / "stderr.bin"
        receipt = request.scratch_root / "execution.json"
        stdout.write_bytes(payload)
        stderr.write_bytes(b"")
        receipt.write_text(json.dumps({"argv": list(request.argv), "exit_code": code}), encoding="utf-8")
        rel = lambda p: p.relative_to(self.run_root).as_posix()
        return ExecutionResult(
            "appsec-review/container-execution/1",
            "tool-cbmc",
            "fixture",
            IMAGE,
            IMAGE,
            "argv",
            (),
            {},
            "start",
            "end",
            code,
            False,
            False,
            False,
            False,
            rel(stdout),
            rel(stderr),
            rel(receipt),
        )

    def _lookup(self, container_src: str) -> tuple[str, bool]:
        for suffix, spec in self.fn_by_source.items():
            if container_src.endswith(suffix):
                return spec
        return ("default_fn", False)


@pytest.mark.parametrize(
    "args",
    [
        ["clang++", "-std=gnu++17", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-std=c++17", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-std=c++20", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-std=gnu++23", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "--std=c++17", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-std", "gnu++17", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-c", "/target/source/app/src/api.cpp"],
    ],
    ids=["gnu++17", "c++17", "c++20", "gnu++23", "double-dash-c++17", "split-std-gnu++17", "unflagged-cpp"],
)
def test_preflight_rejects_modern_cpp_before_staging_or_container_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    for ok_args in (
        ["clang++", "-std=c++98", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "--std=gnu++03", "-c", "/target/source/app/src/api.cpp"],
        ["clang++", "-std", "c++03", "-c", "/target/source/app/src/api.cpp"],
    ):
        argv, _ = compile_argv({"file": "/target/source/app/src/api.cpp", "arguments": ok_args})
        assert argv[0] == "/usr/bin/goto-cc"

    with pytest.raises(CompileRejected):
        preflight_compile_row({"file": "/target/source/app/src/api.cpp", "arguments": args}, project_root=".")

    run_root = tmp_path / "run"
    case_root = run_root / "data/cpp/projects/case"
    cpp_file = case_root / "source/app/src/api.cpp"
    cpp_file.parent.mkdir(parents=True)
    cpp_file.write_text("int api_call(int *p) {\n  return *p;\n}\n", encoding="utf-8")
    accepted_file = {
        "target_path": "app/src/api.cpp",
        "scratch_path": "source/app/src/api.cpp",
        "sha256": file_sha256(cpp_file),
    }
    db_path = case_root / "build/compile_commands.json"
    db_path.parent.mkdir(parents=True)
    row = {"file": "/target/source/app/src/api.cpp", "arguments": args}
    atomic_json(db_path, [row])
    db_ref = run_artifact(run_root, db_path)
    scope = IndexScope(
        "cpp-scope-modern",
        "case",
        "cpp:.",
        ".",
        SNAPSHOT,
        case_root,
        (accepted_file,),
        ({"target_path": "app/src/api.cpp", "arguments": args},),
        db_ref,
        {"app/src/api.cpp": accepted_file},
    )

    manifest_path = run_root / "data/indices/manifests/input.json"
    write_manifest(manifest_path, run_id="run", target_snapshot=SNAPSHOT, target_root=case_root, indexes=[])
    manifest_ref = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_path)}

    job_ns = SimpleNamespace(
        run_root=run_root,
        repository_root=tmp_path,
        attempt_root=run_root / "jobs/job_cbmc_analysis/default/attempt_0001",
        run_id="run",
        attempt_id="attempt_0001",
        source_fingerprint="none",
        evidence_target_snapshot=SNAPSHOT,
        input_manifest_path=manifest_path,
        input_manifest_sha256=manifest_ref["sha256"],
        config=SimpleNamespace(settings=asdict(_settings())),
        events=SimpleNamespace(write=lambda *_a, **_kw: None),
    )
    unit_ns = SimpleNamespace(job=job_ns, unit_id="analyze.bounded_checks")
    monkeypatch.setattr(cbmc_job, "_accepted_cpp_scopes_for_snapshot", lambda *_a, **_kw: ([scope], {}))

    stage_calls: list[Path] = []
    real_stage = cbmc_job.stage_source

    def spy_stage(*s_args: Any, **s_kwargs: Any) -> Any:
        stage_calls.append(Path(s_args[1]))
        return real_stage(*s_args, **s_kwargs)

    monkeypatch.setattr(cbmc_job, "stage_source", spy_stage)
    executor = _SourceAwareFakeExecutor(run_root, fn_by_source={})

    plan_doc = {
        "schema": "appsec-review/cbmc-plan/1",
        "target_snapshot": SNAPSHOT,
        "input_manifest": manifest_ref,
        "work": [
            {
                "scope_id": scope.scope_id,
                "case_id": scope.case_id,
                "compile_database": dict(db_ref),
                "row": row,
                "seeds": [
                    {
                        "path": "app/src/api.cpp",
                        "start_line": 2,
                        "end_line": 2,
                        "rank": 0,
                        "observation_ids": ["asr:tool_observation:" + "1" * 64],
                    }
                ],
            }
        ],
        "omitted": {"scopes": 0, "translation_units": 0, "seeds": 0},
        "gaps": [],
        "eligible_scopes": 1,
    }
    analyzed = cbmc_job.analyze(unit_ns, plan_doc, _settings(), executor_factory=lambda *_: executor)
    assert stage_calls == []
    assert executor.requests == []
    assert len(analyzed["results"]) == 1
    assert analyzed["results"][0]["judgment"] == "not_attempted"
    assert analyzed["results"][0]["gaps"] == ["CompileRejected"]
    assert analyzed["source_artifacts"] == []


def _build_overlapping_cmake_harness(
    tmp_path: Path,
    *,
    max_translation_units: int = 8,
    duplicate_intra_scope_target: bool = False,
) -> SimpleNamespace:
    write_release(
        tmp_path,
        (
            "job_cpp_compiled_analysis",
            "job_evidence_collection",
            "job_cbmc_analysis",
            "job_clang_static_analysis",
        ),
    )
    cfg = _settings(max_translation_units=max_translation_units, unwind_limits=(8,))
    config_path = tmp_path / "appsec-review.toml"
    config_path.write_text(
        '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n'
        + build_capture_toml()
        + '\n[review_policy.releases]\nplatform = "fixture-1"\nvalidation = "fixture-1"\n'
        '[jobs.job_cpp_compiled_analysis]\nname = "fixture_cpp"\n'
        '[jobs.job_cpp_compiled_analysis.settings]\nlane = "cpp"\n'
        '[jobs.job_cpp_compiled_analysis.steps.prepare]\n'
        '[jobs.job_evidence_collection]\nname = "fixture_sast"\n'
        '[jobs.job_clang_static_analysis]\nname = "fixture_clang"\n'
        '[jobs.job_cbmc_analysis]\nname = "cbmc_analysis"\n'
        f'[jobs.job_cbmc_analysis.settings]\nenabled = true\ntag = "{cfg.tag}"\n'
        f'max_translation_units = {max_translation_units}\n'
        'unwind_limits = [8]\n'
        '[jobs.job_cbmc_analysis.steps.load.tasks.accepted_inputs]\n'
        '[jobs.job_cbmc_analysis.steps.analyze.tasks.bounded_checks]\n'
        '[jobs.job_cbmc_analysis.steps.acceptance.tasks.publish_handoff]\n',
        encoding="utf-8",
    )
    pins = write_host_pins(tmp_path / "host-pins.toml", images={cfg.tag: IMAGE})
    config = load_config(config_path, host_pins=pins)
    runner = JobRunner(config)

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    source_bodies = {
        "app/include/util.h": "int parse_frame(int *p);\n",
        "app/src/api.cpp": "int api_entry(int *p) {\n  return *p;\n}\n",
        "app/src/util.c": '#include "util.h"\nint parse_frame(int *p) {\n  return *p;\n}\n',
        "src/extra_root.c": "int root_check(int x) {\n  return x + 1;\n}\n",
    }
    file_hashes: dict[str, str] = {}

    def cpp_catalog(unit: Any) -> dict[str, Any]:
        root = unit.job.run_root
        artifacts: list[dict[str, Any]] = []

        # Unit A: root="." (mirrors build-unit-b9c931fa551e02bd12b2 in 2026-12-15-0001)
        case_a = unit.job.output_dir(CPP_CASE_MATERIAL) / "build-unit-b9c931"
        (case_a / "sysroot/usr/include").mkdir(parents=True, exist_ok=True)
        (case_a / "sysroot/.sysroot-sha256").write_text("a" * 64 + "\n", encoding="utf-8")
        files_a: list[dict[str, Any]] = []
        for rel, body in sorted(source_bodies.items()):
            f_path = case_a / "source" / rel
            f_path.parent.mkdir(parents=True, exist_ok=True)
            f_path.write_text(body, encoding="utf-8")
            sha = file_sha256(f_path)
            file_hashes[rel] = sha
            files_a.append({"target_path": rel, "scratch_path": f"source/{rel}", "sha256": sha})
            artifacts.append(run_artifact(root, f_path))
        cmds_a = [
            {
                "target_path": "app/src/api.cpp",
                "directory": "/scratch/source",
                "arguments": [
                    "clang++",
                    "-std=gnu++17",
                    "-I/scratch/source/app/include",
                    "-c",
                    "/scratch/source/app/src/api.cpp",
                    "-o",
                    "CMakeFiles/root_app.dir/app/src/api.cpp.o",
                ],
            },
            {
                "target_path": "app/src/util.c",
                "directory": "/scratch/source",
                "arguments": [
                    "clang",
                    "-I/scratch/source/app/include",
                    "-DNDEBUG",
                    "-std=gnu11",
                    "-Wall",
                    "-c",
                    "/scratch/source/app/src/util.c",
                    "-o",
                    "CMakeFiles/root_app.dir/app/src/util.c.o",
                ],
            },
            {
                "target_path": "src/extra_root.c",
                "directory": "/scratch/source",
                "arguments": [
                    "clang",
                    "-DNDEBUG",
                    "-std=gnu11",
                    "-c",
                    "/scratch/source/src/extra_root.c",
                    "-o",
                    "CMakeFiles/root_app.dir/src/extra_root.c.o",
                ],
            },
        ]
        if duplicate_intra_scope_target:
            cmds_a.append(
                {
                    "target_path": "app/src/util.c",
                    "directory": "/scratch/source",
                    "arguments": [
                        "clang",
                        "-I/scratch/source/app/include",
                        "-DNDEBUG",
                        "-std=gnu11",
                        "-Wextra",
                        "-c",
                        "/scratch/source/app/src/util.c",
                        "-o",
                        "CMakeFiles/root_tests.dir/app/src/util.c.o",
                    ],
                }
            )
        db_a = case_a / "compile-commands.json"
        atomic_json(db_a, cmds_a)
        artifacts.append(run_artifact(root, db_a))

        # Unit B: nested root="app" (mirrors build-unit-2ece1c31f2ab1c2983b1 in 2026-12-15-0001)
        # Note distinct .sysroot-sha256 just like live 2026-12-15-0001!
        case_b = unit.job.output_dir(CPP_CASE_MATERIAL) / "build-unit-2ece1c"
        (case_b / "sysroot/usr/include").mkdir(parents=True, exist_ok=True)
        (case_b / "sysroot/.sysroot-sha256").write_text("b" * 64 + "\n", encoding="utf-8")
        files_b: list[dict[str, Any]] = []
        for rel in ("app/include/util.h", "app/src/api.cpp", "app/src/util.c"):
            sub_rel = rel.removeprefix("app/")
            f_path = case_b / "source" / sub_rel
            f_path.parent.mkdir(parents=True, exist_ok=True)
            f_path.write_text(source_bodies[rel], encoding="utf-8")
            files_b.append({"target_path": rel, "scratch_path": f"source/{sub_rel}", "sha256": file_hashes[rel]})
            artifacts.append(run_artifact(root, f_path))
        cmds_b = [
            {
                "target_path": "app/src/api.cpp",
                "directory": "/scratch/source",
                "arguments": [
                    "clang++",
                    "-std=gnu++17",
                    "-I",
                    "/scratch/source/include",
                    "-c",
                    "/scratch/source/src/api.cpp",
                    "-o",
                    "CMakeFiles/sub_app.dir/src/api.cpp.o",
                ],
            },
            {
                "target_path": "app/src/util.c",
                "directory": "/scratch/source",
                "arguments": [
                    "clang",
                    "-I",
                    "/scratch/source/include",
                    "-D",
                    "NDEBUG",
                    "-std=gnu11",
                    "-Wpedantic",
                    "-c",
                    "/scratch/source/src/util.c",
                    "-o",
                    "CMakeFiles/sub_app.dir/src/util.c.o",
                ],
            },
        ]
        db_b = case_b / "compile-commands.json"
        atomic_json(db_b, cmds_b)
        artifacts.append(run_artifact(root, db_b))

        projects = {
            "build-unit-b9c931": {
                "terminal_status": "SUCCEEDED",
                "compile_commands": cmds_a,
                "compile_database": run_artifact(root, db_a),
                "mapping": {
                    "project_id": "cpp:.",
                    "root": ".",
                    "case_snapshot": SNAPSHOT,
                    "files": files_a,
                },
            },
            "build-unit-2ece1c": {
                "terminal_status": "SUCCEEDED",
                "compile_commands": cmds_b,
                "compile_database": run_artifact(root, db_b),
                "mapping": {
                    "project_id": "cpp:app",
                    "root": "app",
                    "case_snapshot": SNAPSHOT,
                    "files": files_b,
                },
            },
        }
        return {"projects": projects, "artifacts": artifacts}

    def cpp_publish(unit: Any) -> dict[str, Any]:
        root = unit.job.run_root
        summary = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "summary.json")
        atomic_json(summary, {"schema": "appsec-review/cpp-compiled-analysis/2"})
        manifest = unit.job.output_file(CPP_PLAN_AND_SUMMARY, "cpp.json")
        write_manifest(manifest, run_id=unit.job.run_id, target_snapshot=SNAPSHOT, target_root=target_dir, indexes=[])
        return {"artifact": run_artifact(root, summary), "index_manifest": run_artifact(root, manifest)}

    cpp_job_def = Job(
        "job_cpp_compiled_analysis",
        "fixture_cpp",
        lambda _: {},
        units=(
            Unit("catalog.projects", cpp_catalog),
            Unit("acceptance.publish_handoff", cpp_publish, ("catalog.projects",)),
        ),
        produces=(CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL),
        target_access=TargetAccess.CHECKOUT,
    )
    accepted_cpp = runner.run(cpp_job_def, target_root=target_dir, source_fingerprint=SNAPSHOT)
    run_id = accepted_cpp["status"]["run_id"]

    obs_ids = {
        "api": "asr:tool_observation:" + "1" * 64,
        "util": "asr:tool_observation:" + "2" * 64,
        "extra": "asr:tool_observation:" + "3" * 64,
    }

    def sast_publish(unit: Any) -> dict[str, Any]:
        root = unit.job.run_root
        shard = unit.job.open_sqlite_output(STATIC_TOOL_OBSERVATIONS, "seeds.sqlite")
        builder = IndexBuilder(
            shard, name="observations", fingerprint="a" * 64, target_snapshot=SNAPSHOT, shard_id="seeds"
        )
        seed_specs = [
            (obs_ids["util"], "app/src/util.c", "critical", 2),
            (obs_ids["extra"], "src/extra_root.c", "high", 2),
            (obs_ids["api"], "app/src/api.cpp", "high", 2),
        ]
        for oid, rel_path, sev, line_no in seed_specs:
            loc = SourceLocation(
                SNAPSHOT,
                rel_path,
                file_hashes[rel_path],
                0,
                16,
                line_no,
                line_no,
                1,
                1,
                producer_location={},
                mapping_method="fixture",
                confidence=1.0,
            )
            builder.add_entity(
                EntityRecord(
                    LogicalIdentity.parse(oid),
                    f"seed-{rel_path}",
                    "nullPointer",
                    "seeded finding",
                    {
                        "tool_id": "tool-cppcheck",
                        "category": "source_sast",
                        "native_rule_id": "nullPointer",
                        "native_severity": sev,
                    },
                    loc,
                )
            )
        digest = builder.build()
        idx = IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            digest,
            "a" * 64,
            shard.relative_to(root).as_posix(),
            {"job": "job_evidence_collection"},
            (),
            "seeds",
        )
        manifest = unit.unit_root / "sast.json"
        write_manifest(manifest, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_dir, indexes=[idx])
        return {"index_manifest": run_artifact(root, manifest)}

    sast_job_def = Job(
        "job_evidence_collection",
        "fixture_sast",
        lambda _: {},
        units=(Unit("evidence_publication.publish", sast_publish),),
        produces=(STATIC_TOOL_OBSERVATIONS,),
    )
    runner.run(sast_job_def, run_id=run_id, target_root=target_dir, source_fingerprint=SNAPSHOT)
    for stub_id in ("job_target_catalog", "job_codeql_analysis", "job_clang_static_analysis"):
        runner.run(Job(stub_id, "fixture", lambda _: {}, units=(Unit("noop", lambda _: {}),)), run_id=run_id)

    run_root = config.runtime.runs_dir / run_id
    executor = _SourceAwareFakeExecutor(
        run_root,
        fn_by_source={
            "util.c": ("parse_frame", True),
            "extra_root.c": ("root_check", False),
        },
    )
    job = build_job(executor_factory=lambda *_: executor)
    claim = runner.begin_attempt(job, run_id=run_id)
    return SimpleNamespace(
        runner=runner,
        job=job,
        claim=claim,
        executor=executor,
        root=run_root,
        obs_ids=obs_ids,
        file_hashes=file_hashes,
    )


def test_validation_scope_reuses_single_hash_and_fails_closed_on_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    harness = _build_overlapping_cmake_harness(tmp_path)
    run_root = harness.root

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, analysis_mod, cbmc_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    for unit_def in harness.job.units:
        harness.runner.execute_or_reuse_unit(harness.job, harness.claim, unit_def.unit_id)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"

    outputs = accepted["result"]["outputs"]
    plan_file = (run_root / outputs["load.accepted_inputs"]["artifact"]["path"]).resolve()
    analysis_file = (run_root / outputs["analyze.bounded_checks"]["artifact"]["path"]).resolve()
    summary_file = (run_root / outputs["acceptance.publish_handoff"]["artifact"]["path"]).resolve()
    manifest_file = (run_root / outputs["acceptance.publish_handoff"]["index_manifest"]["path"]).resolve()

    # Inside a validation_scope, repeated verification & observation hash each immutable artifact once!
    results_shard = next(
        (run_root / s["relative_path"]).resolve()
        for s in json.loads(manifest_file.read_bytes())["indexes"]
        if str(s.get("shard_id", "")).startswith("cbmc-results-")
    )
    results_sha = real_sha(results_shard)
    summary_ref = outputs["acceptance.publish_handoff"]["artifact"]

    with validation_scope(run_root):
        hash_calls.clear()
        assert _verified_file_digest(run_root, results_shard, results_sha) == results_sha
        assert _verified_file_digest(run_root, results_shard, results_sha) == results_sha
        assert _observed_file_digest(run_root, results_shard) == results_sha
        assert _artifact_identity(run_root, results_shard)["sha256"] == results_sha
        assert _verify_artifact_identity(run_root, summary_ref) == summary_file
        assert _verify_artifact_identity(run_root, summary_ref) == summary_file
        counts = Counter(hash_calls)
        assert counts[results_shard] == 1
        assert counts[summary_file] == 1
        assert counts[plan_file] == 0
        assert counts[analysis_file] == 0

        # Tamper #1: in-place byte flip on sealed 0o444 SQLite shard preserving size and mtime -> fail closed!
        orig_st = results_shard.stat()
        results_shard.parent.chmod(0o755)
        os.chmod(results_shard, 0o644)
        with results_shard.open("r+b") as fh:
            fh.seek(64)
            b0 = fh.read(1)
            fh.seek(64)
            fh.write(bytes([b0[0] ^ 0xFF]))
        os.utime(results_shard, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        with pytest.raises(ValueError, match="integrity mismatch"):
            _verified_file_digest(run_root, results_shard, results_sha)

        # Tamper #2: even if re-sealed back to 0o444 after mtime restoration, ctime guard still fails closed!
        os.chmod(results_shard, 0o444)
        with pytest.raises(ArtifactIntegrityError, match="identity changed"):
            _verify_artifact_identity(
                run_root,
                {"path": results_shard.relative_to(run_root).as_posix(), "sha256": results_sha},
            )


def test_stage_source_uses_zero_copy_hardlink_for_sealed_inputs_with_copyfile_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    case_root = run_root / "jobs/job_cpp_compiled_analysis/default/attempt_0001/out/cpp_case_material/case"
    src_c = case_root / "source/main.c"
    src_h = case_root / "source/util.h"
    src_c.parent.mkdir(parents=True)
    src_c.write_text('#include "util.h"\nint f(int *p) { return *p; }\n', encoding="utf-8")
    src_h.write_text("int f(int *p);\n", encoding="utf-8")
    sha_c = file_sha256(src_c)
    sha_h = file_sha256(src_h)
    src_c.chmod(0o444)
    src_h.chmod(0o444)

    db = case_root / "compile_commands.json"
    atomic_json(db, [])
    files = (
        {"target_path": "main.c", "scratch_path": "source/main.c", "sha256": sha_c},
        {"target_path": "util.h", "scratch_path": "source/util.h", "sha256": sha_h},
    )
    scope = IndexScope(
        "scope-link", "case", "cpp:.", ".", SNAPSHOT, case_root, files, (), run_artifact(run_root, db), {}
    )

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, analysis_mod):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    with validation_scope(run_root):
        dest_linked = run_root / "jobs/job_cbmc_analysis/default/attempt_0001/out/cbmc_raw/source/linked"
        staged_linked = stage_source(scope, dest_linked, _settings(), run_root=run_root)
        assert len(staged_linked) == 2
        linked_c = dest_linked / "source/main.c"
        assert linked_c.stat().st_ino == src_c.stat().st_ino
        assert linked_c.stat().st_nlink >= 2
        assert (linked_c.stat().st_mode & 0o777) == 0o444
        before_count = len(hash_calls)
        assert _artifact_identity(run_root, linked_c)["sha256"] == sha_c
        assert len(hash_calls) == before_count

        # Simulate EXDEV cross-device link failure -> copyfile fallback preserves read-only mode & cached digest!
        monkeypatch.setattr(
            os, "link", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-device link"))
        )
        dest_copied = run_root / "jobs/job_cbmc_analysis/default/attempt_0001/out/cbmc_raw/source/copied"
        staged_copied = stage_source(scope, dest_copied, _settings(), run_root=run_root)
        assert len(staged_copied) == 2
        copied_c = dest_copied / "source/main.c"
        assert copied_c.stat().st_ino != src_c.stat().st_ino
        assert copied_c.read_bytes() == src_c.read_bytes()
        assert (copied_c.stat().st_mode & 0o777) == 0o444
        before_copy_id = len(hash_calls)
        assert _artifact_identity(run_root, copied_c)["sha256"] == sha_c
        assert len(hash_calls) == before_copy_id


def test_overlapping_cmake_build_units_deduplicate_cbmc_checks_and_preserve_contracts(tmp_path: Path) -> None:
    harness = _build_overlapping_cmake_harness(tmp_path)
    for unit_def in harness.job.units:
        harness.runner.execute_or_reuse_unit(harness.job, harness.claim, unit_def.unit_id)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"

    # Only 2 unique C TUs (app/src/util.c + src/extra_root.c) * 3 calls = 6 total container calls!
    # Duplicate build-unit-2ece1c's src/util.c ran 0 containers and C++17 api.cpp ran 0 containers!
    assert len(harness.executor.requests) == 6
    goto_cc_targets = [req.argv[-3] for req in harness.executor.requests if req.argv[4] == "/usr/bin/goto-cc"]
    assert sorted(goto_cc_targets) == [
        "/target/source/app/src/util.c",
        "/target/source/src/extra_root.c",
    ]

    outputs = accepted["result"]["outputs"]
    plan_doc = json.loads((harness.root / outputs["load.accepted_inputs"]["artifact"]["path"]).read_bytes())
    analysis_doc = json.loads((harness.root / outputs["analyze.bounded_checks"]["artifact"]["path"]).read_bytes())
    summary_doc = json.loads((harness.root / outputs["acceptance.publish_handoff"]["artifact"]["path"]).read_bytes())

    # Plan keeps all 3 per-unit work items (2 in build-unit-b9c931 + 1 in build-unit-2ece1c)
    assert len(plan_doc["work"]) == 3
    # Stage-free reuse: only build-unit-b9c931 needed staged source under cbmc_raw/source!
    staged_scope_dirs = list(
        (harness.root / harness.claim["attempt_path"] / "out/cbmc_raw/source").iterdir()
    )
    assert len(staged_scope_dirs) == 1

    # Results preserve per-unit records across both scopes: 2 counterexample_candidates (util.c in cpp:. & cpp:app) + 1 bounded_pass
    assert summary_doc["counts"] == {"bounded_pass": 1, "counterexample_candidate": 2}
    by_proj = {(r["project_id"], r["function"]): r for r in analysis_doc["results"]}
    assert by_proj[("cpp:.", "parse_frame")]["judgment"] == "counterexample_candidate"
    assert by_proj[("cpp:app", "parse_frame")]["judgment"] == "counterexample_candidate"
    assert by_proj[("cpp:.", "root_check")]["judgment"] == "bounded_pass"
    # Reused cpp:app record resolves source locations to canonical target-relative app/src/util.c!
    reused_prop = by_proj[("cpp:app", "parse_frame")]["properties"][0]
    assert reused_prop["source"] == {
        "path": "app/src/util.c",
        "line": 2,
        "file_sha256": harness.file_hashes["app/src/util.c"],
    }

    # No duplicate gaps in gaps.jsonl (eliminates the 47 * 2 = 94 publish double-recording bug!)
    recorded_gaps = list(iter_instance_gaps(Path(accepted["attempt_root"])))
    assert len(recorded_gaps) == len(summary_doc["gaps"])
    assert accepted["status"]["gap_count"] == len(summary_doc["gaps"])
    assert len({g.gap_id for g in recorded_gaps}) == len(recorded_gaps)
    assert all(g.unit_id is None for g in recorded_gaps)

    # CBMC_RESULTS and BoundedAnalysisContext remain fully consumable downstream
    pub = outputs["acceptance.publish_handoff"]
    manifest, _ = load_verified_manifest(
        harness.root, harness.root / pub["index_manifest"]["path"], pub["index_manifest"]["sha256"]
    )
    cbmc_shards = [s for s in manifest["indexes"] if s["producer"].get("job") == "job_cbmc_analysis"]
    store = ShardSet(harness.root, manifest["indexes"])
    signals = list(store.entities(cbmc_shards, kinds=("review_signal",)))
    assert len(signals) == 3
    review_scope = SimpleNamespace(
        run_root=harness.root,
        store=store,
        select=lambda pred: tuple(s for s in manifest["indexes"] if pred(s)),
        shard_sha256=lambda s: s["sha256"],
    )
    ba_ctx = BoundedAnalysisContext(review_scope)
    entries, lead_gaps = ba_ctx.for_leads(
        [SimpleNamespace(path="app/src/util.c", observation_id=harness.obs_ids["util"])]
    )
    assert len(entries) == 2 and not lead_gaps


def test_dedup_cache_evicts_and_reruns_when_cached_execution_artifact_is_tampered(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    body = "int check_ptr(int *p) {\n  return *p;\n}\n"
    scopes: list[IndexScope] = []
    rows: list[dict[str, Any]] = []
    for idx, (case_id, root_rel, src_rel) in enumerate(
        [("unit-a", ".", "app/util.c"), ("unit-b", "app", "util.c"), ("unit-c", "app", "util.c")]
    ):
        case_dir = run_root / f"cases/{case_id}"
        src_file = case_dir / "source" / src_rel
        src_file.parent.mkdir(parents=True)
        src_file.write_text(body, encoding="utf-8")
        sha = file_sha256(src_file)
        accepted = {"target_path": "app/util.c", "scratch_path": f"source/{src_rel}", "sha256": sha}
        row = {
            "file": f"/target/source/{src_rel}",
            "arguments": ["clang", "-std=gnu11", "-c", f"/target/source/{src_rel}", "-o", f"out-{idx}.o"],
        }
        db = case_dir / "compile_commands.json"
        atomic_json(db, [row])
        scopes.append(
            IndexScope(
                f"scope-{idx}",
                case_id,
                f"cpp:{case_id}",
                root_rel,
                SNAPSHOT,
                case_dir,
                (accepted,),
                ({"target_path": "app/util.c", "arguments": row["arguments"]},),
                run_artifact(run_root, db),
                {src_rel: accepted},
            )
        )
        rows.append(row)

    executor = _SourceAwareFakeExecutor(run_root, fn_by_source={"util.c": ("check_ptr", False)})
    unit_ns = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            repository_root=tmp_path,
            attempt_root=run_root / "jobs/job_cbmc_analysis/default/attempt_0001",
            config=SimpleNamespace(settings={}),
        )
    )
    with validation_scope(run_root):
        engine = Analysis(unit_ns, _settings(unwind_limits=(8,)), executor_factory=lambda *_: executor)
        seed_a = [{"path": "app/util.c", "start_line": 2, "end_line": 2, "rank": 0, "observation_ids": ["obs-1"]}]
        seed_bc = [{"path": "util.c", "start_line": 2, "end_line": 2, "rank": 0, "observation_ids": ["obs-1"]}]

        res_a = engine.translation_unit(scopes[0], rows[0], seed_a, scopes[0].case_root)
        assert res_a[0]["judgment"] == "bounded_pass"
        assert len(executor.requests) == 3

        # Intact cache hit on scope B -> 0 new container calls
        res_b = engine.translation_unit(scopes[1], rows[1], seed_bc, scopes[1].case_root)
        assert res_b[0]["judgment"] == "bounded_pass"
        assert len(executor.requests) == 3

        # Corrupt cached unit.goto on disk -> cache check fails closed, evicts entry, and re-executes cleanly!
        goto_path = run_root / res_a[0]["goto"]["path"]
        goto_path.write_bytes(b"corrupted-goto-bytes")
        res_c = engine.translation_unit(scopes[2], rows[2], seed_bc, scopes[2].case_root)
        assert res_c[0]["judgment"] == "bounded_pass"
        assert len(executor.requests) == 6
        assert res_c[0]["goto"]["path"] != res_a[0]["goto"]["path"]


def test_intra_scope_duplicate_cmake_targets_merge_and_cross_scope_dups_never_starve_unique_tus(
    tmp_path: Path,
) -> None:
    harness = _build_overlapping_cmake_harness(
        tmp_path, max_translation_units=2, duplicate_intra_scope_target=True
    )
    unit_out = harness.runner.execute_or_reuse_unit(harness.job, harness.claim, "load.accepted_inputs")
    plan_ref = unit_out["artifact"]
    plan_doc = json.loads((harness.root / plan_ref["path"]).read_bytes())

    # With max_translation_units=2:
    # - Intra-scope duplicate CMake targets for app/src/util.c in build-unit-b9c931 merged into 1 item.
    # - Cross-scope duplicate build-unit-2ece1c/src/util.c was deferred behind unique src/extra_root.c!
    selected_files = [item["row"]["file"] for item in plan_doc["work"]]
    assert selected_files == [
        "/target/source/app/src/util.c",
        "/target/source/src/extra_root.c",
    ]
    assert plan_doc["omitted"]["translation_units"] == 1
