"""Focused regressions for Epoch 3 T1-T7 repairs across C++, clangd, project images, and CodeQL."""
from __future__ import annotations

import json
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.codeql.runtime import CodeQLImageResolver
from appsec_review.config.assurance import ComponentReleases
from appsec_review.container_runtime.build_executor import BuildCommandResult
from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.derived_images import (
    cleanup_run_derived_images,
    record_run_derived_image,
)
from appsec_review.container_runtime.project_images import SCHEMA as PROJECT_IMAGE_SCHEMA, ensure_retained_project_image
from appsec_review.jobs import cpp_index_scopes as cis
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from appsec_review.jobs.job_cpp_symbol_index.clangd_yaml import StreamState, iter_documents, parse_documents
from appsec_review.storage import atomic_json
from tests.unit.job_cpp_compiled_analysis.test_job_pipeline import ROOT, _exec_result, _make_unit


def test_t1_t2_stage_build_sysroot_real_build_command_result_and_root_chmod_0755(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    case_root = tmp_path / "case-freeciv"
    sysroot_pre = case_root / "sysroot"
    sysroot_pre.mkdir(parents=True)
    sysroot_pre.chmod(0o700)

    class _RealResultExecutor:
        def __init__(self, profile: Any, **_kwargs: Any) -> None:
            self.profile = profile

        def resolve(self) -> None:
            pass

        def execute(self, _argv: Any, *, workspace: Path, **_kwargs: Any) -> BuildCommandResult:
            # Workspace starts 0700 like mkdtemp/umask-restricted directories.
            workspace.chmod(0o700)
            hdr = workspace / "usr" / "include" / "qt6" / "QtWidgets"
            hdr.mkdir(parents=True, exist_ok=True)
            (hdr / "QApplication").write_text("#pragma once\n", encoding="utf-8")
            return BuildCommandResult(
                argv=tuple(_argv),
                exit_code=0,
                stdout=b"",
                stderr=b"",
                timed_out=False,
            )

    monkeypatch.setattr(cpp_job, "BuildContainerExecutor", _RealResultExecutor)
    receipt = {
        "build_unit_id": "unit-freeciv",
        "family": "native",
        "accepted_image": {
            "schema": PROJECT_IMAGE_SCHEMA,
            "customized": False,
            "family": "native",
            "image_tag": "appsec-review/build-native:1.0.0",
            "image_id": "sha256:" + "a" * 64,
        },
    }
    digest = cpp_job.stage_build_sysroot(case_root, receipt, repository_root=ROOT)
    assert digest is not None and len(digest) == 64
    mode = stat.S_IMODE((case_root / "sysroot").stat().st_mode)
    assert mode == 0o755


def test_t3_t4_cpp_index_scopes_input_chmod_and_equals_flag_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # T4: -flag=path keeps "=" separator rather than omitting it into -flagpath.
    case_root = tmp_path / "case"
    (case_root / "sysroot" / "usr" / "include").mkdir(parents=True)
    rows = cis.container_compile_database(
        "native",
        [
            {
                "target_path": "native/client/gui.cpp",
                "directory": "/scratch/build",
                "arguments": [
                    "clang++",
                    "-include=/scratch/build/fc_config.h",
                    "-iquote=/scratch/source/common",
                    "-isystem=/scratch/sysroot/usr/include",
                    "-c",
                    "/scratch/source/client/gui.cpp",
                ],
            }
        ],
        case_root=case_root,
    )
    rewritten = rows[0]["arguments"]
    assert "-include=/target/build/fc_config.h" in rewritten
    assert "-iquote=/target/source/common" in rewritten
    assert "-idirafter=/target/sysroot/usr/include" in rewritten

    # T3: staged_input written with restrictive permissions (0o600) is normalized to 0o644 for 10001:10001.
    restricted_input = tmp_path / "compile_commands.json"
    restricted_input.write_text("[]", encoding="utf-8")
    restricted_input.chmod(0o600)
    (case_root / "source").mkdir(parents=True, exist_ok=True)
    (case_root / "build").mkdir(parents=True, exist_ok=True)

    observed_modes: list[int] = []

    unit = _make_unit(tmp_path, "execute.scopes")
    scratch_dir = unit.job.run_root / "scratch-scope-1"

    class _InspectPermExecutor:
        def execute(self, req: Any) -> Any:
            staged = req.scratch_root / "prior_bitcode.bc"
            observed_modes.append(stat.S_IMODE(staged.stat().st_mode))
            return _exec_result(unit.job.run_root, req.scratch_root, req.tool_id, exit_code=0)

    scope = cis.IndexScope(
        scope_id="scope-1",
        case_id="case",
        project_id="cpp:.",
        root="native",
        case_snapshot="snap-1",
        case_root=case_root,
        files=(),
        compile_commands=(),
        compile_database={},
    )
    cis.execute_scope_tool(
        unit,
        scope,
        "tool-clangd-indexer",
        ("/usr/bin/clangd-indexer",),
        scratch_dir,
        executor_factory=lambda _u: _InspectPermExecutor(),
        compile_rows=[],
        inputs={"prior_bitcode.bc": restricted_input},
    )
    assert observed_modes == [0o644]


def test_t5_ensure_retained_project_image_rematerializes_after_epoch_cleanup_and_wires_codeql(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("appsec_review.runtime.resources.require_bounded_image_builder", lambda: None)
    run_root = tmp_path / "runs" / "2026-12-02-0004"
    metadata_root = tmp_path / "runs" / "metadata"
    base_id = "sha256:" + "b" * 64
    epoch3_id = "sha256:" + "c" * 64
    epoch4_id = "sha256:" + "e" * 64
    codeql_src_id = "sha256:" + "5" * 64
    codeql_out_id = "sha256:" + "9" * 64
    recipe_id = "7" * 64
    tag = "appsec-review-project-native:ebc017fdbc9c7ed547bb136b"

    cache_dir = metadata_root / "project-images" / "ebc017fdbc9cccf0c6722e92" / recipe_id
    ctx_dir = cache_dir / "context"
    (ctx_dir / "inputs").mkdir(parents=True)
    (ctx_dir / "inputs" / "0000").write_text("pkg\n", encoding="utf-8")
    df_path = ctx_dir / "Dockerfile"
    df_path.write_text(f"FROM {base_id}\nRUN apt-get update && apt-get install -y qt6-base-dev\n", encoding="utf-8")
    manifest_rel = f"project-images/ebc017fdbc9cccf0c6722e92/{recipe_id}/manifest.json"
    dockerfile_rel = f"project-images/ebc017fdbc9cccf0c6722e92/{recipe_id}/context/Dockerfile"
    image_meta = {
        "schema": PROJECT_IMAGE_SCHEMA,
        "recipe_identity": recipe_id,
        "family": "native",
        "base_image_id": base_id,
        "image_tag": tag,
        "image_id": epoch3_id,
        "user": "1000:1000",
        "customized": True,
        "manifest_path": manifest_rel,
        "dockerfile_path": dockerfile_rel,
    }
    atomic_json(cache_dir / "manifest.json", image_meta)

    # Simulate Epoch 3 derived-image registration followed by end-of-epoch cleanup.
    record_run_derived_image(run_root, kind="project:native", tag=tag, image_id=epoch3_id, base_image_id=base_id)

    docker_images: dict[str, str] = {
        base_id: base_id,
        tag: epoch3_id,
        epoch3_id: epoch3_id,
        codeql_src_id: codeql_src_id,
        "appsec-review/codeql:1.0.0": codeql_src_id,
    }
    verified_refs: list[str] = []

    class _Verifier:
        def verify(self, ref: str, *, reference: str | None = None) -> Any:
            verified_refs.append(ref)
            return SimpleNamespace(verified=True)

    def _runner(argv: tuple[str, ...], _timeout: int) -> tuple[int, bytes, bytes, bool]:
        if argv[:3] == ("docker", "image", "inspect"):
            ref = argv[3]
            found = docker_images.get(ref)
            if found is None:
                return (1, b"", b"not found", False)
            return (0, (found + "\n").encode("utf-8"), b"", False)
        if argv[:3] == ("docker", "image", "rm"):
            ref = argv[-1]
            docker_images.pop(ref, None)
            return (0, b"untagged\n", b"", False)
        if argv[:3] == ("docker", "image", "tag"):
            src, dst = argv[3], argv[4]
            docker_images[dst] = docker_images[src]
            return (0, b"", b"", False)
        if argv[:3] == ("docker", "buildx", "build"):
            built_tag = argv[argv.index("--tag") + 1]
            if built_tag == tag:
                docker_images[tag] = epoch4_id
                docker_images[epoch4_id] = epoch4_id
            else:
                docker_images[built_tag] = codeql_out_id
                docker_images[codeql_out_id] = codeql_out_id
            return (0, b"built\n", b"", False)
        raise AssertionError(f"unexpected command: {argv}")

    cleanup_receipt = cleanup_run_derived_images(run_root, runner=lambda cmd, t: _runner(tuple(cmd), t))
    docker_images.pop(tag, None)
    docker_images.pop(epoch3_id, None)
    assert cleanup_receipt is not None

    # Fail-closed check: without cleanup receipt, missing tag cannot silently rebuild.
    cleanup_file = run_root / "data" / "orchestration" / "derived-images-cleanup.json"
    saved_cleanup = cleanup_file.read_bytes()
    cleanup_file.unlink()
    assert ensure_retained_project_image(
        image_meta, metadata_root=metadata_root, run_root=run_root,
        runner=_runner, image_verifier=_Verifier(),
    ) is None
    cleanup_file.write_bytes(saved_cleanup)

    # With verified cleanup receipt + manifest, Epoch 4 re-materializes tag and records new ID in ledger.
    remat = ensure_retained_project_image(
        image_meta, metadata_root=metadata_root, run_root=run_root,
        runner=_runner, image_verifier=_Verifier(),
    )
    assert remat == epoch4_id
    assert base_id in verified_refs
    ledger_entries = json.loads((run_root / "data" / "orchestration" / "derived-images.json").read_text(encoding="utf-8"))["entries"]
    assert any(item["tag"] == tag and item["image_id"] == epoch4_id for item in ledger_entries)

    # CodeQLImageResolver resolves cleanly against the re-materialized Epoch 4 build image while keeping canonical build_image_id.
    docker_images.pop(tag, None)
    docker_images.pop(epoch4_id, None)
    resolver = CodeQLImageResolver(
        repository_root=ROOT,
        metadata_root=metadata_root,
        settings=SimpleNamespace(
            source_image_tag="appsec-review/codeql:1.0.0",
            source_image_id=codeql_src_id,
            version="2.20.0",
            commit="0" * 40,
            cli_sha256="1" * 64,
            license_sha256="2" * 64,
            asset_lock_sha256="3" * 64,
            preinstalled_runtimes=(),
            preinstalled_undeclared="derive",
        ),
        timeout_seconds=120,
        output_bytes=65536,
        releases=ComponentReleases({"codeql": "2.20.0", "codeql_runner": "1"}),
        runner=_runner,
        image_verifier=_Verifier(),
        run_root=run_root,
    )
    cql_img, _, _ = resolver.resolve(
        build_image_tag=tag,
        build_image_id=epoch3_id,
        runtime_user="1000:1000",
        build_image_derived_from=base_id,
        build_image_metadata=image_meta,
    )
    assert cql_img.build_image_id == epoch3_id
    assert cql_img.image_id == codeql_out_id


def test_t5_prior_attempt_sysroot_reused_only_when_language_build_handoff_matches(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    prior_dir = run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0003"
    prior_sysroot = prior_dir / "out" / "cpp_case_material" / "unit-1" / "sysroot"
    (prior_sysroot / "usr" / "include" / "curl").mkdir(parents=True)
    (prior_sysroot / "usr" / "include" / "curl" / "curl.h").write_text("/* curl */\n", encoding="utf-8")
    prior_plan = prior_dir / "out" / "cpp_plan_and_summary" / "accepted-cpp-plan.json"
    atomic_json(
        prior_plan,
        {"actions": [{"project_key": "unit-1", "language_build_handoff_sha256": "f" * 64}]},
    )

    cur_case = (
        run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0004"
        / "out" / "cpp_case_material" / "unit-1"
    )
    cur_case.mkdir(parents=True)
    # Mismatched handoff rejected.
    assert cpp_job._reuse_prior_attempt_sysroot(
        cur_case, run_root=run_root, language_build_handoff_sha256="0" * 64,
    ) is None
    # Matching handoff reused and permissions normalized.
    reused_sha = cpp_job._reuse_prior_attempt_sysroot(
        cur_case, run_root=run_root, language_build_handoff_sha256="f" * 64,
    )
    assert reused_sha is not None and len(reused_sha) == 64
    assert (cur_case / "sysroot" / "usr" / "include" / "curl" / "curl.h").is_file()
    assert stat.S_IMODE((cur_case / "sysroot").stat().st_mode) == 0o755


def test_t6_t7_streaming_clangd_yaml_and_infer_timeout_override(tmp_path: Path) -> None:
    sample = (
        "--- !Symbol\n"
        "ID: 0123456789ABCDEF\n"
        "Name: foo\n"
        "...\n"
        "--- !Refs\n"
        "ID: 0123456789ABCDEF\n"
        "References:\n"
        "  - Kind: 16\n"
        "...\n"
    )
    full_docs, tail, capped = parse_documents(sample, document_limit=10)
    assert len(full_docs) == 2 and not tail and not capped

    state = StreamState()
    ref_only = list(iter_documents(
        sample.splitlines(keepends=True),
        document_limit=10,
        state=state,
        parse_tags=frozenset({"Refs"}),
    ))
    assert state.count == 2
    assert len(ref_only) == 1 and ref_only[0].tag == "Refs"

    # T7: default ContainerExecutor path upgrades tool-infer timeout to >=3600s while keeping 4g and one analysis process.
    cat = load_catalog(ROOT)
    base_infer = cat.tool("tool-infer")
    assert base_infer.timeout_seconds == 600
    assert cpp_job.INFER_TIMEOUT_SECONDS == 3600
    assert cpp_job.INFER_MEMORY_LIMIT == "4g"
    assert cpp_job.INFER_ANALYSIS_JOBS == "1"
