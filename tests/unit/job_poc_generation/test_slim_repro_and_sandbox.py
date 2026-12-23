"""Focused <10s unit regressions for slim standalone reproducers and opt-in sandbox execution (T-061/T-074)."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime import BuildContainerExecutor, BuildProfile
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import (
    POC_EXECUTION_BLOCKED_CODE,
    SANDBOX_EXECUTION_SCHEMA,
    SLIM_REPRODUCER_SCHEMA,
    PocExecutionBlockedByPolicyError,
    guard_sandbox_command,
    job as poc_job,
    render_slim_reproducer,
    slim_reproducer_file_name,
    validate_sandbox_docker_command,
)
from appsec_review.jobs.job_poc_generation.buildcheck import LOST_CONTEXT_GAP
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, WorkspaceSourceFile
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_poc_generation.source import WriterAnswer
from appsec_review.jobs.job_poc_generation.statuses import ARTIFACT_GENERATED, COMPILE_VERIFIED
from appsec_review.jobs.job_poc_generation.writer import WriterOutcome
from tests.fixtures.poc_generation import relay
from tests.poc_support import ROOT, FakeExecutor, ast_document, command as relay_command, relay_unit
from .test_job_units import (
    _candidate_dict,
    _compiling_config,
    _fast_workspace,
    _job_context,
    _verified_inputs,
    _view_with_resolved_labels,
    accepted_ptr_for,
)


@pytest.mark.parametrize(
    ("language", "expected_file", "expected_snippet"),
    [
        ("c", "repro_standalone.c", "clang -fsanitize=address,undefined"),
        ("cxx", "repro_standalone.cpp", "clang++ -fsanitize=address,undefined"),
        ("python", "repro_standalone.py", "PYTHONPATH=. python3 repro_standalone.py"),
        ("javascript", "repro_standalone.js", "node repro_standalone.js"),
        ("typescript", "repro_standalone.ts", "npx tsx repro_standalone.ts"),
        ("go", "repro_standalone.go", "go run repro_standalone.go"),
        ("java", "repro_standalone.java", "java repro_standalone.java"),
        ("rust", "repro_standalone.rs", "rustc repro_standalone.rs"),
    ],
)
def test_slim_reproducer_rendering_across_languages(
    language: str, expected_file: str, expected_snippet: str,
) -> None:
    answer = WriterAnswer.from_result(relay.answer()["result"])
    src_name = poc_job.source_file_name(answer, language)
    repro_name, repro_text, cmd = render_slim_reproducer(
        claim_id="claim-" + "1" * 64,
        answer=answer,
        language=language,
        source_name=src_name,
        facts={"include_paths": ["include"], "standard": "c++20", "source": "src/packet.cpp"},
    )
    assert repro_name == slim_reproducer_file_name(language) == expected_file
    assert relay.TEST_NAME in repro_text
    assert relay.CONTROL_NAME in repro_text
    assert "--control" in repro_text
    assert expected_snippet in cmd


def test_default_execute_in_sandbox_false_preserves_hash_emits_slim_repro_and_executes_nothing(
    tmp_path: Path,
) -> None:
    raw_cfg = dict(load_config(ROOT / "appsec-review.toml").job(poc_job.JOB_ID).settings)
    default_settings = PocGenerationSettings.from_mapping(raw_cfg)
    explicit_false = PocGenerationSettings.from_mapping({**raw_cfg, "execute_in_sandbox": False, "sandbox_timeout_seconds": 45})
    explicit_true = PocGenerationSettings.from_mapping({**raw_cfg, "execute_in_sandbox": True, "sandbox_timeout_seconds": 45})
    assert default_settings.execute_in_sandbox is False
    assert default_settings.settings_sha256() == explicit_false.settings_sha256()
    assert explicit_true.settings_sha256() != default_settings.settings_sha256()

    workspace, manifest = _fast_workspace(tmp_path / "ws")
    unit = relay_unit(workspace, manifest)
    fake_exec = FakeExecutor(ast=ast_document("good"))
    ctx = _job_context(tmp_path, config=_compiling_config())

    cd = _candidate_dict(1)
    pkg = {
        "package_id": cd["package_id"],
        "neighborhood": {"function": {"name": relay.SINK, "path": "src/packet.cpp", "start_line": 8, "end_line": 20}},
    }
    ver = _verified_inputs(ctx.run_root, [cd], {1: pkg})
    fake_builds = AcceptedBuilds(unit.workspace.parent, loader=lambda _r: {"receipts": [], "language_build_handoff_sha256": "b" * 64})
    fake_builds.locate = lambda _p: SimpleNamespace(unit=unit, reason="", code="found")  # type: ignore[method-assign]
    writer_out = WriterOutcome("answered", dict(relay.answer()["result"], claim=cd["claim_id"]), "ok", ())

    job = poc_job.build_job(
        infer=lambda *_a, **_kw: None,
        executor_factory=lambda _u, _p: fake_exec,
        builds_factory=lambda _r: fake_builds,
        core_factory=lambda _r, _m: SimpleNamespace(),
        view_factory=lambda *_a, **_kw: _view_with_resolved_labels(),
        repository_root=ROOT,
    )
    with (
        patch("appsec_review.jobs.job_poc_generation.inputs.verify_inputs", return_value=ver),
        patch("appsec_review.jobs.job_poc_generation.job.accepted_handoff", return_value=accepted_ptr_for(cd)),
        patch("appsec_review.jobs.job_poc_generation.job.run_writer", return_value=writer_out),
    ):
        result = job.handler(ctx)

    pub = result["outputs"]["publish.publish_handoff"]
    assert pub["terminal_status"] == "SUCCEEDED"
    summary = poc_job.read_bound_json(ctx.run_root, pub["artifact"])
    schemas = SchemaSet(ROOT / poc_job.SCHEMA_ROOT)
    assert schemas.errors("poc-generation", summary) == []

    row = summary["candidates"][0]
    cand_dir = (ctx.run_root / row["files"]["source"]["path"]).parent
    assert (cand_dir / "repro_standalone.cpp").is_file()
    assert (cand_dir / "slim_reproducer.json").is_file()
    assert not (cand_dir / "sandbox-execution.json").exists()

    readme_text = (ctx.run_root / row["files"]["readme"]["path"]).read_text(encoding="utf-8")
    assert "## Quick 1-Command Developer Repro" in readme_text
    assert "repro_standalone.cpp" in readme_text
    assert "&& ./repro_standalone" in readme_text

    slim_doc = json.loads((cand_dir / "slim_reproducer.json").read_text(encoding="utf-8"))
    assert slim_doc["schema"] == SLIM_REPRODUCER_SCHEMA
    assert slim_doc["entrypoint"] == relay.TEST_NAME

    compile_doc = poc_job.read_bound_json(ctx.run_root, row["files"]["compile"])
    prov_doc = poc_job.read_bound_json(ctx.run_root, row["files"]["provenance"])
    assert schemas.errors("compile-record", compile_doc) == []
    assert schemas.errors("provenance", prov_doc) == []
    assert compile_doc["slim_reproducer"]["file_name"] == "repro_standalone.cpp"
    assert prov_doc["slim_reproducer"]["file_name"] == "repro_standalone.cpp"
    assert "sandbox_execution" not in compile_doc

    # Verify zero executable link or target binary run commands occurred
    for call in fake_exec.calls:
        argv = list(call["argv"])
        assert "repro_standalone" not in " ".join(argv)
        if argv[0].endswith(("clang", "clang++", "gcc", "g++")):
            assert "-fsyntax-only" in argv or "-c" in argv


def test_python_non_native_slim_reproducer_emitted_without_execution(tmp_path: Path) -> None:
    ws = tmp_path / "run" / "data" / "pyws"
    py_src = ws / "app" / "parser.py"
    py_src.parent.mkdir(parents=True, exist_ok=True)
    py_src.write_text("def parse_frame(x):\n    return x\n", encoding="utf-8")
    py_sha = hashlib.sha256(py_src.read_bytes()).hexdigest()
    ws_file = WorkspaceSourceFile(
        build_unit_id="py-unit-1",
        receipt_fingerprint="f" * 64,
        workspace=ws,
        workspace_manifest={"app/parser.py": py_sha},
        manifest_sha256="e" * 64,
        path="app/parser.py",
        sha256=py_sha,
        language="python",
    )
    ctx = _job_context(tmp_path)
    cd = _candidate_dict(1)
    pkg = {
        "package_id": cd["package_id"],
        "neighborhood": {"function": {"name": "parse_frame", "path": "app/parser.py", "start_line": 1, "end_line": 2}},
    }
    ver = _verified_inputs(ctx.run_root, [cd], {1: pkg})
    fake_builds = AcceptedBuilds(ctx.run_root, loader=lambda _r: {"receipts": [], "language_build_handoff_sha256": "b" * 64})
    fake_builds.locate = lambda _p: SimpleNamespace(unit=None, reason="not C/C++", code="not_c_family")  # type: ignore[method-assign]
    fake_builds.locate_workspace_file = lambda _p: ws_file  # type: ignore[method-assign]

    py_answer = {
        "claim": cd["claim_id"],
        "test_function": {
            "name": "poc_parse_frame_crash",
            "includes": ["from app.parser import parse_frame"],
            "source": "def poc_parse_frame_crash():\n    res = parse_frame('bad')\n    assert res != 'bad'\n",
        },
        "negative_control": {
            "name": "poc_parse_frame_safe",
            "source": "def poc_parse_frame_safe():\n    assert parse_frame('ok') == 'ok'\n",
        },
        "setup": [],
        "expected_observation": "raises AssertionError on unsafe frame",
        "breakpoints": [],
        "notes": "",
    }
    writer_out = WriterOutcome("answered", py_answer, "ok", ())
    fake_exec = FakeExecutor(ast=ast_document("good"))

    job = poc_job.build_job(
        infer=lambda *_a, **_kw: None,
        executor_factory=lambda _u, _p: fake_exec,
        builds_factory=lambda _r: fake_builds,
        core_factory=lambda _r, _m: SimpleNamespace(),
        view_factory=lambda *_a, **_kw: _view_with_resolved_labels(),
        repository_root=ROOT,
    )
    with (
        patch("appsec_review.jobs.job_poc_generation.inputs.verify_inputs", return_value=ver),
        patch("appsec_review.jobs.job_poc_generation.job.accepted_handoff", return_value=accepted_ptr_for(cd)),
        patch("appsec_review.jobs.job_poc_generation.job.run_writer", return_value=writer_out),
    ):
        result = job.handler(ctx)

    pub = result["outputs"]["publish.publish_handoff"]
    assert pub["counts"]["by_status"][ARTIFACT_GENERATED] == 1
    assert fake_exec.calls == []
    summary = poc_job.read_bound_json(ctx.run_root, pub["artifact"])
    row = summary["candidates"][0]
    cand_dir = (ctx.run_root / row["files"]["source"]["path"]).parent
    assert (cand_dir / "repro_standalone.py").is_file()
    readme_text = (ctx.run_root / row["files"]["readme"]["path"]).read_text(encoding="utf-8")
    assert "PYTHONPATH=. python3 repro_standalone.py" in readme_text


def test_poc_execution_gate_enforces_sandbox_isolation_constraints() -> None:
    with pytest.raises(PocExecutionBlockedByPolicyError, match=POC_EXECUTION_BLOCKED_CODE):
        guard_sandbox_command(
            ("/workspace/.appsec-poc/repro_standalone",),
            execute_in_sandbox=False,
            stage="run",
        )
    with pytest.raises(PocExecutionBlockedByPolicyError, match="shell or network binary"):
        guard_sandbox_command(
            ("/bin/sh", "-c", "/workspace/.appsec-poc/repro_standalone"),
            execute_in_sandbox=True,
            stage="run",
        )

    valid_docker = [
        "docker", "run", "--rm", "--name", "appsec-review-build-" + "a" * 32,
        "--network", "none", "--read-only", "--user", "1000:1000",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--cpus", "1", "--memory", "1g", "--pids-limit", "128",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
        "--workdir", "/workspace/.",
        "--mount", "type=bind,src=/host/ws,dst=/workspace,readonly",
        "--entrypoint", "/workspace/.appsec-poc/repro_standalone",
        "sha256:" + "b" * 64,
    ]
    iso = validate_sandbox_docker_command(valid_docker, timeout_seconds=30, output_bytes=65536)
    assert iso["network"] == "none"
    assert iso["read_only_rootfs"] is True
    assert iso["read_only_workspace"] is True
    assert iso["host_execution"] is False

    bad_mutations = [
        (["/workspace/.appsec-poc/repro_standalone"], "host execution is prohibited"),
        ([("bridge" if t == "none" else t) for t in valid_docker], "--network none"),
        ([t for t in valid_docker if t not in {"--cap-drop", "ALL"}], "--cap-drop ALL"),
        ([*valid_docker[:4], "--privileged", *valid_docker[4:]], "privileged"),
        ([t for t in valid_docker if t != "--read-only"], "--read-only"),
        ([("0:0" if t == "1000:1000" else t) for t in valid_docker], "non-root --user"),
        ([t.replace(",readonly", "") for t in valid_docker], "readonly"),
    ]
    for mutated, expected_err in bad_mutations:
        with pytest.raises(PocExecutionBlockedByPolicyError, match=expected_err):
            validate_sandbox_docker_command(mutated, timeout_seconds=30, output_bytes=65536)


@pytest.mark.parametrize(
    ("trigger_code", "trigger_stderr", "control_code", "control_stderr", "expected_reproduced", "expected_neg_ok", "expected_status"),
    [
        (
            77,
            b"==12==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\nSUMMARY: AddressSanitizer: stack-buffer-overflow src/packet.cpp:14\n",
            0,
            b"",
            True,
            True,
            "reproduced",
        ),
        (0, b"", 0, b"", False, True, "not_reproduced"),
        (
            77,
            b"==12==ERROR: AddressSanitizer: stack-buffer-overflow\n",
            77,
            b"==13==ERROR: AddressSanitizer: stack-buffer-overflow\n",
            False,
            False,
            "negative_control_failed",
        ),
    ],
    ids=["asan-reproduced", "trigger-clean", "negative-control-crashes"],
)
def test_opt_in_execute_in_sandbox_verifies_docker_isolation_and_asan_outcomes(
    tmp_path: Path,
    trigger_code: int,
    trigger_stderr: bytes,
    control_code: int,
    control_stderr: bytes,
    expected_reproduced: bool,
    expected_neg_ok: bool,
    expected_status: str,
) -> None:
    workspace, manifest = _fast_workspace(tmp_path / "ws")
    captured = relay_command()
    unit = relay_unit(workspace, manifest, compile_command=replace(
        captured, argv=(captured.argv[0], "@more.rsp", *captured.argv[1:])))
    base_cfg = _compiling_config()
    sandbox_settings = {**dict(base_cfg.settings), "execute_in_sandbox": True, "sandbox_timeout_seconds": 25}
    ctx = _job_context(tmp_path, config=replace(base_cfg, settings=sandbox_settings))

    docker_runs: list[tuple[str, ...]] = []
    ast_bytes = json.dumps(ast_document("good")).encode("utf-8")

    def scripted_runner(argv: Any, _timeout: int) -> tuple[int, bytes, bytes, bool]:
        cmd = tuple(argv)
        if cmd[:3] == ("docker", "image", "inspect"):
            return 0, unit.image_id.encode("utf-8"), b"", False
        if cmd[:2] == ("docker", "inspect"):
            return 0, b'[{"Destination":"/","Source":"/"}]', b"", False
        if cmd[:2] == ("docker", "rm"):
            return 0, b"", b"", False
        if cmd[:3] == ("docker", "container", "inspect"):
            return 1, b"", f"No such container: {cmd[3]}".encode("utf-8"), False
        assert cmd[:2] == ("docker", "run"), cmd
        docker_runs.append(cmd)
        ep_idx = cmd.index("--entrypoint")
        entrypoint = cmd[ep_idx + 1]
        inner_args = cmd[ep_idx + 3:]
        mount_spec = cmd[cmd.index("--mount") + 1]
        ws_host = Path(dict(p.split("=", 1) for p in mount_spec.split(",") if "=" in p)["src"])

        if entrypoint == "python3" and any("ast_reduce.py" in a for a in inner_args):
            return 0, ast_bytes, b"", False
        if entrypoint == "nm":
            if "-u" in inner_args:
                return 0, b"_ZN5relay12parse_headerEPKhm U\n", b"", False
            return 0, b"_ZN5relay12parse_headerEPKhm T 0 10\n", b"", False
        if "-o" in inner_args:
            out_container = inner_args[inner_args.index("-o") + 1]
            rel_out = out_container.removeprefix("/workspace/")
            dest = ws_host / rel_out
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"\x7fELF sandbox artifact")
            return 0, b"", b"", False
        if "-fsyntax-only" in inner_args:
            return 0, b"", b"", False
        if entrypoint.endswith("/repro_standalone"):
            # Verify strict runtime sandbox isolation flags on every binary invocation!
            assert cmd[cmd.index("--network") + 1] == "none"
            assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
            assert cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"
            assert "--read-only" in cmd[:ep_idx]
            assert ",readonly" in mount_spec
            assert any(a.startswith("/tmp:rw,noexec,nosuid,size=") for a in cmd[:ep_idx])
            if "--control" in inner_args:
                return control_code, b"", control_stderr, False
            return trigger_code, b"", trigger_stderr, False
        raise AssertionError(f"unexpected docker command: {cmd}")

    def exec_factory(u_ctx: Any, profile: BuildProfile) -> BuildContainerExecutor:
        return BuildContainerExecutor(
            profile,
            timeout_seconds=30,
            output_bytes=65536,
            network="none",
            runner=scripted_runner,
            image_verifier=SimpleNamespace(verify=lambda *_a, **_kw: None),
            execution_evidence_root=u_ctx.unit_root / "execution-evidence",
            expected_exit_codes=frozenset({0, 1}),
        )

    cd = _candidate_dict(1)
    pkg = {
        "package_id": cd["package_id"],
        "neighborhood": {"function": {"name": relay.SINK, "path": "src/packet.cpp", "start_line": 8, "end_line": 20}},
    }
    ver = _verified_inputs(ctx.run_root, [cd], {1: pkg})
    fake_builds = AcceptedBuilds(unit.workspace.parent, loader=lambda _r: {"receipts": [], "language_build_handoff_sha256": "b" * 64})
    fake_builds.locate = lambda _p: SimpleNamespace(unit=unit, reason="", code="found")  # type: ignore[method-assign]
    writer_out = WriterOutcome("answered", dict(relay.answer()["result"], claim=cd["claim_id"]), "ok", ())

    job = poc_job.build_job(
        infer=lambda *_a, **_kw: None,
        executor_factory=exec_factory,
        builds_factory=lambda _r: fake_builds,
        core_factory=lambda _r, _m: SimpleNamespace(),
        view_factory=lambda *_a, **_kw: _view_with_resolved_labels(),
        repository_root=ROOT,
    )
    with (
        patch("appsec_review.jobs.job_poc_generation.inputs.verify_inputs", return_value=ver),
        patch("appsec_review.jobs.job_poc_generation.job.accepted_handoff", return_value=accepted_ptr_for(cd)),
        patch("appsec_review.jobs.job_poc_generation.job.run_writer", return_value=writer_out),
    ):
        result = job.handler(ctx)

    pub = result["outputs"]["publish.publish_handoff"]
    assert pub["counts"]["by_status"][COMPILE_VERIFIED] == 1
    summary = poc_job.read_bound_json(ctx.run_root, pub["artifact"])
    schemas = SchemaSet(ROOT / poc_job.SCHEMA_ROOT)
    assert schemas.errors("poc-generation", summary) == []

    row = summary["candidates"][0]
    cand_dir = (ctx.run_root / row["files"]["source"]["path"]).parent
    sbx_file = cand_dir / "sandbox-execution.json"
    assert sbx_file.is_file()
    sbx_doc = json.loads(sbx_file.read_text(encoding="utf-8"))
    assert sbx_doc["schema"] == SANDBOX_EXECUTION_SCHEMA
    assert sbx_doc["status"] == expected_status
    assert sbx_doc["crash_reproduced"] is expected_reproduced
    assert sbx_doc["negative_control_passed"] is expected_neg_ok
    assert "-fsanitize=address,undefined" in sbx_doc["sanitizer_flags"]
    assert "-fno-omit-frame-pointer" in sbx_doc["sanitizer_flags"]
    assert sbx_doc["isolation"]["network"] == "none"
    assert sbx_doc["isolation"]["read_only_rootfs"] is True
    assert sbx_doc["isolation"]["read_only_workspace"] is True
    assert sbx_doc["trigger"]["execution_receipt"] is not None
    assert sbx_doc["negative_control"]["execution_receipt"] is not None

    compile_doc = poc_job.read_bound_json(ctx.run_root, row["files"]["compile"])
    prov_doc = poc_job.read_bound_json(ctx.run_root, row["files"]["provenance"])
    assert schemas.errors("compile-record", compile_doc) == []
    assert schemas.errors("provenance", prov_doc) == []
    assert compile_doc["sandbox_execution"]["crash_reproduced"] is expected_reproduced
    assert prov_doc["sandbox_execution"]["crash_reproduced"] is expected_reproduced
    assert any("repro_standalone" in " ".join(c) for c in docker_runs)
    assert not any("@more.rsp" in c for c in docker_runs)
    assert compile_doc["dropped_compiler_options"] == ["@more.rsp"]
    assert "@more.rsp" in compile_doc["translation_unit"]["dropped_flags"]["object"]
    assert sbx_doc["compile_steps"][0]["dropped_compiler_options"] == ["@more.rsp"]
    assert LOST_CONTEXT_GAP in compile_doc["gaps"] and LOST_CONTEXT_GAP in row["gaps"]
