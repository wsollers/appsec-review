"""Offline contract tests for ``tool-lean``, ``LeanContainerRunner``, and ``containers/fixtures/lean/smoke.py``."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.jobs.job_image_pin_verification.pins import configured_pins
from appsec_review.lean.contracts import (
    DEFAULT_LEAN_HEARTBEATS,
    DEFAULT_LEAN_MEMORY_MB,
    DEFAULT_LEAN_NUM_THREADS,
    DEFAULT_MEMORY_LIMIT,
    DEFAULT_MEMORY_SWAP_LIMIT,
    LEAN_IMAGE_TAG_DEFAULT,
    LEAN_TOOL_ID,
)
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.signing.images import ImageSignatureVerifier


ROOT = Path(__file__).resolve().parents[3]
CONTEXT = ROOT / "containers" / "tools" / "lean"
PIN_LEAN = "sha256:" + "4" * 64


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


container_build = _load_module("container_build_lean_test", ROOT / "containers" / "build.py")
lean_smoke = _load_module("lean_smoke_test", ROOT / "containers" / "fixtures" / "lean" / "smoke.py")


class _AllowAllVerifier(ImageSignatureVerifier):
    def __init__(self) -> None:
        pass

    def verify(self, image_id: str, *, reference: str | None = None) -> None:
        return None


def test_catalog_validation_and_lean_recipe_invariants() -> None:
    catalog = container_build.load_catalog()
    assert container_build.validate(catalog) == []

    entry = catalog["by_id"][LEAN_TOOL_ID]
    assert entry["state"] == "enabled"
    assert entry["manual"] is True
    assert entry["kind"] == "tool"
    assert "legacy_class" not in entry
    assert entry["version"] == "4.37.1"
    assert entry["tag"] == LEAN_IMAGE_TAG_DEFAULT
    assert entry["context"] == "containers/tools/lean"
    assert entry["dockerfile"] == "Dockerfile"
    assert entry["dependencies"] == []
    assert entry["architectures"] == ["linux/amd64"]
    assert entry["tool_manifest"] == "containers/tools/lean/tool.toml"
    assert entry["assets_lock"] == "containers/tools/lean/assets.lock.json"
    assert entry["acquire"] == "containers/tools/lean/acquire_assets.sh"
    assert entry["build_args"] == {"TOOL_VERSION": "4.37.1"}

    default_all = set(
        container_build.selected_ids(container_build.parser().parse_args(["build", "--all"]), catalog)
    )
    include_manual = set(
        container_build.selected_ids(
            container_build.parser().parse_args(["build", "--all", "--include-manual"]),
            catalog,
        )
    )
    assert LEAN_TOOL_ID not in default_all
    assert LEAN_TOOL_ID in include_manual
    assert container_build.selected_ids(
        container_build.parser().parse_args(["build", LEAN_TOOL_ID]),
        catalog,
    ) == [LEAN_TOOL_ID]

    lock = json.loads((CONTEXT / "assets.lock.json").read_text(encoding="utf-8"))
    assert lock["schema"] == "appsec-review/assets-lock/1"
    assert lock["image_id"] == LEAN_TOOL_ID
    assert lock["tool_version"] == "4.37.1"
    by_name = {item["name"]: item for item in lock["artifacts"]}
    assert by_name["lean-4.37.1-linux.tar.zst"]["sha256"] == (
        "dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1"
    )
    assert by_name["lean-4.37.1-linux.tar.zst"]["bytes"] == 661235214
    assert by_name["LICENSE-LEAN4"]["sha256"] == (
        "8b28515ffffc5c0fe2807d8ae3735b00b324d9b7ce807dd63ff6ac8922fbce7e"
    )
    assert by_name["LICENSE-LEAN4"]["bytes"] == 9160

    dockerfile = (CONTEXT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3" in dockerfile
    assert "/opt/lean/bin/leanchecker" in dockerfile
    assert "/opt/lean-cache/mathlib4" in dockerfile
    assert "/usr/share/doc/lean4/LICENSE" in dockerfile
    assert "LEAN_NUM_THREADS=2" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert 'CMD ["/opt/lean/bin/lean", "--version"]' in dockerfile

    acquire = CONTEXT / "acquire_assets.sh"
    assert acquire.is_file() and (acquire.stat().st_mode & 0o111)
    acquire_text = acquire.read_text(encoding="utf-8")
    assert "--cpus=2" in acquire_text and "LEAN_NUM_THREADS=2" in acquire_text


def test_runtime_catalog_registers_tool_lean_executables_and_central_policy() -> None:
    runtime_catalog = load_catalog(ROOT)
    tool = runtime_catalog.tool(LEAN_TOOL_ID)
    assert tool.name == "lean"
    assert tool.version == "4.37.1"
    assert tool.tag == LEAN_IMAGE_TAG_DEFAULT
    assert tool.executable == "/opt/lean/bin/lake"
    assert tool.additional_executables == (
        "/opt/lean/bin/lean",
        "/opt/lean/bin/leanchecker",
        "/usr/bin/timeout",
    )
    assert tool.metadata["static_adapter"] is False
    assert (tool.network, tool.user, tool.memory, tool.cpus) == ("none", "10001:10001", "1g", "2")
    assert (tool.pids_limit, tool.timeout_seconds, tool.output_bytes) == (256, 600, 16777216)


def test_configured_pins_skips_manual_tool_lean_while_runner_binds_host_pin_and_caps(tmp_path: Path) -> None:
    catalog_doc = tomllib.loads((ROOT / "containers" / "catalog.toml").read_text(encoding="utf-8"))
    pins = configured_pins(catalog_doc["images"], {})
    assert all(row.get("tag") != LEAN_IMAGE_TAG_DEFAULT for row in pins)
    assert all("tool-lean" not in row["source"] for row in pins)

    run_root = tmp_path / "run"
    target_dir = tmp_path / "target"
    scratch_dir = run_root / "scratch"
    docker_calls: list[list[str]] = []

    def fake_runner(argv, timeout):
        call = list(argv)
        docker_calls.append(call)
        if tuple(call[:3]) == ("docker", "image", "inspect"):
            return CommandOutcome(0, (PIN_LEAN + "\n").encode("utf-8"), b"")
        return CommandOutcome(0, b"'thm' does not depend on any axioms\n", b"")

    resolved_config = {
        "configuration_host_pins": {
            "document": {
                "images": {LEAN_IMAGE_TAG_DEFAULT: PIN_LEAN},
            }
        }
    }
    runner = LeanContainerRunner(
        repository_root=ROOT,
        run_root=run_root,
        resolved_config=resolved_config,
        executor_factory=lambda cat, rr: ContainerExecutor(
            cat,
            rr,
            runner=fake_runner,
            image_verifier=_AllowAllVerifier(),
        ),
    )
    outcome = runner.execute(
        ("/opt/lean/bin/lean", *runner.lean_flags(), "/scratch/check.lean"),
        target_mount_dir=target_dir,
        scratch_dir=scratch_dir,
    )
    assert outcome.ok is True
    assert outcome.status == "succeeded"
    assert outcome.exit_code == 0
    assert runner._catalog is not None
    assert runner._catalog.tool(LEAN_TOOL_ID).expected_image_id == PIN_LEAN

    docker_run = next(call for call in docker_calls if call[:2] == ["docker", "run"])
    assert docker_run[docker_run.index("--cpus") + 1] == "2"
    assert docker_run[docker_run.index("--memory") + 1] == DEFAULT_MEMORY_LIMIT == "4g"
    assert docker_run[docker_run.index("--memory-swap") + 1] == DEFAULT_MEMORY_SWAP_LIMIT == "4g"
    assert docker_run[docker_run.index("--pids-limit") + 1] == "256"
    assert docker_run[docker_run.index("--network") + 1] == "none"
    assert "--read-only" in docker_run
    assert f"LEAN_NUM_THREADS={DEFAULT_LEAN_NUM_THREADS}" in docker_run
    assert "LAKE_NO_CACHE=true" in docker_run
    assert docker_run[docker_run.index("--entrypoint") + 1] == "/opt/lean/bin/lean"
    tail = docker_run[docker_run.index(PIN_LEAN) + 1 :]
    assert tail == [
        "-DwarningAsError=true",
        "-M",
        str(DEFAULT_LEAN_MEMORY_MB),
        "-T",
        str(DEFAULT_LEAN_HEARTBEATS),
        "/scratch/check.lean",
    ]


def test_runner_degrades_cleanly_when_manual_image_is_unprovisioned_or_mismatched(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    target_dir = tmp_path / "target"
    scratch_dir = run_root / "scratch"

    absent_runner = LeanContainerRunner(
        repository_root=ROOT,
        run_root=run_root,
        resolved_config=None,
        executor_factory=lambda cat, rr: ContainerExecutor(
            cat,
            rr,
            runner=lambda argv, timeout: CommandOutcome(1, b"", b"Error: No such image"),
            image_verifier=_AllowAllVerifier(),
        ),
    )
    absent = absent_runner.execute(
        ("/opt/lean/bin/lake", "build"),
        target_mount_dir=target_dir,
        scratch_dir=scratch_dir,
    )
    assert absent.ok is False and absent.status == "image_unavailable"

    mismatch_runner = LeanContainerRunner(
        repository_root=ROOT,
        run_root=run_root,
        resolved_config={"configuration_host_pins": {"document": {"images": {LEAN_IMAGE_TAG_DEFAULT: PIN_LEAN}}}},
        executor_factory=lambda cat, rr: ContainerExecutor(
            cat,
            rr,
            runner=lambda argv, timeout: CommandOutcome(0, ("sha256:" + "9" * 64 + "\n").encode("utf-8"), b""),
            image_verifier=_AllowAllVerifier(),
        ),
    )
    mismatch = mismatch_runner.execute(
        ("/opt/lean/bin/leanchecker", "--fresh"),
        target_mount_dir=target_dir,
        scratch_dir=scratch_dir,
    )
    assert mismatch.ok is False and mismatch.status == "execution_error"
    assert mismatch.error_detail and "digest mismatch" in mismatch.error_detail


def test_lean_smoke_validates_sound_proof_sorry_rejection_and_counterexamples(tmp_path: Path) -> None:
    lean_smoke.check_valid_proof(
        subprocess.CompletedProcess(
            ["lean"],
            0,
            "'clampIndex_lt_bound' does not depend on any axioms\n",
            "",
        )
    )
    lean_smoke.check_valid_proof(
        subprocess.CompletedProcess(
            ["lean"],
            0,
            "'clampIndex_lt_bound' depends on axioms: [propext, Quot.sound]\n",
            "",
        )
    )
    with pytest.raises(RuntimeError, match="forbidden axioms"):
        lean_smoke.check_valid_proof(
            subprocess.CompletedProcess(
                ["lean"],
                0,
                "'clampIndex_lt_bound' depends on axioms: [sorryAx]\n",
                "",
            )
        )

    lean_smoke.check_sorry_rejected(
        subprocess.CompletedProcess(
            ["lean"],
            1,
            "'unsound_claim' depends on axioms: [sorryAx]\n",
            "error: declaration uses 'sorry'\n",
        )
    )
    lean_smoke.check_sorry_rejected(
        subprocess.CompletedProcess(
            ["lean"],
            0,
            "'unsound_claim' depends on axioms: [sorryAx]\n",
            "",
        )
    )
    with pytest.raises(RuntimeError, match="failed to reject or flag sorry"):
        lean_smoke.check_sorry_rejected(
            subprocess.CompletedProcess(
                ["lean"],
                0,
                "'unsound_claim' does not depend on any axioms\n",
                "",
            )
        )

    lean_smoke.check_counterexample(
        subprocess.CompletedProcess(
            ["lean"],
            0,
            "'buggyCheck_exists_counterexample' does not depend on any axioms\n",
            "",
        ),
        expected_valid=True,
    )
    with pytest.raises(RuntimeError, match="forbidden axioms"):
        lean_smoke.check_counterexample(
            subprocess.CompletedProcess(
                ["lean"],
                0,
                "'buggyCheck_exists_counterexample' depends on axioms: [Lean.ofReduceBool]\n",
                "",
            ),
            expected_valid=True,
        )
    lean_smoke.check_counterexample(
        subprocess.CompletedProcess(["lean"], 1, "", "tactic 'decide' proved that the proposition is false\n"),
        expected_valid=False,
    )
    with pytest.raises(RuntimeError, match="unexpectedly accepted"):
        lean_smoke.check_counterexample(
            subprocess.CompletedProcess(["lean"], 0, "", ""),
            expected_valid=False,
        )

    def fake_smoke_runner(argv, **kwargs):
        target = argv[-1]
        if target == "--version":
            return subprocess.CompletedProcess(argv, 0, "Lean (version 4.37.1, linux, Release)\n", "")
        if target.endswith("valid_proof.lean"):
            return subprocess.CompletedProcess(argv, 0, "'clampIndex_lt_bound' does not depend on any axioms\n", "")
        if target.endswith("sorry_proof.lean"):
            return subprocess.CompletedProcess(
                argv,
                1,
                "'unsound_claim' depends on axioms: [sorryAx]\n",
                "error: declaration uses 'sorry'\n",
            )
        if target.endswith("counterexample_valid.lean"):
            return subprocess.CompletedProcess(
                argv,
                0,
                "'buggyCheck_exists_counterexample' does not depend on any axioms\n",
                "",
            )
        return subprocess.CompletedProcess(argv, 1, "", "decide failed\n")

    summary = lean_smoke.run_smoke(workdir=tmp_path / "smoke", runner=fake_smoke_runner)
    assert summary["status"] == "passed"
    assert len(summary["checks"]) == 4
    assert (tmp_path / "smoke" / "smoke-summary.json").is_file()
