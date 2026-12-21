"""Non-halting fault-containment regressions for ``job_lean_formalization`` via ``JobRunner``."""
from __future__ import annotations

from collections.abc import Iterator
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime.executor import (
    ExecutionRequest,
    ExecutionResult,
    ImageUnavailableError,
)
from appsec_review.jobs.artifacts import (
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
)
from appsec_review.jobs.job_lean_formalization import JOB_ID, build_job
import appsec_review.jobs.job_lean_formalization.job as lean_job_mod
from appsec_review.lean.contracts import LeanFormalizationSettings, validate_lean_document
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import (
    current_link_path,
    iter_instance_gaps,
    read_instance_status,
    unseal_tree,
)
from appsec_review.runtime.units import UnitContext
from tests.capture_fakes import build_capture_toml

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _fast_fsync_and_unseal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    yield
    unseal_tree(tmp_path)


def _write_test_config(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    lines = [
        "[runtime]",
        'runs_dir = "runs"',
        'data_dir = "data"',
        "",
        f"[jobs.{JOB_ID}]",
        f'name = "{JOB_ID}"',
        "workers = 2",
        "",
        f"[jobs.{JOB_ID}.settings]",
        "enabled = true",
        "",
    ]
    cfg_path = root / "appsec-review.toml"
    cfg_path.write_text("\n".join(lines) + "\n" + build_capture_toml(), encoding="utf-8")
    return cfg_path


def _seed_target(target_root: Path, *, corrupt_excerpt: bool = False, broken_toml: bool = False) -> Path:
    (target_root / "src").mkdir(parents=True, exist_ok=True)
    src_file = target_root / "src" / "main.cpp"
    src_bytes = b"int main() {\n  return 0;\n}\n"
    src_file.write_bytes(src_bytes)

    expected_sha = "f" * 64 if corrupt_excerpt else hashlib.sha256(src_bytes).hexdigest()

    form_dir = target_root / "formalization"
    lean_dir = form_dir / "LEAN"
    lean_dir.mkdir(parents=True, exist_ok=True)

    (form_dir / "check-sources.sh").write_text(
        f"check src/main.cpp '1,3p' {expected_sha}\n",
        encoding="utf-8",
    )
    (form_dir / "coverage.md").write_text(
        "# Coverage\n\n"
        "| Law | Evidence and interpretation |\n"
        "| --- | --- |\n"
        "| H | [Smoke](LEAN/Smoke.lean): exit status. |\n\n"
        "| File | Status | Observation or reason |\n"
        "| --- | --- | --- |\n"
        "| `src/main.cpp` | Partial | H: 1-3 exit status. |\n",
        encoding="utf-8",
    )
    (lean_dir / "lean-toolchain").write_text("leanprover/lean4:v4.37.1\n", encoding="utf-8")
    if broken_toml:
        (lean_dir / "lakefile.toml").write_text("name = [unclosed broken toml ===\n", encoding="utf-8")
    else:
        (lean_dir / "lakefile.toml").write_text(
            'name = "smoke"\n'
            "[[lean_lib]]\n"
            'name = "Smoke"\n'
            'roots = ["Smoke"]\n',
            encoding="utf-8",
        )
    (lean_dir / "Smoke.lean").write_text(
        "namespace Smoke\ntheorem ok : True := trivial\nend Smoke\n",
        encoding="utf-8",
    )
    return target_root


def _assert_degraded_sealed_and_published(run_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    status_doc = read_instance_status(run_root, JOB_ID)
    assert status_doc is not None
    assert status_doc["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert status_doc["gap_count"] >= 1

    cur_link = current_link_path(run_root, JOB_ID)
    assert cur_link.is_symlink()
    assert os.readlink(cur_link) == "attempt_0001"

    gaps = list(iter_instance_gaps(cur_link))
    assert len(gaps) >= 1

    summary_path = cur_link / "out" / LEAN_FORMALIZATION_SUMMARY.name / "lean-formalization-summary.json"
    cov_path = cur_link / "out" / LEAN_FORMALIZATION_COVERAGE.name / "lean-formalization-coverage.json"
    assert summary_path.is_file()
    assert cov_path.is_file()

    assert stat.S_IMODE(summary_path.stat().st_mode) & 0o222 == 0
    assert stat.S_IMODE(cov_path.stat().st_mode) & 0o222 == 0

    summary_doc = json.loads(summary_path.read_text(encoding="utf-8"))
    cov_doc = json.loads(cov_path.read_text(encoding="utf-8"))
    assert validate_lean_document("lean-formalization-summary.schema.json", summary_doc, REPO_ROOT) == []
    assert validate_lean_document("lean-formalization-coverage.schema.json", cov_doc, REPO_ROOT) == []
    assert summary_doc["status"] == "degraded"
    assert summary_doc["cache_published"] is False
    assert len(summary_doc["gaps"]) >= 1
    return summary_doc, cov_doc


class _MissingImageExecutor:
    def execute(self, _request: ExecutionRequest) -> ExecutionResult:
        raise ImageUnavailableError("tool-lean image is not provisioned on this host")


class _SimulatedFailureExecutor:
    def __init__(self, run_root: Path, *, oom_killed: bool = False, timed_out: bool = False) -> None:
        self.run_root = run_root
        self.oom_killed = oom_killed
        self.timed_out = timed_out

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        stdout_file = request.scratch_root / "sim_stdout.txt"
        stderr_file = request.scratch_root / "sim_stderr.txt"
        receipt_file = request.scratch_root / "sim_receipt.json"
        stdout_file.write_text("", encoding="utf-8")
        stderr_file.write_text("container killed\n", encoding="utf-8")
        exit_code = 137 if self.oom_killed else (124 if self.timed_out else 1)
        receipt_doc = {
            "schema": "appsec-review/container-execution/1",
            "tool_id": request.tool_id,
            "exit_code": exit_code,
            "oom_killed": self.oom_killed,
            "timed_out": self.timed_out,
        }
        receipt_file.write_text(json.dumps(receipt_doc), encoding="utf-8")
        return ExecutionResult(
            schema="appsec-review/container-execution/1",
            tool_id=request.tool_id,
            image_tag="appsec-review/tool-lean:4.37.1",
            image_id="sha256:" + "a" * 64,
            image_digest="sha256:" + "b" * 64,
            argv_identity="sha256:" + "c" * 64,
            mounts=(),
            limits={"cpus": "2", "memory": "4g"},
            started_at="2026-12-21T00:00:00Z",
            completed_at="2026-12-21T00:00:01Z",
            exit_code=exit_code,
            timed_out=self.timed_out,
            oom_killed=self.oom_killed,
            stdout_truncated=False,
            stderr_truncated=False,
            stdout_path=stdout_file.relative_to(self.run_root).as_posix(),
            stderr_path=stderr_file.relative_to(self.run_root).as_posix(),
            receipt_path=receipt_file.relative_to(self.run_root).as_posix(),
        )


def test_fault_missing_tool_lean_image_degrades_to_completed_with_gaps(tmp_path: Path) -> None:
    target = _seed_target(tmp_path / "target")
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    def _runner_factory(unit: UnitContext, settings: LeanFormalizationSettings) -> LeanContainerRunner:
        return LeanContainerRunner(
            repository_root=REPO_ROOT,
            run_root=unit.job.run_root,
            tool_id=settings.tool_id,
            memory=settings.memory,
            memory_swap=settings.memory_swap,
            executor_factory=lambda _cat, _rr: _MissingImageExecutor(),  # type: ignore[return-value]
        )

    job = build_job(runner_factory=_runner_factory, repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=target)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, _ = _assert_degraded_sealed_and_published(cfg.runtime.runs_dir / outcome["run_id"])
    assert any("image_unavailable" in g for g in summary_doc["gaps"])


@pytest.mark.parametrize(
    ("mode", "expected_token"),
    [
        ("oom", "oom"),
        ("timeout", "timeout"),
    ],
)
def test_fault_container_oom_and_timeout_degrade_to_completed_with_gaps(
    tmp_path: Path,
    mode: str,
    expected_token: str,
) -> None:
    target = _seed_target(tmp_path / "target")
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    def _runner_factory(unit: UnitContext, settings: LeanFormalizationSettings) -> LeanContainerRunner:
        return LeanContainerRunner(
            repository_root=REPO_ROOT,
            run_root=unit.job.run_root,
            tool_id=settings.tool_id,
            memory=settings.memory,
            memory_swap=settings.memory_swap,
            executor_factory=lambda _cat, rr: _SimulatedFailureExecutor(  # type: ignore[return-value]
                rr,
                oom_killed=(mode == "oom"),
                timed_out=(mode == "timeout"),
            ),
        )

    job = build_job(runner_factory=_runner_factory, repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=target)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, _ = _assert_degraded_sealed_and_published(cfg.runtime.runs_dir / outcome["run_id"])
    assert any(expected_token in g.lower() for g in summary_doc["gaps"])


def test_fault_excerpt_sha256_mismatch_degrades_to_completed_with_gaps(tmp_path: Path) -> None:
    target = _seed_target(tmp_path / "target", corrupt_excerpt=True)
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    def _runner_factory(unit: UnitContext, settings: LeanFormalizationSettings) -> LeanContainerRunner:
        return LeanContainerRunner(
            repository_root=REPO_ROOT,
            run_root=unit.job.run_root,
            tool_id=settings.tool_id,
            executor_factory=lambda _cat, _rr: _MissingImageExecutor(),  # type: ignore[return-value]
        )

    job = build_job(runner_factory=_runner_factory, repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=target)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, cov_doc = _assert_degraded_sealed_and_published(
        cfg.runtime.runs_dir / outcome["run_id"]
    )
    assert summary_doc["excerpt_checks"]["mismatched"] == 1
    assert any("excerpt_digest_mismatch" in g for g in summary_doc["gaps"])
    assert cov_doc["files"][0]["excerpt_verified"] is False


def test_fault_broken_lakefile_toml_syntax_degrades_to_completed_with_gaps(tmp_path: Path) -> None:
    target = _seed_target(tmp_path / "target", broken_toml=True)
    cfg = load_config(_write_test_config(tmp_path / "ws"))
    calls: list[str] = []

    def _runner_factory() -> Any:
        calls.append("invoked")
        raise AssertionError("container must not run when lakefile.toml has invalid TOML syntax")

    job = build_job(runner_factory=_runner_factory, repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=target)

    assert calls == []
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, _ = _assert_degraded_sealed_and_published(cfg.runtime.runs_dir / outcome["run_id"])
    assert any("lakefile.toml" in g for g in summary_doc["gaps"])


@pytest.mark.parametrize("fault_stage", ["discover", "verify", "build", "publish"])
def test_fault_unexpected_runtime_error_inside_any_unit_degrades_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault_stage: str,
) -> None:
    target = _seed_target(tmp_path / "target")
    cfg = load_config(_write_test_config(tmp_path / "ws"))

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("boom")

    if fault_stage == "discover":
        monkeypatch.setattr(lean_job_mod, "_parse_lakefile_metadata", _boom)
    elif fault_stage == "verify":
        monkeypatch.setattr(lean_job_mod, "verify_source_excerpts", _boom)
    elif fault_stage == "publish":
        monkeypatch.setattr(lean_job_mod, "_collect_all_gap_messages", _boom)

    def _runner_factory(unit: UnitContext, settings: LeanFormalizationSettings) -> LeanContainerRunner:
        if fault_stage == "build":
            raise RuntimeError("boom")
        return LeanContainerRunner(
            repository_root=REPO_ROOT,
            run_root=unit.job.run_root,
            tool_id=settings.tool_id,
            executor_factory=lambda _cat, _rr: _MissingImageExecutor(),  # type: ignore[return-value]
        )

    job = build_job(runner_factory=_runner_factory, repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=target)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, _ = _assert_degraded_sealed_and_published(cfg.runtime.runs_dir / outcome["run_id"])
    assert any("boom" in g for g in summary_doc["gaps"])


def test_fault_invalid_job_settings_degrade_cleanly_without_raising(tmp_path: Path) -> None:
    from dataclasses import replace
    from types import MappingProxyType

    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / "appsec-review.toml"
    cfg_path.write_text(
        "\n".join(
            [
                "[runtime]",
                'runs_dir = "runs"',
                'data_dir = "data"',
                "",
                f"[jobs.{JOB_ID}]",
                f'name = "{JOB_ID}"',
                "workers = 2",
                "",
                f"[jobs.{JOB_ID}.settings]",
                "enabled = true",
                "",
            ]
        )
        + "\n"
        + build_capture_toml(),
        encoding="utf-8",
    )
    plain_target = tmp_path / "plain"
    plain_target.mkdir()

    base_cfg = load_config(cfg_path)
    bad_job_cfg = replace(
        base_cfg.job(JOB_ID),
        settings=MappingProxyType({"unknown_bogus_setting": "bad"}),
        typed_settings=None,
    )
    cfg = replace(base_cfg, jobs=MappingProxyType({**dict(base_cfg.jobs), JOB_ID: bad_job_cfg}))
    job = build_job(repository_root=REPO_ROOT)
    outcome = JobRunner(cfg).run(job, target_root=plain_target)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_doc, _ = _assert_degraded_sealed_and_published(cfg.runtime.runs_dir / outcome["run_id"])
    assert any("unknown_bogus_setting" in g for g in summary_doc["gaps"])
