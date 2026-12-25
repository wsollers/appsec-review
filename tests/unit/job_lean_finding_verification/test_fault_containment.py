"""Focused (<10s) non-halting fault-containment regressions for `job_lean_finding_verification`."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import os
from pathlib import Path
import stat
from typing import Any

import pytest

from appsec_review.inference import ModelRequest, ModelResult, ProviderError
from appsec_review.interchange import GAP_SCHEMA, ProducerStatus
from appsec_review.jobs.job_lean_finding_verification import (
    JOB_ID,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    build_job,
)
from appsec_review.lean import (
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
    LeanCommandOutcome,
    validate_lean_document,
    wrap_non_halting_unit,
)
from appsec_review.runtime import Job, Unit, UnitExecutor
from appsec_review.runtime.artifacts import (
    iter_instance_gaps,
    resolve_artifact_inputs,
    resolve_current_attempt,
    unseal_tree,
)

from .test_lean_finding_verification import (
    ROOT,
    formalization_coverage_fixture,
    formalization_summary_fixture,
    lake_cache_fixture,
    make_job_runner,
    seed_review_findings,
    seed_upstream_attempt,
)


@pytest.fixture(autouse=True)
def _unseal_tmp_on_teardown(tmp_path: Path):
    yield
    if tmp_path.exists():
        unseal_tree(tmp_path)


def _valid_witness_proposal() -> dict[str, Any]:
    return {
        "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
        "disposition": "formulated",
        "obligation_kind": "counterexample_witness",
        "lean_imports": ["TargetSpec.Axis"],
        "declaration_name": "appsec_fault_probe",
        "lean_source": (
            "theorem appsec_fault_probe : ∃ p : TargetSpec.Point2D, "
            "TargetSpec.Admitted p ∧ TargetSpec.swapAxes p ≠ p := by\n"
            "  refine ⟨{ x := 1, y := 2 }, ?_, ?_⟩ <;> decide"
        ),
        "modeled_symbols": ["TargetSpec.swapAxes"],
        "witness_bindings": [
            {
                "parameter": "p",
                "lean_value": "{ x := 1, y := 2 }",
                "concrete_summary": "Point (1, 2).",
            }
        ],
        "rationale": "Specification witness check.",
    }


def _seed_standard_run(run_root: Path) -> None:
    run_root.mkdir(parents=True, exist_ok=True)
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_root.name),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_root.name),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [{"claim_id": "claim-fault-1", "locators": ["src/axis.cpp:10-20"]}],
    )


def _assert_sealed_completed_with_gaps(run_root: Path, outcome: Mapping[str, Any]) -> dict[str, Any]:
    assert outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    current = resolve_current_attempt(run_root, JOB_ID, "default")
    assert current is not None and current.name == "attempt_0001"

    gaps = list(iter_instance_gaps(current))
    assert len(gaps) >= 1
    assert all(g.as_dict()["schema"] == GAP_SCHEMA for g in gaps)

    summary_inputs = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)
    assert len(summary_inputs) == 1
    summary_path = summary_inputs[0].path
    mode = stat.S_IMODE(os.lstat(summary_path).st_mode)
    assert (mode & 0o222) == 0, f"expected read-only sealed summary file, got mode {oct(mode)}"

    summary_doc = summary_inputs[0].read_json()
    assert summary_doc["schema"] == LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA
    assert validate_lean_document("lean-finding-verification-summary.schema.json", summary_doc, ROOT) == []
    assert summary_doc["status"] == "degraded"
    assert summary_doc["counts"]["gaps_count"] >= 1
    assert len(summary_doc["gaps"]) >= 1
    return summary_doc


class _StaticOutcomeLeanRunner:
    def __init__(self, outcome: LeanCommandOutcome) -> None:
        self._outcome = outcome

    def lean_flags(self) -> tuple[str, ...]:
        return ("-DwarningAsError=true", "-M", "3072", "-T", "200000")

    def execute(
        self,
        argv: Sequence[str],
        *,
        target_mount_dir: Path,
        scratch_dir: Path,
        working_directory: str = "/scratch",
        extra_mounts: Sequence[Any] = (),
        environment: Mapping[str, str] | None = None,
    ) -> LeanCommandOutcome:
        del argv, target_mount_dir, scratch_dir, working_directory, extra_mounts, environment
        return self._outcome


@pytest.mark.parametrize(
    ("case_id", "outcome_obj"),
    [
        (
            "image_unavailable",
            LeanCommandOutcome(
                ok=False,
                status="image_unavailable",
                exit_code=None,
                stdout="",
                stderr="",
                receipt_path=None,
                error_detail="ImageUnavailableError: appsec-review/tool-lean:4.37.1 not present",
            ),
        ),
        (
            "container_oom_137",
            LeanCommandOutcome(
                ok=False,
                status="oom",
                exit_code=137,
                stdout="",
                stderr="Killed",
                receipt_path=None,
                error_detail="tool-lean exceeded memory cap (4g)",
            ),
        ),
        (
            "container_timeout",
            LeanCommandOutcome(
                ok=False,
                status="timeout",
                exit_code=124,
                stdout="",
                stderr="timed out",
                receipt_path=None,
                error_detail="tool-lean execution timed out",
            ),
        ),
        (
            "no_server",
            LeanCommandOutcome(
                ok=False,
                status="execution_error",
                exit_code=None,
                stdout="",
                stderr="",
                receipt_path=None,
                error_detail="LeanFleetError: no server",
            ),
        ),
    ],
    ids=["missing-image", "oom-137", "timeout", "no-server"],
)
def test_container_faults_degrade_cleanly_without_raising(
    tmp_path: Path,
    case_id: str,
    outcome_obj: LeanCommandOutcome,
) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    _seed_standard_run(run_root)

    job = build_job(
        infer=lambda _req, *, timeout_seconds: ModelResult(_valid_witness_proposal()),
        runner_factory=lambda: _StaticOutcomeLeanRunner(outcome_obj),
        repository_root=ROOT,
    )
    outcome = runner.run(job, run_id=run_id)
    summary_doc = _assert_sealed_completed_with_gaps(run_root, outcome)
    assert summary_doc["counts"]["inconclusive_count"] == 1
    assert summary_doc["items"][0]["verdict"] == "inconclusive"
    (finding,) = resolve_artifact_inputs(run_root, LEAN_FINDING_RESULTS)
    said = finding.read_json()["summary"]
    assert ("could not run" in said) == (case_id in {"image_unavailable", "no_server"}), said


def test_llm_provider_exception_across_all_three_retries_degrades_cleanly(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    _seed_standard_run(run_root)

    attempts = 0

    def failing_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal attempts
        del req, timeout_seconds
        attempts += 1
        raise ProviderError("upstream model endpoint 503 unavailable", retryable=True, code="http_503")

    job = build_job(
        infer=failing_infer,
        runner_factory=lambda: pytest.fail("tool-lean must not run when formulation failed"),
        repository_root=ROOT,
    )
    outcome = runner.run(job, run_id=run_id)
    assert attempts == 3
    summary_doc = _assert_sealed_completed_with_gaps(run_root, outcome)
    assert summary_doc["counts"]["inconclusive_count"] == 1
    assert summary_doc["items"][0]["verdict"] == "inconclusive"


def test_upstream_formalization_degraded_or_missing_cache_never_crashes(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        terminal_status="COMPLETED_WITH_GAPS",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(
                run_id, status="degraded", cache_published=False
            ),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
    )
    seed_review_findings(
        run_root,
        [
            {"claim_id": "claim-modeled", "locators": ["src/axis.cpp:10-20"]},
            {"claim_id": "claim-excluded", "locators": ["src/codec.cpp:5-10"]},
        ],
    )

    job = build_job(infer=None, runner_factory=None, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)
    summary_doc = _assert_sealed_completed_with_gaps(run_root, outcome)
    by_claim = {row["claim_id"]: row for row in summary_doc["items"]}
    assert by_claim["claim-modeled"]["verdict"] == "inconclusive"
    assert by_claim["claim-excluded"]["verdict"] == "unmodeled_scope"


@pytest.mark.parametrize(
    ("fault_unit_id", "exc_cls"),
    [
        ("load.select_candidates", KeyError),
        ("formulate.lean_obligations", RuntimeError),
        ("check.kernel_verify", KeyError),
        ("acceptance.publish_handoff", RuntimeError),
    ],
    ids=["fault-load", "fault-formulate", "fault-check", "fault-publish"],
)
def test_unexpected_exception_inside_any_unit_handler_degrades_cleanly(
    tmp_path: Path,
    fault_unit_id: str,
    exc_cls: type[Exception],
) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    _seed_standard_run(run_root)

    base_job = build_job(
        infer=lambda _req, *, timeout_seconds: ModelResult(_valid_witness_proposal()),
        runner_factory=lambda: _StaticOutcomeLeanRunner(
            LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout="'appsec_fault_probe' depends on axioms: [propext]\n",
                stderr="",
                receipt_path=None,
            )
        ),
        repository_root=ROOT,
    )

    mutated_units: list[Unit] = []
    for unit in base_job.units:
        if unit.unit_id == fault_unit_id:
            salvage_fn = getattr(unit.handler, "salvage_degraded")

            def _raising_inner(_u: Any, _cls: type[Exception] = exc_cls, _uid: str = fault_unit_id) -> Mapping[str, Any]:
                raise _cls(f"injected fault inside {_uid}")

            wrapped = wrap_non_halting_unit(
                unit.unit_id,
                _raising_inner,
                fallback_factory=lambda u, msg, _s=salvage_fn: _s(u, reason=msg),
            )
            mutated_units.append(
                Unit(
                    unit.unit_id,
                    wrapped,
                    dependencies=unit.dependencies,
                )
            )
        else:
            mutated_units.append(unit)

    faulted_job = Job(
        job_id=base_job.job_id,
        name=base_job.name,
        handler=UnitExecutor(tuple(mutated_units), workers=1).execute,
        produces=base_job.produces,
        consumes=base_job.consumes,
        dispatch=base_job.dispatch,
        target_access=base_job.target_access,
        strict_gaps=base_job.strict_gaps,
        schema_identity=base_job.schema_identity,
        units=tuple(mutated_units),
        result_transform=base_job.result_transform,
    )

    outcome = runner.run(faulted_job, run_id=run_id)
    _assert_sealed_completed_with_gaps(run_root, outcome)
