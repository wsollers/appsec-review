"""Functional metadata examples; neither Lean nor a target is needed."""
from __future__ import annotations

from graphlib import CycleError
import json
from pathlib import Path
import tomllib
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import LEAN_FORMALIZATION_COVERAGE, LEAN_FORMALIZATION_SUMMARY, LEAN_HISTORY
from appsec_review.jobs.job_lean_formalization.coverage_parser import build_empty_coverage_document
from appsec_review.jobs.job_lean_formalization.job import _build_degraded_summary_document
from appsec_review.jobs.job_lean_history import JOB_ID, build_job
from appsec_review.lean.history import HistorySettings, history
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime import Job, JobContext, JobRunner, TargetAccess, builtin_registry
from appsec_review.runtime.artifacts import current_link_path, unseal_tree
from tests.capture_fakes import build_capture_toml


def _contract() -> dict[str, Any]:
    return {
        "enabled": True,
        "assumptions": [
            {"id": "decimal", "scope": "Presentation uses a decimal point", "owner": "UI",
             "revision": "1", "evidence_status": "provided", "evidence_ref": "format-spec:1"},
        ],
        "declarations": [
            {"id": "Coordinate.label", "revision": "1", "law_id": "L2", "module": "Presentation",
             "assumptions": [], "depends_on": ["Decimal.format"]},
            {"id": "Decimal.format", "revision": "1", "law_id": "L1", "module": "Presentation",
             "assumptions": ["decimal"], "depends_on": []},
            {"id": "Duration.toMillis", "revision": "1", "law_id": "L3", "module": "Units",
             "assumptions": [], "depends_on": []},
        ],
    }


def _compare(contract: dict[str, Any], *, coordinate_digest: str = "a" * 64,
             status: str = "verified") -> dict[str, Any]:
    summary = {"status": status, "toolchain": "lean:4", "package_name": "Examples"}
    coverage = {
        "status": "available",
        "laws": [{"law_id": d["law_id"], "lean_modules": [d["module"]], "summary": d["id"]}
                 for d in _contract()["declarations"]],
        "files": [{"path": "decimal", "laws": ["L1"], "observed_sha256": coordinate_digest,
                   "expected_sha256": coordinate_digest, "excerpt_verified": True,
                   "modeled_line_ranges": [[1, 3]], "model_fidelity": "projection",
                   "coverage_status": "Partial"}],
    }
    rows = history(HistorySettings.from_mapping(contract), summary, coverage)
    return {row["id"]: row for row in rows}


def _with_prior() -> dict[str, Any]:
    contract = _contract()
    first = _compare(contract)
    for entry in contract["declarations"]:
        row = first[entry["id"]]
        assert row["state"] == "unknown" and row["sha256"]
        entry["previous_sha256"] = row["sha256"]
    return contract


@pytest.mark.parametrize("change", ["revision", "scope", "evidence", "excerpt", "declaration"])
def test_only_affected_declarations_go_stale(change: str) -> None:
    contract = _with_prior()
    contract["declarations"].reverse()
    assert {r["state"] for r in _compare(contract).values()} == {"current"}
    if change == "declaration":
        contract["declarations"][1]["revision"] = "2"
    elif change != "excerpt":
        field = "evidence_ref" if change == "evidence" else change
        contract["assumptions"][0][field] += "-updated"
    rows = _compare(contract, coordinate_digest=("b" if change == "excerpt" else "a") * 64)
    assert rows["Decimal.format"]["state"] == rows["Coordinate.label"]["state"] == "stale"
    assert "dependency:Decimal.format" in rows["Coordinate.label"]["reasons"]
    assert rows["Duration.toMillis"]["state"] == "current"


@pytest.mark.parametrize("status", ["missing", "unknown"])
def test_unavailable_external_evidence_propagates_without_minting_a_digest(status: str) -> None:
    contract = _with_prior()
    assumption = contract["assumptions"][0]
    assumption.pop("evidence_ref")
    assumption["evidence_status"] = status
    rows = _compare(contract)
    for name in ("Decimal.format", "Coordinate.label"):
        assert rows[name]["state"] == status
        assert rows[name]["sha256"] is None
    assert rows["Duration.toMillis"]["state"] == "current"


def test_absent_dependency_changed_edges_and_unusable_baseline() -> None:
    contract = _with_prior()
    label = contract["declarations"][0]
    label["depends_on"] = ["Unknown.format"]
    assert _compare(contract)["Coordinate.label"]["state"] == "missing"
    label["depends_on"] = []
    assert _compare(contract)["Coordinate.label"]["state"] == "stale"
    label["depends_on"] = ["Decimal.format"]
    assert {r["state"] for r in _compare(contract, status="degraded").values()} == {"unknown"}
    contract["declarations"][1]["module"] = "Other"
    assert _compare(contract)["Coordinate.label"]["state"] == "missing"


def test_reject_ambiguous_or_incomplete_submissions() -> None:
    contract = _contract()
    contract["declarations"][1]["depends_on"] = ["Coordinate.label"]
    with pytest.raises(CycleError):
        HistorySettings.from_mapping(contract)
    contract = _contract()
    contract["assumptions"].append(contract["assumptions"][0])
    with pytest.raises(ValueError, match="duplicate"):
        HistorySettings.from_mapping(contract)
    contract = _contract()
    contract["assumptions"][0].pop("evidence_ref")
    with pytest.raises(ValueError, match="evidence_ref"):
        HistorySettings.from_mapping(contract)


def test_registry_and_disabled_selection() -> None:
    recipe = tomllib.loads((Path(__file__).resolve().parents[3] / "appsec-review.toml").read_text("utf-8"))
    assert not HistorySettings.from_mapping(recipe["jobs"][JOB_ID]["settings"]).enabled
    registry = builtin_registry()
    job = registry.build(JOB_ID)
    assert job.target_access is TargetAccess.ACCEPTED_EVIDENCE
    assert job.consumes == (LEAN_FORMALIZATION_SUMMARY, LEAN_FORMALIZATION_COVERAGE)
    selected = set(registry.job_ids())
    enabled = wave1_dependencies(selected)
    disabled = wave1_dependencies(selected - {JOB_ID})
    assert enabled is not None and enabled[JOB_ID] == ("job_lean_formalization",)
    assert disabled is not None and JOB_ID not in disabled
    with pytest.raises(ValueError, match="requires enabled job_lean_formalization"):
        wave1_dependencies(selected - {"job_lean_formalization"})


def _publish_baseline(context: JobContext) -> dict[str, Any]:
    summary = _build_degraded_summary_document(context.run_id, [], formalization_present=True)
    summary.update(status="verified", package_name="Examples", toolchain="lean:4",
                   build_verified=True, leanchecker_verified=True)
    summary["axiom_audit"].update(checked=True, passed=True, declarations_audited=1)
    summary["counts"]["laws_count"] = 1
    coverage = build_empty_coverage_document(context.run_id, status="available")
    coverage["laws"].append({"law_id": "L3", "lean_modules": ["Units"], "summary": "Duration.toMillis"})
    context.write_json(LEAN_FORMALIZATION_SUMMARY, "lean-formalization-summary.json", summary)
    context.write_json(LEAN_FORMALIZATION_COVERAGE, "lean-formalization-coverage.json", coverage)
    return {"terminal_status": "SUCCEEDED"}


@pytest.mark.parametrize("with_baseline", [False, True], ids=["absent", "accepted"])
def test_publication_separates_package_audit_from_authored_assumptions(tmp_path: Path, with_baseline: bool) -> None:
    config = tmp_path / "appsec-review.toml"
    previous = _with_prior()["declarations"][2]["previous_sha256"]
    config.write_text("""
[runtime]
runs_dir = "runs"
data_dir = "data"
[jobs.job_lean_formalization]
name = "lean_formalization"
[jobs.job_lean_formalization.settings]
enabled = true
[jobs.job_lean_history]
name = "lean_history"
[jobs.job_lean_history.settings]
enabled = true
assumptions = []
declarations = [{ id = "Duration.toMillis", revision = "1", module = "Units", law_id = "L3", assumptions = [], depends_on = [], previous_sha256 = "PRIOR" }]
[jobs.job_lean_history.steps.compare]
workers = 1
[jobs.job_lean_history.steps.compare.tasks.declaration_history]
""".replace("PRIOR", previous) + build_capture_toml(), encoding="utf-8")
    cfg = load_config(config)
    try:
        runner = JobRunner(cfg)
        run_id = None
        if with_baseline:
            producer = Job("job_lean_formalization", "lean_formalization", _publish_baseline,
                           produces=(LEAN_FORMALIZATION_SUMMARY, LEAN_FORMALIZATION_COVERAGE),
                           target_access=TargetAccess.NONE)
            run_id = runner.run(producer)["run_id"]
        outcome = runner.run(build_job(), run_id=run_id)
        current = current_link_path(cfg.runtime.runs_dir / outcome["run_id"], JOB_ID)
        report = json.loads((current / "out" / LEAN_HISTORY.name / LEAN_HISTORY.pattern).read_bytes())
        assert report["authority"] == "metadata_only"
        assert report["assumptions"] == []
        if with_baseline:
            assert outcome["status"]["terminal_status"] == "SUCCEEDED"
            assert outcome["status"]["gap_count"] == 0
            assert report["baseline"]["axiom_audit"]["declarations_audited"] == 1
            assert report["declarations"][0]["state"] == "current"
        else:
            assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
            assert outcome["status"]["gap_count"] == 1
            assert report["baseline"]["axiom_audit"] is None
            assert report["declarations"][0]["state"] == "missing"
    finally:
        unseal_tree(tmp_path)
