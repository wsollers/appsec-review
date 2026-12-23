"""Settings and registration of the job that saves a round."""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_lean_round_record import JOB_ID, PRODUCES, TOPOLOGY
from appsec_review.jobs.job_lean_round_record.settings import RoundRecordSettings
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]
UPSTREAM = {"job_lean_claim_intake", "job_lean_correspondence", "job_lean_determination", "job_lean_fact_proof",
            "job_lean_model_generation", "job_lean_proposition_freeze", "job_lean_statement_check"}


def _enable(tmp_path: Path, *jobs: str) -> Path:
    text = (ROOT / "appsec-review.toml").read_text("utf-8")
    for job in jobs:
        text, found = re.subn(rf"(?m)^(\[jobs\.{job}\.settings\]\n)enabled = false$", r"\1enabled = true", text)
        assert found == 1
    path = tmp_path / "appsec-review.toml"
    path.write_text(text, "utf-8")
    return path


def test_the_job_runs_after_every_job_whose_result_it_saves_and_is_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))["jobs"][JOB_ID]
    assert not RoundRecordSettings.from_mapping(recipe["settings"]).enabled
    assert {step: tuple(row["tasks"]) for step, row in recipe["steps"].items()} == TOPOLOGY
    registry = builtin_registry()
    job, order = registry.build(JOB_ID), wave1_dependencies(set(registry.job_ids()))
    assert job.produces == PRODUCES and {row.job for row in job.consumes} == UPSTREAM
    assert order is not None and order[JOB_ID] == ("job_lean_determination",)


@pytest.mark.parametrize("enabled, missing", [
    ((), "job_lean_claim_intake"),
    (("job_lean_claim_intake",), "job_lean_model_generation"),
], ids=["no-claims", "no-models"])
def test_it_cannot_be_enabled_without_claims_and_models(tmp_path: Path, enabled: tuple[str, ...], missing: str) -> None:
    with pytest.raises(ValueError, match=f"{JOB_ID} requires enabled {missing}"):
        load_config(_enable(tmp_path, JOB_ID, *enabled))


def test_it_can_save_a_run_in_which_later_jobs_are_switched_off(tmp_path: Path) -> None:
    config = load_config(_enable(tmp_path, JOB_ID, "job_lean_claim_intake", "job_lean_model_generation"))
    assert config.jobs[JOB_ID].typed_settings == RoundRecordSettings(enabled=True)


@pytest.mark.parametrize("raw, message", [
    ({"previous_run": {}}, "unknown keys: previous_run"),
    ({"enabled": 1}, "enabled"),
], ids=["unknown", "enabled"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        RoundRecordSettings.from_mapping(raw)
