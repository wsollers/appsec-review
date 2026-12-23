"""Settings and registration of the statement freeze job."""
from __future__ import annotations

from pathlib import Path
import tomllib

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_lean_proposition_freeze import JOB_ID
from appsec_review.jobs.job_lean_proposition_freeze.settings import PropositionFreezeSettings
from appsec_review.jobs.job_lean_statement_check import JOB_ID as CHECK_ID
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_the_job_is_registered_after_the_claims_and_models_and_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))
    assert not PropositionFreezeSettings.from_mapping(recipe["jobs"][JOB_ID]["settings"]).enabled
    edges = wave1_dependencies(set(builtin_registry().job_ids()))
    # The model generation job is reached through the intake, which also waits for it.
    assert edges is not None and edges[JOB_ID] == ("job_lean_claim_intake",)
    assert "job_lean_model_generation" in edges["job_lean_claim_intake"]


@pytest.mark.parametrize("profile", [None, *sorted(path.stem for path in (ROOT / "profiles").glob("*.toml"))])
def test_no_model_checks_its_own_statements(profile: str | None) -> None:
    config = load_config(ROOT / "appsec-review.toml", profile=profile)
    author, checker = (config.jobs[job].settings["models"]["default"]["model"] for job in (JOB_ID, CHECK_ID))
    # The providers spell the same model with a dot or a dash.
    assert author.replace(".", "-") != checker.replace(".", "-")


@pytest.mark.parametrize("raw, message", [
    ({"previous_rounds": []}, "unknown keys"),
    ({"enabled": "yes"}, "enabled"),
    ({"max_statement_tries": 0}, "max_statement_tries"),
    ({"models": {"default": {}, "checker": {}}}, "exactly 'default'"),
    ({"tool_id": "lean"}, "tool_id"),
    ({"memory": "lots"}, "memory"),
], ids=["unknown", "enabled", "tries", "models", "tool", "memory"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        PropositionFreezeSettings.from_mapping(raw)
