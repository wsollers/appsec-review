"""Settings, registration and written instructions of the jobs that prove facts and decide claims."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs import job_lean_determination, job_lean_fact_proof
from appsec_review.jobs.job_lean_determination.settings import DeterminationSettings
from appsec_review.jobs.job_lean_fact_proof.settings import FactProofSettings
from appsec_review.lean.contracts import validate_lean_document

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("job, settings", [
    (job_lean_fact_proof, FactProofSettings), (job_lean_determination, DeterminationSettings),
], ids=["facts", "claims"])
def test_the_job_is_off_by_default(job: Any, settings: Any) -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))["jobs"][job.JOB_ID]
    assert not settings.from_mapping(recipe["settings"]).enabled
    assert {step: tuple(row["tasks"]) for step, row in recipe["steps"].items()} == job.TOPOLOGY


@pytest.mark.parametrize("raw, message", [
    ({"memory": "4g"}, "unknown keys"),
    ({"enabled": "yes"}, "enabled"),
    ({"tries_per_function": 0}, "tries_per_function"),
    ({"total_seconds": 5}, "total_seconds"),
    ({"models": {"default": {}, "second": {}}}, "models"),
], ids=["unknown", "enabled", "tries", "time", "models"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        DeterminationSettings.from_mapping(raw)


def test_how_facts_are_searched_is_not_set_twice() -> None:
    with pytest.raises(ValueError, match="unknown keys: proof_seconds"):
        FactProofSettings.from_mapping({"proof_seconds": 60})


def test_an_earlier_failed_search_counts_only_while_the_search_is_the_same() -> None:
    usual, texts = DeterminationSettings(), ("a" * 64, "c" * 64)
    assert usual.search_sha256(*texts) == DeterminationSettings(workers=4).search_sha256(*texts)
    assert len({usual.search_sha256(*texts), usual.search_sha256("b" * 64, texts[1]),
                usual.search_sha256(texts[0], "b" * 64),
                DeterminationSettings(tries_per_function=7).search_sha256(*texts),
                DeterminationSettings(proof_seconds=60).search_sha256(*texts),
                DeterminationSettings(cases=301).search_sha256(*texts)}) == 6


def test_the_example_answers_have_the_format_the_proof_writer_must_use() -> None:
    skill = (ROOT / "pipeline" / "skills" / "lean-proof-search" / "SKILL.md").read_text("utf-8")
    examples = [json.loads(row) for row in re.findall(r"```json\n(.*?)\n```", skill, re.DOTALL)]
    assert examples
    for row in examples:
        assert not list(validate_lean_document("lean-proof-answer.schema.json", row, ROOT))
    # Lean's brackets and arrows turn into question marks when the file is saved in the wrong encoding.
    assert "\u27e8" in skill and not re.search(r"\?(?!_)", skill)
