"""Settings, registration and written instructions of the determination job."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_determination import JOB_ID, TOPOLOGY
from appsec_review.jobs.job_lean_determination.settings import DeterminationSettings
from appsec_review.lean.contracts import validate_lean_document

ROOT = Path(__file__).resolve().parents[3]


def test_the_job_is_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))["jobs"][JOB_ID]
    assert not DeterminationSettings.from_mapping(recipe["settings"]).enabled
    assert {step: tuple(row["tasks"]) for step, row in recipe["steps"].items()} == TOPOLOGY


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


def test_an_earlier_failed_search_counts_only_while_the_search_is_the_same() -> None:
    usual = DeterminationSettings()
    assert usual.search_sha256("a" * 64) == DeterminationSettings(workers=4).search_sha256("a" * 64)
    assert len({usual.search_sha256("a" * 64), usual.search_sha256("b" * 64),
                DeterminationSettings(tries_per_function=7).search_sha256("a" * 64),
                DeterminationSettings(proof_seconds=60).search_sha256("a" * 64),
                DeterminationSettings(cases=301).search_sha256("a" * 64)}) == 5


def test_the_example_answers_have_the_format_the_proof_writer_must_use() -> None:
    skill = (ROOT / "pipeline" / "skills" / "lean-proof-search" / "SKILL.md").read_text("utf-8")
    examples = [json.loads(row) for row in re.findall(r"```json\n(.*?)\n```", skill, re.DOTALL)]
    assert examples
    for row in examples:
        assert not list(validate_lean_document("lean-proof-answer.schema.json", row, ROOT))
    # Lean's brackets and arrows turn into question marks when the file is saved in the wrong encoding.
    assert "\u27e8" in skill and not re.search(r"\?(?!_)", skill)
