"""Settings, registration and written instructions of the statement check."""
from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

import pytest

from appsec_review.jobs.job_lean_statement_check import JOB_ID
from appsec_review.jobs.job_lean_statement_check.settings import StatementCheckSettings
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination.vocabulary import FailureClass
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_the_job_is_registered_after_the_statements_and_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))
    assert not StatementCheckSettings.from_mapping(recipe["jobs"][JOB_ID]["settings"]).enabled
    edges = wave1_dependencies(set(builtin_registry().job_ids()))
    # The claims and the models are reached through the freeze job, which also waits for them.
    assert edges is not None and edges[JOB_ID] == ("job_lean_proposition_freeze",)


@pytest.mark.parametrize("raw, message", [
    ({"container": {}}, "unknown keys"),
    ({"enabled": "yes"}, "enabled"),
    ({"max_source_characters": 10}, "max_source_characters"),
    ({"parallel_questions": 0}, "parallel_questions"),
    ({"models": {"default": {}, "author": {}}}, "models"),
], ids=["unknown", "enabled", "source", "parallel", "models"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        StatementCheckSettings.from_mapping(raw)


def test_the_example_answers_have_the_format_the_checker_must_use() -> None:
    skill = (ROOT / "pipeline" / "skills" / "lean-statement-check" / "SKILL.md").read_text("utf-8")
    examples = [json.loads(row) for row in re.findall(r"```json\n(.*?)\n```", skill, re.DOTALL)]
    assert {row["answer"] for row in examples} == {"cannot_tell", "no", "yes"}
    for row in examples:
        assert not list(validate_lean_document("statement-check-answer.schema.json", row, ROOT))
    skill = (ROOT / "pipeline" / "skills" / "lean-failure-classes" / "SKILL.md").read_text("utf-8")
    [example] = [json.loads(row) for row in re.findall(r"```json\n(.*?)\n```", skill, re.DOTALL)]
    assert not list(validate_lean_document("failure-classes-answer.schema.json", example, ROOT))
    assert set(example["failure_classes"]) <= set(FailureClass)
