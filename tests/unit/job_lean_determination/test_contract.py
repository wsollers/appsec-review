"""Settings, registration and written instructions of the determination job."""
from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

import pytest

from appsec_review.jobs.job_lean_determination import JOB_ID, TOPOLOGY, build_job
from appsec_review.jobs.job_lean_determination.settings import DeterminationSettings
from appsec_review.lean.contracts import validate_lean_document
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_the_job_is_off_by_default_and_runs_after_everything_it_reads() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))["jobs"][JOB_ID]
    assert not DeterminationSettings.from_mapping(recipe["settings"]).enabled
    assert {step: tuple(row["tasks"]) for step, row in recipe["steps"].items()} == TOPOLOGY
    edges = wave1_dependencies(set(builtin_registry().job_ids()))
    assert edges is not None

    def before(job_id: str) -> set[str]:
        return {job_id}.union(*(before(row) for row in edges[job_id]))

    assert {artifact.job for artifact in build_job().consumes} <= before(JOB_ID)


@pytest.mark.parametrize("raw, message", [
    ({"memory": "4g"}, "unknown keys"),
    ({"enabled": "yes"}, "enabled"),
    ({"max_proof_tries": 0}, "max_proof_tries"),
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
                DeterminationSettings(max_proof_tries=7).search_sha256("a" * 64),
                DeterminationSettings(cases=301).search_sha256("a" * 64)}) == 4


def test_the_example_answers_have_the_format_the_proof_writer_must_use() -> None:
    skill = (ROOT / "pipeline" / "skills" / "lean-proof-search" / "SKILL.md").read_text("utf-8")
    examples = [json.loads(row) for row in re.findall(r"```json\n(.*?)\n```", skill, re.DOTALL)]
    assert examples
    for row in examples:
        assert not list(validate_lean_document("lean-proof-answer.schema.json", row, ROOT))
