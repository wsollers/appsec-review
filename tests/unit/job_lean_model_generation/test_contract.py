"""Settings and registration of the Lean model generation job."""
from __future__ import annotations

from pathlib import Path
import tomllib

import pytest

from appsec_review.jobs.job_lean_model_generation import JOB_ID
from appsec_review.jobs.job_lean_model_generation.settings import ModelGenerationSettings
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]
ROUND = {"contract_id": "component:a", "path": "rounds/a", "sha256": "a" * 64}
BOUNDARY = {"contract_id": "component:a", "functions": ["puts"]}


def test_the_job_is_registered_after_the_compiled_build_and_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))
    assert not ModelGenerationSettings.from_mapping(recipe["jobs"][JOB_ID]["settings"]).enabled
    edges = wave1_dependencies(set(builtin_registry().job_ids()))
    assert edges is not None and "job_cpp_compiled_analysis" in edges[JOB_ID]


@pytest.mark.parametrize("raw, message", [
    ({"contracts": []}, "unknown keys"),
    ({"enabled": "yes"}, "enabled"),
    ({"contracts_dir": "../elsewhere"}, "contracts_dir"),
    ({"contracts_dir": "/etc"}, "contracts_dir"),
    ({"previous_rounds": [ROUND, ROUND]}, "names a contract twice"),
    ({"previous_rounds": [{**ROUND, "sha256": "latest"}]}, "SHA-256"),
    ({"previous_rounds": [{**ROUND, "path": "../rounds/a"}]}, "without"),
    ({"previous_rounds": [{"contract_id": "component:a", "path": "rounds/a"}]}, "exactly"),
    ({"boundary_functions": [BOUNDARY, BOUNDARY]}, "names a contract twice"),
    ({"boundary_functions": [{**BOUNDARY, "functions": []}]}, "functions"),
    ({"boundary_functions": [{**BOUNDARY, "functions": "puts"}]}, "functions"),
    ({"previous_models": {"path": "../run", "sha256": "a" * 64}}, "previous_models needs a path without"),
    ({"previous_models": {"path": "run", "sha256": "latest"}}, "previous_models needs the SHA-256 .* compiled-models.json"),
    ({"memory": "lots"}, "memory"),
    ({"lean_num_threads": 0}, "lean_num_threads"),
    ({"program_seconds": 0}, "program_seconds"),
    ({"program_memory_mb": 1}, "program_memory_mb"),
], ids=["unknown", "enabled", "parent", "absolute", "twice", "no-hash", "round-parent", "round-keys", "boundary-twice", "boundary-empty", "boundary-text",
        "models-parent", "models-hash", "memory", "threads", "program-seconds", "program-memory"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ModelGenerationSettings.from_mapping(raw)
