"""Settings and registration of the correspondence job."""
from __future__ import annotations

from pathlib import Path
import tomllib

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import LEAN_FUNCTION_CORRESPONDENCE
from appsec_review.jobs.job_lean_correspondence import JOB_ID
from appsec_review.jobs.job_lean_correspondence.settings import CorrespondenceSettings
from appsec_review.jobs.job_lean_model_generation import JOB_ID as MODEL_JOB_ID
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_the_job_runs_after_model_generation_and_is_off_by_default() -> None:
    recipe = tomllib.loads((ROOT / "appsec-review.toml").read_text("utf-8"))
    assert not CorrespondenceSettings.from_mapping(recipe["jobs"][JOB_ID]["settings"]).enabled
    registry = builtin_registry()
    edges = wave1_dependencies(set(registry.job_ids()))
    assert edges is not None and edges[JOB_ID] == (MODEL_JOB_ID,)
    assert LEAN_FUNCTION_CORRESPONDENCE in registry.build(JOB_ID).produces


def test_the_job_cannot_be_enabled_without_the_models_it_compares(tmp_path: Path) -> None:
    text = (ROOT / "appsec-review.toml").read_text("utf-8")
    off = f"[jobs.{JOB_ID}.settings]\nenabled = false"
    assert off in text
    path = tmp_path / "appsec-review.toml"
    path.write_text(text.replace(off, off.replace("false", "true")), "utf-8")
    with pytest.raises(ValueError, match=f"{JOB_ID} requires enabled {MODEL_JOB_ID}"):
        load_config(path)


@pytest.mark.parametrize("raw, message", [
    ({"image": "clang"}, "unknown keys: image"),
    ({"enabled": 1}, "enabled"),
    ({"total_seconds": 5}, "total_seconds"),
    ({"group_size": 0}, "group_size"),
    ({"cases": 100_000}, "cases"),
    ({"seed": -1}, "seed"),
    ({"controls": 0}, "controls"),
    ({"controls": True}, "controls"),
], ids=["unknown", "enabled", "time", "group", "cases", "seed", "no-controls", "boolean"])
def test_settings_that_would_be_misread_are_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        CorrespondenceSettings.from_mapping(raw)
