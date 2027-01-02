"""Acceptance helpers: a runnable configuration and scenario for ``job_inference_security_review``.

``write_config`` copies the repository's own ``[jobs.job_inference_security_review]`` tables and
applies the slice 1 acceptance overrides (two hunted units, a team-package budget that leaves one
lane B package unlaunched, caps that exercise lane B triage). It also copies the upstream
``[jobs.job_review_data_indexing]`` tables verbatim, because the fixture run holds that job's accepted
handoff and a handoff must match its job's configuration in the run's frozen configuration. ``define_job`` is the reconstructable
Dagster entry point used by multiprocess acceptance runs; the injected ``Infer`` double is the
scripted :mod:`tests.fixtures.inference_review.fake_infer`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

from tests.capture_fakes import build_capture_toml

ROOT = Path(__file__).resolve().parents[3]
JOB = "job_inference_security_review"
OVERRIDES = {
    "review_teams": 1, "hunt_max_units": 2, "hunt_max_claims_per_package": 2, "lead_budget_share": 0.9,
    "budget_team_packages": 10, "incomplete_gap_ratio": 0.4, "assume_real": False,
    "check_admitted": "assessed",       # the scripted first check says no to every lead it is asked about
}


UPSTREAM = "job_review_data_indexing"
ORIGINAL_PRODUCERS = (
    "job_target_catalog", "job_evidence_collection", "job_codeql_analysis",
    "job_ci_configuration_analysis", "job_review_prioritization",
    "job_source_history_analysis", "job_security_tagging",
)


def repository_job_tables(job_id: str) -> str:
    """The repository configuration's tables for one job, verbatim."""
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    start = text.index(f"[jobs.{job_id}]\n")
    lines = []
    for line in text[start:].splitlines():
        if line.startswith("[") and job_id not in line:
            break
        lines.append(line)
    return "\n".join(lines) + "\n"


def job_tables(overrides: Mapping[str, Any] | None = None) -> str:
    body = repository_job_tables(JOB)
    for key, value in {**OVERRIDES, **dict(overrides or {})}.items():
        body, count = re.subn(rf"(?m)^{key} = .*$", f"{key} = {json.dumps(value)}", body)
        if count != 1:
            raise KeyError(f"override did not match exactly one setting: {key}")
    return body


def write_config(directory: Path, runs_dir: Path, *, overrides: Mapping[str, Any] | None = None,
                 extra: str = "") -> Path:
    """``extra`` is appended TOML (for example an additional model profile table).

    The fixture's run has C files but neither a CodeQL result nor tree-sitter output, so it goes on without reachability.
    """
    path = Path(directory) / "appsec-review.toml"
    path.write_text(f"""[runtime]
runs_dir = "{Path(runs_dir).as_posix()}"
data_dir = "data"
metadata_dir = "{(Path(runs_dir) / 'metadata').as_posix()}"

[orchestration.dagster]
executor = "multiprocess"
max_concurrent = 8

[orchestration.dagster.pools]
lifecycle = 1
application = 4
inference_teams = 2
inference_score = 1

[vetting]
allow_missing_reachability = true

{job_tables(overrides)}
{repository_job_tables(UPSTREAM)}
{repository_job_tables("job_review_package_assembly")}
{''.join(repository_job_tables(name) for name in ORIGINAL_PRODUCERS)}
{extra}
{build_capture_toml()}""", encoding="utf-8")
    return path


def write_overlay(directory: Path, review_teams: int) -> Path:
    path = Path(directory) / "capacity-overlay.toml"
    path.write_text(f"[jobs.{JOB}.settings.teams]\nreview_teams = {review_teams}\n", encoding="utf-8")
    return path


def write_scenario(directory: Path, ids: Mapping[str, str], **values: Any) -> Path:
    path = Path(directory) / "scenario.json"
    path.write_text(json.dumps({"ids": dict(ids), **values}, sort_keys=True), encoding="utf-8")
    return path


def build_registry():
    from appsec_review.jobs.job_inference_security_review import build_job
    from appsec_review.jobs.job_review_data_indexing import build_job as build_upstream
    from appsec_review.runtime.registry import JobRegistry
    from tests.fixtures.inference_review.fake_infer import ScriptedInfer

    registry = JobRegistry()
    registry.register(JOB, lambda: build_job(infer=ScriptedInfer.from_env(), repository_root=ROOT))
    registry.register(UPSTREAM, build_upstream)
    from appsec_review.runtime.registry import builtin_registry
    builtin = builtin_registry()
    for job_id in (*ORIGINAL_PRODUCERS, "job_review_package_assembly"):
        registry.register(job_id, lambda name=job_id: builtin.build(name))
    return registry


def define_job():
    """Reconstructable entry point: configuration path and scenario come from the environment."""
    from appsec_review.orchestration.dagster.adapter import build_definitions

    return build_definitions(os.environ["APPSEC_C7_CONFIG"], registry=build_registry()).get_job_def(
        "inference_security_review")
