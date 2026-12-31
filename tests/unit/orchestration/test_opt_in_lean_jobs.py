"""The opt-in jobs for Lean, ESBMC and object memory are part of the graph. A run without them must not notice.

A run from before them restarts with the same steps and keeps every finished job, and nothing asks for the
Lean fleet.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

import pytest

from appsec_review import cli
from appsec_review.config import AppConfig, load_config
from appsec_review.jobs.job_image_pin_verification.pins import configured_pins
from appsec_review.lean.fleet import LEAN_FLEET_ENV
from appsec_review.orchestration import restart_graph
from appsec_review.orchestration.topology import graph_edges, project_dependencies, wave1_dependencies
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.resume import ResumePlanner, job_config_sha256
from appsec_review.runtime.selection import job_is_enabled

ROOT = Path(__file__).resolve().parents[3]
OPT_IN = tuple(f"job_{name}" for name in (
    "esbmc_analysis", "lean_claim_intake", "lean_correspondence", "lean_coverage_indexing", "lean_determination",
    "lean_fact_proof", "lean_history", "lean_model_generation", "lean_proposition_freeze", "lean_round_record",
    "lean_statement_check", "memory_introspection"))
# These work out their identity from the run's own files, which this test does not have, or from the version of their result.
OWN_IDENTITY = {"job_codeql_analysis", "job_cpp_compiled_analysis", "job_debug_symbol_indexing", "job_input_route_index",
                "job_program_reachability", "job_review_intake", "job_source_history_analysis"}
SOURCE = "target-sha256:" + "5" * 64


@pytest.fixture(autouse=True)
def _no_fleet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)
    monkeypatch.delenv("APPSEC_REVIEW_ESBMC", raising=False)


@pytest.fixture(scope="module")
def config() -> AppConfig:
    return load_config(ROOT / "appsec-review.toml", _use_cbmc_env=False)


def enabled(config: AppConfig) -> set[str]:
    return {job for job in graph_edges() if job_is_enabled(config, job)}


def planned(config: AppConfig, edges: dict) -> dict:
    registry, dependencies = builtin_registry(), project_dependencies(edges, enabled(config))
    units = {job: {unit.unit_id: list(unit.dependencies) for unit in registry.build(job).units} for job in dependencies}
    return restart_graph.plan_steps(units, dependencies)


def test_the_plan_is_the_one_without_these_jobs(config: AppConfig) -> None:
    edges = graph_edges()
    assert set(OPT_IN) <= set(edges) and not set(OPT_IN) & enabled(config)
    before = {job: tuple(parent for parent in parents if parent not in OPT_IN)
              for job, parents in edges.items() if job not in OPT_IN}
    plan = planned(config, edges)
    assert plan == planned(config, before)
    assert not [step for step in plan for job in OPT_IN if step.startswith(f"{job.removeprefix('job_')}__")]
    assert restart_graph.begin_sources(project_dependencies(edges, enabled(config))) == restart_graph.without(
        edges, enabled(config), OPT_IN)


def test_the_command_line_lists_the_other_jobs_in_their_old_order(monkeypatch: pytest.MonkeyPatch) -> None:
    before = {job: tuple(parent for parent in parents if parent not in OPT_IN)
              for job, parents in graph_edges().items() if job not in OPT_IN}
    monkeypatch.setattr("appsec_review.orchestration.topology.graph_edges", lambda: before)
    listed = (*cli.GRAPH_JOB_IDS, *cli.POST_INDEX_JOB_IDS)
    assert [job for job in listed if job not in OPT_IN] == list(wave1_dependencies(before.keys()) or ())


def test_a_run_from_before_them_keeps_every_finished_job(tmp_path: Path, config: AppConfig) -> None:
    text = (ROOT / "appsec-review.toml").read_text("utf-8")
    for job in OPT_IN:
        text = re.sub(rf"^\[jobs\.{job}[\].].*?(?=^\[(?!jobs\.{job}[\].]))", "", text, flags=re.M | re.S)
    assert not set(OPT_IN) & set(tomllib.loads(text)["jobs"])
    (tmp_path / "appsec-review.toml").write_text(text, "utf-8")
    before, run_root = load_config(tmp_path / "appsec-review.toml", _use_cbmc_env=False), tmp_path / "run"

    registry = builtin_registry()
    dependencies = project_dependencies(graph_edges(), enabled(config))
    jobs = {job: registry.build(job) for job in dependencies}
    for job_id, job in jobs.items():
        attempt = run_root / "jobs" / job_id / "default/attempt_0001"
        (attempt / "out/result").mkdir(parents=True)
        (attempt / "claim.json").write_text(json.dumps({
            "job_config_sha256": job_config_sha256(before, job_id), "input_identity": None,
            "upstream_attempts": {name: {"default": "attempt_0001"} if name in jobs else {}
                                  for name in job.upstream_jobs if name not in OPT_IN}}), "utf-8")
        (attempt / "status.json").write_text(json.dumps({
            "schema": INSTANCE_STATUS_SCHEMA, "job_id": job_id, "terminal_status": "SUCCEEDED",
            "published_artifacts": ["result"], "resolved_config_sha256": before.resolved_sha256}), "utf-8")
        (attempt.parent / "current").symlink_to(attempt.name)

    planner = ResumePlanner(config, run_root, tuple(jobs.values()), SOURCE, dependencies=dependencies)
    again = {job_id: planner.accepted(job)[0] for job_id, job in jobs.items()
             if job_id not in OWN_IDENTITY and not job.always_execute}
    assert len(again) > 35 and {"job_final_report_publication", "job_detailed_finding_report"} <= set(again)
    assert {job_id: reasons for job_id, reasons in again.items() if reasons} == {}


def test_the_image_check_asks_for_none_of_their_images(config: AppConfig) -> None:
    catalog = tomllib.loads((ROOT / "containers/catalog.toml").read_text("utf-8"))["images"]
    document = json.loads(config.resolved_json)
    pins = configured_pins(catalog, document)
    for job in OPT_IN:
        del document["jobs"][job]
    assert pins and configured_pins(catalog, document) == pins
