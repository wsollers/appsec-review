"""Restarting a run whose graph lacks jobs that the current version has."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.operator_support import REPOSITORY  # puts deploy/dagster/bin on sys.path

import ops_restart  # noqa: E402
import reexecute_run  # noqa: E402

from appsec_review.config import load_config
from appsec_review.orchestration import restart_graph
from appsec_review.orchestration.topology import graph_edges, project_dependencies

EDGES = {"job_scan": (), "job_store": ("job_scan",), "job_check": ("job_scan", "job_store"), "job_report": ("job_check",),
         "job_extra": ("job_scan",), "job_end": ("job_report", "job_extra")}


def facts(new: tuple[str, ...], edges: dict = EDGES, enabled: tuple[str, ...] | None = None) -> dict:
    return {"edges": edges, "enabled": list(enabled or edges), "new": list(new)}


def planned(graph: dict, sealed: tuple[str, ...], *named: str, known: set[str] | None = None):
    known = set(graph["enabled"]) - set(graph["new"]) if known is None else known
    return ops_restart.plan_with_new_jobs(graph, known, sealed, dict.fromkeys(set(named) & known, ops_restart.NAMED), named)


def test_a_new_job_runs_when_a_job_that_runs_again_reads_it() -> None:
    plan = planned(facts(("job_store",)), ("job_scan", "job_extra"))
    assert plan.new == ("job_store",) and plan.left_out == ()
    assert plan.roots == ("job_store",) and plan.kept == ("job_scan", "job_extra")
    assert plan.rerun["job_store"] == ops_restart.NEW_JOB == "new in this version, runs for the first time"
    assert plan.rerun["job_check"] == ops_restart.NOT_FINISHED


def test_a_new_job_that_only_kept_jobs_read_stays_out_unless_it_is_named() -> None:
    graph, sealed = facts(("job_store",)), ("job_scan", "job_check", "job_extra")
    plan = planned(graph, sealed)
    assert plan.left_out == ("job_store",) and plan.new == () and plan.roots == ("job_report",)
    assert plan.kept == sealed
    named = planned(graph, sealed, "job_store")
    assert named.new == ("job_store",) and named.left_out == () and named.sealed_rerun == ("job_check",)


def test_new_jobs_bring_the_new_jobs_they_read_themselves() -> None:
    edges = {**EDGES, "job_facts": ("job_scan",), "job_store": ("job_facts",)}
    plan = planned(facts(("job_facts", "job_store"), edges), ("job_scan", "job_extra"))
    assert set(plan.new) == {"job_facts", "job_store"} and plan.roots == ("job_facts",)


def test_a_new_job_that_nothing_waits_for_runs_because_the_last_step_waits_for_it() -> None:
    edges = {**EDGES, "job_summary": ("job_scan",)}
    plan = planned(facts(("job_summary",), edges), ("job_scan", "job_store", "job_check", "job_extra"))
    assert plan.new == ("job_summary",) and set(plan.roots) == {"job_report", "job_summary"}
    finished = planned(facts(("job_summary",), edges), tuple(EDGES))
    assert finished.rerun == {} and finished.left_out == ("job_summary",)  # nothing to restart, so nothing starts


def test_a_new_job_that_the_last_restart_ran_or_only_selected_is_an_ordinary_job() -> None:
    known = set(EDGES)
    finished = planned(facts(()), ("job_scan", "job_store", "job_check", "job_extra"), known=known)
    assert "job_store" in finished.kept and finished.new == finished.left_out == ()
    # Selected by a restart that was canceled before it began: no folder, so the facts still call it new.
    waiting = planned(facts(("job_store",)), ("job_scan", "job_extra"), known=known)
    assert waiting.rerun["job_store"] == ops_restart.NOT_FINISHED and waiting.new == waiting.left_out == ()


def test_a_job_is_new_only_if_the_run_neither_configured_nor_began_it(tmp_path: Path) -> None:
    (tmp_path / "jobs" / "job_store").mkdir(parents=True)
    assert restart_graph.never_part_of(tmp_path, EDGES, {"job_scan", "job_check", "job_report", "job_end"}) == ["job_extra"]


def steps(edges: dict, enabled: set[str]) -> dict:
    units = {job: {f"{job.removeprefix('job_')}.run": []} for job in enabled}
    return restart_graph.plan_steps(units, project_dependencies(edges, enabled))


def select(plan: dict, *roots: str) -> set[str]:
    inputs = {key: {handle[0] for _name, _kind, handles in step["inputs"] for handle in handles}
              for key, step in plan.items()}
    return set(reexecute_run.selected_steps(inputs, roots[0], additional_jobs=list(roots[1:])))


@pytest.mark.parametrize("roots, left_out", [(("job_store",), ()), (("job_report",), ("job_store",))],
                         ids=["runs", "left-out"])
def test_the_step_check_accepts_a_new_job(roots: tuple[str, ...], left_out: tuple[str, ...]) -> None:
    enabled = set(EDGES)
    parent, current = steps(EDGES, enabled - {"job_store"}), steps(EDGES, enabled)
    selected = select(current, *roots)
    changed = reexecute_run.changed_steps(
        parent, current, selected, left_out=left_out,
        without_left_out=restart_graph.without(EDGES, enabled, left_out))
    assert ("store__begin" in changed) == (not left_out)
    if left_out:
        with pytest.raises(ValueError, match="check__begin, store__begin, store__finalize"):
            reexecute_run.changed_steps(parent, current, selected)


@pytest.mark.parametrize("edges, named", [
    ({**EDGES, "job_check": ("job_scan", "job_store", "job_extra")}, "check__begin"),
    ({**EDGES, "job_extra": ()}, "extra__begin"),
], ids=["kept-reader-of-the-left-out-job", "other-kept-job"])
def test_a_left_out_job_excuses_no_other_change(edges: dict, named: str) -> None:
    enabled = set(EDGES)
    parent, current = steps(EDGES, enabled - {"job_store"}), steps(edges, enabled)
    with pytest.raises(ValueError, match=f"would not run again: {named};"):
        reexecute_run.changed_steps(parent, current, select(current, "job_report"), left_out=("job_store",),
                                    without_left_out=restart_graph.without(edges, enabled, ("job_store",)))


def test_a_second_restart_can_leave_the_same_job_out() -> None:
    enabled = set(EDGES)
    current = steps(EDGES, enabled)  # the first restart ran this version, so its plan already has the job's steps
    assert reexecute_run.changed_steps(
        current, current, select(current, "job_end"), left_out=("job_store",),
        without_left_out=restart_graph.without(EDGES, enabled, ("job_store",))) == []


def test_only_a_job_that_is_new_to_the_run_can_be_left_out(tmp_path: Path, monkeypatch) -> None:
    config = load_config(REPOSITORY / "appsec-review.toml")
    frozen = set(config.jobs) - {"job_program_reachability"}
    monkeypatch.setattr(restart_graph, "frozen_job_ids", lambda _root: frozen)
    assert reexecute_run.left_out_graph(config, tmp_path, ["job_program_reachability"], ["job_report_writing"])
    for left_out, roots in ((["job_security_tagging"], []), (["job_cpg_analysis"], []),
                            (["job_program_reachability"], ["job_program_reachability"])):
        with pytest.raises(ValueError, match="only a job that is new to this run can be left out"):
            reexecute_run.left_out_graph(config, tmp_path, left_out, roots)


def test_the_steps_worked_out_without_dagster_are_the_steps_dagster_plans() -> None:
    pytest.importorskip("dagster", reason="Dagster is not installed")
    from dagster._core.execution.api import create_execution_plan
    from dagster._core.snap import snapshot_from_execution_plan
    from appsec_review.orchestration.dagster.adapter import _build_dagster_graph
    from appsec_review.runtime import JobRunner
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.selection import job_is_enabled

    config, registry = load_config(REPOSITORY / "appsec-review.toml"), builtin_registry()
    edges = graph_edges()
    dependencies = project_dependencies(edges, {job for job in edges if job_is_enabled(config, job)})
    jobs = tuple(registry.build(job) for job in dependencies)
    review = _build_dagster_graph("wave1_review", jobs, config, JobRunner, job_dependencies=dependencies)
    snapshot = snapshot_from_execution_plan(create_execution_plan(review), "0" * 40)
    ours = restart_graph.plan_steps(
        {job.job_id: {unit.unit_id: list(unit.dependencies) for unit in job.units} for job in jobs}, dependencies)
    assert ours == json.loads(json.dumps(reexecute_run.snapshot_shape(snapshot)))
