"""Restarting a run whose graph lacks jobs that the current version has."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.operator_support import REPOSITORY  # puts deploy/dagster/bin on sys.path

import ops  # noqa: E402
import ops_restart  # noqa: E402
import reexecute_run  # noqa: E402

from appsec_review.config import load_config
from appsec_review.orchestration import restart_graph
from appsec_review.orchestration.topology import graph_edges, project_dependencies
from appsec_review.runtime import execution_safety
from appsec_review.runtime.resources import process_identity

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
    # The run's first configuration never changes, so the facts call it new forever; Dagster's records decide.
    waiting = planned(facts(("job_store",)), ("job_scan", "job_extra"), known=known)
    assert waiting.rerun["job_store"] == ops_restart.NOT_FINISHED and waiting.new == waiting.left_out == ()


def test_a_job_is_new_if_the_run_was_not_configured_with_it() -> None:
    assert restart_graph.never_part_of(EDGES, set(EDGES) - {"job_store", "job_extra"}) == ["job_store", "job_extra"]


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


def unit_plan(run_after: tuple[str, ...], claim: str = "scan__begin", output: str = "Nothing") -> dict:
    """A finished job whose unit ``scan__sort`` reads a claim and waits for other steps, before a job that runs."""
    def step(*inputs: tuple[str, str, str], kind: str = "Nothing") -> dict:
        return {"inputs": sorted((name, type_, [(source, "result", None)]) for name, type_, source in inputs),
                "outputs": [("result", kind, False)]}
    return {
        "scan__begin": step(kind="PythonDict"), "scan__list": step(("claim", "PythonDict", "scan__begin")),
        "scan__sort": step(("claim", "PythonDict", claim), *((name, "Nothing", name) for name in run_after), kind=output),
        "scan__finalize": step(("sort", "Nothing", "scan__sort"), kind="PythonDict"),
        "report__begin": step(("upstream_0", "PythonDict", "scan__finalize"), kind="PythonDict"),
        "report__finalize": step(("claim", "PythonDict", "report__begin"), kind="PythonDict"),
    }


def test_a_kept_step_may_also_wait_for_another_kept_step() -> None:
    parent, current = unit_plan(()), unit_plan(("scan__list",))
    assert reexecute_run.changed_steps(parent, current, select(current, "job_report")) == []


@pytest.mark.parametrize("parent, current, selected", [
    (unit_plan(()), unit_plan(("scan__list",)), {"scan__list", "report__begin", "report__finalize"}),
    ({key: step for key, step in unit_plan(()).items() if key != "scan__list"}, unit_plan(("scan__list",)), None),
    (unit_plan(("scan__list",)), unit_plan(()), None),
    (unit_plan(()), unit_plan(("scan__list",), claim="scan__list"), None),
    (unit_plan(()), unit_plan(("scan__list",), output="PythonDict"), None),
], ids=["source-runs-again", "source-is-new", "input-removed", "input-replaced", "output-changed"])
def test_a_kept_step_with_any_other_change_is_refused(parent: dict, current: dict, selected: set[str] | None) -> None:
    with pytest.raises(ValueError, match="would not run again: .*scan__sort;"):
        reexecute_run.changed_steps(parent, current, selected or select(current, "job_report"))


def test_a_kept_step_that_reads_more_data_is_refused() -> None:
    parent, current = unit_plan(()), unit_plan(())
    current["scan__sort"]["inputs"].append(("names", "PythonDict", [("scan__list", "result", None)]))
    with pytest.raises(ValueError, match="would not run again: scan__sort;"):
        reexecute_run.changed_steps(parent, current, select(current, "job_report"))


def test_the_checked_out_sources_are_enough_to_read_the_review_graph(tmp_path: Path) -> None:
    for name in ops_restart.GRAPH_SOURCES:
        source, target = REPOSITORY / name, tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            shutil.copytree(source, target)  # with its compiled modules, which saves most of the time
        else:
            shutil.copyfile(source, target)
    result = subprocess.run(
        [sys.executable, "-c", "from appsec_review.config import load_config\n"
         "from appsec_review.orchestration import restart_graph, topology\n"
         "from appsec_review.runtime.registry import builtin_registry\n"
         "load_config('appsec-review.toml'); builtin_registry(); topology.graph_edges()\n"
         "print(restart_graph.__file__)"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(tmp_path / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
        text=True, capture_output=True, check=False, stdin=subprocess.DEVNULL)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().startswith(str(tmp_path))


def test_a_second_restart_can_leave_the_same_job_out() -> None:
    enabled = set(EDGES)
    current = steps(EDGES, enabled)  # the first restart ran this version, so its plan already has the job's steps
    assert reexecute_run.changed_steps(
        current, current, select(current, "job_end"), left_out=("job_store",),
        without_left_out=restart_graph.without(EDGES, enabled, ("job_store",))) == []


def test_left_out_jobs_that_read_each_other_leave_nothing_behind() -> None:
    edges = {"job_scan": (), "job_facts": ("job_scan",), "job_store": ("job_facts",),
             "job_check": ("job_scan", "job_store"), "job_report": ("job_check",)}
    new, enabled = ("job_facts", "job_store"), set(edges)
    # The reader keeps its own input only: what the left-out jobs read is not handed on to it.
    assert restart_graph.without(edges, enabled, new) == {
        "scan__begin": [], "check__begin": ["scan__finalize"], "report__begin": ["check__finalize"]}
    edges["job_check"] = ("job_store",)
    parent = steps({**edges, "job_check": ()}, enabled - set(new))
    current = steps(edges, enabled)
    reexecute_run.changed_steps(parent, current, select(current, "job_report"), left_out=new,
                                without_left_out=restart_graph.without(edges, enabled, new))


def test_only_a_job_that_is_new_to_the_run_can_be_left_out(tmp_path: Path, monkeypatch) -> None:
    config = load_config(REPOSITORY / "appsec-review.toml")
    frozen = set(config.jobs) - {"job_program_reachability"}
    monkeypatch.setattr(restart_graph, "frozen_job_ids", lambda _root: frozen)
    # A folder that Dagster knows no run for doesn't make it an old job.
    (tmp_path / "jobs" / "job_program_reachability").mkdir(parents=True)
    assert reexecute_run.left_out_graph(config, tmp_path, ["job_program_reachability"], ["job_report_writing"],
                                        {"target_catalog__begin"})
    new = "job_program_reachability"
    for left_out, roots, dispatched in ((["job_security_tagging"], [], set()), (["job_cpg_analysis"], [], set()),
                                        ([new], [new], set()), ([new], [], {"program_reachability__begin"})):
        with pytest.raises(ValueError, match="only a job that is new to this run can be left out"):
            reexecute_run.left_out_graph(config, tmp_path, left_out, roots, dispatched)


LINKED = "job_linked_binary_index"
READER = "job_program_reachability"


def real_jobs(host: Path | None = None) -> set[str]:
    from appsec_review.runtime.selection import job_is_enabled

    config = load_config(REPOSITORY / "appsec-review.toml", **({"exclusions": host} if host else {}))
    return {job for job in graph_edges() if job_is_enabled(config, job)}


def test_the_job_for_linked_binaries_changes_no_graph_while_it_is_off() -> None:
    edges, enabled = graph_edges(), real_jobs()
    before = {job: tuple(item for item in needs if item != LINKED) for job, needs in edges.items() if job != LINKED}
    assert LINKED in edges[READER] and LINKED not in enabled
    assert steps(edges, enabled) == steps(before, enabled)


def test_an_old_run_keeps_its_stores_when_the_job_for_linked_binaries_is_switched_on(tmp_path: Path) -> None:
    host = tmp_path / "host.toml"
    host.write_text(f'''[jobs.{LINKED}.settings]
enabled = true
docker_network = "offline"
docker_image = "tool:1"
docker_image_id = "sha256:{"a" * 64}"
tool_sha256 = "{"b" * 64}"
''', encoding="utf-8")
    edges, enabled = graph_edges(), real_jobs(host)
    assert enabled - real_jobs() == {LINKED}
    kept = tuple(sorted(enabled - {LINKED, "job_inference_security_review"}))
    plan = planned(facts((LINKED,), edges, tuple(enabled)), kept)
    assert plan.left_out == (LINKED,) and plan.roots == ("job_inference_security_review",)
    parent, current = steps(edges, enabled - {LINKED}), steps(edges, enabled)
    reexecute_run.changed_steps(parent, current, select(current, "job_inference_security_review"), left_out=plan.left_out,
                                without_left_out=restart_graph.without(edges, enabled, plan.left_out))

    named = planned(facts((LINKED,), edges, tuple(enabled)), kept, LINKED)
    assert named.new == (LINKED,) and named.roots == (LINKED,) and READER in named.sealed_rerun
    assert {"job_language_build", "job_codeql_analysis"} <= set(named.kept)


ROUTES = "job_input_route_index"


def test_an_old_run_gets_the_input_routes_for_its_open_reviews_and_repeats_nothing_finished() -> None:
    from appsec_review.orchestration.topology import upstream_closure

    edges, enabled = graph_edges(), real_jobs()
    readers = {job for job, needs in edges.items() if ROUTES in needs}
    assert readers == {"job_independent_review_club", "job_inference_security_review"}
    club = upstream_closure("job_independent_review_club", project_dependencies(edges, enabled), enabled)
    finished = tuple(sorted(set(club) - {"job_independent_review_club", ROUTES}))
    assert {"job_language_build", "job_codeql_analysis", "job_program_reachability"} <= set(finished)
    plan = planned(facts((ROUTES,), edges, tuple(enabled)), finished)
    before = {job: tuple(item for item in needs if item != ROUTES) for job, needs in edges.items() if job != ROUTES}
    without = planned(facts((), before, tuple(enabled - {ROUTES})), finished)
    assert plan.new == (ROUTES,) and ROUTES in plan.roots and not plan.sealed_rerun
    assert set(plan.kept) == set(finished) and set(plan.rerun) == {ROUTES, *without.rerun}

    # When both reviews are finished, nothing that reads the routes runs again, so they aren't made.
    done = tuple(sorted(enabled - {ROUTES, "job_final_report_publication"}))
    assert planned(facts((ROUTES,), edges, tuple(enabled)), done).left_out == (ROUTES,)


def test_the_graph_is_read_again_when_anything_it_came_from_changed(tmp_path: Path) -> None:
    from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA

    restart, state = object.__new__(ops_restart.Restart), {"head": "1" * 40, "status": ""}
    restart.run_root, restart.head = tmp_path, lambda: state["head"]
    restart.git = lambda *_arguments: SimpleNamespace(stdout=state["status"])
    pins, frozen = tmp_path / "pins.toml", tmp_path / "data" / "configuration" / "resolved.json"
    frozen.parent.mkdir(parents=True)
    pins.write_text("a = 1\n", encoding="utf-8")
    frozen.write_text("{}", encoding="utf-8")
    request = {"selection": {"overlay": "", "exclusions": ""}}

    def key() -> tuple:
        return restart.graph_key(request, str(pins))

    def finish_a_job() -> None:
        attempt = tmp_path / "jobs" / "job_scan" / "default" / "attempt_0001"
        (attempt / "out" / "report").mkdir(parents=True)
        (attempt / "status.json").write_text(json.dumps({
            "schema": INSTANCE_STATUS_SCHEMA, "job_id": "job_scan", "terminal_status": "SUCCEEDED",
            "published_artifacts": ["report"], "resolved_config_sha256": "c" * 64}), encoding="utf-8")
        (attempt.parent / "current").symlink_to(attempt.name)

    last = key()
    assert key() == last
    for change in (lambda: state.update(head="2" * 40), lambda: state.update(status=" M src/x.py"),
                   lambda: pins.write_text("a = 22\n", encoding="utf-8"),
                   lambda: frozen.write_text("{ }", encoding="utf-8"),
                   lambda: (frozen.parent / "revision.json").touch(), finish_a_job):
        change()
        assert key() != last
        last = key()


def test_the_steps_worked_out_without_dagster_are_the_steps_dagster_plans() -> None:
    pytest.importorskip("dagster", reason="Dagster is not installed")
    from dagster import DagsterInstance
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

    schema = pytest.importorskip("dagster_graphql.schema", reason="dagster-graphql is not installed").create_schema()
    from graphql import parse, validate
    assert [validate(schema.graphql_schema, parse(query))
            for query in (ops.CHAIN_RUN_QUERY, ops.JOB_SNAPSHOT_QUERY)] == [[], []]
    with DagsterInstance.ephemeral() as instance:
        run = instance.create_run_for_job(review)
        answer = asyncio.run(schema.execute_async(
            ops.JOB_SNAPSHOT_QUERY, context_value=SimpleNamespace(instance=instance),
            variable_values={"snapshotId": run.job_snapshot_id}))
    assert answer.errors is None
    assert ops_restart.stored_steps(answer.data["pipelineSnapshotOrError"]) == ours


@pytest.mark.parametrize("alive", [True, False])
def test_a_restart_is_refused_while_a_process_of_the_stopped_run_works(tmp_path: Path, monkeypatch, alive: bool) -> None:
    pytest.importorskip("dagster")
    root, metadata = tmp_path / "2026-10-21-0007", tmp_path / "metadata"
    policy = execution_safety.policy("6f1c1f0e-6a0b-4c57-9d0a-3f1f0a2b7c11", {
        "source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {}})
    execution_safety.policy_path(root).parent.mkdir(parents=True)
    execution_safety.policy_path(root).write_text(json.dumps(policy), encoding="utf-8")
    worker = {"pid": os.getpid(), "process_identity": process_identity(os.getpid()) if alive else "an earlier boot:1"}
    (metadata / "dagster-safety").mkdir(parents=True)
    (metadata / "dagster-safety" / f"{policy['dagster_run_id']}.json").write_text(
        json.dumps({"active": {"step": {"processes": [worker]}}}), encoding="utf-8")
    config = SimpleNamespace(collection_only=False, runtime=SimpleNamespace(runs_dir=tmp_path, metadata_dir=metadata))
    monkeypatch.setattr("appsec_review.config.load_config", lambda _path: config)
    monkeypatch.setattr("appsec_review.config.run_selection.RunConfigurations",
                        lambda _base: SimpleNamespace(for_tags=lambda _tags: config))

    def next_check(*_args):
        raise LookupError("went on to the configuration")

    monkeypatch.setattr("appsec_review.runtime.configuration.candidate_configuration_changes", next_check)
    with pytest.raises(ValueError if alive else LookupError, match="still work" if alive else "went on"):
        reexecute_run.execute_request({"action": "launch", "tags": {}, "application_run_id": root.name})
