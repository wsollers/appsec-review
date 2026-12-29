from __future__ import annotations

from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType

import pytest

from appsec_review.cli import main
from appsec_review.config import load_config
from appsec_review.config.vetting import VettingSettings
from appsec_review.orchestration.topology import (
    describe_wave1,
    upstream_closure,
    verify_completed_upstreams,
    wave1_dependencies,
)
from appsec_review.runtime import job_is_enabled
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    write_instance_status,
)
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[2]


def test_wave1_order_is_topological_and_closure_follows_propagation() -> None:
    registry = builtin_registry()
    described = describe_wave1(load_config(ROOT / "appsec-review.toml"), registry)
    assert described["schema"] == "appsec-review/graph-topology/2"
    assert described["graph"] == "wave1_review"
    jobs = {item["job_id"]: item for item in described["jobs"]}
    seen: set[str] = set()
    for item in described["jobs"]:
        assert set(item["dependencies"]) <= seen
        assert isinstance(item["produces"], list)
        assert isinstance(item["consumes"], list)
        seen.add(item["job_id"])

    dep_map = {item["job_id"]: tuple(item["dependencies"]) for item in described["jobs"]}
    propagating = {
        job_id
        for job_id in dep_map
        if registry.build(job_id).target_access is not TargetAccess.NONE
    }
    assert upstream_closure("job_review_intake", dep_map, propagating) == ()
    assert upstream_closure("job_target_catalog", dep_map, propagating) == ("job_review_intake",)
    assert {
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
        "job_source_history_analysis",
        "job_tree_sitter_ast",
    } <= set(upstream_closure("job_change_context_analysis", dep_map, propagating))
    assert "job_model_connectivity" not in upstream_closure("job_codeql_analysis", dep_map, propagating)


def test_disabled_jobs_are_transparent_and_closure_is_transitive() -> None:
    registered = {
        "job_model_connectivity",
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
    }
    dependencies = wave1_dependencies(registered)
    assert list(dependencies) == [
        "job_model_connectivity",
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
    ]
    assert dependencies["job_target_analysis_plan"] == ("job_target_catalog",)
    assert wave1_dependencies({"job_review_intake"}) is None
    assert upstream_closure(
        "job_target_analysis_plan",
        dependencies,
        {"job_review_intake", "job_target_catalog"},
    ) == ("job_review_intake", "job_target_catalog")


@pytest.mark.parametrize("enabled", [False, True])
def test_environment_producer_precedes_planning_without_weakening_required_dependencies(enabled):
    registered = {
        "job_model_connectivity",
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
    }
    if enabled:
        registered.add("job_build_environment_analysis")
    dependencies = wave1_dependencies(registered)
    assert dependencies["job_target_catalog"] == ("job_review_intake",)
    assert dependencies["job_target_analysis_plan"] == (
        ("job_build_environment_analysis",) if enabled else ("job_target_catalog",)
    )
    if enabled:
        assert dependencies["job_build_environment_analysis"] == ("job_target_catalog",)


@pytest.mark.parametrize(
    "export_enabled,poc_enabled",
    [(False, False), (False, True), (True, False), (True, True)],
)
def test_standalone_export_preserves_pre_gate_poc_and_gate_only_reporting(
    export_enabled: bool,
    poc_enabled: bool,
) -> None:
    registered = {
        "job_model_connectivity",
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
        "job_review_data_indexing",
        "job_review_package_assembly",
        "job_document_issue_analysis",
        "job_inference_security_review",
        "job_final_publication_gate",
        "job_final_report_publication",
    }
    tails = tuple(
        job_id
        for job_id, enabled in (
            ("job_openvex_export", export_enabled),
            ("job_poc_generation", poc_enabled),
        )
        if enabled
    )
    registered.update(tails)
    dependencies = wave1_dependencies(registered)
    assert dependencies is not None
    assert dependencies["job_final_report_publication"] == ("job_final_publication_gate",)
    if poc_enabled:
        assert dependencies["job_poc_generation"] == ("job_inference_security_review",)
        assert "job_poc_generation" in dependencies["job_final_publication_gate"]
    if export_enabled:
        assert dependencies["job_openvex_export"] == ("job_final_publication_gate",)
        assert "job_inference_security_review" in upstream_closure(
            "job_openvex_export", dependencies, registered
        )
        assert "job_openvex_export" not in upstream_closure(
            "job_final_report_publication", dependencies, registered
        )
    seen = set()
    for job_id, upstream in dependencies.items():
        assert set(upstream) <= seen
        seen.add(job_id)
    depended_on = {job_id for upstream in dependencies.values() for job_id in upstream}
    assert set(dependencies) - depended_on == (
        {"job_final_report_publication", "job_openvex_export"}
        if export_enabled
        else {"job_final_report_publication"}
    )


def test_enabled_owasp_uses_tags_graph_and_classification_before_hunting() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    jobs = dict(config.jobs)
    owasp = jobs["job_owasp_control_assessment"]
    jobs[owasp.job_id] = replace(owasp, settings={**owasp.settings, "enabled": True})
    described = describe_wave1(replace(config, jobs=jobs), builtin_registry())
    dep_map = {item["job_id"]: tuple(item["dependencies"]) for item in described["jobs"]}
    seen = set()
    for item in described["jobs"]:
        assert set(item["dependencies"]) <= seen
        seen.add(item["job_id"])
    all_ids = set(dep_map)
    upstream = upstream_closure(owasp.job_id, dep_map, all_ids)
    assert {"job_security_tagging", "job_review_prioritization", "job_code_graph_index"} <= set(upstream)
    assert owasp.job_id not in upstream_closure("job_review_data_indexing", dep_map, all_ids)
    assert owasp.job_id not in upstream_closure("job_review_package_assembly", dep_map, all_ids)
    assert owasp.job_id not in upstream_closure("job_independent_review_club", dep_map, all_ids)
    assert owasp.job_id in upstream_closure("job_inference_security_review", dep_map, all_ids)
    assert owasp.job_id not in upstream_closure("job_security_tagging", dep_map, all_ids)


def _publish_instance(
    run_root: Path,
    job_id: str,
    *,
    instance: str = "default",
    terminal_status: str = "SUCCEEDED",
) -> str:
    inst_dir = instance_root(run_root, job_id, instance)
    attempt_id, attempt_path = next_attempt_dir(inst_dir)
    write_instance_status(
        attempt_path,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        started_at="2026-10-16T00:00:00+00:00",
        completed_at="2026-10-16T00:00:01+00:00",
        duration_ms=1000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_id


def test_verify_completed_upstreams_checks_immutable_current_instances(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-10-16-0004"
    _publish_instance(run_root, "job_review_intake")
    _publish_instance(run_root, "job_language_build", instance="alpha")
    _publish_instance(run_root, "job_language_build", instance="beta", terminal_status="COMPLETED_WITH_GAPS")
    _publish_instance(run_root, "job_target_catalog", terminal_status="FAILED")

    resolved = verify_completed_upstreams(
        run_root,
        ("job_review_intake", "job_language_build", "job_owasp_control_assessment"),
        optional={"job_owasp_control_assessment"},
    )
    assert resolved == {
        "job_review_intake": "default:attempt_0001",
        "job_language_build": "alpha:attempt_0001,beta:attempt_0001",
    }

    with pytest.raises(ValueError, match="no completed current/ instance"):
        verify_completed_upstreams(run_root, ("job_project_build",))

    with pytest.raises(ValueError, match="no completed current/ instance"):
        verify_completed_upstreams(run_root, ("job_target_catalog",))


GATE_JOB = "job_final_publication_gate"
REPORT_JOB = "job_final_report_publication"
POC_JOB = "job_poc_generation"
CODE_GRAPH_JOB = "job_code_graph_index"
SVF_JOB = "job_svf_alias_analysis"
REVIEW_JOB = "job_inference_security_review"
STORE_JOB = "job_program_reachability"
RUN_ID = "2026-01-01-0001"


def _with_job_setting(config, job_id: str, enabled: bool):
    settings = {**config.job(job_id).settings, "enabled": enabled}
    return replace(config, jobs={**config.jobs, job_id: replace(config.job(job_id), settings=settings)})


def _enabled_producers(config, job_id: str) -> set[str]:
    declared = {artifact.job for artifact in builtin_registry().build(job_id).consumes}
    return {name for name in declared if job_is_enabled(config, name)}


@pytest.fixture
def upstream_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Dispatch a job on a made-up run without executing it, and return the launched job ids."""
    loaded = load_config(ROOT / "appsec-review.toml")
    loaded = replace(loaded, runtime=replace(loaded.runtime, runs_dir=tmp_path / "runs"))
    (tmp_path / "runs" / RUN_ID).mkdir(parents=True)
    launched: list[tuple[str, str]] = []
    monkeypatch.setattr("appsec_review.runtime.launch.launch", lambda runner, job, inputs, *, run_id, trigger: (
        launched.append((job.job_id, run_id)) or {"run_id": run_id}))

    def dispatch(arguments: list[str], completed: set[str], config=loaded) -> list[tuple[str, str]]:
        monkeypatch.setattr("appsec_review.cli.load_config", lambda *args, **kwargs: config)
        for job_id in sorted(completed):
            _publish_instance(tmp_path / "runs" / RUN_ID, job_id)
        main(arguments)
        return launched

    return loaded, dispatch


def _arguments(job_id: str, *flags: str) -> list[str]:
    return ["run", job_id, "--run-id", RUN_ID, "--upstream-from-run", *flags]


@pytest.mark.parametrize("job_id", [GATE_JOB, REPORT_JOB, POC_JOB])
def test_upstream_from_run_starts_the_job_when_every_enabled_producer_completed(upstream_run, job_id) -> None:
    config, dispatch = upstream_run
    assert dispatch(_arguments(job_id), _enabled_producers(config, job_id)) == [(job_id, RUN_ID)]


def test_upstream_from_run_names_an_enabled_producer_without_a_completed_result(upstream_run) -> None:
    config, dispatch = upstream_run
    producers = _enabled_producers(config, REPORT_JOB)
    assert GATE_JOB in producers
    with pytest.raises(ValueError, match=f"upstream {GATE_JOB} has no completed current/ instance"):
        dispatch(_arguments(REPORT_JOB), producers - {GATE_JOB})


def test_upstream_from_run_does_not_ask_for_a_disabled_producer(upstream_run) -> None:
    config, dispatch = upstream_run
    config = _with_job_setting(config, POC_JOB, False)
    producers = _enabled_producers(config, GATE_JOB)
    assert POC_JOB in {artifact.job for artifact in builtin_registry().build(GATE_JOB).consumes} - producers
    assert dispatch(_arguments(GATE_JOB), producers, config) == [(GATE_JOB, RUN_ID)]


def test_admit_manual_poc_asks_for_the_disabled_poc_result(upstream_run) -> None:
    config, dispatch = upstream_run
    config = _with_job_setting(config, POC_JOB, False)
    producers = _enabled_producers(config, GATE_JOB)
    with pytest.raises(ValueError, match=f"upstream {POC_JOB} has no completed current/ instance"):
        dispatch(_arguments(GATE_JOB, "--admit-manual-poc"), producers, config)
    assert dispatch(_arguments(GATE_JOB, "--admit-manual-poc"), {POC_JOB}, config) == [(GATE_JOB, RUN_ID)]


def test_the_stepwise_local_command_starts_the_job(upstream_run, tmp_path: Path, monkeypatch) -> None:
    bin_dir = ROOT / "deploy" / "dagster" / "bin"
    monkeypatch.syspath_prepend(str(bin_dir))
    # Only the command line is tested. stepwise_rewind needs a function that topology no longer has.
    monkeypatch.setitem(sys.modules, "stepwise_rewind", ModuleType("stepwise_rewind"))
    spec = importlib.util.spec_from_file_location("stepwise_upstream", bin_dir / "stepwise.py")
    stepwise = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stepwise)
    target = tmp_path / "target"
    target.mkdir()
    command = stepwise.local_command(REPORT_JOB, RUN_ID, str(target), container_paths=False, root=ROOT)
    assert command[1:3] == ["-m", "appsec_review"]

    config, dispatch = upstream_run
    assert dispatch(command[3:], _enabled_producers(config, REPORT_JOB)) == [(REPORT_JOB, RUN_ID)]


@pytest.fixture
def small_target(tmp_path: Path) -> str:
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    return str(target)


def test_plan_resume_leaves_out_a_disabled_producer(upstream_run, small_target, capsys) -> None:
    config, dispatch = upstream_run
    config = _with_job_setting(config, SVF_JOB, False)
    assert SVF_JOB in builtin_registry().build(CODE_GRAPH_JOB).all_dependencies
    dispatch(["plan-resume", "--run-id", RUN_ID, "--target", small_target], set(), config)
    planned = {item["job_id"] for item in json.loads(capsys.readouterr().out)}
    assert CODE_GRAPH_JOB in planned
    assert SVF_JOB not in planned


def test_plan_repair_repeats_every_job_that_reads_the_restarted_one(upstream_run, small_target, capsys) -> None:
    config, dispatch = upstream_run
    config = _with_job_setting(config, SVF_JOB, False)
    dispatch(["plan-repair", "--run-id", RUN_ID, "--target", small_target, "--restart-from-job", GATE_JOB],
             {CODE_GRAPH_JOB, GATE_JOB, REPORT_JOB}, config)
    plan = json.loads(capsys.readouterr().out)
    assert {GATE_JOB, REPORT_JOB} <= set(plan["invalidated_jobs"])
    assert plan["preserved_upstreams"] == {CODE_GRAPH_JOB: ["default"]}


@pytest.mark.parametrize("command", ["plan-resume", "plan-repair"])
def test_a_plan_shows_the_vetting_that_will_apply_when_the_review_runs(upstream_run, small_target, capsys, command) -> None:
    config, dispatch = upstream_run
    config = replace(config, vetting=VettingSettings(severities=("critical",)))

    def vetting(stores_enabled: bool) -> dict:
        resolved = json.loads(config.resolved_json)
        resolved["jobs"][STORE_JOB]["settings"]["enabled"] = stores_enabled
        dispatch([command, "--run-id", RUN_ID, "--target", small_target], set(),
                 replace(_with_job_setting(config, STORE_JOB, stores_enabled), resolved_json=json.dumps(resolved)))
        plan = json.loads(capsys.readouterr().out)
        if command == "plan-resume":
            rows = [row for row in plan if "vetting" in row]
            assert [row["job_id"] for row in rows] == [REVIEW_JOB]
            plan = rows[0]
        assert plan["vetting"]["severities"] == ["critical"]
        return plan["vetting"]

    built = vetting(True)
    assert built["reachability_limits"] == [] and "will be built by this run" in built["program_stores_note"]
    nothing = vetting(False)
    assert nothing["program_stores_note"] == "" and nothing["reachability_limits"][0].startswith(
        "if the target has C or C++ code, the review stops before its first model call: ")


def test_a_plan_that_keeps_the_review_says_nothing_about_vetting(upstream_run, small_target, capsys) -> None:
    config, dispatch = upstream_run
    dispatch(["plan-repair", "--run-id", RUN_ID, "--target", small_target], {REVIEW_JOB}, config)
    assert "vetting" not in json.loads(capsys.readouterr().out)
