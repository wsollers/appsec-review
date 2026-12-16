from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.orchestration.topology import (
    describe_wave1,
    upstream_closure,
    verify_completed_upstreams,
    wave1_dependencies,
)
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
