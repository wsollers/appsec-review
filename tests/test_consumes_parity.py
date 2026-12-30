"""Consumption is derived from typed Artifact contracts; scheduling never grants evidence permission."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass, validate_registry_contracts
from appsec_review.runtime.registry import builtin_registry


def _graph():
    registry = builtin_registry()
    ids = set(registry.job_ids())
    dependencies = wave1_dependencies(ids)
    assert dependencies is not None
    return registry, ids, dependencies


@pytest.mark.parametrize("job_id", sorted(builtin_registry().job_ids()))
def test_consumes_are_registered_producers(job_id: str) -> None:
    registry, ids, _ = _graph()
    job = registry.build(job_id)
    assert all(isinstance(item, Artifact) for item in job.consumes)
    unknown = sorted(set(job.upstream_jobs) - ids)
    assert not unknown, f"{job_id} consumes unregistered jobs: {unknown}"


@pytest.mark.parametrize("job_id", sorted(builtin_registry().job_ids()))
def test_consumes_are_scheduled_before_the_consumer(job_id: str) -> None:
    registry, _, dependencies = _graph()
    job = registry.build(job_id)
    if job_id not in dependencies:
        assert job.dispatch is not DispatchClass.REVIEW_GRAPH
        return
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    closure = set(upstream_closure(job_id, dependencies, set(dependencies)))
    unscheduled = sorted(set(job.upstream_jobs) - closure)
    assert not unscheduled, (
        f"{job_id} declares CONSUMES that the topology does not schedule before it: {unscheduled}")


def test_owasp_upstream_allowlist_names_only_registered_jobs() -> None:
    from appsec_review.owasp_workbench.evidence import UPSTREAM_JOBS
    _, ids, _ = _graph()
    assert set(UPSTREAM_JOBS) <= ids
    assert "job_target_documents" not in UPSTREAM_JOBS


def test_security_tagging_declares_the_manifest_publishers_it_follows() -> None:
    registry, _, dependencies = _graph()
    job = registry.build("job_security_tagging")
    assert {"job_review_prioritization", "job_code_graph_index", "job_codeql_analysis"} <= set(job.upstream_jobs)
    assert set(job.upstream_jobs) <= set(upstream_closure(job.job_id, dependencies, set(dependencies)))


OWASP_CONTEXT_JOBS = {"job_program_reachability"}  # shows callers as context; none of its records can be cited


def test_owasp_declares_exact_selected_owners_and_source_custody() -> None:
    from appsec_review.owasp_workbench.evidence import UPSTREAM_JOBS
    registry, _, _ = _graph()
    owasp = registry.build("job_owasp_control_assessment")
    assert not OWASP_CONTEXT_JOBS & set(UPSTREAM_JOBS)
    assert set(owasp.upstream_jobs) == set(UPSTREAM_JOBS) | OWASP_CONTEXT_JOBS
    assert any(item.job == "job_target_catalog" and item.name == "source_files" for item in owasp.consumes)


def test_owasp_evidence_import_does_not_depend_on_registry_preload() -> None:
    result = subprocess.run([
        sys.executable, "-c",
        "from appsec_review.owasp_workbench.evidence import EvidenceResolver, UPSTREAM_JOBS; "
        "from appsec_review.jobs.job_owasp_control_assessment import build_job; "
        f"assert set(UPSTREAM_JOBS) | {OWASP_CONTEXT_JOBS!r} == set(build_job().upstream_jobs)",
    ], cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr


def test_every_input_requirement_matches_its_producer_declaration() -> None:
    """Every consumed Artifact must match its producer's declared PRODUCES tuple."""
    registry = builtin_registry()
    jobs = {job_id: registry.build(job_id) for job_id in sorted(registry.job_ids())}
    validate_registry_contracts(jobs.values())
    for job_id, job in jobs.items():
        for artifact in job.consumes:
            producer = jobs[artifact.job]
            assert artifact in producer.produces, f"{job_id} consumes undeclared {artifact}"
