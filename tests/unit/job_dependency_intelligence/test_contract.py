"""Contract, registry, topology, and Artifact parity tests for job_dependency_intelligence."""

from __future__ import annotations

from pathlib import Path

from appsec_review.config import load_config
from appsec_review.jobs.engineering_contracts import DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
from appsec_review.jobs.job_dependency_intelligence import (
    CONSUMES,
    JOB_ID,
    PRODUCES,
    TOPOLOGY,
    build_job,
    load_accepted_dependency_intelligence,
)
from appsec_review.jobs.job_evidence_collection.adapters import _syft_parser
from appsec_review.jobs.job_evidence_collection.evidence import build_envelope
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import canonical_json


ROOT = Path(__file__).resolve().parents[3]


def test_job_contract_datasets_and_topology_parity() -> None:
    assert JOB_ID == "job_dependency_intelligence"
    assert callable(load_accepted_dependency_intelligence)

    expected_upstreams = (
        "job_target_catalog",
        "job_language_build",
        "job_artifact_indexing",
        "job_evidence_collection",
        "job_cpp_compiled_analysis",
    )
    assert all(isinstance(art, Artifact) for art in PRODUCES)
    assert all(isinstance(art, Artifact) and art.job == JOB_ID for art in PRODUCES)
    assert all(isinstance(art, Artifact) for art in CONSUMES)
    assert {art.job for art in CONSUMES} == set(expected_upstreams)

    by_name = {item.name: item for item in PRODUCES}
    assert set(by_name) == {
        "native_discovery",
        "native_component_curation",
        "native_metadata_investigation",
        "native_inference_metrics",
        "native_spdx",
        "native_sbom_provenance",
        "native_sbom_metrics",
        "native_advisory_observations",
        "native_advisory_lookup",
        "sca_reachability",
        "dependency_context",
        "scorecard_responses",
        "dependency_intelligence_handoff",
        "dependency_auxiliary_io",
    }
    assert by_name["dependency_context"].disposition == "indexed"
    assert by_name["dependency_context"].indexes == ("inventory",)
    assert by_name["native_advisory_observations"].disposition == "indexed"
    assert by_name["native_advisory_observations"].indexes == ("observations",)
    assert {k for k, v in by_name.items() if v.disposition == "indexed"} == {
        "dependency_context",
        "native_advisory_observations",
    }
    assert by_name["dependency_auxiliary_io"].kind == "file"

    job = build_job()
    assert job.job_id == JOB_ID
    assert job.schema_identity == DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.upstream_jobs == expected_upstreams
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is False
    assert job.schedule_after == ()
    expected_units = tuple(
        f"{step}.{task}" for step, tasks in TOPOLOGY.items() for task in tasks
    )
    assert tuple(u.unit_id for u in job.units) == expected_units

    config = load_config(ROOT / "appsec-review.toml")
    registry = builtin_registry()
    registry.require_matches(config.jobs.keys(), surface="test")
    built = registry.build(JOB_ID)
    assert built.job_id == JOB_ID
    deps = wave1_dependencies(set(config.jobs))
    assert deps is not None
    assert deps[JOB_ID] and set(deps[JOB_ID]) <= set(expected_upstreams)


def test_structured_syft_identity_survives_parser_and_envelope(tmp_path: Path) -> None:
    snapshot = "f" * 64
    payload = canonical_json({"artifacts": [{
        "id": "native-zlib", "name": "zlib", "version": "1.3.1",
        "purl": "pkg:generic/zlib@1.3.1", "metadata": {"repository": "https://github.com/madler/zlib"},
        "locations": [{"path": "vendor/zlib/zlib.h"}],
    }]})
    records = _syft_parser(payload)
    envelope = build_envelope(
        tool={"id": "tool-syft"}, target_fingerprint=snapshot,
        applicability={}, coverage_scope={}, gaps=[], raw_artifacts=[], parser_identity="test",
        observations=records, cataloged_paths=["vendor/zlib/zlib.h"],
        terminal_status="SUCCEEDED", run_root=tmp_path,
    )
    row = envelope["records"][0]
    assert row["version"] == "1.3.1"
    assert row["purl"] == "pkg:generic/zlib@1.3.1"
    assert row["repository_url"] == "https://github.com/madler/zlib"
    assert row["raw_selector"] == "/artifacts/0"
