"""Contract pins for job_third_party_data_sync: Artifact declarations, topology and registry parity."""
from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path

from appsec_review.config import load_config
from appsec_review.jobs import job_third_party_data_sync as package
from appsec_review.jobs.artifacts import FEED_SYNC_WORK
from appsec_review.jobs.job_third_party_data_sync import CONSUMES, PRODUCES
from appsec_review.jobs.job_third_party_data_sync.job import TOPOLOGY, build_job
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.runtime.registry import builtin_jobs, builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_package_exports_and_contract_pins() -> None:
    assert package.__all__ == ["CONSUMES", "PRODUCES", "build_job"]
    assert PRODUCES == (FEED_SYNC_WORK,)
    assert CONSUMES == ()
    job = build_job()
    validate_job_artifacts(job)
    assert job.produces == (FEED_SYNC_WORK,)
    assert job.consumes == ()
    assert job.upstream_jobs == ()
    assert job.schedule_after == ()
    assert job.dispatch is DispatchClass.MAINTENANCE
    assert job.target_access is TargetAccess.NONE
    assert job.always_execute is True
    assert job.propagate_handoff is True


def test_dataset_declaration_pins_and_work_glob_ownership() -> None:
    assert FEED_SYNC_WORK.job == "job_third_party_data_sync"
    assert FEED_SYNC_WORK.name == "feed_sync_work"
    assert FEED_SYNC_WORK.pattern == "*.json"
    assert FEED_SYNC_WORK.kind == "json"
    assert FEED_SYNC_WORK.optional is True
    assert FEED_SYNC_WORK.step == "nvd_sync"
    assert FEED_SYNC_WORK.family == "reference_feeds"
    assert FEED_SYNC_WORK.schema == "appsec-review/job-result/third-party-data-sync/1"
    assert FEED_SYNC_WORK.disposition == "protected"
    assert FEED_SYNC_WORK.sensitivity == "sensitive"
    assert FEED_SYNC_WORK.authority == "reference"
    assert FEED_SYNC_WORK.indexes == ()
    assert FEED_SYNC_WORK.query_route == (
        "query_dataset_inventory (sanitized identity, hash, status and coverage only)"
    )
    assert FEED_SYNC_WORK.description == "Third-party vulnerability/advisory feed sync summary."
    assert fnmatchcase("third-party-data-sync.json", FEED_SYNC_WORK.pattern)
    assert not fnmatchcase("payload.bin", FEED_SYNC_WORK.pattern)
    assert len(TOPOLOGY) == 7


def test_registry_and_shared_topology_parity() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    registry = builtin_registry()
    built = registry.build("job_third_party_data_sync")
    direct = build_job()
    assert built.job_id == direct.job_id == "job_third_party_data_sync"
    assert built.name == direct.name == "third_party_data_sync"
    assert built.produces == direct.produces == (FEED_SYNC_WORK,)
    assert built.consumes == direct.consumes == ()
    assert built.dispatch is DispatchClass.MAINTENANCE
    assert built.target_access is TargetAccess.NONE
    assert built.strict_gaps is True
    assert tuple(u.unit_id for u in built.units) == tuple(u.unit_id for u in direct.units)

    assert builtin_jobs()["job_third_party_data_sync"].produces == (FEED_SYNC_WORK,)
    graph = wave1_dependencies(set(config.jobs))
    assert graph is not None and "job_third_party_data_sync" not in graph
