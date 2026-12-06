"""Artifact contract, topology, registry, and immutable directory output pins for job_evidence_collection."""

from __future__ import annotations

import json
from pathlib import Path

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    ARTIFACTS_BY_JOB,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    CORROBORATED_SAST_EVIDENCE,
    DECLARATION_SYMBOLS,
    REVIEW_INTAKE,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_evidence_collection import (
    __all__ as public_exports,
    build_job,
    load_target_catalog,
    plan_applicability,
)
from appsec_review.jobs.job_evidence_collection.adapters import ADAPTERS, ScanCatalog
from appsec_review.jobs.job_evidence_collection.job import (
    CAPABILITIES,
    CONSUMES,
    PRODUCES,
    SCHEDULE_AFTER,
    TOPOLOGY,
)
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.runtime.registry import builtin_registry

from .support import FakeExecutor, ROOT, attempt_scope, make_unit_context, write_osv_feed


JOB = "job_evidence_collection"


def test_every_input_requirement_field_and_dispatch_policy_is_pinned() -> None:
    assert set(public_exports) == {
        "CAPABILITIES",
        "CONSUMES",
        "PRODUCES",
        "TOPOLOGY",
        "build_job",
        "load_target_catalog",
        "plan_applicability",
    }
    assert callable(load_target_catalog) and callable(plan_applicability)
    expected_consumes = (
        REVIEW_INTAKE,
        TARGET_ARTIFACT_INPUTS,
        SOURCE_FILES,
        DECLARATION_SYMBOLS,
        COMPONENTS,
        TARGET_DOCUMENTS,
        BUILD_UNITS,
        CATALOG_DOCUMENTS,
        ANALYSIS_PLAN,
        ANALYSIS_PLAN_DOCUMENTS,
    )
    assert CONSUMES == expected_consumes
    assert SCHEDULE_AFTER == (
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
    )
    built = build_job()
    assert built.dispatch is DispatchClass.REVIEW_GRAPH
    assert built.target_access is TargetAccess.CHECKOUT
    assert built.always_execute is False
    assert built.consumes == CONSUMES
    assert built.upstream_jobs == (
        "job_review_intake",
        "job_target_catalog",
        "job_target_analysis_plan",
    )


def test_every_dataset_field_and_topology_registration_is_pinned() -> None:
    expected_produces = (
        STATIC_TOOL_OBSERVATIONS,
        STATIC_TOOL_EVIDENCE,
        CORROBORATED_SAST_EVIDENCE,
        STATIC_TOOL_IO,
    )
    assert PRODUCES == expected_produces
    assert ARTIFACTS_BY_JOB[JOB] == expected_produces
    assert [(a.name, a.kind, a.pattern, a.optional) for a in PRODUCES] == [
        ("static_tool_observations", "sqlite", "**/*.sqlite", False),
        ("static_tool_evidence", "json", "*.json", False),
        ("corroborated_sast_evidence", "json", "*.json", True),
        ("static_tool_io", "file", "**/*", True),
    ]

    config = load_config(ROOT / "appsec-review.toml")
    registry = builtin_registry()
    registry.require_matches(config.jobs.keys(), surface="test")
    deps = wave1_dependencies(set(config.jobs))
    assert deps is not None
    assert deps[JOB] == ("job_target_analysis_plan",)


def test_graph_units_dependencies_and_external_feed_identity_are_explicit() -> None:
    built = build_job()
    validate_job_artifacts(built)
    assert (built.job_id, built.name, built.schema_identity) == (
        JOB,
        "evidence_collection",
        "appsec-review/evidence-collection-job/1",
    )
    assert built.produces == PRODUCES and built.consumes == CONSUMES
    assert built.schedule_after == SCHEDULE_AFTER and built.strict_gaps is True
    assert built.external_input_identity is None
    assert len(built.input_validators) == 1 and built.output_validators == ()
    assert built.result_transform is None

    expected_units: list[tuple[str, tuple[str, ...]]] = []
    index_ids: list[str] = []
    for capability, tools in CAPABILITIES.items():
        for tool_id in tools:
            stem = tool_id.removeprefix("tool-").replace("-", "_")
            scan_id = f"{capability}.{stem}_scan"
            norm_id = f"{capability}.{stem}_normalize"
            idx_id = f"{capability}.{stem}_index"
            expected_units.append((scan_id, ("software_inventory.syft_scan",) if tool_id == "tool-grype" else ()))
            expected_units.append((norm_id, (scan_id,)))
            expected_units.append((idx_id, (norm_id,)))
            index_ids.append(idx_id)
    expected_units.append(("evidence_publication.assemble_manifest", tuple(index_ids)))
    expected_units.append(("evidence_publication.publish_handoff", ("evidence_publication.assemble_manifest",)))

    assert len(built.units) == 62
    assert [(u.unit_id, u.dependencies) for u in built.units] == expected_units
    assert [u.unit_id for u in built.units] == [
        f"{step}.{task}" for step, tasks in TOPOLOGY.items() for task in tasks
    ]


def test_published_evidence_checkpoints_io_and_shards_match_declared_globs_and_schemas(tmp_path: Path) -> None:
    from appsec_review.jobs.job_evidence_collection.job import (
        _build_producer_shard,
        _execute_tool,
        _normalize_tool,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    write_osv_feed(repo, ("npm",))
    unit, catalog, _ = make_unit_context(
        tmp_path,
        unit_id="vulnerability_matching.osv_scanner_scan",
        repository_root=repo,
        target_files={
            "web/package-lock.json": '{"lockfileVersion":3,"packages":{}}',
            "api/package-lock.json": '{"lockfileVersion":3,"packages":{}}',
        },
    )
    catalog = ScanCatalog(
        catalog.source_fingerprint,
        catalog.handoff_sha256,
        catalog.files,
        ({"root": "web"}, {"root": "api"}),
        target_root=catalog.target_root,
    )
    calls: list[str] = []

    class OsvExecutor(FakeExecutor):
        def __init__(self, r_root: Path, c: list[str]):
            super().__init__(ROOT, r_root, c)

        def execute(self, request):
            res = super().execute(request)
            (request.scratch_root / "output.json").write_text(
                json.dumps({
                    "results": [{
                        "source": {"path": "/target/web/package-lock.json"},
                        "packages": [{
                            "package": {"name": "left-pad"},
                            "vulnerabilities": [{"id": "GHSA-test-0001", "summary": "vuln"}],
                        }],
                    }]
                }),
                encoding="utf-8",
            )
            return res

    adapter = ADAPTERS["tool-osv-scanner"]
    with attempt_scope(unit):
        scan_out = _execute_tool(unit, adapter, catalog, lambda u: OsvExecutor(u.job.run_root, calls), None)
    assert scan_out["terminal_status"] == "SUCCEEDED"

    norm_unit, _, _ = make_unit_context(
        tmp_path,
        unit_id="vulnerability_matching.osv_scanner_normalize",
        repository_root=repo,
        outputs={"vulnerability_matching.osv_scanner_scan": scan_out},
    )
    norm_unit.job.target_root = unit.job.target_root
    norm_out = _normalize_tool(norm_unit, "vulnerability_matching.osv_scanner_scan")

    idx_unit, _, _ = make_unit_context(
        tmp_path,
        unit_id="vulnerability_matching.osv_scanner_index",
        repository_root=repo,
        outputs={"vulnerability_matching.osv_scanner_normalize": norm_out},
    )
    idx_unit.job.target_root = unit.job.target_root
    idx_out = _build_producer_shard(idx_unit, "vulnerability_matching.osv_scanner_normalize")

    pub_job = build_job()
    publish_unit_def = next(u for u in pub_job.units if u.unit_id == "evidence_publication.publish_handoff")
    pub_ctx, _, _ = make_unit_context(
        tmp_path,
        unit_id="evidence_publication.publish_handoff",
        repository_root=repo,
        outputs={
            "evidence_publication.assemble_manifest": {
                "index_manifest": {
                    "path": "jobs/job_evidence_collection/default/attempt_0001/out/static_tool_evidence/evidence-attempt_0001.json",
                    "sha256": "d" * 64,
                },
                "shards": [idx_out["index_identity"]],
                "item_count": idx_out["record_count"],
                "dispositions": [{
                    "tool_id": "tool-osv-scanner",
                    "terminal_status": "SUCCEEDED",
                    "checkpoint_reused": False,
                    "record_count": idx_out["record_count"],
                    "index_reused": False,
                    "shard_id": "osv_scanner",
                    "gaps": [],
                    "not_applicable_input_count": 0,
                }],
                "gaps": [],
                "not_applicable_inputs": {"count": 0, "items": []},
                "unsupported_coverage": {"kind": "unsupported-language", "count": 0},
            }
        },
    )
    pub_out = publish_unit_def.handler(pub_ctx)

    evidence_doc = json.loads((unit.job.run_root / scan_out["artifact"]["path"]).read_text(encoding="utf-8"))
    assert evidence_doc["schema"] == "appsec-review/static-tool-evidence/2"
    assert "/out/static_tool_evidence/" in scan_out["artifact"]["path"]
    assert scan_out["checkpoint"]["path"].endswith("/checkpoint.json")
    assert pub_out["artifact"]["path"].endswith("/out/static_tool_evidence/handoff.json")

    merged_rel = scan_out["scanner_output"]
    assert merged_rel is not None
    assert merged_rel.endswith("/out/static_tool_io/tool-osv-scanner/osv-scanner-merged.json")
    exec_rel = scan_out["invocations"][0]["execution"]["path"]
    assert (unit.job.run_root / exec_rel).is_file()

    assert idx_out["index_identity"]["name"] == "observations"
    assert idx_out["index_identity"]["schema"] == "appsec-review/retrieval-index/2"
    assert "/out/static_tool_observations/" in idx_out["index_identity"]["relative_path"]
