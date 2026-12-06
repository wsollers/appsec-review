"""job_artifact_indexing: the declared Artifact inputs and outputs are the job's contract."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_artifact_indexing import CONSUMES, PRODUCES
from appsec_review.jobs.job_artifact_indexing import job as indexing
from appsec_review.jobs.job_artifact_indexing.job import (
    _TOPOLOGY,
    SCHEMA,
    _batch_shard_id,
    _catalogs,
    _members,
    _relationships,
    build_job,
)
from appsec_review.jobs.job_language_build.job import PRODUCES as LANGUAGE_PRODUCES
from appsec_review.jobs.job_target_catalog.job import PRODUCES as CATALOG_PRODUCES
from appsec_review.retrieval import INDEX_SCHEMA, write_manifest
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import put_file
from tests.unit.job_artifact_indexing.support import (
    RUN_ID,
    SNAPSHOT,
    assert_published_gaps,
    loaded_output,
    recorded_receipt,
    unit_context,
    validated_artifact,
    validated_receipt,
)

INDEX = "appsec-review/retrieval-index/2"
EXPECTED_INPUTS = (
    ("job_language_build", "language_build_receipts", "appsec-review/language-build-handoff/2", False),
    ("job_language_build", "build_workspaces", "application/octet-stream", True),
    ("job_language_build", "build_actions", INDEX, False),
    ("job_target_catalog", "catalog_documents", "appsec-review/target-catalog/1", False),
    ("job_target_catalog", "target_artifact_inputs", "appsec-review/target-artifact-intake/1", False),
    ("job_target_catalog", "source_files", INDEX, False),
    ("job_target_catalog", "components", INDEX, False),
)

SHARD_PREFIX_BY_NAME = {
    "artifact_catalog": "catalog-",
    "archive_members": "members-",
    "artifact_relationships": "relations-",
}


def _declared() -> dict[str, object]:
    return {item.name: item for item in PRODUCES}


def _shard_claims(shard_id: str) -> list[str]:
    return [
        name
        for name, prefix in SHARD_PREFIX_BY_NAME.items()
        if shard_id.startswith(prefix)
    ]


# --- inputs ----------------------------------------------------------------------------------------


def test_inputs_are_pinned_with_their_producer_dataset_schema_availability_and_missing_policy() -> None:
    assert [(i.job, i.name, i.schema, i.optional) for i in CONSUMES] == list(EXPECTED_INPUTS)
    for item in CONSUMES:
        assert item.authority == "producer_evidence", item.name
        assert item.store == "retrieval", item.name


def test_every_dataset_input_names_a_declaration_its_producer_makes_with_the_same_schema() -> None:
    producers = {
        "job_language_build": {item.name: item for item in LANGUAGE_PRODUCES},
        "job_target_catalog": {item.name: item for item in CATALOG_PRODUCES},
    }
    for item in CONSUMES:
        declaration = producers[item.job].get(item.name)
        assert declaration is not None, f"{item.job} does not declare {item.name}"
        assert declaration.schema == item.schema, item.name
        assert declaration.kind == item.kind, item.name
        assert declaration.authority == item.authority, item.name


def test_the_job_is_a_review_graph_producer_scheduled_after_the_language_build() -> None:
    job = build_job()
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.NONE
    assert job.schedule_after == ()
    assert job.always_execute is False
    assert job.upstream_jobs == ("job_language_build", "job_target_catalog")


# --- outputs ---------------------------------------------------------------------------------------


def test_outputs_are_three_indexed_artifact_families_and_one_artifact_only_summary() -> None:
    declared = _declared()
    assert [(k, v.step, v.family, v.disposition, v.schema) for k, v in declared.items()] == [
        ("artifact_catalog", "index", "artifacts", "indexed", INDEX_SCHEMA),
        ("archive_members", "index", "artifacts", "indexed", INDEX_SCHEMA),
        ("artifact_relationships", "index", "artifacts", "indexed", INDEX_SCHEMA),
        ("artifact_index_summary", "acceptance", "artifacts", "artifact_only", SCHEMA),
    ]
    assert INDEX_SCHEMA == INDEX
    for kind in ("artifact_catalog", "archive_members", "artifact_relationships"):
        item = declared[kind]
        assert item.job == "job_artifact_indexing"
        assert item.kind == "sqlite" and item.pattern == "**/*.sqlite"
        assert item.indexes == ("artifacts",) and item.store == "retrieval", kind
        assert item.query_route and item.sensitivity == "internal", kind
        assert item.authority == "producer_evidence", kind
    assert "query_artifacts" in declared["artifact_catalog"].query_route
    assert "kind=archive_member" in declared["archive_members"].query_route
    assert "GENERATED_FROM,LINKS_INTO" in declared["artifact_relationships"].query_route
    summary = declared["artifact_index_summary"]
    assert summary.job == "job_artifact_indexing"
    assert summary.kind == "json" and summary.pattern == "*.json"
    assert summary.indexes == ()
    steps = {unit.unit_id.split(".")[0] for unit in build_job().units}
    assert {item.step for item in PRODUCES} == {"index", "acceptance"} < steps == set(_TOPOLOGY)


def test_summary_and_shard_lock_paths_are_claimed_and_the_attempt_tree_and_shards_are_not(
    tmp_path: Path,
) -> None:
    declared = _declared()
    unit = unit_context(tmp_path, "index.catalogs")
    for name in ("artifact_catalog", "archive_members", "artifact_relationships"):
        spec = declared[name]
        out_dir = indexing._job_output_dir(unit.job, spec)
        assert out_dir == tmp_path / "jobs/job_artifact_indexing/default/attempt_0001/out" / name
    summary_dir = indexing._job_output_dir(unit.job, declared["artifact_index_summary"])
    assert summary_dir == tmp_path / "jobs/job_artifact_indexing/default/attempt_0001/out/artifact_index_summary"
    for shard_id, kind in (
        ("catalog-build-unit-1-object_file", "artifact_catalog"),
        ("catalog-target-intake", "artifact_catalog"),
        (_batch_shard_id("members", "build-unit-1", 0), "archive_members"),
        (_batch_shard_id("relations", "build-unit-1", 3), "artifact_relationships"),
    ):
        assert _shard_claims(shard_id) == [kind], shard_id
    assert _shard_claims("build-unit-1") == []


def test_every_shard_the_index_units_build_is_claimed_by_exactly_one_declared_prefix(tmp_path: Path) -> None:
    receipt = validated_receipt(2)
    receipt["validated_artifacts"].append(validated_artifact("dist/sample.whl", "wheel", "PK-wheel"))
    receipt["package_members"] = [
        {"package_path": "dist/sample.whl", "member": "sample/__init__.py", "size_bytes": 12}
    ]
    loaded = loaded_output([receipt])
    results = {
        "artifact_catalog": _catalogs(unit_context(tmp_path, "index.catalogs", {"load.accepted_builds": loaded})),
        "archive_members": _members(unit_context(tmp_path, "index.members", {"load.accepted_builds": loaded})),
        "artifact_relationships": _relationships(
            unit_context(tmp_path, "index.relationships", {"load.accepted_builds": loaded})
        ),
    }
    for kind, result in results.items():
        assert result["indexes"], kind
        expected_dir = f"jobs/job_artifact_indexing/default/attempt_0001/out/{kind}/"
        for index in result["indexes"]:
            assert index["name"] == "artifacts" and index["schema"] == INDEX_SCHEMA, kind
            assert _shard_claims(index["shard_id"]) == [kind], index["shard_id"]
            assert index["relative_path"].startswith(expected_dir) and index["relative_path"].endswith(".sqlite")
            assert (tmp_path / index["relative_path"]).is_file()
            assert index["producer"]["job"] == "job_artifact_indexing"


# --- the files the handlers read and write ---------------------------------------------------------


def test_load_reads_the_admitted_manifest_workspace_manifest_and_workspace_or_retained_payloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / RUN_ID
    receipt = recorded_receipt(root)
    retained = receipt["artifacts"][1]
    retained.update(put_file(root, root / retained["path"]))
    manifest_rel = "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/index-manifest.json"
    manifest_path = root / manifest_rel
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path, indexes=[])
    reference = {"path": manifest_rel, "sha256": file_sha256(manifest_path)}
    handoff = {"outputs": {"acceptance.publish_handoff": {"index_manifest": reference}}, "artifacts": [reference]}
    monkeypatch.setattr(indexing, "accepted_handoff", lambda run, job: SimpleNamespace(handoff=handoff, sha256="d" * 64))
    monkeypatch.setattr(
        indexing,
        "load_accepted_language_build",
        lambda run: {
            "source_fingerprint": SNAPSHOT,
            "receipts": [receipt],
            "gaps": [],
            "language_build_handoff_sha256": "f" * 64,
        },
    )
    monkeypatch.setattr(indexing, "_target_artifacts", lambda unit: ([], [], None))
    reads = []
    safe_file = indexing._safe_file

    def tracked(run, identity, label):
        reads.append((run, identity["path"], label))
        return safe_file(run, identity, label)

    monkeypatch.setattr(indexing, "_safe_file", tracked)
    result = build_job().units[0].handler(unit_context(root, "load.accepted_builds"))
    assert reads == [
        (root, manifest_rel, "language-build index manifest"),
        (root, receipt["workspace_manifest"]["path"], "workspace manifest"),
        (root, receipt["artifacts"][0]["path"], "produced artifact"),
        (root, f"data/shared/objects/{retained['sha256']}", "produced artifact"),
    ]
    assert result["upstream_manifest"] == reference and result["producer_gaps"] == []
    assert result["receipt_count"] == 1 and len(result["receipts"][0]["validated_artifacts"]) == 2
    assert not (root / "jobs/job_artifact_indexing/default/attempt_0001/out").exists(), "load does not write job artifacts"


def test_publish_writes_the_summary_inside_its_glob_with_the_declared_schema_and_a_merged_manifest(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / RUN_ID
    target = tmp_path / "target"
    target.mkdir()
    prior_rel = "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/index-manifest.json"
    prior = run_root / prior_rel
    prior_document = write_manifest(prior, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=[])
    loaded = loaded_output(
        [],
        producer_gaps=["accepted language-build handoff contained no receipts"],
        upstream_manifest={"path": prior_rel, "sha256": file_sha256(prior)},
        catalog_handoff="c" * 64,
    )
    empty = {"indexes": [], "shard_count": 0, "reused_count": 0, "gaps": [], "terminal_status": "NOT_APPLICABLE"}
    unit = unit_context(
        run_root,
        "acceptance.publish_handoff",
        {
            "load.accepted_builds": loaded,
            "index.catalogs": empty,
            "index.members": empty,
            "index.relationships": {**empty, "gaps": ["build/app: producing action mapping is ambiguous"]},
        },
        target_root=target,
    )
    publish = {item.unit_id: item.handler for item in build_job().units}["acceptance.publish_handoff"]
    result = publish(unit)
    assert result["schema"] == SCHEMA and result["item_count"] == 0
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert result["gaps"] == [
        "accepted language-build handoff contained no receipts",
        "build/app: producing action mapping is ambiguous",
    ]
    assert_published_gaps(
        tmp_path,
        unit.unit_id,
        result["gaps"],
        [
            "accepted language-build handoff contained no receipts",
            "build/app: producing action mapping is ambiguous",
        ],
    )
    summary_path = result["artifact"]["path"]
    assert (
        summary_path
        == "jobs/job_artifact_indexing/default/attempt_0001/out/artifact_index_summary/accepted-index.json"
    )
    document = json.loads((run_root / summary_path).read_bytes())
    assert document["schema"] == SCHEMA == _declared()["artifact_index_summary"].schema
    assert (
        document["source_fingerprint"],
        document["language_build_handoff_sha256"],
        document["target_catalog_handoff_sha256"],
    ) == (SNAPSHOT, "f" * 64, "c" * 64)
    assert (document["artifact_shard_count"], document["reused_shard_count"], document["artifact_count"]) == (0, 0, 0)
    assert document["gaps"] == result["gaps"] and document["index_manifest"] == result["index_manifest"]
    assert file_sha256(run_root / summary_path) == result["artifact"]["sha256"]
    manifest_path = result["index_manifest"]["path"]
    assert (
        manifest_path
        == "jobs/job_artifact_indexing/default/attempt_0001/out/artifact_index_summary/index-manifest.json"
    )
    manifest = json.loads((run_root / manifest_path).read_bytes())
    assert manifest["schema"] == "appsec-review/index-manifest/1"
    assert manifest["upstream_manifests"] == [loaded["upstream_manifest"]]
    assert manifest["indexes"] == prior_document["indexes"] == []
    assert manifest["target_snapshot"] == SNAPSHOT and manifest["run_id"] == RUN_ID


def test_publish_refuses_an_upstream_manifest_whose_bytes_moved(tmp_path: Path) -> None:
    run_root = tmp_path / RUN_ID
    prior_rel = "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/index-manifest.json"
    prior = run_root / prior_rel
    write_manifest(prior, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path, indexes=[])
    loaded = loaded_output([], upstream_manifest={"path": prior_rel, "sha256": "0" * 64})
    empty = {"indexes": [], "shard_count": 0, "reused_count": 0, "gaps": [], "terminal_status": "NOT_APPLICABLE"}
    unit = unit_context(
        run_root,
        "acceptance.publish_handoff",
        {"load.accepted_builds": loaded, "index.catalogs": empty, "index.members": empty, "index.relationships": empty},
    )
    publish = {item.unit_id: item.handler for item in build_job().units}["acceptance.publish_handoff"]
    with pytest.raises(ValueError, match="integrity mismatch"):
        publish(unit)
    assert not (
        run_root / "jobs/job_artifact_indexing/default/attempt_0001/out"
    ).exists(), "nothing is published after a failed verification"


def test_the_job_carries_the_contract_and_declarations_it_was_built_from() -> None:
    job = build_job()
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.upstream_jobs == ("job_language_build", "job_target_catalog")
    assert (job.job_id, job.name, job.schema_identity) == ("job_artifact_indexing", "artifact_indexing", SCHEMA)
    assert job.always_execute is False
    assert [unit.unit_id for unit in job.units] == [
        "load.accepted_builds",
        "index.catalogs",
        "index.members",
        "index.relationships",
        "acceptance.publish_handoff",
    ]
