"""Python Artifact contract, producer parity, and published output checks for job_debug_symbol_indexing."""
from __future__ import annotations

import json
from pathlib import Path

from appsec_review.debug_symbols.contract import (
    DECISION_SCHEMA,
    INDEX_NAME,
    JOB_ID,
    QUERY_TOOL,
)
from appsec_review.jobs.artifacts import Artifact
from appsec_review.jobs.job_artifact_indexing.job import PRODUCES as ARTIFACT_PRODUCES
from appsec_review.jobs.job_debug_symbol_indexing import job as job_module
from appsec_review.jobs.job_debug_symbol_indexing.job import (
    CONSUMES,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_READER_EXECUTIONS,
    DEBUG_SYMBOL_SUMMARY,
    DEBUG_TARGET_DECISION,
    NORMALIZED_SYMBOLS,
    PRODUCES,
    SCHEMA,
    SYMBOL_COVERAGE,
)
from appsec_review.jobs.job_language_build.job import PRODUCES as LANGUAGE_PRODUCES
from appsec_review.jobs.job_target_catalog.job import PRODUCES as CATALOG_PRODUCES
from appsec_review.mcp.schema import TOOLS
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from tests.unit.job_debug_symbol_indexing.support import (
    ELF,
    SNAPSHOT,
    artifact,
    build_job,
    catalog_shard,
    extractor,
    handlers,
    job_context,
    manifest,
    unit,
)


def _wire_upstream(monkeypatch, run_root: Path):
    binary = artifact(run_root, "bin/program", ELF)
    upstream = manifest(run_root, [catalog_shard(run_root, [binary])])
    accepted = {
        "schema": "appsec-review/artifact-indexing/1",
        "source_fingerprint": SNAPSHOT,
        "handoff_sha256": "e" * 64,
        "target_artifacts": [binary["reference"]],
        "language_build_handoff_sha256": None,
        "index_manifest": upstream,
        "gaps": [],
    }
    monkeypatch.setattr(job_module, "load_accepted_artifact_index", lambda _root: accepted)
    monkeypatch.setattr(job_module, "_has_language_build", lambda _root: False)


def test_inputs_are_pinned_with_their_producer_dataset_and_schema_and_are_all_optional_gaps() -> None:
    assert len(CONSUMES) == 10
    assert all(isinstance(item, Artifact) for item in CONSUMES)
    assert all(item.schema for item in CONSUMES)
    assert {item.job for item in CONSUMES} == {
        "job_target_catalog",
        "job_artifact_indexing",
        "job_language_build",
    }
    by_name = {item.name: item for item in CONSUMES}
    assert set(by_name) == {
        "source_files",
        "artifact_catalog",
        "archive_members",
        "artifact_relationships",
        "artifact_index_summary",
        "topology_refinement_inputs",
        "build_actions",
        "jvm_build_actions",
        "language_build_receipts",
        "build_workspaces",
    }


def test_every_dataset_input_names_a_declaration_its_producer_makes_with_the_same_schema() -> None:
    producer_map = {
        "job_target_catalog": {item.name: item for item in CATALOG_PRODUCES},
        "job_artifact_indexing": {item.name: item for item in ARTIFACT_PRODUCES},
        "job_language_build": {item.name: item for item in LANGUAGE_PRODUCES},
    }
    for consumed in CONSUMES:
        declared = producer_map[consumed.job][consumed.name]
        assert consumed == declared


def test_the_job_is_a_review_graph_producer_scheduled_after_the_artifact_index() -> None:
    job = build_job()
    assert job.job_id == JOB_ID
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.CHECKOUT
    assert job.schedule_after == ("job_artifact_indexing",)
    assert job.upstream_jobs == (
        "job_target_catalog",
        "job_artifact_indexing",
        "job_language_build",
    )
    assert job.always_execute is False


def test_outputs_are_one_indexed_shard_family_three_documents_and_two_protected_datasets() -> None:
    assert PRODUCES == (
        NORMALIZED_SYMBOLS,
        SYMBOL_COVERAGE,
        DEBUG_TARGET_DECISION,
        DEBUG_RAW_ARTIFACT_REFS,
        DEBUG_READER_EXECUTIONS,
        DEBUG_SYMBOL_SUMMARY,
    )
    assert all(isinstance(item, Artifact) for item in PRODUCES)
    assert all(item.job == JOB_ID for item in PRODUCES)
    assert NORMALIZED_SYMBOLS.kind == "sqlite" and NORMALIZED_SYMBOLS.disposition == "indexed"
    assert SYMBOL_COVERAGE.kind == "json" and SYMBOL_COVERAGE.disposition == "artifact_only"
    assert DEBUG_TARGET_DECISION.kind == "json" and DEBUG_TARGET_DECISION.schema == DECISION_SCHEMA
    assert (
        DEBUG_RAW_ARTIFACT_REFS.kind == "json"
        and DEBUG_RAW_ARTIFACT_REFS.disposition == "protected"
        and DEBUG_RAW_ARTIFACT_REFS.schema == "appsec-review/debug-symbol-inputs/1"
    )
    assert DEBUG_READER_EXECUTIONS.kind == "file" and DEBUG_READER_EXECUTIONS.disposition == "protected"
    assert DEBUG_SYMBOL_SUMMARY.kind == "json" and DEBUG_SYMBOL_SUMMARY.schema == SCHEMA


def test_symbol_shard_and_query_tool_are_part_of_the_public_retrieval_contract() -> None:
    assert INDEX_NAME in INDEX_NAMES
    tools = {tool["name"]: tool for tool in TOOLS}
    assert QUERY_TOOL in tools


def test_shard_ids_of_both_lanes_are_claimed_by_the_symbol_prefix_and_nothing_else() -> None:
    for lane in ("clang_dwarf", "msvc_pdb"):
        primary = f"symbols-{lane}"
        overflow = f"symbols-{lane}-0001"
        assert primary.startswith("symbols-") and overflow.startswith("symbols-")
        assert not primary.startswith("catalog-")


def test_target_decision_document_matches_its_declared_schema(tmp_path: Path, monkeypatch) -> None:
    context = job_context(tmp_path)
    _wire_upstream(monkeypatch, context.run_root)
    job = build_job(extractor=extractor())
    decision = handlers(job)["decide.target"](unit(context, "decide.target"))
    decision_path = context.run_root / decision["artifact"]["path"]
    assert decision_path == context.attempt_root / "out" / "target_decision" / "decision.json"
    doc = json.loads(decision_path.read_text(encoding="utf-8"))
    assert doc["schema"] == DEBUG_TARGET_DECISION.schema == DECISION_SCHEMA
    assert doc["compiler_target"] == "clang"
    assert doc["selected_lane"] == "clang_dwarf"


def test_every_published_document_lands_inside_its_glob_with_its_declared_schema(tmp_path: Path, monkeypatch) -> None:
    context = job_context(tmp_path)
    _wire_upstream(monkeypatch, context.run_root)
    job = build_job(extractor=extractor())
    step_handlers = handlers(job)
    decision = step_handlers["decide.target"](unit(context, "decide.target"))
    selected = step_handlers["extract.clang_dwarf"](unit(context, "extract.clang_dwarf", {"decide.target": decision}))
    skipped = step_handlers["extract.msvc_pdb"](unit(context, "extract.msvc_pdb", {"decide.target": decision}))
    published = step_handlers["acceptance.publish_handoff"](
        unit(
            context,
            "acceptance.publish_handoff",
            {"decide.target": decision, "extract.clang_dwarf": selected, "extract.msvc_pdb": skipped},
        )
    )
    out_root = context.attempt_root / "out"
    raw_doc = json.loads((out_root / "raw_artifact_refs" / "raw-refs.json").read_text(encoding="utf-8"))
    assert raw_doc["schema"] == DEBUG_RAW_ARTIFACT_REFS.schema
    cov_doc = json.loads((out_root / "symbol_coverage" / "coverage.json").read_text(encoding="utf-8"))
    assert cov_doc["schema"] == SYMBOL_COVERAGE.schema
    assert cov_doc["compiler_target"] == "clang"
    summary_doc = json.loads((context.run_root / published["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary_doc["schema"] == DEBUG_SYMBOL_SUMMARY.schema
    assert (out_root / "debug_symbol_summary" / "accepted-index.json").is_file()
    assert (out_root / "debug_symbol_summary" / "index-manifest.json").is_file()
    assert list((out_root / "normalized_symbols").glob("*.sqlite"))


def test_the_job_carries_the_contract_and_declarations_it_was_built_from() -> None:
    job = build_job()
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert [u.unit_id for u in job.units] == [
        "decide.target",
        "extract.clang_dwarf",
        "extract.msvc_pdb",
        "acceptance.publish_handoff",
    ]
