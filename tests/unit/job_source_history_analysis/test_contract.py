"""Exact input, artifact, graph and document contracts, without a graph execution."""
from __future__ import annotations

import ast
from dataclasses import replace
import inspect
from types import SimpleNamespace

import pytest

from appsec_review.jobs.artifacts import (
    BINARY_EVIDENCE, BUILD_UNITS, CATALOG_DOCUMENTS, COMPONENTS, DECLARATION_SYMBOLS,
    HISTORY_DOCUMENTS, HISTORY_SIGNALS, HISTORY_TOOL_IO, MODEL_PREFLIGHT, RAW_GIT_HISTORY,
    REVIEW_INTAKE, SOURCE_FILES, TARGET_ARTIFACT_INPUTS, TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_source_history_analysis import job
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from .support import artifact, context, document


EXPECTED_CONSUMES = (
    MODEL_PREFLIGHT, BINARY_EVIDENCE, REVIEW_INTAKE,
    TARGET_ARTIFACT_INPUTS, SOURCE_FILES, DECLARATION_SYMBOLS,
    COMPONENTS, TARGET_DOCUMENTS, BUILD_UNITS, CATALOG_DOCUMENTS,
)
EXPECTED_PRODUCES = (HISTORY_SIGNALS, HISTORY_DOCUMENTS, RAW_GIT_HISTORY, HISTORY_TOOL_IO)
GRAPH = {
    "resolve_sources.resolve_history_source": (),
    "resolve_sources.bind_snapshot": ("resolve_sources.resolve_history_source",),
    "acquire.git_history": ("resolve_sources.bind_snapshot",),
    "acquire.normalize_changes": ("acquire.git_history",),
    "acquire.github_enrichment": ("acquire.normalize_changes",),
    "acquire.changelog_history": ("resolve_sources.resolve_history_source",),
    "analyze.classify_changes": ("acquire.normalize_changes", "acquire.github_enrichment"),
    "analyze.compute_signals": ("analyze.classify_changes",),
    "analyze.blame_age": ("analyze.compute_signals",),
    "analyze.co_change": ("analyze.classify_changes",),
    "analyze.line_history": ("analyze.compute_signals",),
    "analyze.symbol_spans": ("analyze.compute_signals",),
    "analyze.fix_on_fix": ("analyze.line_history", "analyze.symbol_spans"),
    "analyze.symbol_signals": ("analyze.fix_on_fix",),
    "analyze.rank": ("analyze.blame_age", "analyze.co_change", "analyze.symbol_signals"),
    "publish.index_history": ("analyze.rank", "acquire.changelog_history"),
    "publish.publish_handoff": ("publish.index_history",),
}
WRITES = {
    "resolve": {"acquired-review-records.json"}, "bind": {"binding.json"},
    "normalize": {"changes.json"}, "github_enrichment": {"github-enrichment.json"},
    "classify": {"classification.json"}, "compute": {"raw-signals.json"}, "coupling": {"co-change.json"},
    "line_history": {"line-history.json"}, "symbol_spans": {"symbols.json"},
    "fix_detection": {"fix-on-fix.json"}, "symbol_signals": {"symbol-signals.json"},
    "changelog_lane": {"changelog.json"}, "rank": {"signals.json", "hotspots.json"},
    "publish": {"source-history.json"}, "publish_sources": {"source-history.json", "hotspots.json"},
}
READS = {
    "source_of": ("resolve_sources.resolve_history_source",),
    "git_ready": ("resolve_sources.bind_snapshot",),
    "eligible_of": ("resolve_sources.bind_snapshot",),
    "bind": ("resolve_sources.resolve_history_source",),
    "acquire": ("resolve_sources.resolve_history_source",),
    "normalize": ("acquire.git_history",),
    "github_enrichment": ("acquire.normalize_changes", "resolve_sources.resolve_history_source"),
    "github_facts": ("acquire.github_enrichment",),
    "classes_of": ("analyze.classify_changes",),
    "classify": ("acquire.git_history", "acquire.normalize_changes"),
    "compute": ("acquire.normalize_changes", "resolve_sources.resolve_history_source"),
    "file_signals": ("analyze.compute_signals",),
    "blame": ("acquire.normalize_changes", "analyze.compute_signals"),
    "coupling": ("acquire.normalize_changes", "resolve_sources.resolve_history_source"),
    "line_history": ("analyze.compute_signals",),
    "symbol_spans": ("analyze.compute_signals",),
    "lines_of": ("analyze.line_history",),
    "symbols_of": ("analyze.symbol_spans",),
    "fix_detection": ("analyze.compute_signals",),
    "symbol_signals": ("analyze.compute_signals", "analyze.fix_on_fix"),
    "changelog_lane": ("resolve_sources.resolve_history_source",),
    "changelog_history": ("resolve_sources.resolve_history_source",),
    "gaps_and_observations": ("acquire.normalize_changes",),
    "rank": ("acquire.github_enrichment", "acquire.normalize_changes", "analyze.blame_age", "analyze.classify_changes",
             "analyze.co_change", "analyze.compute_signals", "analyze.fix_on_fix", "analyze.symbol_signals"),
    "index": ("acquire.git_history", "acquire.github_enrichment", "acquire.normalize_changes", "analyze.rank",
              "resolve_sources.resolve_history_source"),
    "publish": ("acquire.github_enrichment", "acquire.normalize_changes", "analyze.rank", "publish.index_history",
                "resolve_sources.bind_snapshot", "resolve_sources.resolve_history_source"),
    "publish_sources": ("publish.index_history", "resolve_sources.resolve_history_source"),
}


def test_every_input_requirement_field_and_job_policy():
    built = job.build_job()
    assert built.consumes == job.CONSUMES == EXPECTED_CONSUMES
    assert built.upstream_jobs == ("job_review_intake", "job_target_catalog")
    assert (built.dispatch, built.target_access, built.always_execute, built.propagate_handoff) == (
        DispatchClass.REVIEW_GRAPH, TargetAccess.CHECKOUT, False, True)


def test_every_dataset_field():
    assert job.PRODUCES == EXPECTED_PRODUCES
    assert all(item.job == "job_source_history_analysis" for item in job.PRODUCES)
    assert HISTORY_SIGNALS.indexes == ("history",)
    assert HISTORY_DOCUMENTS.indexes == () and RAW_GIT_HISTORY.indexes == () and HISTORY_TOOL_IO.indexes == ()
    assert (HISTORY_SIGNALS.schema, HISTORY_DOCUMENTS.schema, RAW_GIT_HISTORY.schema, HISTORY_TOOL_IO.schema) == (
        "appsec-review/retrieval-index/2",
        "appsec-review/source-history-analysis/2",
        "application/octet-stream",
        "appsec-review/container-execution/1",
    )


def test_graph_validators_schema_and_identity_transform(tmp_path):
    built = job.build_job()
    assert {unit.unit_id: unit.dependencies for unit in built.units} == GRAPH
    assert [unit.unit_id for unit in built.units] == list(GRAPH)
    assert built.produces == job.PRODUCES and built.consumes == job.CONSUMES
    assert built.schema_identity == "appsec-review/source-history-analysis/2"
    assert built.input_validators == (job._validate,)
    assert built.output_validators == () and all(unit.output_validators == () for unit in built.units)
    assert built.result_transform is None and built.strict_gaps is True
    result = {"outputs": {"publish.publish_handoff": {"schema": job.SCHEMA}}, "status": "SUCCEEDED"}
    assert built.finalize_result(context(tmp_path, "publish.publish_handoff").job, result) is result


def test_input_validation_checks_exact_task_order_and_settings(tmp_path):
    ctx = context(tmp_path, "resolve_sources.resolve_history_source").job
    job._validate(ctx, None)
    with pytest.raises(ValueError, match="topology"):
        job._validate(replace(ctx, config=SimpleNamespace(steps={})), None)
    fake = SimpleNamespace(steps=job.TOPOLOGY, step=lambda key: SimpleNamespace(tasks=("wrong",)))
    with pytest.raises(ValueError, match="task order mismatch: resolve_sources"):
        job._validate(replace(ctx, config=fake), None)
    with pytest.raises(ValueError, match="unknown source history setting: bad"):
        job._validate(replace(ctx, config=replace(ctx.config, settings={**ctx.config.settings, "bad": 1})), None)


def test_handlers_write_only_declared_document_names():
    tree = ast.parse(inspect.getsource(job.build_job))
    actual = {}
    for function in tree.body[0].body:
        if not isinstance(function, ast.FunctionDef):
            continue
        names = {node.args[1].value for node in ast.walk(function)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_write"
                 and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)}
        if names:
            actual[function.name] = names
    assert actual == WRITES
    reads = {}
    for function in tree.body[0].body:
        if isinstance(function, ast.FunctionDef):
            names = tuple(sorted({node.args[0].value for node in ast.walk(function)
                                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                                  and node.func.attr == "output" and node.args
                                  and isinstance(node.args[0], ast.Constant)}))
            if names:
                reads[function.name] = names
    assert reads == READS


@pytest.mark.parametrize("damage", ["none", "schema", "snapshot", "acquisition"], ids=str)
def test_accepted_inputs_read_exact_pinned_payloads(tmp_path, monkeypatch, damage):
    unit = context(tmp_path, "resolve_sources.resolve_history_source")
    acquisition = artifact(unit, "acquisition.json", {"schema": "appsec-review/target-acquisition/1"})
    intake = {
        "schema": "wrong" if damage == "schema" else "appsec-review/review-intake/1",
        "fingerprint": {"sha256": "snapshot"},
    }
    if damage == "acquisition":
        intake["fingerprint"]["acquisition"] = {
            "manifest": acquisition["path"], "manifest_sha256": acquisition["sha256"]}
    catalog = {
        "source_fingerprint": "other" if damage == "snapshot" else "snapshot",
        "catalog_handoff_sha256": "catalog-pin",
        "files": [{"path": "a.py", "sha256": "a" * 64, "size_bytes": 4}],
        "components": [{"component_id": "c", "root": ""}],
        "gaps": [{"path": "ChangeLog", "reason": "file_too_large"}, {"path": "image.png"}, None],
    }
    reads = []
    monkeypatch.setattr(
        job, "_accepted_handoff",
        lambda root, key: reads.append((root, key)) or (
            {"outputs": {"publish_intake.publish_handoff": {"artifact": artifact(unit, "intake.json", intake)}}},
            "intake-pin",
        ),
    )
    monkeypatch.setattr(
        job, "load_accepted_catalog",
        lambda root: reads.append((root, "job_target_catalog")) or catalog,
    )
    if damage in {"schema", "snapshot"}:
        with pytest.raises(ValueError, match="unsupported schemas" if damage == "schema" else "identities disagree"):
            job._load_inputs(unit.job.run_root)
    else:
        result = job._load_inputs(unit.job.run_root)
        assert result["files"] == [{"path": "a.py", "sha256": "a" * 64, "size_bytes": 4, "language": None}]
        assert result["components"] == [{"component_id": "c", "root": "."}]
        assert result["changelog_exclusions"] == [{"path": "ChangeLog", "reason": "file_too_large"}]
        assert result["catalog_handoff_sha256"] == "catalog-pin"
        assert result["acquisition"] == ({"schema": "appsec-review/target-acquisition/1"}
                                          if damage == "acquisition" else None)
    assert reads == [(unit.job.run_root, "job_review_intake"), (unit.job.run_root, "job_target_catalog")]


@pytest.mark.parametrize("name,schema", [
    ("binding.json", "appsec-review/source-history-binding/1"),
    ("changes.json", "appsec-review/source-history-changes/2"),
    ("classification.json", "appsec-review/source-history-classification/2"),
    ("line-history.json", "appsec-review/source-history-lines/1"),
    ("symbols.json", "appsec-review/source-history-symbols/1"),
    ("fix-on-fix.json", "appsec-review/source-history-fix-on-fix/1"),
    ("symbol-signals.json", "appsec-review/source-history-symbol-signals/1"),
    ("changelog.json", "appsec-review/source-history-changelog/1"),
    ("signals.json", "appsec-review/source-history-signals/2"),
    ("hotspots.json", "appsec-review/history-hotspots/2"),
    ("source-history.json", "appsec-review/source-history-analysis/2"),
], ids=lambda value: value.split("/")[-1])
def test_artifact_writer_preserves_schema_and_declared_glob(tmp_path, name, schema):
    unit = context(tmp_path, "publish.publish_handoff")
    value = {"schema": schema, "entries": [1]}
    reference = job._write(unit, name, value)
    assert document(unit, {"artifact": reference}) == value
    assert job._read(unit.job.run_root, reference) == value
    assert reference["path"].startswith(
        "jobs/job_source_history_analysis/default/attempt_0001/out/history_documents/"
    )
    assert reference["size_bytes"] > 0 and len(reference["sha256"]) == 64
