"""Stage a fake accepted run for ``job_code_graph_index`` (code-graph chunk C5).

The run holds, exactly in the shapes the producing jobs publish:

* an accepted ``job_codeql_analysis`` instance under ``jobs/job_codeql_analysis/default/attempt_0001``:
  ``execution.scopes`` graph export artifact (``appsec-review/codeql-graph-exports/1``), result, plan
  and, per succeeded scope, the C1 recorded export directory with its manifest bound to the instance;
* four CodeQL scopes: the synthetic recording (root ``src``), the native recording (root ``native``),
  a C/C++ scope whose database failed (``SKIPPED``) and a Go scope without an export pack
  (``NOT_APPLICABLE``);
* accepted secondary shards built with the real ``IndexBuilder``: a clangd shard over the synthetic source
  (one agreeing edge, one contradicting edge, one reference outside every CodeQL call span), CodeQL
  observations with a bridged and a broken path-problem flow, and a prioritization shard whose
  semantic path maps onto the bridged flow;
* with ``twin=True`` also a second CodeQL scope of the synthetic source, as when one target is compiled into
  two databases, and a tree-sitter shard with the calls ``main`` writes in that source;
* an accepted index manifest composing all of them, pointed to by ``data/indices/accepted.json``.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
from types import MappingProxyType
from typing import Any, Mapping, Sequence
import zipfile

from appsec_review.config import load_config
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_codeql_analysis.job import GRAPH_EXPORTS_SCHEMA
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    write_instance_status,
    write_run_metadata,
)
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json, file_sha256

ROOT = Path(__file__).resolve().parents[4]
EXPORTS = ROOT / "tests" / "fixtures" / "graph" / "codeql_export"
NATIVE_SOURCES = ROOT / "tests" / "fixtures" / "build_toolchains" / "native"
SNAPSHOT = "target-sha256:" + "6" * 64
CODEQL = "job_codeql_analysis"
SYNTHETIC = "codeql-unit-" + "a" * 24
NATIVE = "codeql-unit-" + "b" * 24
FAILED = "codeql-unit-" + "c" * 24
GO = "codeql-unit-" + "d" * 24
TWIN = "codeql-unit-" + "e" * 24
SYNTHETIC_PATH = "src/synthetic.cpp"
# clangd symbols over the synthetic source: name -> (line, column) of the defining name.
CLANGD_SYMBOLS = {"main": (52, 5), "copy_checked": (32, 6), "copy_unchecked": (41, 6), "dispatch": (24, 6),
                  "forward": (48, 6)}
# (caller, callee) -> reference point. 56:3 agrees with CodeQL; 60:3 lies in CodeQL's main -> dispatch
# call span but names forward (a contradiction); 53:3 lies in no CodeQL call span (secondary_only).
CLANGD_CALLS = {("main", "copy_checked"): (56, 3), ("main", "forward"): (60, 3),
                ("main", "copy_unchecked"): (53, 3)}


# (line, written call) of calls in the synthetic source; CodeQL exports all of them but the last, a macro.
SYNTAX_CALLS = ((56, "copy_checked(buf, argv[1], n)"), (57, "copy_unchecked(buf, argv[1], n)"),
                (58, "copy_unchecked(buf, argv[1], m)"), (60, "dispatch(h, buf, argv[1])"),
                (61, "forward(3, buf)"), (36, "CHECK_LEN(len)"))


def configured(tmp_path: Path):
    from appsec_review.config.assurance import ComponentReleases
    base = load_config(ROOT / "appsec-review.toml")
    runs = tmp_path / "runs"
    policy = replace(base.review_policy, releases=ComponentReleases({
        key: "fixture-1" for key in ("platform", "validation", "graph_catalog", "graph_columns", "graph_normalizer")}))
    resolved = json.loads(base.resolved_json)
    resolved["review_policy"] = policy.view()
    payload = json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode()
    return replace(base, review_policy=policy, resolved_json=payload,
                   resolved_sha256=hashlib.sha256(payload).hexdigest(),
                   runtime=replace(base.runtime, runs_dir=runs, data_dir=tmp_path / "data",
                                         metadata_dir=runs / "metadata"))


@dataclass
class Staged:
    config: Any
    run_id: str
    run_root: Path
    target: Path
    ids: dict[str, str] = field(default_factory=dict)
    upstream_shards: list[dict[str, Any]] = field(default_factory=list)

    @property
    def runs(self) -> Path:
        return self.config.runtime.runs_dir

    def export_dir(self, scope_id: str) -> Path:
        return (
            self.run_root
            / "jobs"
            / CODEQL
            / "default"
            / "attempt_0001"
            / "out"
            / "codeql_plan_and_summary"
            / "scopes"
            / scope_id
            / "exports"
        )


def _sha(path: Path) -> str:
    return file_sha256(path)


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _span(source: SourceFile, path: str, line: int, column: int, end_line: int, end_column: int,
          method: str = "fixture-exact") -> SourceLocation:
    start, end = source.offset(line, column), source.offset(end_line, end_column)
    assert start is not None and end is not None
    return SourceLocation(SNAPSHOT, path, source.sha256, start, end, line, end_line, column, end_column, {},
                          method, 1.0)


def _line(source: SourceFile, path: str, line: int) -> SourceLocation:
    starts = source.line_starts
    end = starts[line] - 1 if line < len(starts) else source.size
    return SourceLocation(SNAPSHOT, path, source.sha256, starts[line - 1], end, line, line, 1, 1, {},
                          "codeql-sarif-flow-step", 1.0)


def sarif_step(source: SourceFile, ordinal: int, line: int, column: int, end_line: int, end_column: int,
               *, code_flow: int = 0) -> dict[str, Any]:
    """One normalized SARIF flow step as ``sarif.py`` stores it (end column exclusive)."""
    return {"ordinal": ordinal, "code_flow": code_flow, "thread_flow": 0, "message": "step",
            "location": {"path": SYNTHETIC_PATH, "file_sha256": source.sha256, "start_line": line,
                         "end_line": end_line, "start_column": column, "end_column": end_column,
                         "confidence": 1.0, "ambiguous": False}}


# getenv(...) -> atoi(...) -> m -> len parameter -> memcpy sink (test_normalize's bridged flow).
BRIDGED_FLOW = ((55, 16, 55, 35), (55, 11, 55, 36), (58, 32, 58, 33), (41, 49, 41, 56), (45, 3, 45, 24))
# The len parameter is no entry point, so no path joins this flow to the memcpy sink.
BROKEN_FLOW = ((41, 49, 41, 56), (45, 3, 45, 24))


def _publish_instance(
    run_root: Path,
    job_id: str,
    *,
    outputs: Mapping[str, Any],
    resolved_config_sha256: str,
    terminal_status: str = "SUCCEEDED",
    attempt_id: str = "attempt_0001",
    instance: str = "default",
) -> Path:
    instance_dir = run_root / "jobs" / job_id / instance
    attempt_dir = instance_dir / attempt_id
    (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "claim.json", {
        "schema": "appsec-review/attempt-claim/2",
        "run_id": run_root.name,
        "job_id": job_id,
        "instance": instance,
        "attempt_id": attempt_id,
        "attempt_path": attempt_dir.relative_to(run_root).as_posix(),
        "source_fingerprint": SNAPSHOT,
        "evidence_target_snapshot": SNAPSHOT,
        "resolved_config_sha256": resolved_config_sha256,
        "job_config_sha256": "0" * 64,
        "upstream_attempts": {},
    })
    GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id).close()
    atomic_json(attempt_dir / "result.json", {
        "schema": "appsec-review/unit-execution/2",
        "status": terminal_status,
        "outputs": dict(outputs),
    })
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        source_fingerprint=SNAPSHOT,
        job_config_sha256="0" * 64,
        resolved_config_sha256=resolved_config_sha256,
        started_at="2026-10-12T00:00:00Z",
        completed_at="2026-10-12T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(instance_dir, attempt_id)
    return attempt_dir


_SHARD_DESTINATIONS: dict[str, tuple[str, str]] = {
    "job_cpp_symbol_index": ("clangd_symbols", "clangd_summary"),
    CODEQL: ("codeql_observations", "codeql_plan_and_summary"),
    "job_review_prioritization": ("priority_items", "prioritization_documents"),
    "job_tree_sitter_ast": ("tree_sitter_node_shards", "tree_sitter_acceptance"),
}


def publish_archive(run_root: Path, scope_id: str, names: Sequence[str]) -> None:
    attempt = _publish_instance(run_root, CODEQL, instance=scope_id, outputs={}, resolved_config_sha256="0" * 64)
    database = attempt / "out" / "codeql_database" / "database"
    database.mkdir(parents=True)
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        for name in names:
            archive.writestr(name, "")


def stage_run(tmp_path: Path, *, with_priority: bool = True, legacy_codeql: bool = False,
              twin: bool = False, extra_sources: Mapping[str, str] = MappingProxyType({}),
              archives: Mapping[str, Sequence[str]] = MappingProxyType({})) -> Staged:
    """``archives`` gives a scope a built database whose source archive has these entry names."""
    config = configured(tmp_path)
    runner = JobRunner(config)
    run_id, run_root = runner.runs.create(datetime(2026, 10, 12, tzinfo=timezone.utc))
    runner._bind_configuration(run_root)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    shutil.copyfile(EXPORTS / "synthetic" / "source" / "synthetic.cpp", target / SYNTHETIC_PATH)
    for path, text in extra_sources.items():
        (target / path).write_text(text, encoding="utf-8")
    (target / "native").mkdir()
    for name in ("main.cpp", "helper.c"):
        shutil.copyfile(NATIVE_SOURCES / name, target / "native" / name)
    (target / "broken").mkdir()
    (target / "broken" / "x.cpp").write_text("int x(void) { return 0; }\n", encoding="utf-8")
    (target / "svc").mkdir()
    (target / "svc" / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    write_run_metadata(
        run_root,
        run_id=run_id,
        source_fingerprint=SNAPSHOT,
        target_sha=SNAPSHOT,
        resolved_config_sha256=config.resolved_sha256,
        target_root=str(target),
    )
    staged = Staged(config, run_id, run_root, target)
    source = SourceFile.from_bytes((target / SYNTHETIC_PATH).read_bytes())

    def files(*paths: str) -> list[dict[str, Any]]:
        return [{"path": path, "sha256": _sha(target / path), "size_bytes": (target / path).stat().st_size}
                for path in paths]

    plan_scopes = [
        {"scope_id": SYNTHETIC, "language": "cpp", "root": "src", "build_unit_id": "build-unit-synthetic",
         "files": files(SYNTHETIC_PATH, *extra_sources)},
        {"scope_id": NATIVE, "language": "cpp", "root": "native", "build_unit_id": "build-unit-native",
         "files": files("native/helper.c", "native/main.cpp")},
        {"scope_id": FAILED, "language": "cpp", "root": "broken", "build_unit_id": "build-unit-broken",
         "files": files("broken/x.cpp")},
        {"scope_id": GO, "language": "go", "root": "svc", "build_unit_id": "build-unit-go",
         "files": files("svc/main.go")},
    ]
    if twin:
        plan_scopes.append({**plan_scopes[0], "scope_id": TWIN, "build_unit_id": "build-unit-twin"})
    attempt = run_root / "jobs" / CODEQL / "default" / "attempt_0001"
    summary_dir = attempt / "out" / "codeql_plan_and_summary"
    for scope in plan_scopes:
        if scope["scope_id"] in archives:
            scope["mode"] = "manual"
            publish_archive(run_root, scope["scope_id"], archives[scope["scope_id"]])
    if archives:
        atomic_json(summary_dir / "summary.json", {"scopes": [
            {"scope_id": scope_id, "source_coverage": {"scope_files_in_database": len(names),
                                                       "outside_target_files_in_database": 0}}
            for scope_id, names in archives.items()]})
    plan_path = summary_dir / "plan.json"
    atomic_json(plan_path, {"schema": "appsec-review/codeql-plan/1", "source_fingerprint": SNAPSHOT,
                            "scopes": plan_scopes})
    plan = _artifact(run_root, plan_path)

    records = []
    for scope, recording in ((plan_scopes[0], "synthetic"), (plan_scopes[1], "native"),
                             *(((plan_scopes[-1], "synthetic"),) if twin else ())):
        exports = staged.export_dir(scope["scope_id"])
        shutil.copytree(EXPORTS / recording / "exports", exports)
        atomic_json(exports.parent / "export-checkpoint.json", {"schema": "appsec-review/codeql-export-checkpoint/1",
                                                                "identity": "e" * 64})
        manifest = json.loads((exports / "export-manifest.json").read_text(encoding="utf-8"))
        records.append({
            "scope_id": scope["scope_id"], "language": "cpp", "root": scope["root"],
            "build_unit_id": scope["build_unit_id"], "database_identity": hashlib.sha256(
                scope["scope_id"].encode()).hexdigest(), "export_identity": "f" * 64, "export_reused": False,
            "export_status": "SUCCEEDED", "export_pack": dict(manifest["pack"]),
            "export_manifest": _artifact(run_root, exports / "export-manifest.json"),
            "export_files": [{"query_id": item["query_id"], **_artifact(run_root, exports / item["path"])}
                             for item in manifest["exports"]],
            "export_count": len(manifest["exports"]), "truncated_queries": [], "gaps": []})
    records.append({"scope_id": FAILED, "language": "cpp", "root": "broken", "build_unit_id": "build-unit-broken",
                    "database_identity": None, "export_identity": None, "export_reused": False,
                    "export_status": "SKIPPED",
                    "gaps": ["CodeQL graph export skipped because database creation failed"]})
    records.append({"scope_id": GO, "language": "go", "root": "svc", "build_unit_id": "build-unit-go",
                    "database_identity": "9" * 64, "export_identity": None, "export_reused": False,
                    "export_status": "NOT_APPLICABLE", "reason": "no hash-pinned CodeQL graph export pack for go",
                    "gaps": []})
    index_path = summary_dir / "graph-exports.json"
    atomic_json(index_path, {"schema": GRAPH_EXPORTS_SCHEMA, "settings": {}, "exports": records})
    # Also populate codeql_graph_export directory for Artifact directory accounting
    atomic_json(attempt / "out" / "codeql_graph_export" / "graph-exports.json",
                {"schema": GRAPH_EXPORTS_SCHEMA, "settings": {}, "exports": records})
    index = _artifact(run_root, index_path)

    # -- accepted secondary, observation and prioritization shards --------------------------------
    identities: list[IndexIdentity] = []

    def shard(name: str, shard_id: str, producer: Mapping[str, Any], entities: Sequence[EntityRecord],
              relations: Sequence[RelationRecord] = ()) -> None:
        owner_job = str(producer["job"])
        sqlite_artifact, _ = _SHARD_DESTINATIONS[owner_job]
        fingerprint = index_fingerprint(name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                        tool_identity=dict(producer), parser_identity="fixture/1",
                                        normalizer_identity="fixture/1", mapping_identity="fixture/1")
        path = (
            run_root
            / "jobs"
            / owner_job
            / "default"
            / "attempt_0001"
            / "out"
            / sqlite_artifact
            / f"{shard_id}-{fingerprint[:16]}.sqlite"
        )
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage(shard_id, "complete")
        identities.append(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                        path.relative_to(run_root).as_posix(), dict(producer), (), shard_id))

    clangd: dict[str, str] = {}
    entities = []
    for name, (line, column) in CLANGD_SYMBOLS.items():
        identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"producer": "clangd", "clangd_id": name})
        clangd[name] = identity.value
        entities.append(EntityRecord(identity, name.upper(), name, f"Function {name}", {
            "producer": "clangd", "kind": "Function",
            "definition": {"path": SYNTHETIC_PATH, "line": line, "column": column, "end_line": line,
                           "end_column": column + len(name)}},
            _span(source, SYNTHETIC_PATH, line, column, line, column + len(name), "clangd-uri-exact-path")))
    relations = [RelationRecord(RelationKind.CALLS, clangd[caller], clangd[callee], True, 1.0, None, {
        "producer": "clangd", "occurrences": 1,
        "locations": [{"path": SYNTHETIC_PATH, "line": line, "column": column, "ref_kind": 28}]})
        for (caller, callee), (line, column) in CLANGD_CALLS.items()]
    shard("analysis", "clangd-cpp-scope-synthetic", {"job": "job_cpp_symbol_index", "unit": "index.scopes",
                                                     "scope_id": "cpp-scope-synthetic"}, entities, relations)
    staged.ids.update({f"clangd:{name}": value for name, value in clangd.items()})

    if twin:
        calls = []
        for line, written in SYNTAX_CALLS:
            start = source.data.index(written.encode(), source.line_starts[line - 1])
            column = start - source.line_starts[line - 1] + 1
            calls.append(EntityRecord(
                LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"line": line, "written": written}),
                f"{line}:{column}", "call_expression", written, {"producer": "tree-sitter", "syntax": {
                    "category": "call_expression", "written_name": written.partition("(")[0],
                    "enclosing_definition": None}},
                _span(source, SYNTHETIC_PATH, line, column, line, column + len(written))))
        shard("analysis", "component-synthetic", {"job": "job_tree_sitter_ast", "unit": "parse.scopes",
                                                  "language": "cpp"}, calls)

    observations = []
    for key, flow in (("bridged", BRIDGED_FLOW), ("broken", BROKEN_FLOW)):
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"codeql": key})
        staged.ids[f"obs:{key}"] = identity.value
        steps = [sarif_step(source, ordinal, *span) for ordinal, span in enumerate(flow)]
        observations.append(EntityRecord(identity, key, "cpp/overflow", f"{key} flow", {
            "producer": "codeql", "rule_id": "cpp/overflow", "flows": steps}, _line(source, SYNTHETIC_PATH, 45)))
    shard("observations", f"codeql-cpp-{SYNTHETIC}-default", {"job": CODEQL, "unit": "normalize.scopes",
                                                             "language": "cpp", "query_profile": "default"},
          observations)

    if with_priority:
        signal = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"signal_id": "path-bridged"})
        staged.ids["signal"] = signal.value
        priority_entities = [EntityRecord(signal, "path-bridged", "cpp/overflow", "semantic_path", {
            "category": "semantic_path", "path_id": "path-bridged", "observation": staged.ids["obs:bridged"],
            "code_flow": 0, "thread_flow": 0, "steps": len(BRIDGED_FLOW)}, _line(source, SYNTHETIC_PATH, 45))]
        priority_relations = []
        for ordinal, (line, *_rest) in enumerate(BRIDGED_FLOW):
            step = LogicalIdentity.derive(EntityKind.REVIEW_FLOW_STEP, SNAPSHOT, {"path_id": "path-bridged",
                                                                                 "ordinal": ordinal})
            staged.ids[f"step:{ordinal}"] = step.value
            priority_entities.append(EntityRecord(step, f"path-bridged:{ordinal}", f"flow step {ordinal}", "step", {
                "path_id": "path-bridged", "ordinal": ordinal, "producer": "codeql"},
                _line(source, SYNTHETIC_PATH, line)))
            priority_relations.append(RelationRecord(RelationKind.CONTAINS, signal.value, step.value, True, 1.0))
        shard("priority", "review-priority", {"job": "job_review_prioritization", "unit": "publish.index_priority"},
              priority_entities, priority_relations)

    def _publish_aux_instance(aux_job: str, shard_ids: set[str]) -> None:
        _, json_artifact = _SHARD_DESTINATIONS[aux_job]
        aux_manifest_path = (
            run_root / "jobs" / aux_job / "default" / "attempt_0001" / "out" / json_artifact / "index-manifest.json"
        )
        aux_indexes = [item for item in identities if item.shard_id in shard_ids]
        write_manifest(aux_manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target,
                       indexes=aux_indexes)
        aux_manifest = _artifact(run_root, aux_manifest_path)
        aux_outputs: dict[str, Any] = {"acceptance.publish_handoff": {"index_manifest": aux_manifest, "gaps": []}}
        for item_dict in json.loads(aux_manifest_path.read_text(encoding="utf-8"))["indexes"]:
            aux_outputs[item_dict["producer"]["unit"]] = {"index_identity": item_dict}
        _publish_instance(
            run_root,
            aux_job,
            outputs=aux_outputs,
            resolved_config_sha256=config.resolved_sha256,
        )

    _publish_aux_instance("job_cpp_symbol_index", {"clangd-cpp-scope-synthetic"})
    if with_priority:
        _publish_aux_instance("job_review_prioritization", {"review-priority"})

    manifest_path = summary_dir / f"codeql-{attempt.name}.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=identities)
    manifest = _artifact(run_root, manifest_path)
    staged.upstream_shards = json.loads(manifest_path.read_text(encoding="utf-8"))["indexes"]

    export_unit = "export.scopes" if legacy_codeql else "execution.scopes"
    artifact_key = "artifact" if legacy_codeql else "graph_export_artifact"
    export_output = {"schema": GRAPH_EXPORTS_SCHEMA, artifact_key: index, "exports": records, "gaps": []}
    _publish_instance(
        run_root,
        CODEQL,
        outputs={
            "plan.inventory": {"plan": plan},
            export_unit: export_output,
            "acceptance.publish_handoff": {"index_manifest": manifest, "gaps": []},
        },
        resolved_config_sha256=config.resolved_sha256,
    )
    accepted = accepted_handoff(run_root, CODEQL)
    assert accepted is not None
    atomic_json(run_root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1",
        "run_id": run_id,
        "target_snapshot": SNAPSHOT,
        "handoff_path": accepted.path,
        "handoff_sha256": accepted.sha256,
        "manifest_path": manifest["path"],
        "manifest_sha256": manifest["sha256"],
    })
    from appsec_review.jobs.job_code_graph_index.job import _UPSTREAM_JOBS as _CGI_UPSTREAMS
    for up_job in _CGI_UPSTREAMS:
        if not (run_root / "jobs" / up_job / "default" / "current").exists():
            stub_outputs: dict[str, Any] = {}
            if up_job == "job_tree_sitter_ast":
                ts_summary = (
                    run_root
                    / "jobs/job_tree_sitter_ast/default/attempt_0001/out/tree_sitter_acceptance/accepted-tree-sitter-ast.json"
                )
                atomic_json(
                    ts_summary,
                    {
                        "schema": "appsec-review/tree-sitter-ast/1",
                        "target_snapshot": SNAPSHOT,
                        "dispositions": [{"scope_id": item["shard_id"], "index_identity": item}
                                         for item in staged.upstream_shards
                                         if item["producer"]["job"] == up_job],
                    },
                )
                stub_outputs["acceptance.publish_handoff"] = {"artifact": _artifact(run_root, ts_summary)}
            _publish_instance(
                run_root,
                up_job,
                outputs=stub_outputs,
                resolved_config_sha256=config.resolved_sha256,
                terminal_status="NOT_APPLICABLE",
            )
    return staged
