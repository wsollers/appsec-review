"""Stage a seeded multi-producer run for ``job_code_graph_index`` over the 12-translation-unit fixture.

The run holds what the producing jobs publish, in the shapes they publish it:

* a seeded ``job_codeql_analysis`` handoff for one scope (root ``proj``): the seed ledger, and an export
  directory whose call graph, sink and seed rows are derived from the project sources, with the manifest
  bound to the handoff;
* the real seeded ``job_cpp_compiled_analysis`` IR and AST branch handlers and the real seeded
  ``job_clang_static_analysis`` scope handler, run on the recorded Clang output through injected executors,
  and published in their own accepted handoffs;
* a clangd shard over the project (production clangd is whole-program), optionally with one edge that
  contradicts CodeQL;
* the evidence observation shard that supplies the two seeds.

Nothing here runs CodeQL, Clang, Joern or a container.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
from typing import Any, Mapping, Sequence

from appsec_review.config import load_config
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.jobs.job_clang_static_analysis import job as static_job
from appsec_review.jobs.job_clang_static_analysis import seeded as static_seeded
from appsec_review.jobs.job_codeql_analysis.job import GRAPH_EXPORTS_SCHEMA
from appsec_review.jobs.job_cpp_compiled_analysis import build_job as build_compiled_job
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.indexing.store import accepted_handoff
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    flip_current_symlink,
    write_instance_status,
    write_run_metadata,
)
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests import seeded_clang_support as sc

ROOT = Path(__file__).resolve().parents[1]
COLUMNS = json.loads((ROOT / "rules" / "codeql-graph-export" / "columns.json").read_text(encoding="utf-8"))
SYNTHETIC_MANIFEST = ROOT / "tests" / "fixtures" / "graph" / "codeql_export" / "synthetic" / "exports" / "export-manifest.json"
CODEQL = "job_codeql_analysis"
SCOPE = "codeql-unit-" + "e" * 24
SNAPSHOT = sc.SNAPSHOT

# function -> (file, definition line) in the fixture project; the column is the position of the name.
FUNCTIONS = {"copy_field": ("src/util.cpp", 11), "checked_len": ("src/util.cpp", 8), "clamp_len": ("src/util.cpp", 3),
             "handle_packet": ("src/net.cpp", 3), "log_event": ("src/net.cpp", 2), "main": ("src/main.cpp", 3),
             "parse_record": ("src/parse.cpp", 3), "helper_a": ("src/mod_a.cpp", 1)}
# (caller, callee, line in the caller's file) -- every call of the neighborhood in the fixture sources.
CALLS = (("copy_field", "checked_len", 12), ("copy_field", "memcpy", 14), ("checked_len", "clamp_len", 9),
         ("handle_packet", "log_event", 5), ("handle_packet", "copy_field", 6), ("main", "handle_packet", 5),
         ("main", "parse_record", 5), ("parse_record", "copy_field", 5), ("parse_record", "helper_a", 6))
# CodeQL's call-graph neighborhood of the two seeds, both directions, depth 3.
NEIGHBORHOOD = {"copy_field": 0, "handle_packet": 0, "checked_len": 1, "log_event": 1, "main": 1, "parse_record": 1,
                "clamp_len": 2, "helper_a": 2}
SEED_FUNCTIONS = (("src/util.cpp", 14, "copy_field"), ("src/net.cpp", 6, "handle_packet"))


@dataclass
class Pipeline:
    config: Any
    run_id: str
    run_root: Path
    target: Path
    staged: Any
    executors: dict[str, Any]
    clang: dict[str, Any] = field(default_factory=dict)
    ids: dict[str, str] = field(default_factory=dict)

    handoffs: dict[str, str] = field(default_factory=dict)

    @property
    def runs(self) -> Path:
        return self.config.runtime.runs_dir


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _source(path: str) -> list[str]:
    return (sc.PROJECT / path).read_text(encoding="utf-8").splitlines()


def definition(name: str) -> tuple[str, int, int]:
    path, line = FUNCTIONS[name]
    return path, line, _source(path)[line - 1].index(name) + 1


def call_span(caller: str, callee: str, line: int) -> tuple[int, int, int]:
    """(line, first column, last column) of ``callee(...)`` on ``line`` of the caller's file; inclusive, 1-based."""
    text = _source(FUNCTIONS[caller][0])[line - 1]
    start = re.search(rf"\b{re.escape(callee)}\(", text).start()
    depth, end = 0, start
    for end in range(start + len(callee), len(text)):
        depth += {"(": 1, ")": -1}.get(text[end], 0)
        if depth == 0:
            break
    return line, start + 1, end + 1


def _rows(query_id: str) -> list[list[Any]]:
    caller_rows = []
    if query_id == "call_sites":
        for caller, callee, line in CALLS:
            path, c_line, c_col = definition(caller)
            span = call_span(caller, callee, line)
            if callee in FUNCTIONS:
                p, l, c = definition(callee)
                resolved = [p, l, c, "direct"]
                declared = {"copy_field": "util.h", "checked_len": "util.h"}.get(callee, Path(p).name)
            else:
                resolved, declared = ["", 0, 0, "external_undefined"], "string.h"
            caller_rows.append([caller, path, c_line, c_col, path, span[0], span[1], span[0], span[2], callee,
                                declared, *resolved, 1, 3 if callee == "memcpy" else 2, "false"])
        return caller_rows
    if query_id == "sink_sites":
        path, c_line, c_col = definition("copy_field")
        line, start, end = call_span("copy_field", "memcpy", 14)
        operand = _source(path)[13].rindex("n") + 1
        return [[path, line, start, line, end, 2, path, line, operand, line, operand, "api", "memcpy", "string.h",
                 "call to memcpy", "copy_field", path, c_line, c_col, 0]]
    if query_id == "seed_functions":
        return [[path, line, line, name, *definition(name)] for path, line, name in SEED_FUNCTIONS]
    if query_id == "neighborhood":
        return [[name, *definition(name), depth] for name, depth in NEIGHBORHOOD.items()]
    return []


def write_codeql_export(exports: Path) -> None:
    template = json.loads(SYNTHETIC_MANIFEST.read_text(encoding="utf-8"))
    entries = []
    for query in COLUMNS["languages"]["cpp"]["queries"]:
        rows = sorted(_rows(query["query_id"]), key=lambda row: tuple(str(value) for value in row))
        document = {"bqrs_sha256": hashlib.sha256(query["query_id"].encode()).hexdigest(),
                    "columns": [column["name"] for column in query["columns"]], "query_id": query["query_id"],
                    "row_count": len(rows), "rows": rows, "schema": "appsec-review/codeql-graph-export/1",
                    "truncated": False}
        path = exports / f"{query['query_id']}.json"
        exports.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        entries.append({"bqrs_sha256": document["bqrs_sha256"], "bytes": path.stat().st_size, "decode_ms": 0,
                        "exported_rows": len(rows), "path": path.name, "query_file": query["query_file"],
                        "query_id": query["query_id"], "row_count": len(rows), "sha256": file_sha256(path),
                        "truncated": False})
    manifest = {**template, "exports": sorted(entries, key=lambda item: item["query_id"]),
                "scope": {"depth": 3, "mode": "seeded", "seed_count": len(SEED_FUNCTIONS)}}
    (exports / "export-manifest.json").write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")),
                                                  encoding="utf-8")


_MANIFEST_ARTIFACTS = {
    "job_evidence_collection": "static_tool_evidence",
    "job_cpp_compiled_analysis": "cpp_plan_and_summary",
    "job_clang_static_analysis": "clang_static_summary",
    "job_cpg_analysis": "cpg_summary",
    "job_cpp_symbol_index": "clangd_summary",
    CODEQL: "codeql_plan_and_summary",
}


def _handoff(run_root: Path, job_id: str, outputs: Mapping[str, Any], artifacts: Sequence[Mapping[str, Any]],
             *, completion: str = "SUCCEEDED", resolved_config_sha256: str = "") -> dict[str, Any]:
    del artifacts
    instance_dir = run_root / "jobs" / job_id / "default"
    attempt = instance_dir / "attempt_0001"
    (attempt / "out").mkdir(parents=True, exist_ok=True)
    atomic_json(attempt / "claim.json", {
        "schema": "appsec-review/attempt-claim/2",
        "run_id": run_root.name,
        "job_id": job_id,
        "instance": "default",
        "attempt_id": "attempt_0001",
        "attempt_path": attempt.relative_to(run_root).as_posix(),
        "source_fingerprint": SNAPSHOT,
        "evidence_target_snapshot": SNAPSHOT,
        "resolved_config_sha256": resolved_config_sha256,
        "job_config_sha256": "0" * 64,
        "upstream_attempts": {},
    })
    GapStreamWriter(attempt / "gaps.jsonl", job_id=job_id).close()
    if completion == "NOT_APPLICABLE":
        atomic_json(
            attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "status.json",
            {"status": "NOT_APPLICABLE"},
        )
    result_path = attempt / "result.json"
    if not result_path.is_file():
        atomic_json(result_path, {
            "schema": "appsec-review/unit-execution/2",
            "status": completion,
            "outputs": dict(outputs),
        })
    write_instance_status(
        attempt,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status=completion,
        source_fingerprint=SNAPSHOT,
        job_config_sha256="0" * 64,
        resolved_config_sha256=resolved_config_sha256,
        started_at="2026-10-12T00:00:00Z",
        completed_at="2026-10-12T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(instance_dir, "attempt_0001")
    acc = accepted_handoff(run_root, job_id)
    assert acc is not None
    return {"path": acc.path, "sha256": acc.sha256}


def _manifest(run_root: Path, target: Path, run_id: str, job_id: str, name: str,
              identities: Sequence[IndexIdentity]) -> dict[str, Any]:
    art_name = _MANIFEST_ARTIFACTS[job_id]
    path = run_root / "jobs" / job_id / "default" / "attempt_0001" / "out" / art_name / f"{name}.json"
    write_manifest(path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=list(identities))
    return _artifact(run_root, path)


def _nest_shard(run_root: Path, holder: dict[str, Any]) -> IndexIdentity:
    """Place producer SQLite shard under ``shards/`` so manifest-bound ``producer`` metadata is preserved."""
    raw = dict(holder["index_identity"])
    src = run_root / str(raw["relative_path"])
    if src.parent.name != "shards":
        dest = src.parent / "shards" / src.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        src.replace(dest)
        raw["relative_path"] = dest.relative_to(run_root).as_posix()
        holder["index_identity"] = raw
        if isinstance(holder.get("artifact"), dict):
            holder["artifact"] = {**holder["artifact"], "path": raw["relative_path"]}
    return IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})


def _empty_shard(run_root: Path, job_id: str, artifact_name: str, index_name: str, shard_id: str) -> IndexIdentity:
    import sqlite3 as _sq
    fingerprint = hashlib.sha256(f"{job_id}:{artifact_name}:{shard_id}".encode()).hexdigest()
    path = (
        run_root / "jobs" / job_id / "default" / "attempt_0001"
        / "out" / artifact_name / f"{shard_id}-{fingerprint[:16]}.sqlite"
    )
    builder = IndexBuilder(path, name=index_name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
    builder.add_coverage(shard_id, "complete")
    sha = builder.build()
    return IndexIdentity(
        index_name,
        "appsec-review/retrieval-index/2",
        sha,
        fingerprint,
        path.relative_to(run_root).as_posix(),
        {"job": job_id, "instance": "default"},
        (),
        shard_id,
    )


def _endpoint_closure_shard(run_root: Path, *identities: IndexIdentity) -> IndexIdentity:
    import sqlite3 as _sq
    shard_id = "cpp-endpoint-closure-proj"
    fingerprint = hashlib.sha256(
        ":".join(sorted(item.sha256 for item in identities)).encode()
    ).hexdigest()
    path = (
        run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0001"
        / "out" / "cpp_blocked_branches" / f"{shard_id}-{fingerprint[:16]}.sqlite"
    )
    builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
    seen: set[str] = set()
    for ident in identities:
        conn = _sq.connect(run_root / ident.relative_path)
        try:
            rows = conn.execute("SELECT identity, native_id, name, text FROM entities ORDER BY identity").fetchall()
        finally:
            conn.close()
        for ent_id, native_id, name, text in rows:
            if ent_id in seen:
                continue
            seen.add(ent_id)
            builder.add_entity(EntityRecord(LogicalIdentity.parse(ent_id), native_id, name, text, {}, None))
    builder.add_coverage(shard_id, "complete")
    sha = builder.build()
    return IndexIdentity(
        "analysis",
        "appsec-review/retrieval-index/2",
        sha,
        fingerprint,
        path.relative_to(run_root).as_posix(),
        {"job": "job_cpp_compiled_analysis", "instance": "default"},
        (),
        shard_id,
    )


def _identity(value: Mapping[str, Any]) -> IndexIdentity:
    return IndexIdentity(**{**value, "gaps": tuple(value.get("gaps", ()))})


def _location(target: Path, path: str, line: int, column: int, end_line: int, end_column: int) -> SourceLocation:
    data = (target / path).read_bytes()
    source = SourceFile.from_bytes(data)
    return SourceLocation(SNAPSHOT, path, file_sha256(target / path), source.offset(line, column),
                          source.offset(end_line, end_column), line, end_line, column, end_column, {},
                          "clangd-uri-exact-path", 1.0)


def clangd_shard(run_root: Path, target: Path, *, contradict: bool) -> IndexIdentity:
    """Whole-program clangd symbols over the project; ``contradict`` adds one edge that disagrees with CodeQL."""
    ids: dict[str, str] = {}
    entities = []
    for name in FUNCTIONS:
        path, line, column = definition(name)
        ids[name] = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"producer": "clangd", "clangd_id": name}).value
        entities.append(EntityRecord(
            LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"producer": "clangd", "clangd_id": name}),
            f"clangd:{name}", name, f"Function {name}", {
                "producer": "clangd", "kind": "Function",
                "definition": {"path": f"{sc.ROOT}/{path}", "line": line, "column": column, "end_line": line,
                               "end_column": column + len(name)}},
            _location(target, f"{sc.ROOT}/{path}", line, column, line, column + len(name))))
    relations = []
    edges = [(caller, callee, call_span(caller, callee, line)) for caller, callee, line in CALLS if callee in FUNCTIONS]
    if contradict:
        # CodeQL has handle_packet -> copy_field at net.cpp:6; clangd names checked_len at the same reference.
        edges = [edge for edge in edges if edge[:2] != ("handle_packet", "copy_field")]
        edges.append(("handle_packet", "checked_len", call_span("handle_packet", "copy_field", 6)))
    for caller, callee, (line, column, _end) in edges:
        path = f"{sc.ROOT}/{FUNCTIONS[caller][0]}"
        relations.append(RelationRecord(RelationKind.CALLS, ids[caller], ids[callee], True, 1.0, None, {
            "producer": "clangd", "occurrences": 1,
            "locations": [{"path": path, "line": line, "column": column, "ref_kind": 28}]}))
    shard_id = "clangd-cpp-scope-proj"
    producer = {"job": "job_cpp_symbol_index", "unit": "index.scopes", "scope_id": "cpp-scope-proj"}
    fingerprint = index_fingerprint(name="analysis", target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id, "c": contradict}],
                                    tool_identity=producer, parser_identity="e2e/1", normalizer_identity="e2e/1",
                                    mapping_identity="e2e/1")
    path = (
        run_root / "jobs" / "job_cpp_symbol_index" / "default" / "attempt_0001"
        / "out" / "clangd_symbols" / f"{shard_id}-{fingerprint[:16]}.sqlite"
    )
    builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for entity in entities:
        builder.add_entity(entity)
    for relation in relations:
        builder.add_relation(relation)
    builder.add_coverage(shard_id, "complete")
    return IndexIdentity("analysis", "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                         path.relative_to(run_root).as_posix(), producer, (), shard_id)


def seeded_ledger() -> dict[str, Any]:
    seeds = [{"path": f"src/{Path(path).name}", "start_line": line, "end_line": line, "status": "resolved",
              "functions": [name], "sources": [{"scanner": "cppcheck", "rule": "r1", "severity": "high"}]}
             for path, line, name in SEED_FUNCTIONS]
    return {"mode": "seeded", "depth": 3, "seed_limit": 200, "seed_count": 2, "resolved_seed_count": 2,
            "neighborhood_function_count": len(NEIGHBORHOOD), "depth_histogram": {"0": 2, "1": 4, "2": 2},
            "seeds": seeds, "gaps": []}


def _seeded_cpg(staged: Any, scope: Any) -> dict[str, Any]:
    """The real seeded Joern producer on the recorded c2cpg and joern-export output."""
    from appsec_review.jobs import cpp_seeded
    from appsec_review.jobs.job_cpg_analysis import job as cpg_job
    from appsec_review.jobs.job_cpg_analysis import seeded as cpg_seeded

    unit = staged.unit("generate.scopes", {}, seeded=sc.SEEDED, job_id="job_cpg_analysis")
    unit.job.config.settings.update(sc.CPG_SETTINGS)
    settings = cpp_seeded.settings_of(unit)
    plan = cpp_seeded.plan_for(unit, [scope], settings)
    run = cpg_seeded.Run(settings, plan, plan.for_scope(sc.CASE))
    executor = sc.CpgExecutor(staged.run_root)
    return cpg_job._generate(unit, scope, lambda _u: executor, run)


def stage_pipeline(tmp_path: Path, *, contradict: bool = False, cpg: bool = False) -> Pipeline:
    base = load_config(ROOT / "appsec-review.toml")
    from dataclasses import replace

    runs = tmp_path / "runs"
    config = replace(base, runtime=replace(base.runtime, runs_dir=runs, data_dir=tmp_path / "data",
                                           metadata_dir=runs / "metadata"))
    runner = JobRunner(config)
    run_id, run_root = runner.runs.create(datetime(2026, 10, 12, tzinfo=timezone.utc))
    runner._bind_configuration(run_root)
    cfg_manifest_path = run_root / "data" / "configuration" / "manifest.json"
    cfg_manifest = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
    cfg_manifest["schema"] = "appsec-review/run-configuration/2"
    atomic_json(cfg_manifest_path, cfg_manifest)
    target = tmp_path / "target"
    staged = sc.stage(tmp_path, run_root=run_root, target=target)
    write_run_metadata(
        run_root,
        run_id=run_id,
        source_fingerprint=SNAPSHOT,
        target_sha=SNAPSHOT,
        resolved_config_sha256=config.resolved_sha256,
        target_root=str(target),
    )
    # Mirror sc.stage case_root into canonical cpp_case_material so ir.projects/ast.projects find normalized-compile-commands.json
    canonical_case_root = (
        run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0001"
        / "out" / "cpp_case_material" / sc.CASE
    )
    shutil.copytree(staged.case_root, canonical_case_root, dirs_exist_ok=True)
    db_rel = (canonical_case_root / "normalized-compile-commands.json").relative_to(run_root).as_posix()
    staged.cataloged["compile_database"]["path"] = db_rel
    staged.cataloged["artifact_catalog"]["path"] = db_rel
    staged.cataloged["link_database"]["path"] = db_rel

    pipeline = Pipeline(config, run_id, run_root, target, staged, {})

    # -- the real seeded Clang producers on the recorded output -----------------------------------
    ir_executor, static_executor = sc.FixtureExecutor(run_root), sc.StaticExecutor(run_root)
    handlers = {unit.unit_id: unit for unit in build_compiled_job(executor_factory=lambda _u: ir_executor).units}
    outputs = {"catalog.projects": {"projects": {sc.CASE: staged.cataloged}}}
    ir = handlers["ir.projects"].handler(staged.unit("ir.projects", outputs))
    ast = handlers["ast.projects"].handler(staged.unit("ast.projects", {**outputs, "ir.projects": ir}))
    unit = staged.unit("analyze.scopes", {}, job_id="job_clang_static_analysis")
    unit.job.config.settings.update(sc.STATIC_SETTINGS)
    scope = sc.index_scope(staged)
    settings = static_seeded.settings_of(unit)
    plan = static_seeded.plan_for(unit, [scope], settings)
    run = static_seeded.Run(settings, plan, plan.for_scope(sc.CASE),
                            static_seeded.neighborhood_of({"result": {"outputs": {"ir.projects": ir}}}, sc.CASE))
    static = static_job._analyze_scope(unit, scope, lambda _u: static_executor, run)
    shutil.rmtree(run_root / "data" / "units", ignore_errors=True)
    pipeline.executors = {"ir": ir_executor, "static": static_executor}
    pipeline.clang = {"ir": ir["projects"][sc.CASE], "ast": ast["projects"][sc.CASE], "static": static}

    ir_ident = _nest_shard(run_root, pipeline.clang["ir"])
    ast_ident = _nest_shard(run_root, pipeline.clang["ast"])
    build_ident = _empty_shard(run_root, "job_cpp_compiled_analysis", "cpp_build_graph", "build", "cpp-build-proj")
    closure_ident = _endpoint_closure_shard(run_root, ir_ident, ast_ident)
    compiled = _manifest(run_root, target, run_id, "job_cpp_compiled_analysis", "cpp-compiled-attempt_0001",
                         [ir_ident, ast_ident, build_ident, closure_ident])
    h_comp = _handoff(run_root, "job_cpp_compiled_analysis",
                      {"ir.projects": ir, "ast.projects": ast,
                       "acceptance.publish_handoff": {"index_manifest": compiled}},
                      [compiled], completion="COMPLETED_WITH_GAPS",
                      resolved_config_sha256=config.resolved_sha256)
    pipeline.handoffs["job_cpp_compiled_analysis"] = h_comp["sha256"]

    static_ident = _nest_shard(run_root, static)
    static_cov = _empty_shard(
        run_root, "job_clang_static_analysis", "clang_static_observations", "observations", "clang-static-coverage-proj"
    )
    analyzers = _manifest(run_root, target, run_id, "job_clang_static_analysis", "clang-static-attempt_0001",
                          [static_ident, static_cov])
    h_stat = _handoff(run_root, "job_clang_static_analysis",
                      {"acceptance.publish_handoff": {"index_manifest": analyzers}},
                      [analyzers], completion="COMPLETED_WITH_GAPS",
                      resolved_config_sha256=config.resolved_sha256)
    pipeline.handoffs["job_clang_static_analysis"] = h_stat["sha256"]

    if cpg:
        cpg_result = _seeded_cpg(staged, scope)
        pipeline.clang["cpg"] = cpg_result
        shutil.rmtree(run_root / "data" / "units", ignore_errors=True)
        cpg_ident = _nest_shard(run_root, cpg_result)
        cpg_cov = _empty_shard(
            run_root, "job_cpg_analysis", "cpg_graph_coverage", "observations", "cpg-coverage-proj"
        )
        joern = _manifest(run_root, target, run_id, "job_cpg_analysis", "joern-attempt_0001",
                          [cpg_ident, cpg_cov])
        h_cpg = _handoff(run_root, "job_cpg_analysis",
                         {"acceptance.publish_handoff": {"index_manifest": joern}},
                         [joern], completion="COMPLETED_WITH_GAPS",
                         resolved_config_sha256=config.resolved_sha256)
        pipeline.handoffs["job_cpg_analysis"] = h_cpg["sha256"]

    symbols = _manifest(run_root, target, run_id, "job_cpp_symbol_index", "symbols-attempt_0001",
                        [clangd_shard(run_root, target, contradict=contradict)])
    h_sym = _handoff(run_root, "job_cpp_symbol_index",
                     {"acceptance.publish_handoff": {"index_manifest": symbols}},
                     [symbols], resolved_config_sha256=config.resolved_sha256)
    pipeline.handoffs["job_cpp_symbol_index"] = h_sym["sha256"]

    # -- the seeded CodeQL instance ----------------------------------------------------------------
    files = [{"path": f"{sc.ROOT}/{path.relative_to(sc.PROJECT).as_posix()}",
              "sha256": file_sha256(path), "size_bytes": path.stat().st_size}
             for path in sorted(sc.PROJECT.rglob("*")) if path.is_file()]
    attempt = run_root / "jobs" / CODEQL / "default" / "attempt_0001"
    plan_path = attempt / "out" / "codeql_plan_and_summary" / "plan.json"
    atomic_json(plan_path, {"schema": "appsec-review/codeql-plan/1", "source_fingerprint": SNAPSHOT, "scopes": [
        {"scope_id": SCOPE, "language": "cpp", "root": sc.ROOT, "build_unit_id": "build-unit-proj", "files": files}]})
    exports = attempt / "out" / "codeql_graph_export" / "scopes" / SCOPE / "exports"
    write_codeql_export(exports)
    atomic_json(exports.parent / "export-checkpoint.json",
                {"schema": "appsec-review/codeql-export-checkpoint/1", "identity": "e" * 64})
    manifest = json.loads((exports / "export-manifest.json").read_text(encoding="utf-8"))
    record = {"scope_id": SCOPE, "language": "cpp", "root": sc.ROOT, "build_unit_id": "build-unit-proj",
              "database_identity": hashlib.sha256(SCOPE.encode()).hexdigest(), "export_identity": "f" * 64,
              "export_reused": False, "export_status": "SUCCEEDED", "export_pack": dict(manifest["pack"]),
              "export_manifest": _artifact(run_root, exports / "export-manifest.json"),
              "export_files": [{"query_id": item["query_id"], **_artifact(run_root, exports / item["path"])}
                               for item in manifest["exports"]],
              "export_count": len(manifest["exports"]), "truncated_queries": [], "gaps": [], "seeded": seeded_ledger()}
    index_path = attempt / "out" / "codeql_graph_export" / "graph-exports.json"
    atomic_json(index_path, {"schema": GRAPH_EXPORTS_SCHEMA, "settings": {}, "exports": [record]})

    evidence_raw = json.loads(staged.manifest_path.read_text(encoding="utf-8"))["indexes"]
    evidence_attempt = run_root / "jobs" / "job_evidence_collection" / "default" / "attempt_0001"
    evidence_identities: list[IndexIdentity] = []
    for raw_item in evidence_raw:
        src_sq = run_root / str(raw_item["relative_path"])
        dest_sq = (
            evidence_attempt
            / "out"
            / "static_tool_observations"
            / f"{raw_item['shard_id']}-{raw_item['fingerprint'][:16]}.sqlite"
        )
        atomic_bytes(dest_sq, src_sq.read_bytes())
        evidence_identities.append(_identity({
            **raw_item,
            "sha256": file_sha256(dest_sq),
            "relative_path": dest_sq.relative_to(run_root).as_posix(),
            "producer": {"job": "job_evidence_collection", "unit": "evidence_publication.assemble_manifest"},
        }))
    ev_manifest = _manifest(
        run_root, target, run_id, "job_evidence_collection", "evidence-attempt_0001", evidence_identities
    )
    h_ev = _handoff(run_root, "job_evidence_collection",
                    {"acceptance.publish_handoff": {"index_manifest": ev_manifest}},
                    [ev_manifest], resolved_config_sha256=config.resolved_sha256)
    pipeline.handoffs["job_evidence_collection"] = h_ev["sha256"]

    cql_obs = _empty_shard(run_root, CODEQL, "codeql_observations", "observations", "codeql-seeded-export-only")
    codeql_manifest = _manifest(run_root, target, run_id, CODEQL, "codeql-attempt_0001", [cql_obs])
    result_path = attempt / "result.json"
    export_out = {"schema": GRAPH_EXPORTS_SCHEMA, "graph_export_artifact": _artifact(run_root, index_path),
                  "artifact": _artifact(run_root, index_path), "exports": [record], "gaps": []}
    atomic_json(result_path, {"schema": "appsec-review/unit-execution/2", "status": "SUCCEEDED", "outputs": {
        "plan.inventory": {"plan": _artifact(run_root, plan_path)},
        "execution.scopes": export_out,
        "export.scopes": export_out,
        "acceptance.publish_handoff": {"index_manifest": codeql_manifest, "gaps": []}}})
    handoff = _handoff(run_root, CODEQL, {
        "execution.scopes": export_out,
        "export.scopes": export_out,
        "acceptance.publish_handoff": {"index_manifest": codeql_manifest, "gaps": []}}, [],
        resolved_config_sha256=config.resolved_sha256)
    pipeline.handoffs[CODEQL] = handoff["sha256"]

    from appsec_review.jobs.job_code_graph_index.job import _UPSTREAM_JOBS as _CGI_UPSTREAMS
    from appsec_review.jobs.job_review_data_indexing.job import CONSUMES as _IDX_CONSUMES
    required_upstream = {
        *_CGI_UPSTREAMS,
        *(a.job for a in _IDX_CONSUMES if not a.optional),
    } - {"job_code_graph_index", "job_review_data_indexing"}
    for up_job in sorted(required_upstream):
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
                        "dispositions": [],
                    },
                )
                stub_outputs["acceptance.publish_handoff"] = {"artifact": _artifact(run_root, ts_summary)}
            _handoff(run_root, up_job, stub_outputs, [], completion="NOT_APPLICABLE",
                     resolved_config_sha256=config.resolved_sha256)

    atomic_json(run_root / "data" / "indices" / "accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": run_id, "handoff_path": handoff["path"],
        "handoff_sha256": handoff["sha256"], "manifest_path": codeql_manifest["path"],
        "manifest_sha256": codeql_manifest["sha256"]})
    return pipeline
