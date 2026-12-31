"""Map every memory operation of a C or C++ target and find the allocators it wrote itself.

The job makes no model calls. It asks the same question in several independent ways and joins the answers
by source position: compiler IR (what the code does, after macros and templates), the source text (every
file, compiled or not), the machine code of the real build, and, weakest, names. A place where they differ
becomes a disagreement record; evidence that is missing becomes a gap, never "no allocator here".

The records describe operations, roles and lifetimes, not Clang: another compiler's evidence needs a new
reader, not a new format. See docs/operations/job_memory_introspection.md.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    CLANG_AST,
    COMPONENTS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DECLARATION_SYMBOLS,
    INFER_OBSERVATIONS,
    LLVM_IR,
    MEMORY_ALLOCATORS,
    MEMORY_COVERAGE,
    MEMORY_DISAGREEMENTS,
    MEMORY_OPERATIONS,
    MEMORY_SUMMARY,
    MEMORY_TOOL_IO,
    MEMORY_WRAPPERS,
    SOURCE_FILES,
    STATIC_TOOL_EVIDENCE,
    STATIC_TOOL_IO,
    STATIC_TOOL_OBSERVATIONS,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.cpp_index_scopes import IndexScope, accepted_cpp_scopes, partition_compile_commands, project_prefix
from appsec_review.jobs.delivery_scope import source_in_scope
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.jobs.job_tree_sitter_ast.model import is_vendor_source_path
from appsec_review.memory_introspection import records, source_scan
from appsec_review.memory_introspection.analysis import analyse
from appsec_review.memory_introspection.clang_ir import PathMap
from appsec_review.memory_introspection.facts import PROJECT, VENDORED
from appsec_review.memory_introspection.object_code import ObjectFile, ObjectRoute, load_objects, source_roots
from appsec_review.memory_introspection.program import Unit as CompiledFile, load_program
from appsec_review.memory_introspection.records import MemoryRecords, TargetFile
from appsec_review.memory_introspection.sites import CompiledSites
from appsec_review.memory_introspection.source_route import SourceRoute
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import canonical_json, file_sha256, run_artifact, verify_run_artifact

from .evidence import CompiledUnit, ExecutorFactory, emit_ir, missing_commands, published_ir, read_facts, scan_sources
from .settings import MemoryIntrospectionSettings

JOB_ID = "job_memory_introspection"
SCHEMA = "appsec-review/memory-introspection/1"
CPP_JOB = "job_cpp_compiled_analysis"
CONSUMES = (
    CPP_BUILD_GRAPH, CLANG_AST, LLVM_IR, INFER_OBSERVATIONS, CPP_BINARY_SYMBOLS, CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY, CPP_CASE_MATERIAL, STATIC_TOOL_OBSERVATIONS, STATIC_TOOL_EVIDENCE, STATIC_TOOL_IO,
    TARGET_ARTIFACT_INPUTS, SOURCE_FILES, DECLARATION_SYMBOLS, COMPONENTS, TARGET_DOCUMENTS, BUILD_UNITS, CATALOG_DOCUMENTS,
)
PRODUCES = (MEMORY_OPERATIONS, MEMORY_WRAPPERS, MEMORY_ALLOCATORS, MEMORY_DISAGREEMENTS, MEMORY_COVERAGE,
            MEMORY_SUMMARY, MEMORY_TOOL_IO)
TOPOLOGY = {"load": ("accepted_inputs",), "evidence": ("compile_missing_ir", "scan_sources"),
            "analyze": ("join_routes",), "acceptance": ("publish_handoff",)}
_LANGUAGES = frozenset({"C", "C++", "C/C++"})
_HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".tpp", ".inc"})
_OBJECT_ROUTE = "object_code"
_INPUT_MISSING, _NOT_READ = GapCode.INPUT_UNAVAILABLE, GapCode.PARSER_ERROR
_GAP_CODES = {
    "memory_build_unavailable": _INPUT_MISSING, "memory_compiled_route_missing": _INPUT_MISSING,
    "memory_source_route_missing": _INPUT_MISSING, "memory_object_code_route_missing": _INPUT_MISSING,
    "memory_generated_source_left_out": _INPUT_MISSING, "memory_file_without_compiled_evidence": _INPUT_MISSING,
    "memory_source_file_not_read": _NOT_READ,
    "memory_source_file_partly_read": _NOT_READ, "memory_compiled_body_not_read": _NOT_READ,
    "memory_object_file_not_read": _NOT_READ, "memory_wrapper_chain_cut_short": GapCode.TRUNCATED,
}


@dataclass(frozen=True, slots=True)
class _Inputs:
    files: tuple[Mapping[str, Any], ...]  # the accepted C and C++ files
    vendored: frozenset[str]
    scopes: tuple[IndexScope, ...]
    unavailable: Mapping[str, str]  # why a build has no evidence, by build
    generated: Mapping[str, tuple[str, ...]]  # files the build wrote and compiled, which have no accepted command, by build
    upstream: Mapping[str, Any]


def _settings(unit: UnitContext) -> MemoryIntrospectionSettings:
    return MemoryIntrospectionSettings.from_mapping(unit.job.config.settings)


def _is_vendored(row: Mapping[str, Any]) -> bool:
    """The catalogue decides; the folder name counts only when the catalogue has no answer."""
    disposition = str(row.get("disposition") or "").upper()
    if disposition in {"FIRST_PARTY", "TEST"}:
        return False
    return is_vendor_source_path(str(row["path"]), disposition=disposition)


def _same_snapshot(unit: UnitContext, producer: str, fingerprint: Any) -> None:
    if fingerprint not in {None, "", "none", unit.job.source_fingerprint} and unit.job.source_fingerprint != "none":
        raise ValueError(f"memory introspection would mix target versions: {producer} read another one")


def _inputs(unit: UnitContext) -> _Inputs:
    run_root = unit.job.run_root
    catalog = load_accepted_catalog(run_root)
    _same_snapshot(unit, "job_target_catalog", catalog["source_fingerprint"])
    rows = [row for row in catalog["files"] if source_in_scope(row)]
    files = tuple(sorted((row for row in rows if row.get("language") in _LANGUAGES), key=lambda row: str(row["path"])))
    scopes: Sequence[IndexScope] = ()
    unavailable: Mapping[str, str] = {}
    generated: Mapping[str, tuple[str, ...]] = {}
    upstream = {"catalog_handoff_sha256": catalog["catalog_handoff_sha256"], "compiled_handoff_sha256": None}
    if accepted_handoff(run_root, CPP_JOB) is not None:
        accepted, scopes, unavailable = accepted_cpp_scopes(run_root)
        _same_snapshot(unit, CPP_JOB, accepted["handoff"].get("source_fingerprint"))
        upstream["compiled_handoff_sha256"] = accepted["handoff_sha256"]
        projects = accepted["result"].get("outputs", {}).get("catalog.projects", {}).get("projects", {})
        generated = {build: tuple(project["skipped_generated_sources"]) for build, project in sorted(projects.items())
                     if project.get("skipped_generated_sources")}
    elif files:
        unavailable = {CPP_JOB: "this run has no accepted C/C++ build"}
    return _Inputs(files, frozenset(str(row["path"]) for row in rows if _is_vendored(row)), tuple(scopes), unavailable,
                   generated, upstream)


def _planned_inputs(unit: UnitContext) -> _Inputs:
    inputs, planned = _inputs(unit), unit.output("load.accepted_inputs")
    if [scope.scope_id for scope in inputs.scopes] != planned["scopes"] or inputs.upstream != planned["upstream"]:
        raise ValueError("accepted inputs changed while the job was running")
    return inputs


def _by_program(files: Iterable[Mapping[str, Any]], scopes: Sequence[IndexScope],
                mentioned: Mapping[str, set[str]]) -> dict[str, list[Mapping[str, Any]]]:
    """Give each file to every program whose compiled code mentions it, else to the project that contains it.

    Programs are analysed apart because linking unrelated ones would join functions that never meet. A
    file no project contains goes to "", which has no compiled evidence.
    """
    groups: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in files:
        path = str(row["path"])
        owners = [scope for scope in scopes if path in mentioned[scope.scope_id]]
        if not owners:
            around = [scope for scope in scopes if path.startswith(project_prefix(scope.root))]
            owners = [max(around, key=lambda scope: len(project_prefix(scope.root)))] if around else []
        for name in [scope.scope_id for scope in owners] or [""]:
            groups[name].append(row)
    return groups


class _ProgramEvidence:
    """The compiled evidence of one program, read once."""

    def __init__(self, unit: UnitContext, inputs: _Inputs, scope: IndexScope, compiled: Mapping[str, Any], workers: int) -> None:
        self.scope, self.run_root = scope, unit.job.run_root
        self.units = [CompiledUnit(**row) for row in compiled["units"]]
        self.failed = {row["source"]: row["reason"] for row in compiled["failed"]}
        self.commands = [str(row["target_path"]) for row in scope.compile_commands]
        unsupported = {str(item.path): str(item.reason) for item in partition_compile_commands(scope.compile_commands)[1]}
        self.failed.update({path: f"the compiler job does not support it: {reason}" for path, reason in unsupported.items()})
        self.objects, lost = [], {}
        for number, row in enumerate(scope.compile_commands):
            path = scope.case_root / str(row.get("output_path") or "")
            if row.get("output_path") and path.is_file() and not path.is_symlink():
                self.objects.append(ObjectFile(path, f"{_OBJECT_ROUTE}/{number:04d}", str(row["target_path"])))
            else:
                lost[str(row["target_path"])] = "the build kept no object file for it"
        code = load_objects(self.objects, workers, lost)
        self.object_route = ObjectRoute(code, vendored_files=inputs.vendored)
        prefix = project_prefix(scope.root)
        roots = tuple((root, replacement or prefix) for root, replacement in PathMap().roots)
        paths = PathMap(roots=(*roots, *((root, "") for root in source_roots(code))), vendored_files=inputs.vendored)
        self.program = load_program([CompiledFile(self.run_root / item.path, item.unit, item.source, item.route)
                                     for item in self.units], paths, workers) if self.units else None

    def mentioned(self) -> set[str]:
        """Files with code in this program."""
        inside = {site.path for site in self.object_route.sites} | set(self.commands)
        return inside | {function.path for function in self.program} if self.program else inside

    def target_file(self, row: Mapping[str, Any]) -> TargetFile:
        path = str(row["path"])
        compiled = any(item.source == path for item in self.units)
        missing = "" if compiled else self.failed.get(path) or (
            "its intermediate code was not produced" if path in self.commands else "the build does not compile them")
        return _target_file(row, compiled, missing)

    def gaps(self) -> list[dict[str, Any]]:
        """A file some commands compiled and others did not."""
        built = {item.source for item in self.units}
        return [{"code": "memory_file_compiled_in_part", "message": f"One of the compile commands of {path} failed: {reason}.",
                 "paths": [path]} for path, reason in sorted(self.failed.items()) if path in built]

    def evidence(self) -> list[dict[str, Any]]:
        """Every compiled file a record can name, with the hash of what was read."""
        rows = [{**asdict(item), "sha256": file_sha256(self.run_root / item.path)} for item in self.units]
        return rows + [{"unit": item.unit, "source": item.source, "path": item.path.relative_to(self.run_root.resolve()).as_posix(),
                        "route": _OBJECT_ROUTE, "sha256": file_sha256(item.path)} for item in self.objects]


def _target_file(row: Mapping[str, Any], compiled: bool, missing: str) -> TargetFile:
    path = str(row["path"])
    return TargetFile(path, VENDORED if _is_vendored(row) else PROJECT, compiled, missing,
                      PurePosixPath(path).suffix.lower() in _HEADERS, str(row.get("disposition") or ""))


def _join(unit: UnitContext, inputs: _Inputs, compiled: Mapping[str, Any],
          scanned: Mapping[str, Any]) -> tuple[MemoryRecords, list[dict[str, Any]]]:
    workers = _settings(unit).read_workers
    facts = {row["path"]: row for row in read_facts(unit.job.run_root / scanned["facts"]["path"], inputs.files)} \
        if scanned["facts"] else None
    programs = {scope.scope_id: _ProgramEvidence(unit, inputs, scope, compiled[scope.scope_id], workers) for scope in inputs.scopes}
    groups = _by_program(inputs.files, inputs.scopes, {name: item.mentioned() for name, item in programs.items()})
    parts, evidence = [], []
    for name in [*programs, *([""] if "" in groups else [])]:
        rows, program = groups.get(name, []), programs.get(name)
        source = SourceRoute([facts[str(row["path"])] for row in rows]) if facts is not None else None
        if program is None:
            files = [_target_file(row, False, "no accepted build covers it") for row in rows]
            parts.append(records.build(files, None, source))
            continue
        sites = CompiledSites(analyse(program.program, source)) if program.program else None
        parts.append(records.build([program.target_file(row) for row in rows], sites, source, program.gaps(), name,
                                   program.object_route))
        evidence += [{"program": name, **row} for row in program.evidence()]
    return records.combine(parts), evidence


def _validate(context: Any, _result: Any) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("memory-introspection topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"memory-introspection task configuration mismatch: {step}")
    MemoryIntrospectionSettings.from_mapping(context.config.settings)


def scanner_identity(_target: Path | None, _run_root: Path, repository_root: Path) -> str:
    """The two scripts run inside containers decide the evidence; no setting or image changes with them."""
    driver = repository_root / "containers" / "tools" / "native-cpp" / "native.py"
    return hashlib.sha256(canonical_json({
        "native_driver": file_sha256(driver) if driver.is_file() else None,
        "source_scan": file_sha256(Path(source_scan.__file__))})).hexdigest()


def build_job(*, native_executor: ExecutorFactory | None = None, scan_executor: ExecutorFactory | None = None) -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        inputs = _inputs(unit)
        counts = {"files": len(inputs.files), "vendored_files": sum(str(row["path"]) in inputs.vendored for row in inputs.files),
                  "programs": len(inputs.scopes), "compile_commands": sum(len(scope.compile_commands) for scope in inputs.scopes)}
        unit.job.events.write("MEMORY_INTROSPECTION_INPUTS_LOADED", **counts, unavailable_count=len(inputs.unavailable))
        return {"upstream": dict(inputs.upstream), "scopes": [scope.scope_id for scope in inputs.scopes],
                "unavailable": dict(inputs.unavailable), "counts": counts}

    def compile_missing(unit: UnitContext) -> Mapping[str, Any]:
        settings, programs = _settings(unit), {}
        for scope in _planned_inputs(unit).scopes:
            published = published_ir(unit.job.run_root, scope)
            folder = unit.job.output_dir(MEMORY_TOOL_IO) / "compile" / scope.scope_id
            emitted, failed, executions = emit_ir(unit, scope, missing_commands(scope, published), folder, settings, native_executor)
            programs[scope.scope_id] = {"units": [asdict(item) for item in (*published, *emitted)], "failed": failed,
                                        "executions": executions}
            unit.job.events.write("MEMORY_INTROSPECTION_IR_READY", scope_id=scope.scope_id, published=len(published),
                                  emitted=len(emitted), failed=len(failed))
        return {"programs": programs}

    def scan(unit: UnitContext) -> Mapping[str, Any]:
        files = _planned_inputs(unit).files
        if not files:
            return {"facts": None, "execution": None, "gap": None}
        return scan_sources(unit, files, unit.job.output_dir(MEMORY_TOOL_IO) / "sources", _settings(unit), scan_executor)

    def join(unit: UnitContext) -> Mapping[str, Any]:
        inputs, scanned = _planned_inputs(unit), unit.output("evidence.scan_sources")
        found, evidence = _join(unit, inputs, unit.output("evidence.compile_missing_ir")["programs"], scanned)
        gaps = [{"program": "", "code": "memory_build_unavailable", "message": f"{build}: {reason}."}
                for build, reason in sorted(inputs.unavailable.items())]
        gaps += [{"program": "", "code": "memory_generated_source_left_out", "paths": list(paths),
                  "message": f"The build of {build} wrote and compiled {len(paths)} files that have no accepted compile command, "
                             "so nothing here covers them."} for build, paths in inputs.generated.items()]
        if scanned["gap"]:
            gaps.append({"program": "", "code": "memory_source_route_missing", "message": f"There are no source facts: {scanned['gap']}."})
        rows = {MEMORY_OPERATIONS: found.operations, MEMORY_WRAPPERS: found.wrappers, MEMORY_ALLOCATORS: found.allocators,
                MEMORY_DISAGREEMENTS: found.disagreements, MEMORY_COVERAGE: found.coverage}
        written = {spec.name: run_artifact(unit.job.run_root, unit.job.write_jsonl(spec, f"{spec.name.replace('_', '-')}.jsonl", items))
                   for spec, items in rows.items()}
        return {"artifacts": written, "counts": {spec.name: len(items) for spec, items in rows.items()},
                "summary": found.summary, "evidence": evidence, "gap_records": gaps + found.gaps}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded, joined = unit.output("load.accepted_inputs"), unit.output("analyze.join_routes")
        for identity in joined["artifacts"].values():
            verify_run_artifact(unit.job.run_root, identity)
        for gap in joined["gap_records"]:
            code = _GAP_CODES.get(gap["code"], GapCode.PRODUCER_REPORTED_GAP)
            unit.job.record_gap(producer_gap(code, f"{gap['code']}: {gap['message']}", unit_id=unit.unit_id,
                                             scope_id=gap["program"] or None), unit_id=unit.unit_id)
        by_code = dict(sorted(Counter(gap["code"] for gap in joined["gap_records"]).items()))
        summary = unit.job.write_json(MEMORY_SUMMARY, "memory-summary.json", {
            **joined["summary"], "upstream": loaded["upstream"], "inputs": loaded["counts"], "artifacts": joined["artifacts"],
            "gap_counts": by_code, "gaps": joined["gap_records"], "compiled_units": joined["evidence"]})
        counts = {**joined["counts"], **loaded["counts"]}
        unit.job.events.write("MEMORY_INTROSPECTION_COMPLETED", **counts, gap_count=len(joined["gap_records"]))
        applicable = loaded["counts"]["files"] or loaded["scopes"] or loaded["unavailable"]
        return {"schema": SCHEMA, "artifact": run_artifact(unit.job.run_root, summary), "item_count": counts["memory_operations"],
                "counts": counts, "gaps": [], "terminal_status": "SUCCEEDED" if applicable else "NOT_APPLICABLE"}

    units = (
        Unit("load.accepted_inputs", load),
        Unit("evidence.compile_missing_ir", compile_missing, ("load.accepted_inputs",)),
        Unit("evidence.scan_sources", scan, ("load.accepted_inputs",)),
        Unit("analyze.join_routes", join, ("load.accepted_inputs", "evidence.compile_missing_ir", "evidence.scan_sources")),
        Unit("acceptance.publish_handoff", publish, ("load.accepted_inputs", "analyze.join_routes")),
    )
    return Job(
        JOB_ID,
        "memory_introspection",
        UnitExecutor(units).execute,
        input_validators=(_validate,),
        schema_identity=SCHEMA,
        implementation_identity=None,
        units=units,
        produces=PRODUCES,
        consumes=CONSUMES,
        target_access=TargetAccess.CHECKOUT,
        schedule_after=(CPP_JOB,),
        external_input_identity=scanner_identity,
    )
