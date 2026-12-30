"""Accepted inputs, stage codec, checkpoints and shard publication for ``job_code_graph_index``.

docs/architecture/code-graph-precomputation.md sections 7.1 to 7.4 are normative. Everything here
reads run-owned, hash-verified material only: the accepted ``job_codeql_analysis`` handoff (its
hash-bound result's ``execution.scopes`` export index, plan and per-scope export manifests), the
accepted retrieval manifest
(clangd, LLVM IR, Clang AST, CodeQL observation and prioritization shards) and the accepted
target bytes the CodeQL plan names. Nothing runs an analyzer or scans a target tree.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review import seeding
from appsec_review.codeql.runtime import GraphExportIntegrityError, load_graph_exports
from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.contract import (
    ADMISSIBILITY_RULE, CROSS_CHECK_RULE, GRAPH_INDEX, NORMALIZE_RULE, Coverage, Family, GraphFact, GraphSettings,
    Producer,
)
from appsec_review.graph.correlate import (
    CORRELATION_RULE,
    _flow_groups,
    has_sarif_flows,
    observation_paths,
)
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.graph.normalize import COLUMNS_PATH, SELECTION, CoverageRow
from appsec_review.indexing.store import ShardSet, accepted_handoff, open_shard, shard_key
from appsec_review.jobs.artifacts import (
    CODE_GRAPH_CHECKPOINTS,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_STAGES,
    CODEQL_GRAPH_EXPORT,
    CODEQL_PLAN_AND_SUMMARY,
)
from appsec_review.jobs.job_code_graph_index import producers
from appsec_review.jobs.job_code_graph_index.build_membership import build_memberships
from appsec_review.jobs.job_codeql_analysis.job import GRAPH_EXPORTS_SCHEMA
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    SourceLocation,
)
from appsec_review.retrieval.index import INDEX_SCHEMA, MANIFEST_SCHEMA, IndexSelection, load_verified_manifest
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import resolve_artifact_inputs, sanitize_instance_slug
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import observed_digest, remember_digest, validation_scope
from appsec_review.storage.whole_file import read_file_text

JOB_ID = "job_code_graph_index"
CODEQL_JOB = "job_codeql_analysis"
PRIORITY_JOB = "job_review_prioritization"
STAGE_SCHEMA = "appsec-review/code-graph-stage/1"
CHECKPOINT_SCHEMA = "appsec-review/code-graph-checkpoint/1"
SCOPE_IDENTITY_SCHEMA = "appsec-review/code-graph-scope/1"
SUCCEEDED = "SUCCEEDED"
from .syntactic_models import SYNTACTIC_MODELS_RULE

RULES = {"normalize": NORMALIZE_RULE, "cross_check": CROSS_CHECK_RULE, "correlation": CORRELATION_RULE,
         "admissibility": ADMISSIBILITY_RULE, "syntactic_models": SYNTACTIC_MODELS_RULE,
         "path_selection": SELECTION}
SECONDARY_PRODUCERS = (Producer.CLANGD, Producer.LLVM_IR, Producer.CLANG_AST, Producer.TREE_SITTER, Producer.SVF)
# Producers read through ``crosscheck.read_secondary``; SVF rows are read by ``svf_crosscheck.read_svf``.
CALL_EDGE_PRODUCERS = (Producer.CLANGD, Producer.LLVM_IR, Producer.CLANG_AST, Producer.TREE_SITTER)
TREE_SITTER_JOB = "job_tree_sitter_ast"
SVF_JOB = "job_svf_alias_analysis"
# Producers whose seeded output is observations, not graph shards: they reach the database card only.
ANALYZER_JOBS = {"job_clang_static_analysis": Producer.CLANG_STATIC, "job_cpg_analysis": Producer.JOERN_CPG}
CARD_PRODUCER_ORDER = (Producer.CODEQL_EXPORT, Producer.LLVM_IR, Producer.CLANG_AST, Producer.CLANG_STATIC,
                       Producer.CLANGD, Producer.TREE_SITTER, Producer.JOERN_CPG)
MAX_PRODUCER_GAPS = 5
# Bound on the coverage-gap lines naming individual broken SARIF correlations per scope.
MAX_BROKEN_GAPS = 20
# Bound on the rules named in the summary of broken SARIF correlations; the rest are counted.
MAX_BROKEN_RULES = 6
# The database card (docs/architecture/seeded-codeql-neighborhoods.md section 7).
DATABASE_CARD_SCHEMA = "appsec-review/codeql-database/1"
DATABASE_KIND = "codeql_database"
# The flow / diagnostics / clangd-symbol rows of a scope (docs/architecture/seeded-neighborhoods.md section 9).
PRODUCERS_KIND = producers.PRODUCERS_KIND
MAX_CARD_SEEDS = 200
MAX_CARD_SOURCES = 8
MAX_CARD_GAPS = 20


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def artifact(run_root: Path, path: Path) -> dict[str, Any]:
    resolved = path.resolve()
    if run_root.resolve() not in resolved.parents or not resolved.is_file() or path.is_symlink():
        raise IntegrityError(f"code-graph artifact is outside the run or missing: {path.name}")
    return {"path": resolved.relative_to(run_root.resolve()).as_posix(), "sha256": observed_digest(run_root, resolved),
            "size_bytes": resolved.stat().st_size}


def read_artifact(run_root: Path, identity: Mapping[str, Any]) -> Any:
    path = (run_root / str(identity.get("path", ""))).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
        raise IntegrityError(f"run-owned artifact is unavailable: {identity.get('path')}")
    if file_sha256(path) != identity.get("sha256"):
        raise IntegrityError(f"run-owned artifact changed: {identity.get('path')}")
    return json.loads(path.read_text(encoding="utf-8"))


def bounded_seeded(value: Any) -> dict[str, Any] | None:
    """The export record's ``seeded`` ledger, re-bounded; ``None`` for a record that carries none.

    The ledger is producer data: seeds are capped at the section 6 bound, sources per seed at
    ``MAX_CARD_SOURCES`` and strings at 300 characters, so a card can never grow with the target.
    """
    if not isinstance(value, Mapping):
        return None
    from appsec_review.seeding.ledger import bounded_seed_accounting, bounded_seed_sources

    def text(item: Any) -> str:
        return str(item)[:300]

    def count(item: Any) -> int | None:
        return item if isinstance(item, int) and not isinstance(item, bool) and item >= 0 else None

    seeds = []
    compact_sources = value.get("seed_sources")
    for index, seed in enumerate(list(value.get("seeds") or ())[:MAX_CARD_SEEDS]):
        if isinstance(seed, (list, tuple)) and len(seed) == 4:
            seed = {"path": seed[0], "start_line": seed[1], "end_line": seed[2], "status": seed[3],
                    "sources": compact_sources[index] if isinstance(compact_sources, (list, tuple))
                    and index < len(compact_sources) else ()}
        if not isinstance(seed, Mapping):
            continue
        sources = bounded_seed_sources(seed.get("sources"), limit=MAX_CARD_SOURCES)
        seeds.append({"path": text(seed.get("path", "")), "start_line": count(seed.get("start_line")),
                      "end_line": count(seed.get("end_line")), "status": text(seed.get("status", "")),
                      "functions": [text(name) for name in list(seed.get("functions") or ())[:16]],
                      "sources": sorted(sources, key=canonical_json)})
    histogram = value.get("depth_histogram")
    result = {
        "mode": text(value.get("mode") or "whole_program"), "depth": count(value.get("depth")),
        "seed_limit": count(value.get("seed_limit")), "seed_count": count(value.get("seed_count")) or 0,
        "resolved_seed_count": count(value.get("resolved_seed_count")) or 0,
        "neighborhood_function_count": count(value.get("neighborhood_function_count")) or 0,
        "depth_histogram": {text(key): count(item) or 0 for key, item in sorted(histogram.items())}
        if isinstance(histogram, Mapping) else {},
        "seeds": seeds, "gaps": producers.bounded_gaps(value.get("gaps") or (), MAX_CARD_GAPS),
    }
    accounting = bounded_seed_accounting(value.get("accounting"))
    if accounting is not None:
        result["accounting"] = accounting
    if value.get("requested_depth") is not None:
        result["requested_depth"] = count(value["requested_depth"])
    return result


def is_seeded(scope: Mapping[str, Any]) -> bool:
    return (scope.get("seeded") or {}).get("mode") == "seeded"


# --------------------------------------------------------------------------- accepted CodeQL inputs


def load_codeql_inputs(run_root: Path, source_fingerprint: str) -> dict[str, Any]:
    """The accepted CodeQL handoff's per-scope export records, joined with the plan's scope files.

    Only material bound to the accepted handoff is read: its graph export index artifact, its
    result and plan, and per scope the export manifest identity the handoff carries. The export job's
    own ``export-checkpoint.json`` is never consulted.
    """
    accepted = accepted_handoff(run_root, CODEQL_JOB)
    if accepted is None:
        raise IntegrityError("an accepted job_codeql_analysis handoff is required")
    handoff = accepted.handoff
    if handoff.get("job_id") != CODEQL_JOB:
        raise IntegrityError("accepted CodeQL handoff names a different producer")
    if (handoff.get("source_fingerprint") or handoff.get("target_snapshot")) != source_fingerprint:
        raise IntegrityError("accepted CodeQL handoff is bound to a different target snapshot")
    bound = {str(item.get("path")): str(item.get("sha256")) for item in handoff.get("artifacts", ())
             if isinstance(item, Mapping)}

    def read_bound(identity: Any, what: str) -> Any:
        if not isinstance(identity, Mapping) or bound.get(str(identity.get("path"))) != identity.get("sha256"):
            raise IntegrityError(f"accepted CodeQL handoff does not bind its {what}")
        return read_artifact(run_root, identity)

    result_path = str((handoff.get("resolving_paths") or {}).get("result", ""))
    if result_path and result_path in bound:
        result = read_bound({"path": result_path, "sha256": bound.get(result_path)}, "result")
        outputs = result.get("outputs") or handoff.get("outputs") or {}
    else:
        outputs = handoff.get("outputs") or {}
    export_index: Any = None
    if "execution.scopes" in outputs:
        execution = outputs["execution.scopes"]
        if not isinstance(execution, Mapping):
            raise IntegrityError("accepted CodeQL execution.scopes output is invalid")
        export_index = execution.get("graph_export_artifact")
    elif "export.scopes" in outputs:
        legacy = outputs.get("export.scopes")
        if not isinstance(legacy, Mapping):
            raise IntegrityError("accepted CodeQL handoff publishes no graph export index")
        export_index = legacy.get("artifact")
    else:
        export_inputs = resolve_artifact_inputs(run_root, CODEQL_GRAPH_EXPORT)
        for entry in (export_inputs.values() if isinstance(export_inputs, Mapping) else export_inputs):
            item_path = entry.path if hasattr(entry, "path") else entry
            candidate = item_path if item_path.name == "graph-exports.json" else item_path / "graph-exports.json"
            if candidate.is_file():
                rel = candidate.resolve().relative_to(run_root.resolve()).as_posix()
                if rel not in bound:
                    rel = candidate.relative_to(run_root).as_posix()
                export_index = {"path": rel, "sha256": bound.get(rel)}
                break
        if export_index is None:
            raise IntegrityError("accepted CodeQL handoff publishes no graph export index")
    index = read_bound(export_index, "graph export index")
    if not isinstance(index, Mapping) or index.get("schema") != GRAPH_EXPORTS_SCHEMA:
        raise IntegrityError("accepted CodeQL graph export index schema is unsupported")
    plan_identity = (outputs.get("plan.inventory") or {}).get("plan")
    if plan_identity is None:
        plan_inputs = resolve_artifact_inputs(run_root, CODEQL_PLAN_AND_SUMMARY)
        for entry in (plan_inputs.values() if isinstance(plan_inputs, Mapping) else plan_inputs):
            item_path = entry.path if hasattr(entry, "path") else entry
            candidate = item_path if item_path.name == "plan.json" else item_path / "plan.json"
            if candidate.is_file():
                rel = candidate.resolve().relative_to(run_root.resolve()).as_posix()
                if rel not in bound:
                    rel = candidate.relative_to(run_root).as_posix()
                plan_identity = {"path": rel, "sha256": bound.get(rel)}
                break
    plan = read_bound(plan_identity, "plan")
    plan_scopes = {str(item["scope_id"]): item for item in plan.get("scopes", ())}
    plan_scopes.update(_replay_fallback_scopes(index, plan_scopes))
    exported = {str(item.get("scope_id")) for item in index.get("exports", ())
                if item.get("export_status") == SUCCEEDED}
    built = [item for scope_id, item in plan_scopes.items() if scope_id in exported and _native_scope(item)]
    summary_paths = [path for path in bound if path.endswith(f"/{CODEQL_PLAN_AND_SUMMARY.name}/summary.json")]
    summary = (read_bound({"path": summary_paths[0], "sha256": bound[summary_paths[0]]}, "summary")
               if built and len(summary_paths) == 1 else None)
    memberships = build_memberships(run_root, built, summary) if built else {}
    records: list[dict[str, Any]] = []
    for item in index.get("exports", ()):
        scope_id = str(item.get("scope_id") or "")
        planned = plan_scopes.get(scope_id)
        if planned is None:
            raise IntegrityError(f"CodeQL export scope {scope_id or '<unnamed>'} is absent from the accepted plan")
        for key in ("language", "root", "build_unit_id"):
            if item.get(key) != planned.get(key):
                raise IntegrityError(f"CodeQL export scope {scope_id} {key} differs from the accepted plan")
        status = str(item.get("export_status") or "")
        record: dict[str, Any] = {
            "scope_id": scope_id, "language": str(planned["language"]), "root": str(planned.get("root") or "."),
            "build_unit_id": planned.get("build_unit_id"), "database_identity": item.get("database_identity"),
            "export_status": status, "reason": item.get("reason"),
            "export_gaps": [str(gap) for gap in item.get("gaps", ())],
            "source_languages": sorted({str(value) for value in planned.get("source_languages") or ()}
                                       or {str(planned["language"])}),
            "seeded": bounded_seeded(item.get("seeded")),
            "files": sorted(({"path": str(entry["path"]), "sha256": str(entry["sha256"])}
                             for entry in planned.get("files", ())), key=lambda entry: entry["path"]),
        }
        if status == SUCCEEDED:
            manifest = item.get("export_manifest")
            if not isinstance(manifest, Mapping) or bound.get(str(manifest.get("path"))) != manifest.get("sha256"):
                raise IntegrityError(f"CodeQL export manifest of {scope_id} is not bound to the accepted handoff")
            pack = item.get("export_pack")
            if not isinstance(pack, Mapping):
                raise IntegrityError(f"CodeQL export pack identity of {scope_id} is missing")
            record["export_manifest"] = {"path": str(manifest["path"]), "sha256": str(manifest["sha256"])}
            record["export_pack"] = dict(pack)
            if scope_id in memberships:
                record["build_membership"] = memberships[scope_id]
        records.append(record)
    if len({item["scope_id"] for item in records}) != len(records):
        raise IntegrityError("accepted CodeQL export index repeats a scope")
    if {item["scope_id"] for item in records} != set(plan_scopes):
        raise IntegrityError("accepted CodeQL export index omits a planned scope")
    status_file = safe_path(run_root, accepted.path)
    status_sha = file_sha256(status_file) if status_file.is_file() else accepted.sha256
    return {"handoff": {"path": accepted.path, "sha256": status_sha},
            "scopes": sorted(records, key=lambda item: item["scope_id"])}


def _replay_fallback_scopes(index: Mapping[str, Any], planned: Mapping[str, Mapping[str, Any]]
                            ) -> dict[str, Mapping[str, Any]]:
    """Source-only C# scopes the CodeQL job added for planned build scopes whose replay failed.

    The plan is written before any build is replayed, so it cannot name them. They may hold only files
    that a planned C# build scope holds, with the same digest.
    """
    built = {(str(item["path"]), str(item["sha256"])) for scope in planned.values()
             if scope.get("language") == "csharp" and scope.get("mode") == "manual" for item in scope.get("files", ())}
    added: dict[str, Mapping[str, Any]] = {}
    for scope in index.get("fallback_scopes", ()):
        files = {(str(item["path"]), str(item["sha256"])) for item in scope.get("files", ())}
        scope_id = str(scope.get("scope_id") or "")
        if (not scope_id or scope_id in planned or scope.get("language") != "csharp" or scope.get("mode") != "none"
                or not files or not files <= built):
            raise IntegrityError(f"CodeQL fallback scope {scope_id or '<unnamed>'} does not match the accepted plan")
        added[scope_id] = scope
    return added


def verify_exports(run_root: Path, record: Mapping[str, Any], settings: GraphSettings) -> dict[str, Any]:
    """Verify one scope's export directory against the accepted manifest identity; return its exports."""
    manifest = record["export_manifest"]
    path = (run_root / str(manifest["path"])).resolve()
    if run_root.resolve() not in path.parents or not path.is_file():
        raise IntegrityError(f"CodeQL graph export manifest of {record['scope_id']} is missing")
    if file_sha256(path) != manifest["sha256"]:
        raise IntegrityError(f"CodeQL graph export manifest of {record['scope_id']} differs from the accepted "
                             "handoff")
    try:
        return load_graph_exports(path.parent, bytes_limit=settings.max_export_bytes)
    except (GraphExportIntegrityError, ValueError) as error:
        raise IntegrityError(f"CodeQL graph export of {record['scope_id']}: {error}") from error


def scope_sources(target_root: Path | None, files: Sequence[Mapping[str, Any]]) -> dict[str, SourceFile]:
    """Accepted source bytes of one scope, each verified against the planned SHA-256."""
    if target_root is None:
        raise IntegrityError("code-graph indexing requires the accepted target root")
    root = Path(target_root).resolve()
    sources: dict[str, SourceFile] = {}
    for item in files:
        relative = PurePosixPath(str(item["path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise IntegrityError(f"CodeQL scope file path is not target-relative: {relative}")
        path = root.joinpath(*relative.parts)
        if not path.is_file() or path.is_symlink():
            raise IntegrityError(f"accepted source file is missing: {relative}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise IntegrityError(f"accepted source file changed after acceptance: {relative}")
        sources[relative.as_posix()] = SourceFile(str(item["sha256"]), data)
    return sources


def codeql_version(run_root: Path) -> str:
    """The CodeQL CLI version from the run-bound resolved configuration, or ``unknown``."""
    destination = run_root / "data" / "configuration"
    try:
        manifest = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
        resolved = destination / "resolved.json"
        if file_sha256(resolved) != manifest.get("resolved_sha256"):
            raise IntegrityError("run-owned resolved configuration hash mismatch")
        document = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unknown"
    for table in ("jobs", "pending_jobs"):
        version = (((document.get(table) or {}).get(CODEQL_JOB) or {}).get("settings") or {}).get("version")
        if isinstance(version, str) and version:
            return version
    return "unknown"


# --------------------------------------------------------------------------- accepted secondary shards


def shard_ref(shard: Mapping[str, Any]) -> dict[str, str]:
    return {"name": str(shard["name"]), "shard_id": str(shard.get("shard_id", "default")),
            "sha256": str(shard["sha256"])}


def secondary_producer(shard: Mapping[str, Any]) -> Producer | None:
    producer = shard.get("producer") or {}
    shard_id = str(shard.get("shard_id", ""))
    if shard.get("name") != "analysis":
        return None
    if producer.get("job") == "job_cpp_symbol_index" and shard_id.startswith("clangd-") \
            and not shard_id.startswith("clangd-coverage-"):
        return Producer.CLANGD
    if producer.get("job") == "job_cpp_compiled_analysis" and producer.get("branch") == "ir":
        return Producer.LLVM_IR
    if producer.get("job") == "job_cpp_compiled_analysis" and producer.get("branch") == "ast":
        return Producer.CLANG_AST
    if producer.get("job") == SVF_JOB and shard_id.startswith("svf-") and not shard_id.startswith("svf-coverage-"):
        return Producer.SVF
    # Tree-sitter publishes one ``analysis`` shard per (component, build unit, language) scope plus a
    # coverage shard; the scope shards carry ``ast_node`` rows with exact byte spans and a syntax projection.
    if producer.get("job") == TREE_SITTER_JOB and not shard_id.startswith("tree-sitter-coverage-"):
        return Producer.TREE_SITTER
    return None


SECONDARY_JOBS = ("job_cpp_symbol_index", "job_cpp_compiled_analysis", TREE_SITTER_JOB, SVF_JOB, *ANALYZER_JOBS)


def analyzer_producer(shard: Mapping[str, Any]) -> Producer | None:
    """clang-static or joern-cpg: an ``observations`` shard of the analyzer job whose producer names a project."""
    producer = shard.get("producer") or {}
    if shard.get("name") != "observations" or "project_root" not in producer:
        return None
    return ANALYZER_JOBS.get(str(producer.get("job")))


_ENVELOPE_SELECTION = IndexSelection(producer_indexes=())


def _handoff_index_manifests(run_root: Path, handoff: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    bound = {(str(item.get("path")), str(item.get("sha256"))) for item in handoff.get("artifacts", ())
             if isinstance(item, Mapping)}

    def _candidates(value: Any) -> Iterable[tuple[str, str]]:
        if isinstance(value, Mapping):
            path, sha = value.get("path"), value.get("sha256")
            if isinstance(path, str) and path.endswith(".json") and isinstance(sha, str) and len(sha) == 64:
                yield path, sha
            for child in value.values():
                yield from _candidates(child)
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            for child in value:
                yield from _candidates(child)

    seen: set[str] = set()
    manifests: list[Mapping[str, Any]] = []
    for rel, sha in _candidates(handoff.get("outputs", {})):
        if rel in seen or (bound and (rel, sha) not in bound):
            continue
        seen.add(rel)
        path = safe_path(run_root, rel)
        if not path.is_file():
            continue
        try:
            probed = json.loads(read_file_text(path))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(probed, Mapping) or probed.get("schema") != MANIFEST_SCHEMA:
            continue
        document, _ = load_verified_manifest(run_root, path, sha, selection=_ENVELOPE_SELECTION)
        manifests.append({"path": rel, "sha256": sha, "document": document})
    return manifests


def restored_secondary(run_root: Path, present: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """clangd, IR and AST shards an accepted producer published but the accepted manifest dropped.

    ``job_codeql_analysis`` publishes a manifest of its own shards only (its siblings are referenced
    as verified upstream manifests, not composed), so by the time this job runs the accepted manifest
    no longer lists the C/C++ secondary shards. They are taken back from the producers' own accepted
    handoffs, whose manifest envelopes are verified without opening unrelated SQLite shards; only
    shards the handoff's own job produced are eligible.
    """
    by_key = {shard_key(item) for item in present}
    restored: dict[tuple[str, str], dict[str, Any]] = {}
    with validation_scope(run_root):
        for job_id in SECONDARY_JOBS:
            accepted = accepted_handoff(run_root, job_id)
            if accepted is None:
                continue
            manifests = _handoff_index_manifests(run_root, accepted.handoff)
            extra = accepted.handoff.get("index_manifest")
            if isinstance(extra, Mapping) and isinstance(extra.get("path"), str) and isinstance(extra.get("sha256"), str):
                if not any(m["path"] == extra["path"] for m in manifests):
                    m_path = safe_path(run_root, extra["path"])
                    if m_path.is_file():
                        doc, _ = load_verified_manifest(run_root, m_path, extra["sha256"], selection=_ENVELOPE_SELECTION)
                        manifests.append({"path": extra["path"], "sha256": extra["sha256"], "document": doc})
            for manifest in manifests:
                for shard in manifest["document"].get("indexes", ()):
                    if (shard.get("producer") or {}).get("job") != job_id or (
                            secondary_producer(shard) is None and analyzer_producer(shard) is None):
                        continue
                    key = shard_key(shard)
                    if key not in by_key and key not in restored:
                        restored[key] = dict(shard)
    return [restored[key] for key in sorted(restored)]


def _native_scope(scope: Mapping[str, Any]) -> bool:
    return LANGUAGE_ALIASES.get(str(scope.get("language") or "").strip().lower()) == "cpp"


def _shard_build_unit_match(shard: Mapping[str, Any], build_unit_id: str) -> bool:
    if not build_unit_id:
        return False
    pmeta = shard.get("producer") if isinstance(shard.get("producer"), Mapping) else {}
    seeded = pmeta.get("seeded") if isinstance(pmeta.get("seeded"), Mapping) else {}
    if build_unit_id in {str(pmeta.get("build_unit_id") or ""), str(seeded.get("build_unit_id") or "")}:
        return True
    shard_id = str(shard.get("shard_id") or "")
    return (
        shard_id in {f"cpp-{build_unit_id}-ir", f"cpp-{build_unit_id}-ast"}
        or f"-{build_unit_id}-" in shard_id
        or shard_id.endswith(f"-{build_unit_id}")
    )


def assign_secondary(run_root: Path, shards: Iterable[Mapping[str, Any]],
                     scopes: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Give each accepted native secondary shard to the compatible C/C++ CodeQL scopes it can check.

    A tree-sitter shard describes source text and depends on no build, so every scope with a planned file
    among the shard's located paths gets it: two databases of one source tree are both checked against it.
    The other producers describe one build, so such a shard belongs to one scope only, the one whose planned
    files hold the most of its located paths (ties by scope id). Whether CodeQL export succeeded does not matter.
    When no planned file matches and a scope has an empty file inventory, or the shard has no located rows, one
    owner is chosen deterministically by explicit scope, build unit or project root, for every producer.

    Shards of another language are not assigned: call matching supports C and C++ only
    (:func:`secondary_absence` names what a scope is missing).
    """
    assigned: dict[str, dict[str, list[dict[str, Any]]]] = {
        str(scope["scope_id"]): {producer.value: [] for producer in SECONDARY_PRODUCERS}
        for scope in scopes
    }
    native_scopes = [scope for scope in scopes if _native_scope(scope)]
    if not native_scopes:
        return assigned
    scopes_by_file: dict[str, list[str]] = defaultdict(list)
    native_meta: list[tuple[str, str, str]] = []
    wildcard_empty_scopes: list[tuple[str, str]] = []
    empty_scopes_by_rkey: dict[str, list[tuple[str, str]]] = defaultdict(list)
    has_empty_file_scopes = False
    for scope in native_scopes:
        scope_id = str(scope["scope_id"])
        bu_id = str(scope.get("build_unit_id") or "")
        rkey = project_root_key(scope.get("root"))
        native_meta.append((scope_id, bu_id, rkey))
        scope_paths = {str(item["path"]) for item in (scope.get("files") or ())}
        if scope_paths:
            for fpath in scope_paths:
                scopes_by_file[fpath].append(scope_id)
        else:
            has_empty_file_scopes = True
            if not rkey:
                wildcard_empty_scopes.append((scope_id, bu_id))
            else:
                empty_scopes_by_rkey[rkey].append((scope_id, bu_id))

    for shard in sorted(shards, key=shard_key):
        producer = secondary_producer(shard)
        if producer is None:
            continue
        pmeta = shard.get("producer") if isinstance(shard.get("producer"), Mapping) else {}
        if producer is Producer.TREE_SITTER:
            shard_lang = str(pmeta.get("language") or "").strip().lower()
            if shard_lang and LANGUAGE_ALIASES.get(shard_lang) != "cpp":
                continue
        with open_shard(run_root, shard) as database:
            paths = {str(row[0]) for row in database.execute("SELECT DISTINCT path FROM locations")}
        if paths:
            overlap_counts: Counter[str] = Counter()
            for p in paths:
                for scope_id in scopes_by_file.get(p, ()):
                    overlap_counts[scope_id] += 1
            if overlap_counts:
                owners = (sorted(overlap_counts) if producer is Producer.TREE_SITTER else
                          [min((-count, scope_id) for scope_id, count in overlap_counts.items())[1]])
                for owner in owners:
                    assigned[owner][producer.value].append(dict(shard))
            elif has_empty_file_scopes:
                fallback: list[tuple[int, int, int, str]] = []
                n_paths = len(paths)
                for scope_id, bu_id in wildcard_empty_scopes:
                    bu_prio = 0 if _shard_build_unit_match(shard, bu_id) else 1
                    fallback.append((bu_prio, -n_paths, 0, scope_id))
                if empty_scopes_by_rkey:
                    rkey_hits: Counter[str] = Counter()
                    for p in paths:
                        if not p:
                            continue
                        if p in empty_scopes_by_rkey:
                            rkey_hits[p] += 1
                        slash = p.find("/")
                        while slash != -1:
                            if slash > 0:
                                prefix = p[:slash]
                                if prefix in empty_scopes_by_rkey:
                                    rkey_hits[prefix] += 1
                            slash = p.find("/", slash + 1)
                    for rkey, hits in rkey_hits.items():
                        neg_hits = -hits
                        neg_rlen = -len(rkey)
                        for scope_id, bu_id in empty_scopes_by_rkey[rkey]:
                            bu_prio = 0 if _shard_build_unit_match(shard, bu_id) else 1
                            fallback.append((bu_prio, neg_hits, neg_rlen, scope_id))
                if fallback:
                    assigned[min(fallback)[3]][producer.value].append(dict(shard))
        else:
            seeded = pmeta.get("seeded") if isinstance(pmeta.get("seeded"), Mapping) else {}
            explicit_scope = str(pmeta.get("scope_id") or seeded.get("scope_id") or "")
            shard_rkey = project_root_key(pmeta.get("project_root")) if "project_root" in pmeta else None
            candidates: list[tuple[int, int, str]] = []
            for scope_id, bu_id, rkey in native_meta:
                if explicit_scope and explicit_scope == scope_id:
                    candidates.append((0, -len(rkey), scope_id))
                elif bu_id and _shard_build_unit_match(shard, bu_id):
                    candidates.append((1, -len(rkey), scope_id))
                elif shard_rkey is not None and shard_rkey == rkey:
                    candidates.append((2, -len(rkey), scope_id))
            if candidates:
                assigned[min(candidates)[2]][producer.value].append(dict(shard))
    return assigned


NO_SECONDARY_INDEX = "no_secondary_index"
NO_TREE_SITTER_INDEX = "no_tree_sitter_index"


def secondary_absence(shards: Iterable[Mapping[str, Any]], scopes: Sequence[Mapping[str, Any]],
                      assigned: Mapping[str, Mapping[str, Sequence[Any]]]) -> dict[str, dict[str, str]]:
    """Why a scope got no secondary shard at all, or a C/C++ scope no tree-sitter shard, by gap name."""
    parsed: Counter[str] = Counter()
    for shard in shards:
        if secondary_producer(shard) is Producer.TREE_SITTER:
            named = str((shard.get("producer") or {}).get("language") or "cpp").strip().lower()
            parsed[LANGUAGE_ALIASES.get(named, named)] += 1
    absent: dict[str, dict[str, str]] = {}
    for scope in scopes:
        values = assigned.get(str(scope["scope_id"])) or {}
        language = str(scope.get("language") or "").strip().lower()
        count = parsed[LANGUAGE_ALIASES.get(language, language)]
        if _native_scope(scope):
            if not count:
                reason = "the run has no accepted C/C++ tree-sitter index"
            elif not scope.get("files"):
                reason = f"the scope lists no planned file, so none of the {count} accepted C/C++ tree-sitter indexes applies"
            else:
                reason = f"none of the {count} accepted C/C++ tree-sitter indexes locates a planned file of the scope"
        else:
            reason = "call matching supports C and C++ only, " + (
                f"so the {count} accepted {language} tree-sitter indexes are not used" if count else
                "and the run has no accepted tree-sitter index of this language")
        names = [NO_SECONDARY_INDEX] if not any(values.values()) else []
        if _native_scope(scope) and not values.get(Producer.TREE_SITTER.value):
            names.append(NO_TREE_SITTER_INDEX)
        if names:
            absent[str(scope["scope_id"])] = {name: reason for name in names}
    return absent


def absence_gaps(scope: Mapping[str, Any], *, facts: int, calls: int) -> list[str]:
    """The gaps of a scope whose facts a second producer could have checked but none did."""
    absent = scope.get("secondary_absent") or {}
    named = f"{scope['language']} scope {scope['scope_id']}"
    gaps = []
    if NO_SECONDARY_INDEX in absent and facts:
        gaps.append(f"{NO_SECONDARY_INDEX}: none of the {facts} facts ({calls} call sites) of {named} was checked "
                    f"against a second producer: {absent[NO_SECONDARY_INDEX]}")
    if NO_TREE_SITTER_INDEX in absent and calls:
        gaps.append(f"{NO_TREE_SITTER_INDEX}: none of the {calls} call sites of {named} was checked against syntax: "
                    f"{absent[NO_TREE_SITTER_INDEX]}")
    return gaps


def project_root_key(value: Any) -> str:
    text = str(value or "").strip("/")
    return "" if text in {"", "."} else text


def assign_analyzers(shards: Iterable[Mapping[str, Any]],
                     scopes: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """clang-static and joern-cpg shards go to compatible C/C++ scopes of the same project root."""
    roots: dict[str, list[str]] = {}
    for scope in scopes:
        if _native_scope(scope):
            roots.setdefault(project_root_key(scope.get("root")), []).append(str(scope["scope_id"]))
    assigned = {str(scope["scope_id"]): {producer.value: [] for producer in ANALYZER_JOBS.values()}
                for scope in scopes}
    for shard in sorted(shards, key=shard_key):
        producer = analyzer_producer(shard)
        if producer is None:
            continue
        for scope_id in roots.get(project_root_key(shard["producer"]["project_root"]), ()):
            assigned[scope_id][producer.value].append(dict(shard))
    return assigned


def observation_shards(shard_set: ShardSet, scope: Mapping[str, Any]) -> list[dict[str, Any]]:
    prefix = f"codeql-{scope['language']}-{scope['scope_id']}-"
    return [dict(shard) for shard in shard_set.select(index="observations", job=CODEQL_JOB, prefix=prefix)]


def _explicit_observation_scope(shard: Mapping[str, Any], scopes: Sequence[Mapping[str, Any]]) -> str | None:
    pmeta = shard.get("producer") if isinstance(shard.get("producer"), Mapping) else {}
    explicit = str(pmeta.get("scope_id") or "")
    scope_ids = {str(sc["scope_id"]) for sc in scopes}
    if explicit and explicit in scope_ids:
        return explicit
    sid = str(shard.get("shard_id", ""))
    for sc in scopes:
        sc_id = str(sc["scope_id"])
        if sid.startswith(f"codeql-{sc['language']}-{sc_id}-"):
            return sc_id
    return None


def assign_observations(
    shard_set: ShardSet,
    scopes: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Assign accepted CodeQL observation shards to owning scopes without broadcasting unrelated files."""
    assigned: dict[str, list[dict[str, Any]]] = {str(sc["scope_id"]): [] for sc in scopes}
    seen_per_scope: dict[str, set[tuple[str, str, str]]] = {str(sc["scope_id"]): set() for sc in scopes}
    unclaimed_shards: list[dict[str, Any]] = []
    seen_unclaimed: set[tuple[str, str, str]] = set()
    if not scopes:
        return assigned, unclaimed_shards

    files_by_scope = {
        str(sc["scope_id"]): {str(item["path"]) for item in (sc.get("files") or ())}
        for sc in scopes
    }
    succeeded_ids = {str(sc["scope_id"]) for sc in scopes if sc.get("export_status") == SUCCEEDED}
    all_files = set().union(*files_by_scope.values()) if files_by_scope else set()
    all_succeeded_files = (
        set().union(*(files_by_scope[sid] for sid in succeeded_ids)) if succeeded_ids else set()
    )

    def _add(target_scope_id: str, shard: Mapping[str, Any]) -> None:
        key = shard_key(shard)
        if key not in seen_per_scope[target_scope_id]:
            seen_per_scope[target_scope_id].add(key)
            assigned[target_scope_id].append(dict(shard))

    def _add_unclaimed(shard: Mapping[str, Any]) -> None:
        key = shard_key(shard)
        if key not in seen_unclaimed:
            seen_unclaimed.add(key)
            unclaimed_shards.append(dict(shard))

    for shard in sorted(shard_set.select(index="observations", job=CODEQL_JOB), key=shard_key):
        explicit_owner = _explicit_observation_scope(shard, scopes)
        if explicit_owner is not None:
            _add(explicit_owner, shard)
        sub_set = ShardSet(shard_set.run_root, [shard])
        rows = list(sub_set.entities([shard], kinds=(EntityKind.TOOL_OBSERVATION.value,)))
        has_unclaimed_flow = False
        for row in rows:
            if not has_sarif_flows(row):
                continue
            obs_scope = str((row.get("payload") or {}).get("scope_id") or row.get("_shard_scope_id") or "")
            obs_paths = observation_paths(row, all_files)
            if explicit_owner is not None:
                if obs_paths and (obs_paths & files_by_scope[explicit_owner]):
                    if explicit_owner not in succeeded_ids and not (obs_paths & all_succeeded_files):
                        has_unclaimed_flow = True
                    continue
                if not obs_paths and (obs_scope == explicit_owner or not obs_scope):
                    if explicit_owner not in succeeded_ids:
                        has_unclaimed_flow = True
                    continue
            matched_succeeded = False
            for sid in sorted(succeeded_ids):
                if obs_scope == sid or (obs_paths and (obs_paths & files_by_scope[sid])):
                    _add(sid, shard)
                    matched_succeeded = True
            if not matched_succeeded:
                has_unclaimed_flow = True
        if has_unclaimed_flow or (explicit_owner is None and not any(
            shard_key(shard) in seen_per_scope[sid] for sid in assigned
        )):
            _add_unclaimed(shard)
    return assigned, unclaimed_shards


def load_scope_observations(
    run_root: Path,
    *,
    scope: Mapping[str, Any],
    scopes: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Read and filter observations for ``scope`` from its assigned shards."""
    shards = (scope.get("inputs") or {}).get("observations") or ()
    if not shards:
        return []
    rows_with_owner: list[dict[str, Any]] = []
    for shard in shards:
        owner = _explicit_observation_scope(shard, scopes)
        sub_set = ShardSet(run_root, [shard])
        for row in sub_set.entities([shard], kinds=(EntityKind.TOOL_OBSERVATION.value,)):
            if owner and not (row.get("payload") or {}).get("scope_id"):
                rows_with_owner.append({**row, "_shard_scope_id": owner})
            else:
                rows_with_owner.append(dict(row))
    return select_scope_observations(rows_with_owner, scope=scope, scopes=scopes)


def select_scope_observations(
    observations: Sequence[Mapping[str, Any]],
    *,
    scope: Mapping[str, Any],
    scopes: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Filter candidate observations down to those owned by ``scope`` so unrelated scopes emit no false gaps."""
    scope_id = str(scope["scope_id"])
    scope_files = {str(item["path"]) for item in (scope.get("files") or ())}
    succeeded_files = {
        str(sc["scope_id"]): {str(item["path"]) for item in (sc.get("files") or ())}
        for sc in scopes
        if sc.get("export_status") == SUCCEEDED
    }
    all_known = set().union(*succeeded_files.values(), scope_files) if succeeded_files else set(scope_files)
    selected: list[Mapping[str, Any]] = []
    seen_ids: set[str] = set()
    for row in observations:
        obs_id = str(row.get("identity") or "")
        if obs_id in seen_ids:
            continue
        if not has_sarif_flows(row):
            continue
        obs_scope = str((row.get("payload") or {}).get("scope_id") or "")
        obs_paths = observation_paths(row, all_known)
        if obs_paths:
            if not (obs_paths & scope_files):
                continue
            if obs_scope == scope_id:
                seen_ids.add(obs_id)
                selected.append({k: v for k, v in row.items() if k != '_shard_scope_id'})
                continue
            if obs_scope in succeeded_files and (obs_paths & succeeded_files[obs_scope]):
                continue
            candidates = [
                (-len(obs_paths & sfiles), len(sfiles), sid)
                for sid, sfiles in succeeded_files.items()
                if obs_paths & sfiles
            ]
            if candidates and min(candidates)[2] == scope_id:
                seen_ids.add(obs_id)
                selected.append({k: v for k, v in row.items() if k != '_shard_scope_id'})
        else:
            if obs_scope == scope_id:
                seen_ids.add(obs_id)
                selected.append({k: v for k, v in row.items() if k != '_shard_scope_id'})
    return selected


def unclaimed_observation_gaps(
    run_root: Path,
    scopes: Sequence[Mapping[str, Any]],
    extra_shards: Sequence[Mapping[str, Any]] = (),
) -> list[str]:
    """Emit one honest named gap per path-problem observation not claimed by any succeeded scope."""
    shard_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    for sc in scopes:
        for sh in (sc.get("inputs") or {}).get("observations", ()):
            shard_map.setdefault(shard_key(sh), dict(sh))
    for sh in extra_shards:
        shard_map.setdefault(shard_key(sh), dict(sh))
    if not shard_map:
        return []

    succeeded_files = {
        str(sc["scope_id"]): {str(item["path"]) for item in (sc.get("files") or ())}
        for sc in scopes
        if sc.get("export_status") == SUCCEEDED
    }
    all_succeeded_files = set().union(*succeeded_files.values()) if succeeded_files else set()
    all_files = {str(item["path"]) for sc in scopes for item in (sc.get("files") or ())} | all_succeeded_files

    ordered_shards = [shard_map[key] for key in sorted(shard_map)]
    all_rows: list[tuple[str, dict[str, Any]]] = []
    for shard in ordered_shards:
        owner = _explicit_observation_scope(shard, scopes) or ""
        sub_set = ShardSet(run_root, [shard])
        for row in sub_set.entities([shard], kinds=(EntityKind.TOOL_OBSERVATION.value,)):
            all_rows.append((owner, row))
    seen_ids: set[str] = set()
    claimed_empty_path_ids: set[str] = {
        str(row.get("identity") or "")
        for owner, row in all_rows
        if (str((row.get("payload") or {}).get("scope_id") or owner) in succeeded_files)
    }
    broken: list[tuple[str, int, int]] = []
    unindexed_gaps: list[str] = []
    for owner, row in sorted(all_rows, key=lambda pair: str(pair[1].get("identity") or "")):
        obs_id = str(row.get("identity") or "")
        if not obs_id or obs_id in seen_ids:
            continue
        seen_ids.add(obs_id)
        if not has_sarif_flows(row):
            continue
        payload = row.get("payload") or {}
        obs_scope = str(payload.get("scope_id") or owner)
        obs_paths = observation_paths(row, all_files)
        if obs_paths and (obs_paths & all_succeeded_files):
            continue
        if not obs_paths and (obs_scope in succeeded_files or obs_id in claimed_empty_path_ids):
            continue
        groups, unindexed = _flow_groups(payload)
        if unindexed:
            unindexed_gaps.append(f"{obs_id}: {unindexed} flow steps lack code_flow indices and were not correlated")
        for cf, tf in sorted(groups):
            broken.append((obs_id, cf, tf))

    gaps = list(dict.fromkeys(unindexed_gaps))
    gaps.extend(
        f"sarif_correlation_broken: observation {obs_id} code_flow {cf}.{tf}: endpoint_unmapped"
        for obs_id, cf, tf in broken[:MAX_BROKEN_GAPS]
    )
    if len(broken) > MAX_BROKEN_GAPS:
        gaps.append(
            f"sarif_correlation_broken: {len(broken) - MAX_BROKEN_GAPS} further broken code flows are not listed"
        )
    return gaps


def priority_shards(shard_set: ShardSet) -> list[dict[str, Any]]:
    return [dict(shard) for shard in shard_set.select(index="priority", job=PRIORITY_JOB)]


# --------------------------------------------------------------------------- scope identity and checkpoints


def scope_identity(scope: Mapping[str, Any], *, snapshot: str, catalog_release: str, columns_release: str,
                   settings: GraphSettings, tool_version: str, implementation: str) -> str:
    """Section 7.3: everything a scope's graph shards depend on, and nothing else."""
    inputs = scope["inputs"]
    return digest({
        "schema": SCOPE_IDENTITY_SCHEMA, "target_snapshot": snapshot, "scope_id": scope["scope_id"],
        "language": scope["language"], "root": scope["root"], "build_unit_id": scope["build_unit_id"],
        "database_identity": scope["database_identity"], "export_status": scope["export_status"],
        "reason": scope.get("reason"), "export_gaps": scope.get("export_gaps", []),
        "seeded": scope.get("seeded"), "source_languages": scope.get("source_languages"),
        "export_manifest_sha256": (scope.get("export_manifest") or {}).get("sha256"),
        "files": scope["files"], "catalog_release": catalog_release,
        "columns_release": columns_release, "rules": RULES, "settings": asdict(settings),
        "source_dispositions": scope.get("source_dispositions"),
        "tool_version": tool_version, "implementation": implementation,
        "secondary": {name: [shard_ref(item) for item in values]
                      for name, values in sorted(inputs["secondary"].items())},
        "analyzers": {name: [shard_ref(item) for item in values]
                      for name, values in sorted((inputs.get("analyzers") or {}).items())},
        "observations": [shard_ref(item) for item in inputs["observations"]],
        "priority": None if inputs["priority"] is None else [shard_ref(item) for item in inputs["priority"]],
        # Only when a gap may follow from it: every other scope keeps the identity of its earlier checkpoints.
        **({"secondary_absent": scope["secondary_absent"]} if scope.get("secondary_absent") else {}),
        # Native scopes only, for the same reason.
        **({"build_membership": scope["build_membership"]} if scope.get("build_membership") else {}),
    })


def scope_root(run_root: Path, scope_id: str, attempt_id: str = "legacy") -> Path:
    if not scope_id or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789-_." for character in scope_id):
        raise IntegrityError(f"CodeQL scope id is not a safe path segment: {scope_id!r}")
    if not attempt_id or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_." for c in attempt_id):
        raise IntegrityError("invalid graph attempt identity")
    return run_root / "data" / "code-graph" / "attempts" / attempt_id / "scopes" / scope_id


def _load_valid_checkpoint(run_root: Path, path: Path, scope_id: str, identity: str) -> dict[str, Any] | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        document = json.loads(read_file_text(path))
    except (OSError, ValueError):
        document = None
    if not isinstance(document, Mapping) or document.get("schema") != CHECKPOINT_SCHEMA \
            or document.get("identity") != identity:
        return None
    result = document.get("result") or {}
    shards = result.get("shards") if isinstance(result, Mapping) else None
    valid = isinstance(shards, list) and bool(shards) and result.get("scope_id") == scope_id
    for shard in shards or ():
        relative = str(shard.get("relative_path", ""))
        candidate = (run_root / relative).resolve()
        if not relative.startswith(("jobs/", "data/indices/")) \
                or run_root.resolve() not in candidate.parents or not candidate.is_file() \
                or file_sha256(candidate) != shard.get("sha256"):
            valid = False
    if not valid:
        return None
    return {**dict(result), "checkpoint_reused": True}


def _checkpoint_filename(scope_id: str) -> str:
    return f"{sanitize_instance_slug(scope_id)}-checkpoint.json"


def reuse_checkpoint(
    run_root: Path, scope_id: str, identity: str, *, attempt_id: str = "legacy", checkpoints_dir: Path | None = None,
) -> dict[str, Any] | None:
    scope_root(run_root, scope_id, attempt_id)
    own = (checkpoints_dir / _checkpoint_filename(scope_id)) if checkpoints_dir is not None else (
        run_root / "jobs" / JOB_ID / "default" / attempt_id / "out" / CODE_GRAPH_CHECKPOINTS.name / _checkpoint_filename(scope_id))
    if own.exists() or own.is_symlink():
        return _load_valid_checkpoint(run_root, own, scope_id, identity)
    candidates: list[Path] = []
    job_instance_dir = run_root / "jobs" / JOB_ID / "default"
    if job_instance_dir.is_dir() and not job_instance_dir.is_symlink():
        for entry in sorted(job_instance_dir.iterdir(), key=lambda item: item.name, reverse=True):
            if not entry.name.startswith("attempt_") or entry.name == attempt_id or entry.is_symlink() or not entry.is_dir():
                continue
            status_path = entry / "status.json"
            if status_path.is_file():
                try:
                    status_doc = json.loads(status_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(status_doc, Mapping) or not (
                    status_doc.get("state") == "completed"
                    or status_doc.get("terminal_status") in {"SUCCEEDED", "COMPLETED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}
                    or status_doc.get("status") in {"SUCCEEDED", "COMPLETED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}
                ):
                    continue
            candidates.append(entry / "out" / CODE_GRAPH_CHECKPOINTS.name / _checkpoint_filename(scope_id))
    for candidate in candidates:
        reused = _load_valid_checkpoint(run_root, candidate, scope_id, identity)
        if reused is not None:
            return reused
    return None


def save_checkpoint(
    run_root: Path, scope_id: str, identity: str, result: Mapping[str, Any], *, attempt_id: str = "legacy", checkpoints_dir: Path | None = None,
) -> dict[str, Any]:
    scope_root(run_root, scope_id, attempt_id)
    out_dir = checkpoints_dir if checkpoints_dir is not None else (
        run_root / "jobs" / JOB_ID / "default" / attempt_id / "out" / CODE_GRAPH_CHECKPOINTS.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / _checkpoint_filename(scope_id)
    atomic_json(path, {"schema": CHECKPOINT_SCHEMA, "identity": identity, "result": dict(result)})
    return artifact(run_root, path)


def attest_scope_shards(run_root: Path, shards: Sequence[Mapping[str, Any]], *, snapshot: str) -> None:
    """Record shared index-shard custody for reused scope shards in the active attempt."""
    for shard in shards:
        IndexBuilder(
            run_root / str(shard["relative_path"]),
            name=str(shard["name"]),
            fingerprint=str(shard["fingerprint"]),
            target_snapshot=snapshot,
            shard_id=str(shard.get("shard_id", "default")),
        ).attest_existing(str(shard["sha256"]))


# --------------------------------------------------------------------------- stage codec


def _location(value: SourceLocation | None) -> dict[str, Any] | None:
    return asdict(value) if value is not None else None


def _parse_location(value: Mapping[str, Any] | None) -> SourceLocation | None:
    return SourceLocation(**dict(value)) if value is not None else None


def encode_stage(scope_id: str, facts: Sequence[GraphFact], symbols: Sequence[EntityRecord],
                 relations: Sequence[RelationRecord], coverage: Sequence[CoverageRow],
                 summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema": STAGE_SCHEMA, "scope_id": scope_id,
        "facts": [{"identity": item.identity.value, "name": item.name, "payload": item.payload,
                   "location": _location(item.location)} for item in facts],
        "symbols": [{"identity": item.identity.value, "native_id": item.native_id, "name": item.name,
                     "text": item.text, "payload": item.payload, "location": _location(item.location)}
                    for item in symbols],
        "relations": [{"kind": item.kind.value, "source_id": item.source_id, "target_id": item.target_id,
                       "exact": item.exact, "confidence": item.confidence, "ambiguity": item.ambiguity,
                       "payload": item.payload} for item in relations],
        "coverage": [{"family": row.family.value, "status": row.status.value, "gaps": list(row.gaps),
                      "facts": row.facts, "counts": dict(row.counts)} for row in coverage],
        "summary": dict(summary),
    }


def decode_stage(document: Mapping[str, Any]) -> tuple[list[GraphFact], list[EntityRecord], list[RelationRecord],
                                                       list[CoverageRow]]:
    if document.get("schema") != STAGE_SCHEMA:
        raise IntegrityError("code-graph stage document schema is unsupported")
    scope_id = str(document["scope_id"])
    facts = [GraphFact(LogicalIdentity.parse(item["identity"]), item["name"], item["payload"],
                       _parse_location(item["location"])) for item in document["facts"]]
    symbols = [EntityRecord(LogicalIdentity.parse(item["identity"]), item["native_id"], item["name"], item["text"],
                            item["payload"], _parse_location(item["location"])) for item in document["symbols"]]
    relations = [RelationRecord(RelationKind(item["kind"]), item["source_id"], item["target_id"], item["exact"],
                                item["confidence"], item["ambiguity"], item["payload"])
                 for item in document["relations"]]
    coverage = [CoverageRow(scope_id, Family(item["family"]), Coverage(item["status"]), tuple(item["gaps"]),
                            int(item["facts"]), dict(item["counts"])) for item in document["coverage"]]
    return facts, symbols, relations, coverage


def write_stage(run_root: Path, scope_id: str, name: str, document: Mapping[str, Any], *, attempt_id: str = "legacy", stages_dir: Path | None = None) -> dict[str, Any]:
    scope_root(run_root, scope_id, attempt_id)
    out_dir = stages_dir if stages_dir is not None else (
        run_root / "jobs" / JOB_ID / "default" / attempt_id / "out" / CODE_GRAPH_STAGES.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{sanitize_instance_slug(scope_id)}-{name}.json"
    atomic_json(path, dict(document))
    return artifact(run_root, path)


def broken_correlation_gaps(summary: Mapping[str, Any]) -> list[str]:
    """The totals of the scope's broken SARIF correlations.

    They stand before every other gap of the family, so no bound on the gap text can drop them, and
    separate rules the graph does not model from flows that should have matched.
    """
    broken = summary.get("broken_breakdown") or {}
    if not broken.get("reasons"):
        return []

    def named(counts: Mapping[str, int]) -> str:
        items = list(counts.items())
        text = ", ".join(f"{name} {count}" for name, count in items[:MAX_BROKEN_RULES])
        more = items[MAX_BROKEN_RULES:]
        return text + (f", {len(more)} more with {sum(count for _, count in more)}" if more else "")

    mismatch, other = broken["mismatch"], broken["rule_not_modelled"]
    parts = []
    if other["count"]:
        parts.append(f"{other['count']} from rules the graph does not model")
    if mismatch["count"]:
        parts.append(f"{mismatch['count']} mismatches of modelled rules ({named(mismatch['reasons'])})")
    gaps = [f"sarif_correlation_broken: {sum(broken['reasons'].values())} of {summary['code_flows']} code flows "
            f"have no graph path, {' and '.join(parts)}"]
    if mismatch["count"]:
        gaps.append(f"sarif_correlation_mismatch: flows by rule: {named(mismatch['rules'])}")
    if other["count"]:
        gaps.append(f"sarif_rule_not_modelled: flows by rule: {named(other['rules'])}")
    return gaps


def broken_correlation_counts(summary: Mapping[str, Any]) -> dict[str, int]:
    broken = summary.get("broken_breakdown") or {}
    if not broken.get("reasons"):
        return {}
    return {"sarif_correlation_broken": sum(broken["reasons"].values()),
            "sarif_correlation_mismatch": broken["mismatch"]["count"],
            "sarif_rule_not_modelled": broken["rule_not_modelled"]["count"],
            "sarif_neither_endpoint": broken["neither_endpoint"],
            **{f"sarif_{reason}": count for reason, count in broken["reasons"].items()}}


def with_gaps(row: CoverageRow, gaps: Sequence[str], *, partial: bool = True, facts: int | None = None,
              counts: Mapping[str, int] | None = None, first: Sequence[str] = ()) -> CoverageRow:
    status = row.status
    if partial and (gaps or first) and status is Coverage.COMPLETE:
        status = Coverage.PARTIAL
    merged = dict(row.counts)
    for key, value in (counts or {}).items():
        if value:
            merged[key] = value
    return CoverageRow(row.scope_id, row.family, status, tuple(dict.fromkeys([*first, *row.gaps, *gaps])),
                       row.facts if facts is None else facts, merged)


def seeded_gap(seeded: Mapping[str, Any]) -> str:
    return seeding.coverage_gap(seeded)


def apply_seeded_coverage(scope: Mapping[str, Any], coverage: Sequence[CoverageRow]) -> list[CoverageRow]:
    """Section 7: a seeded scope's usable family rows are ``partial`` with the neighborhood gap.

    Seeded output is a sample around findings, never a claim about the program, so no seeded
    family is ever ``complete``. An ``unavailable`` row stays unavailable (it has no facts to qualify).
    """
    if not is_seeded(scope):
        return list(coverage)
    gap = seeded_gap(scope["seeded"])
    return [row if row.status is Coverage.UNAVAILABLE else with_gaps(row, [gap]) for row in coverage]


def database_coverage(scope: Mapping[str, Any], coverage: Sequence[CoverageRow]) -> tuple[Coverage, list[str]]:
    """The card's own coverage state and gap lines.

    A usable export is as covered as its family rows. A scope without one is ``unavailable``, except
    a seeded scope whose export was skipped for lack of finding locations: that scope is ``partial``
    (specification section 4), never clean.
    """
    seeded = scope.get("seeded") or {}
    gaps = list(seeded.get("gaps") or ())
    statuses = {row.status for row in coverage}
    if scope["export_status"] == SUCCEEDED:
        if statuses == {Coverage.COMPLETE}:
            state = Coverage.COMPLETE
        elif statuses == {Coverage.UNAVAILABLE}:
            state = Coverage.UNAVAILABLE
        else:
            state = Coverage.PARTIAL
        if is_seeded(scope):
            state = Coverage.PARTIAL if state is not Coverage.UNAVAILABLE else state
            gaps.append(seeded_gap(seeded))
    else:
        detail = scope.get("reason") or "; ".join(scope.get("export_gaps") or ()) or "no usable graph export"
        gaps.append(f"export_unavailable: CodeQL graph export {(scope['export_status'] or 'UNKNOWN').lower()}: "
                    f"{detail}")
        skipped = is_seeded(scope) and not seeded.get("resolved_seed_count")
        state = Coverage.PARTIAL if skipped else Coverage.UNAVAILABLE
    for row in coverage:
        gaps.extend(producers.bounded_gaps(row.gaps, 2))
    return state, producers.bounded_gaps(gaps, MAX_CARD_GAPS)


def _producer_entry(name: Producer, seeded: Mapping[str, Any] | None, *, shards: int = 1,
                    failed: bool = False) -> dict[str, Any]:
    """One ``producers`` row of the database card: what ran, whether it was seeded, how deep, what is missing."""
    if not shards:
        gaps = [f"producer_not_run: no accepted {name.value} output covers this database's project"]
        return {"name": name.value, "state": "not_run", "seeded": False, "depth": None, "gaps": gaps}
    record = seeded or {}
    mode = record.get("mode") or "whole_program"
    if mode != "seeded":
        state = "failed" if failed else "whole_program"
    elif record.get("skipped") or not record.get("seed_count"):
        state = "skipped"
    elif not record.get("resolved_seed_count"):
        state = "failed"
    else:
        state = "seeded"
    gaps = producers.bounded_gaps(record.get("gaps") or (), MAX_PRODUCER_GAPS)
    return {"name": name.value, "state": state, "seeded": mode == "seeded",
            "depth": record.get("depth") if mode == "seeded" else None, "gaps": gaps}


def _merge_entries(name: Producer, records: Sequence[Mapping[str, Any] | None]) -> dict[str, Any]:
    """Several shards of one producer in one scope: the weakest state, the deepest depth, the gaps united."""
    entries = [_producer_entry(name, record) for record in records]
    if not entries:
        return _producer_entry(name, None, shards=0)
    rank = {"failed": 0, "skipped": 1, "whole_program": 2, "seeded": 3, "not_run": 4}
    state = min((entry["state"] for entry in entries), key=lambda item: rank[item])
    depths = [entry["depth"] for entry in entries if entry["depth"] is not None]
    gaps = [gap for entry in entries for gap in entry["gaps"]]
    return {"name": name.value, "state": state, "seeded": any(entry["seeded"] for entry in entries),
            "depth": max(depths) if depths else None,
            "gaps": producers.bounded_gaps(gaps, MAX_PRODUCER_GAPS)}


def card_producers(scope: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Section 7: every producer that can serve this database and what it contributed, in a fixed order.

    The CodeQL entry comes from the export's own ledger. The others come from the ``seeded`` record each
    accepted shard carries in its producer identity; a producer with no accepted shard is ``not_run``,
    never an omission, so a consumer sees which neighborhoods exist before opening any of them.
    """
    inputs = scope.get("inputs") or {}
    codeql = scope.get("seeded")
    rows = {Producer.CODEQL_EXPORT.value: _producer_entry(
        Producer.CODEQL_EXPORT, codeql, failed=scope["export_status"] != SUCCEEDED
        and not (codeql or {}).get("skipped"))}
    for table in ("secondary", "analyzers"):
        for name, shards in sorted((inputs.get(table) or {}).items()):
            rows[name] = _merge_entries(Producer(name), [(shard.get("producer") or {}).get("seeded")
                                                         for shard in shards])
    for producer in CARD_PRODUCER_ORDER:
        rows.setdefault(producer.value, _producer_entry(producer, None, shards=0))
    return [rows[producer.value] for producer in CARD_PRODUCER_ORDER]


def database_card(scope: Mapping[str, Any], *, snapshot: str, coverage: Sequence[CoverageRow]) -> EntityRecord:
    """One ``codeql_database`` card (``appsec-review/codeql-database/1``) per CodeQL scope.

    The card answers "which databases exist, what each was seeded from, how deep, and what is not
    covered" without opening a family shard. Its identity derives from the snapshot, the scope, the
    database identity and the export identity, so a different database, export pack, seed set, mode or
    depth is a different card. It carries no source location: a database has no single span.
    """
    seeded = scope.get("seeded") or {}
    manifest = (scope.get("export_manifest") or {}).get("sha256")
    pack = scope.get("export_pack") or {}
    export_identity = digest({"manifest_sha256": manifest, "pack_tree_sha256": pack.get("tree_sha256"),
                              "columns_sha256": pack.get("columns_sha256")}) if manifest else None
    state, gaps = database_coverage(scope, coverage)
    identity = LogicalIdentity.derive(EntityKind.CODEQL_DATABASE, snapshot, {
        "scope_id": scope["scope_id"], "database_identity": scope.get("database_identity"),
        "export_identity": export_identity, "export_status": scope["export_status"]})
    block = {"scope_id": scope["scope_id"], "language": scope["language"], "build_unit_id": scope["build_unit_id"],
             "component_id": None}
    payload = {
        "schema": DATABASE_CARD_SCHEMA, "scope": block, "scope_id": scope["scope_id"],
        "language": scope["language"], "source_languages": list(scope.get("source_languages") or ()),
        "root": scope["root"], "build_unit_id": scope["build_unit_id"], "component_id": None,
        "database_identity": scope.get("database_identity"), "export_identity": export_identity,
        "export_status": scope["export_status"],
        "mode": seeded.get("mode") or "whole_program", "seed_depth": seeded.get("depth"),
        "seed_limit": seeded.get("seed_limit"), "seed_count": seeded.get("seed_count", 0),
        "resolved_seed_count": seeded.get("resolved_seed_count", 0),
        "neighborhood_function_count": seeded.get("neighborhood_function_count", 0),
        "seeded": seeded, "producers": card_producers(scope), "coverage": state.value,
        "families": {row.family.value: {"status": row.status.value, "facts": row.facts,
                                        "counts": dict(sorted(row.counts.items()))} for row in coverage},
        "gaps": gaps,
    }
    text = (f"codeql database {scope['scope_id']} {scope['language']} {payload['mode']} "
            f"seeds {payload['resolved_seed_count']} of {payload['seed_count']}")
    return EntityRecord(identity, str(scope["scope_id"]), f"{scope['language']} database {scope['scope_id']}", text,
                        payload, None)


# --------------------------------------------------------------------------- shard publication


def shard_id_for(scope_id: str, family: Family) -> str:
    return f"graph-{scope_id}-{family.value}"


def database_shard_id(scope_id: str) -> str:
    """Shard ids may not hold ``:`` (``[A-Za-z0-9_.-]{1,128}``), so the card shard is ``graph-<scope>-database``."""
    return f"graph-{scope_id}-database"


def producers_shard_id(scope_id: str) -> str:
    return f"graph-{scope_id}-producers"


def _producer(scope: Mapping[str, Any], family: Family | None, catalog_release: str, unit_id: str,
              kind: str = DATABASE_KIND) -> dict[str, Any]:
    value = {"job": JOB_ID, "unit": unit_id, "language": scope["language"], "scope_id": scope["scope_id"],
             "build_unit_id": scope["build_unit_id"], "rule": NORMALIZE_RULE, "catalog_release": catalog_release}
    # A fact-family shard names its family; the database-card shard names its kind instead, so no
    # consumer mistakes it for a seven-family fact shard.
    return {**value, "family": family.value} if family is not None else {**value, "kind": kind}


def _publish_one(run_root: Path, *, scope: Mapping[str, Any], family: Family | None, snapshot: str, identity: str,
                 entities: Sequence[EntityRecord], relations: Sequence[RelationRecord],
                 area: str, status: str, gaps: Sequence[str], catalog_release: str, unit_id: str,
                 kind: str = DATABASE_KIND, facts_dir: Path | None = None,
                 shard_id: str | None = None) -> dict[str, Any]:
    shard_id = shard_id or (shard_id_for(scope["scope_id"], family) if family is not None else
                            producers_shard_id(scope["scope_id"]) if kind == PRODUCERS_KIND else
                            database_shard_id(scope["scope_id"]))
    fingerprint = digest({"schema": INDEX_SCHEMA, "index": GRAPH_INDEX, "shard_id": shard_id,
                          "scope_identity": identity})
    attempt_id = str(scope.get("attempt_id", "legacy"))
    scope_root(run_root, scope["scope_id"], attempt_id)
    out_dir = facts_dir if facts_dir is not None else (
        run_root / "jobs" / JOB_ID / "default" / attempt_id / "out" / CODE_GRAPH_FACTS.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{shard_id}-{fingerprint}.sqlite"
    if path.exists():
        raise IntegrityError("graph shard already exists in this attempt")
    builder = IndexBuilder(path, name=GRAPH_INDEX, fingerprint=fingerprint, target_snapshot=snapshot,
                           shard_id=shard_id)
    seen: set[str] = set()
    for entity in sorted(entities, key=lambda item: item.identity.value):
        if entity.identity.value not in seen:
            seen.add(entity.identity.value)
            builder.add_entity(entity)
    relation_ids: set[str] = set()
    for relation in sorted(relations, key=lambda item: (item.relation_id, canonical_json(item.payload or {}))):
        if relation.relation_id not in relation_ids:
            relation_ids.add(relation.relation_id)
            builder.add_relation(relation)
    builder.add_coverage(area, status, "; ".join(producers.bounded_gaps(gaps, 12)) or None)
    sha = builder.build()
    remember_digest(run_root, path, sha)
    index = IndexIdentity(GRAPH_INDEX, INDEX_SCHEMA, sha, fingerprint, path.relative_to(run_root).as_posix(),
                          _producer(scope, family, catalog_release, unit_id, kind),
                          tuple(producers.bounded_gaps(gaps, 50)), shard_id)
    return asdict(index)


def publish_scope(run_root: Path, *, scope: Mapping[str, Any], snapshot: str, identity: str,
                  facts: Sequence[GraphFact], symbols: Sequence[EntityRecord], relations: Sequence[RelationRecord],
                  coverage: Sequence[CoverageRow], catalog_release: str, unit_id: str,
                  card: EntityRecord | None = None,
                  neighborhood: producers.ProducerRows | None = None,
                  facts_dir: Path | None = None) -> list[dict[str, Any]]:
    """One ``graph`` shard per family plus the database-card shard and the producer-neighborhood shard.

    Symbols ride in ``call_site``, each relation with its fact endpoint. ``card`` (the scope's
    :func:`database_card`) is published as one more shard of the same index; it is not a fact family.
    """
    family_of = {fact.identity.value: fact.family for fact in facts}
    symbol_ids = {item.identity.value for item in symbols}
    grouped: dict[Family, list[RelationRecord]] = {family: [] for family in Family}
    for relation in relations:
        family = family_of.get(relation.source_id) or family_of.get(relation.target_id)
        if family is None and (relation.source_id in symbol_ids or relation.target_id in symbol_ids):
            family = Family.CALL_SITE
        if family is None:
            raise IntegrityError(f"graph relation {relation.kind.value} touches no fact or symbol of "
                                 f"{scope['scope_id']}")
        grouped[family].append(relation)
    rows = {row.family: row for row in coverage}
    shards = []
    for family in Family:
        entities = [fact.to_entity() for fact in facts if fact.family is family]
        if family is Family.CALL_SITE:
            entities.extend(symbols)
        row = rows[family]
        shards.append(_publish_one(run_root, scope=scope, family=family, snapshot=snapshot, identity=identity,
                                   entities=entities, relations=grouped[family], area=row.area,
                                   status=row.status.value, gaps=row.gaps, catalog_release=catalog_release,
                                   unit_id=unit_id, facts_dir=facts_dir))
    if card is not None:
        state = card.payload["coverage"]
        shards.append(_publish_one(run_root, scope=scope, family=None, snapshot=snapshot, identity=identity,
                                   entities=[card], relations=(), area=f"graph:{scope['scope_id']}:database",
                                   status=state, gaps=card.payload["gaps"], catalog_release=catalog_release,
                                   unit_id=unit_id, facts_dir=facts_dir))
    if neighborhood is not None:
        shards.append(_publish_one(run_root, scope=scope, family=None, snapshot=snapshot, identity=identity,
                                   entities=neighborhood.entities, relations=(),
                                   area=f"graph:{scope['scope_id']}:producers", status=neighborhood.status,
                                   gaps=neighborhood.gaps, catalog_release=catalog_release, unit_id=unit_id,
                                   kind=PRODUCERS_KIND, facts_dir=facts_dir))
    return shards


def unavailable_coverage(scope: Mapping[str, Any]) -> list[CoverageRow]:
    status = scope["export_status"] or "UNKNOWN"
    detail = scope.get("reason") or "; ".join(scope.get("export_gaps") or ()) or "no usable graph export"
    gap = f"export_unavailable: CodeQL graph export {status.lower()}: {detail}"
    return [CoverageRow(scope["scope_id"], family, Coverage.UNAVAILABLE, (gap,), 0, {}) for family in Family]


def coverage_dicts(coverage: Sequence[CoverageRow]) -> list[dict[str, Any]]:
    return [row.as_dict() for row in coverage]
