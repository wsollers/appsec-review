"""The real ``EvidenceView``: bounded questions over completed upstream SQLite index shards (T-107).

Design: docs/architecture/dfd-and-threat-model-generation.md sections 3, 3.1, 4.1 and 7. This is the
only threat-model module that touches run data. It never reads the target tree directly and reads
upstream SQLite shards solely through ``jobs/<job_id>/<instance>/current/out/<artifact_name>/`` via
``Artifact`` descriptors and ``indexing.store.open_shard``.

How a read is resolved
    Completed upstream shards are resolved through ``runtime.artifacts.resolve_artifact_inputs`` and
    opened read-only with ``indexing.store.open_shard``. Each shard belongs to the explicit
    ``Artifact`` declared by its producer job in ``appsec_review.jobs.artifacts``.

Shard layout relied on (``retrieval/index.py``): ``entities(identity, kind, native_id, name, text,
payload_json)`` (:279-282), ``locations(entity_id, path, file_sha256, start_byte, end_byte,
start_line, end_line, ...)`` (:283-292), ``relations(relation_id, kind, source_id, target_id, exact,
confidence, ambiguity, payload_json)`` (:293-297) and ``search_fts(identity UNINDEXED, name, path,
text)`` with the ``unicode61`` tokenizer (:302-304). The tree-sitter producer writes
``text = "<node type> <written name>"`` (``jobs/job_tree_sitter_ast/normalize.py:130-133``).

Records
    ``entity_id`` is ``entities.identity`` exactly as stored; a relation's is its stored
    ``relations.relation_id`` (already derived by the producer from the relation type, source id,
    target id, exactness and ambiguity, ``retrieval/model.py:223-227``). ``payload`` is the decoded
    ``payload_json``: JSON objects, arrays, strings, integers, booleans, ``null`` and finite numbers
    pass through; a non-finite number (``NaN``, ``Infinity``, an overflowing literal) becomes
    ``None``; a payload that is not a JSON object becomes ``{}``. A relation's payload is its stored
    payload with ``source_id`` and ``target_id`` set from the relation's columns (the columns win
    over equally named payload keys). ``span`` is built from the location row when it forms a valid
    ``SourceSpan`` and is otherwise ``None``; a relation has none. ``content_sha256`` is always
    ``None``: the shard schema stores no per-entity content digest.

Entity or relation
    ``entities(..., kind)`` looks ``kind`` up in each selected shard's entity table first; only when
    that shard holds no entity of the kind does it list the shard's relations of that type.

Cost
    Each query re-verifies the digest of every shard it opens. A caller that asks many questions
    (one ``search_calls`` per catalogued callee) should hold
    ``storage.validation.validation_scope(run_root)`` around them, which hashes an unchanged file
    once.

A view caches handoffs and shard ownership for its lifetime. Build one per unit handler; it is not
meant to be shared between threads.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import sqlite3
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Iterable, Iterator, Mapping

from appsec_review.generic_key_hits import native_results
from appsec_review.indexing.compile_facts import C_FAMILY_SOURCES
from appsec_review.indexing.inventory import compile_glob
from appsec_review.indexing.matrix import canonical_language
from appsec_review.indexing.store import accepted_handoff_outline, handoff_manifests, open_shard
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB, OWASP_DOCUMENTS
from appsec_review.owasp_workbench.build_files import HEADER_SUFFIXES
from appsec_review.runtime.artifacts import Artifact, completed_instances, sanitize_instance_slug
from appsec_review.runtime.selection import resolved_job_is_enabled
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import observed_digest, validation_scope
from appsec_review.threat_model.contract import (
    EvidenceRecord, EvidenceRef, InputState, Publication, SourceSpan, canonical,
)
from appsec_review.threat_model.msbuild_projects import read_build_projects
from appsec_review.threat_model.view import (
    BuildPresence, BuildProject, CallArgument, CapturedBuild, CapturedText, InputStatus, LineRange, Page,
)

if TYPE_CHECKING:
    from appsec_review.owasp_workbench.preprocessor import Build


class UpstreamIntegrityError(ValueError):
    """Raised when an admitted upstream artifact or index shard fails integrity verification."""

BUILD_RECEIPTS_INPUT = ("job_language_build", "language_build_receipts")
CODEQL_PLAN_INPUT = ("job_codeql_analysis", "codeql_plan_and_summary")
CODEQL_DATABASE_INPUT = ("job_codeql_analysis", "codeql_database")
CATALOG_DOCUMENTS_INPUT = ("job_target_catalog", "catalog_documents")
SOURCE_FILES_INPUT = ("job_target_catalog", "source_files")
CAPTURE_INPUTS = (BUILD_RECEIPTS_INPUT, CODEQL_DATABASE_INPUT, CODEQL_PLAN_INPUT)
BINARY_INSPECTION_INPUT = ("job_post_build_security_assessment", "build_security")
DEBUG_SYMBOL_INPUT = ("job_debug_symbol_indexing", "normalized_symbols")
BASE_DECLARED_INPUTS: tuple[tuple[str, str], ...] = (
    ("job_target_catalog", "build_units"),
    ("job_target_catalog", "components"),
    SOURCE_FILES_INPUT,
    CATALOG_DOCUMENTS_INPUT,
    ("job_artifact_indexing", "artifact_catalog"),
    ("job_artifact_indexing", "artifact_relationships"),
    ("job_language_build", "build_actions"),
    ("job_cpp_compiled_analysis", "cpp_build_graph"),
    ("job_code_graph_index", "code_graph_facts"),
    ("job_code_graph_index", "alternate_cpg_index"),
    ("job_tree_sitter_ast", "tree_sitter_ast"),
    ("job_review_prioritization", "priority_items"),
    ("job_cpp_symbol_index", "clangd_symbols"),
    ("job_svf_alias_analysis", "svf_alias_sets"),
    ("job_binary_evidence_indexing", "binary_functions"),
    # Security tags point at these observations, so the merged index is not closed without them.
    ("job_artifact_security_analysis", "artifact_security_observations"),
    BINARY_INSPECTION_INPUT,
    DEBUG_SYMBOL_INPUT,
    *CAPTURE_INPUTS,
)
OWASP_STANDALONE_INPUTS: tuple[tuple[str, str], ...] = (
    ("job_owasp_control_assessment", "owasp_workbench"),
    ("job_owasp_control_assessment", "owasp_control_gaps"),
)
DECLARATION_INPUTS: tuple[tuple[str, str], ...] = (
    ("job_target_catalog", "declaration_symbols"),
    ("job_target_catalog", "target_documents"),
    ("job_dependency_intelligence", "dependency_context"),
    ("job_dependency_intelligence", "native_spdx"),
    ("job_security_tagging", "tag_assignments"),
    ("job_ci_configuration_analysis", "ci_observations"),
    ("job_ci_configuration_analysis", "ci_findings"),
    ("job_evidence_collection", "static_tool_observations"),
    ("job_codeql_analysis", "codeql_observations"),
    ("job_clang_static_analysis", "clang_static_observations"),
    ("job_cpp_compiled_analysis", "infer_observations"),
    *OWASP_STANDALONE_INPUTS,
)
DECLARED_INPUTS: tuple[tuple[str, str], ...] = BASE_DECLARED_INPUTS + DECLARATION_INPUTS
SYNTAX_INPUT = ("job_tree_sitter_ast", "tree_sitter_ast")
GRAPH_INPUT = ("job_code_graph_index", "code_graph_facts")
OWASP_INPUT = ("job_owasp_control_assessment", "owasp_workbench")
OWASP_GAPS_INPUT = ("job_owasp_control_assessment", "owasp_control_gaps")
OWASP_SHARD_SCHEMA = "appsec-review/owasp-index-shard/1"
OWASP_CONTROL_GAP_SCHEMA = "appsec-review/owasp-control-gap/1"

_C_FAMILY_FILES = C_FAMILY_SOURCES | HEADER_SUFFIXES
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ASCII_TOKEN = re.compile(r"[A-Za-z0-9]")
_CONTROL = re.compile(r"[\x00-\x1f]")
_ENTITY_COLUMNS = ("e.identity, e.kind, e.name, e.payload_json, l.path, l.file_sha256, l.start_line, l.end_line, "
                   "l.start_byte, l.end_byte")
_ENTITIES = f"SELECT {_ENTITY_COLUMNS} FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity"
_RELATIONS = "SELECT relation_id, kind, source_id, target_id, payload_json FROM relations"
_CALL = ("e.kind = 'ast_node' AND json_extract(e.payload_json, '$.syntax.category') = 'call_expression' "
         "AND json_extract(e.payload_json, '$.syntax.written_name') = ?")
_CALLS_FTS = (f"SELECT {_ENTITY_COLUMNS} FROM search_fts JOIN entities e ON e.identity = search_fts.identity "
              f"LEFT JOIN locations l ON l.entity_id = e.identity WHERE search_fts MATCH ? AND {_CALL} "
              "ORDER BY e.identity LIMIT ?")
_CALLS_SCAN = f"{_ENTITIES} WHERE {_CALL} ORDER BY e.identity LIMIT ?"
_ARGUMENT_BATCH = 400
# One row per child of a call's argument list, or one row without a child when the list is empty.
# The join order is fixed: a few paths first, then the primary key of their records.
_SYMBOL_BINARIES = """
SELECT DISTINCT l.path, r.artifact_identity FROM locations AS l
CROSS JOIN debug_symbol_records AS r ON r.identity = l.entity_id WHERE l.path IN ({})
"""
_SETTINGS_FILES = """
SELECT l.path, e.text FROM locations AS l JOIN entities AS e ON e.identity = l.entity_id
WHERE e.kind = 'source_file' AND (lower(l.path) LIKE '%.props' OR lower(l.path) LIKE '%.targets')
"""
# The CodeQL scopes whose published facts lie in these files. A fact another producer matched to a
# CodeQL scope is no proof that the scope's build has the lines.
_CODEQL_FACT_LINES = """
SELECT DISTINCT l.path, l.start_line, l.end_line, json_extract(e.payload_json, '$.scope.scope_id')
FROM locations AS l CROSS JOIN entities AS e ON e.identity = l.entity_id
WHERE l.path IN ({}) AND json_extract(e.payload_json, '$.producer.name') = 'codeql-export'
"""
_CALL_ARGUMENTS = """
SELECT listed.source_id AS call, json_extract(item.payload_json, '$.child_index') AS position,
       json_extract(a.payload_json, '$.grammar_native_type') AS node_type,
       json_extract(a.payload_json, '$.named') AS named,
       json_extract(a.payload_json, '$.syntax.written_name') AS callee,
       json_extract(a.payload_json, '$.grammar_native_type') = 'pointer_expression' AND EXISTS (
           SELECT 1 FROM relations part JOIN entities p ON p.identity = part.target_id
           WHERE part.source_id = a.identity AND part.kind = 'CONTAINS'
             AND json_extract(p.payload_json, '$.grammar_native_type') = 'qualified_identifier') AS scoped
FROM relations listed
LEFT JOIN relations item ON item.source_id = listed.target_id AND item.kind = 'CONTAINS'
LEFT JOIN entities a ON a.identity = item.target_id
WHERE listed.kind = 'CONTAINS' AND json_extract(listed.payload_json, '$.field') = 'arguments'
  AND listed.source_id IN ({})"""


@dataclass(frozen=True, slots=True)
class _Producer:
    """One admitted handoff with the shards and artifacts its pinned dataset contract owns."""
    sha256: str
    coverage_disposition: str
    gap_count: int
    artifacts: Mapping[str, str]
    owned: Mapping[str, tuple[Mapping[str, Any], ...]]
    owned_artifacts: Mapping[str, tuple[Mapping[str, Any], ...]] = MappingProxyType({})
    directories: Mapping[str, Mapping[str, Path]] = MappingProxyType({})  # output kind -> instance -> folder


_NON_SHARD_OWASP_JSON_NAMES = frozenset({
    "manifest.json",
    "owasp-workbench-manifest.json",
    "owasp-workbench-result.json",
    "owasp-control-gaps.json",
})


def _matches_owasp_shard(path: str) -> bool:
    if path.startswith("jobs/job_owasp_control_assessment/") and path.endswith(".json"):
        parts = path.split("/")
        if len(parts) >= 6 and parts[3] == "out" and parts[4] in {"owasp_workbench", "owasp_documents"}:
            return parts[-1] not in _NON_SHARD_OWASP_JSON_NAMES
        if len(parts) >= 7 and parts[4] == "out" and parts[5] in {"owasp_workbench", "owasp_documents"}:
            return parts[-1] not in _NON_SHARD_OWASP_JSON_NAMES
    if not path.startswith("data/indexes/owasp/") or not path.endswith(".json"):
        return False
    parts = path.split("/")
    return len(parts) >= 5 and parts[3] not in {"manifests", "receipts"} and parts[-1] not in _NON_SHARD_OWASP_JSON_NAMES


_DEFAULT_SQLITE_INDEX_BY_ARTIFACT: Mapping[tuple[str, str], str] = MappingProxyType({
    ("job_target_catalog", "source_files"): "source",
    ("job_target_catalog", "components"): "components",
    ("job_target_catalog", "build_units"): "build",
    ("job_target_catalog", "declaration_symbols"): "analysis",
    ("job_target_catalog", "target_documents"): "documents",
    ("job_artifact_indexing", "artifact_catalog"): "artifacts",
    ("job_artifact_indexing", "archive_members"): "artifacts",
    ("job_artifact_indexing", "artifact_relationships"): "artifacts",
    ("job_language_build", "build_actions"): "build",
    ("job_language_build", "jvm_build_actions"): "build",
    ("job_cpp_compiled_analysis", "cpp_build_graph"): "build",
    ("job_cpp_compiled_analysis", "infer_observations"): "observations",
    ("job_cpp_compiled_analysis", "clang_ast"): "analysis",
    ("job_cpp_compiled_analysis", "llvm_ir"): "analysis",
    ("job_cpp_compiled_analysis", "binary_symbols"): "compiled",
    ("job_cpp_compiled_analysis", "cpp_blocked_branches"): "analysis",
    ("job_code_graph_index", "code_graph_facts"): "graph",
    ("job_code_graph_index", "alternate_cpg_index"): "analysis",
    ("job_tree_sitter_ast", "tree_sitter_ast"): "analysis",
    ("job_tree_sitter_ast", "tree_sitter_coverage"): "analysis",
    ("job_review_prioritization", "priority_items"): "priority",
    ("job_cpp_symbol_index", "clangd_symbols"): "analysis",
    ("job_svf_alias_analysis", "svf_alias_sets"): "analysis",
    ("job_binary_evidence_indexing", "binary_functions"): "compiled",
    ("job_artifact_security_analysis", "artifact_security_observations"): "observations",
    BINARY_INSPECTION_INPUT: "build_security",
    DEBUG_SYMBOL_INPUT: "debug_symbols",
    ("job_dependency_intelligence", "dependency_context"): "inventory",
    ("job_dependency_intelligence", "native_advisory_observations"): "observations",
    ("job_security_tagging", "tag_assignments"): "tags",
    ("job_ci_configuration_analysis", "ci_observations"): "observations",
    ("job_ci_configuration_analysis", "ci_findings"): "evidence",
    ("job_evidence_collection", "static_tool_observations"): "observations",
    ("job_codeql_analysis", "codeql_observations"): "observations",
    ("job_clang_static_analysis", "clang_static_observations"): "observations",
    ("job_owasp_control_assessment", "owasp_workbench"): "owasp",
})


def _maps(document: Any, key: str) -> tuple[Mapping[str, Any], ...]:
    values = document.get(key) if isinstance(document, Mapping) else None
    return tuple(value for value in values if isinstance(value, Mapping)) if isinstance(values, list) else ()


def _infer_legacy_shard_owner(producer: str, index_name: str, shard_id: str) -> str:
    if producer == "job_artifact_indexing" and index_name == "artifacts":
        if "relationship" in shard_id:
            return "artifact_relationships"
        if "archive" in shard_id:
            return "archive_members"
        return "artifact_catalog"
    if producer == "job_language_build" and index_name == "build":
        return "jvm_build_actions" if shard_id.startswith("jvm") else "build_actions"
    if producer == "job_tree_sitter_ast" and index_name == "analysis":
        return "tree_sitter_coverage" if "coverage" in shard_id else "tree_sitter_ast"
    if producer == "job_cpp_compiled_analysis" and index_name == "analysis":
        if "ast" in shard_id:
            return "clang_ast"
        if "llvm" in shard_id or shard_id.endswith("ir"):
            return "llvm_ir"
        return "cpp_blocked_branches"
    if producer == "job_binary_evidence_indexing" and index_name in {"compiled", "binary", "analysis"}:
        return "binary_functions"
    matches = [
        art_name
        for (prod, art_name), expected_idx in _DEFAULT_SQLITE_INDEX_BY_ARTIFACT.items()
        if prod == producer and expected_idx == index_name
    ]
    if len(matches) == 1:
        return matches[0]
    sqlite_arts = [a.name for a in ARTIFACTS_BY_JOB.get(producer, ()) if a.kind == "sqlite"]
    if len(sqlite_arts) == 1:
        return sqlite_arts[0]
    raise UpstreamIntegrityError(f"unowned index shard {index_name}/{shard_id} for {producer}")


def _legacy_contract_declarations(run_root: Path, handoff: Mapping[str, Any]) -> list[Mapping[str, Any]] | None:
    attempt_id = handoff.get("attempt_id")
    job_id = handoff.get("job_id")
    if not isinstance(attempt_id, str) or not isinstance(job_id, str):
        return None
    claim_rel = f"data/jobs/{job_id}/attempts/{attempt_id}/claim.json"
    try:
        claim_path = safe_path(run_root, claim_rel)
    except ValueError:
        return None
    if not claim_path.is_file():
        return None
    try:
        claim = json.loads(claim_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    raw = claim.get("dataset_contract") if isinstance(claim, Mapping) else None
    if isinstance(raw, list) and all(isinstance(item, Mapping) for item in raw):
        return list(raw)
    return None


def _sqlite_descriptor_from_file(run_root: Path, producer: str, output_kind: str,
                                 file_path: Path, sha256: str) -> Mapping[str, Any] | None:
    rel = file_path.relative_to(run_root).as_posix()
    default_index = _DEFAULT_SQLITE_INDEX_BY_ARTIFACT.get((producer, output_kind), output_kind)
    default_shard_id = file_path.stem or "default"
    try:
        with closing(sqlite3.connect(f"file:{file_path.as_posix()}?mode=ro&immutable=1", uri=True)) as conn:
            meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
    except sqlite3.Error:
        meta = {}
    index_name = str(meta.get("index_name") or meta.get("name") or default_index)
    shard_id = str(meta.get("shard_id") or default_shard_id)
    return MappingProxyType({
        "name": index_name,
        "shard_id": shard_id,
        "sha256": sha256,
        "relative_path": rel,
        "producer": {"job": producer},
    })


def _matches_legacy_artifact(producer: str, art: Artifact, rel_path: str) -> bool:
    if producer == "job_owasp_control_assessment" and art.name == "owasp_workbench":
        return _matches_owasp_shard(rel_path)
    if producer == "job_owasp_control_assessment" and art.name == "owasp_control_gaps":
        return "/artifacts/owasp-control-gaps/" in rel_path and rel_path.endswith(".json")
    if producer == "job_dependency_intelligence" and art.name == "native_spdx":
        return ("/spdx/" in rel_path or rel_path.endswith(".spdx.json") or "native-spdx" in rel_path) and rel_path.endswith(".json")
    return False


def _matches_immutable_artifact(producer: str, art_name: str, pattern: str, rel_path: str) -> bool:
    parts = rel_path.split("/")
    if len(parts) < 6 or parts[0] != "jobs" or parts[1] != producer or parts[4] != "out" or parts[5] != art_name:
        if len(parts) >= 5 and parts[0] == "jobs" and parts[1] == producer and parts[3] == "out" and parts[4] == art_name:
            sub_rel = "/".join(parts[5:])
            return bool(sub_rel) and compile_glob(pattern).fullmatch(sub_rel) is not None
        return False
    sub_rel = "/".join(parts[6:])
    return bool(sub_rel) and compile_glob(pattern).fullmatch(sub_rel) is not None


def _shard_id(shard: Mapping[str, Any]) -> str:
    return str(shard.get("shard_id", "default"))


def _clean(value: Any) -> Any:
    """Decoded JSON restricted to what the contract freezes; a non-finite number becomes ``None``."""
    if isinstance(value, dict):
        return {str(key): _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _payload(text: Any) -> dict[str, Any]:
    value = _clean(json.loads(str(text), parse_constant=lambda _name: None))
    return value if isinstance(value, dict) else {}


def _span(row: sqlite3.Row) -> SourceSpan | None:
    if row["path"] is None or row["file_sha256"] is None or row["start_line"] is None or row["end_line"] is None:
        return None
    try:
        return SourceSpan(str(row["path"]), str(row["file_sha256"]), int(row["start_line"]), int(row["end_line"]),
                          None if row["start_byte"] is None else int(row["start_byte"]),
                          None if row["end_byte"] is None else int(row["end_byte"]))
    except ValueError:
        return None  # a location the contract cannot express is not a citable span


def _fts_phrase(name: str) -> str:
    return '{text} : "' + name.replace('"', '""') + '"'


def _text_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


class IndexEvidenceView:
    """``EvidenceView`` over the accepted shards of the declared inputs of one attempt.

    ``upstream_handoffs`` is the claim's admitted ``{producer: handoff sha256}`` mapping
    (``unit.job.upstream_handoffs``). When it is given, a producer it does not name is ``absent``
    without any lookup and a handoff whose digest differs from the pin is refused; when it is
    ``None`` the view takes whatever ``accepted_upstream`` admits (the pins of the active runner
    scope, or the verified pointer outside one). ``inputs`` bounds what may be asked at all.
    """

    def __init__(self, run_root: Path, upstream_handoffs: Mapping[str, str] | None = None, *,
                 inputs: Iterable[tuple[str, str]] | None = None,
                 resolved_config_sha256: str | None = None) -> None:
        self.run_root = Path(run_root).resolve()
        self._pins = None if upstream_handoffs is None else dict(upstream_handoffs)
        effective_inputs = DECLARED_INPUTS if inputs is None else inputs
        self._inputs = frozenset((str(producer), str(output_kind)) for producer, output_kind in effective_inputs)
        self._producers: dict[str, _Producer | None] = {}
        self._control_rows_cache: tuple[str, list[Any]] | None = None
        self._disabled_jobs: frozenset[str] | None = None
        self._native_report: dict[str, Any] = {}
        self._resolved_config_sha256 = resolved_config_sha256

    # -- admission -------------------------------------------------------------------------------

    def _declared(self, producer: str, output_kind: str) -> None:
        if (producer, output_kind) not in self._inputs:
            raise ValueError(f"undeclared threat-model input: {producer}/{output_kind}")

    def _producer(self, producer: str) -> _Producer | None:
        if producer in self._producers:
            return self._producers[producer]
        found: _Producer | None = None
        accepted = None if self._pins is not None and producer not in self._pins \
            else accepted_handoff_outline(self.run_root, producer)
        if accepted is not None:
            if self._pins is not None and accepted.sha256 != self._pins[producer]:
                raise UpstreamIntegrityError(
                    f"accepted {producer} handoff is not the one this attempt admitted; "
                    "read it inside the attempt's runtime scope")
            handoff = accepted.handoff
            artifact_digests: dict[str, str] = {
                str(item["path"]): str(item["sha256"])
                for item in handoff.get("artifacts", ())
                if isinstance(item, Mapping) and "path" in item and "sha256" in item
            }
            owned: dict[str, list[Mapping[str, Any]]] = {}
            owned_artifacts_lists: dict[str, list[Mapping[str, Any]]] = {}
            directories: dict[str, dict[str, Path]] = {}

            instances = completed_instances(self.run_root, producer)
            if instances:
                for inst, current_dir, _status in instances:
                    for art in ARTIFACTS_BY_JOB.get(producer, ()):
                        out_dir = current_dir / "out" / art.name
                        if not out_dir.is_dir():
                            continue
                        if art.kind == "dir" and art.pattern == ".":
                            directories.setdefault(art.name, {})[inst] = out_dir
                            continue
                        rx = compile_glob(art.pattern)
                        matched_files = sorted(
                            f for f in out_dir.rglob("*")
                            if f.is_file() and not f.is_symlink() and rx.fullmatch(f.relative_to(out_dir).as_posix())
                        )
                        for f in matched_files:
                            rel = f.relative_to(self.run_root).as_posix()
                            sha = artifact_digests.get(rel) or file_sha256(f)
                            artifact_digests[rel] = sha
                            if art.kind == "sqlite":
                                if (producer, art.name) == OWASP_INPUT:
                                    continue
                                desc = _sqlite_descriptor_from_file(self.run_root, producer, art.name, f, sha)
                                if desc is not None:
                                    owned.setdefault(art.name, []).append(desc)
                            else:
                                ref = MappingProxyType({"path": rel, "sha256": sha})
                                owned_artifacts_lists.setdefault(art.name, []).append(ref)
                                if (
                                    producer == "job_owasp_control_assessment"
                                    and art.name == "owasp_documents"
                                    and f.name not in _NON_SHARD_OWASP_JSON_NAMES
                                ):
                                    existing_wb = {str(r["path"]) for r in owned_artifacts_lists.get("owasp_workbench", ())}
                                    if rel not in existing_wb:
                                        owned_artifacts_lists.setdefault("owasp_workbench", []).append(ref)
                    # Also pick up out/owasp_workbench JSON shards published under that directory name
                    if producer == "job_owasp_control_assessment":
                        wb_dir = current_dir / "out" / "owasp_workbench"
                        if wb_dir.is_dir():
                            for f in sorted(p for p in wb_dir.rglob("*.json") if p.is_file() and not p.is_symlink()):
                                if f.name in _NON_SHARD_OWASP_JSON_NAMES:
                                    continue
                                rel = f.relative_to(self.run_root).as_posix()
                                sha = artifact_digests.get(rel) or file_sha256(f)
                                artifact_digests[rel] = sha
                                existing_wb = {str(r["path"]) for r in owned_artifacts_lists.get("owasp_workbench", ())}
                                if rel not in existing_wb:
                                    owned_artifacts_lists.setdefault("owasp_workbench", []).append(
                                        MappingProxyType({"path": rel, "sha256": sha})
                                    )

            legacy_decls = _legacy_contract_declarations(self.run_root, handoff)
            shards: dict[tuple[str, str, str], Mapping[str, Any]] = {}
            for manifest in handoff_manifests(self.run_root, handoff):
                for shard in manifest["document"]["indexes"]:
                    if shard.get("producer", {}).get("job") == producer:
                        shards[(str(shard["name"]), _shard_id(shard), str(shard["sha256"]))] = shard

            if shards:
                for key in sorted(shards):
                    if legacy_decls is not None:
                        matches = [
                            str(d["output_kind"])
                            for d in legacy_decls
                            if d.get("index_name") == key[0]
                            and (not d.get("shard_glob") or compile_glob(str(d["shard_glob"])).fullmatch(key[1]))
                        ]
                        if len(matches) != 1:
                            raise UpstreamIntegrityError(
                                f"index shard {key[0]}/{key[1]} has {len(matches)} owners in {producer} contract"
                            )
                        owner_kind = matches[0]
                    else:
                        owner_kind = _infer_legacy_shard_owner(producer, key[0], key[1])
                    existing_rels = {str(s["relative_path"]) for s in owned.get(owner_kind, ())}
                    if str(shards[key]["relative_path"]) not in existing_rels:
                        owned.setdefault(owner_kind, []).append(shards[key])

            dedup_artifacts: list[Mapping[str, Any]] = []
            seen_paths: set[str] = set()
            for item in sorted(handoff.get("artifacts", ()), key=lambda raw: str(raw.get("path", ""))):
                if not isinstance(item, Mapping) or "path" not in item or "sha256" not in item:
                    continue
                rel_path = str(item["path"])
                if rel_path not in seen_paths:
                    seen_paths.add(rel_path)
                    dedup_artifacts.append(MappingProxyType({"path": rel_path, "sha256": str(item["sha256"])}))

            if legacy_decls is not None:
                for decl in legacy_decls:
                    out_kind = str(decl.get("output_kind", ""))
                    if not out_kind:
                        continue
                    if decl.get("store") == "owasp":
                        matched = [item for item in dedup_artifacts if _matches_owasp_shard(str(item["path"]))]
                    elif decl.get("artifacts"):
                        patterns = tuple(compile_glob(str(pattern)) for pattern in decl["artifacts"])
                        matched = [
                            item for item in dedup_artifacts
                            if any(rx.fullmatch(str(item["path"])) for rx in patterns)
                        ]
                    else:
                        matched = []
                    if matched:
                        existing = {str(r["path"]) for r in owned_artifacts_lists.get(out_kind, ())}
                        for m in matched:
                            if str(m["path"]) not in existing:
                                owned_artifacts_lists.setdefault(out_kind, []).append(m)
            elif dedup_artifacts:
                for item in dedup_artifacts:
                    rel_path = str(item["path"])
                    if _matches_owasp_shard(rel_path) and producer == "job_owasp_control_assessment":
                        existing = {str(r["path"]) for r in owned_artifacts_lists.get("owasp_workbench", ())}
                        if rel_path not in existing:
                            owned_artifacts_lists.setdefault("owasp_workbench", []).append(item)
                    for art in ARTIFACTS_BY_JOB.get(producer, ()):
                        if art.kind == "sqlite":
                            continue
                        if _matches_immutable_artifact(producer, art.name, art.pattern, rel_path) \
                                or _matches_legacy_artifact(producer, art, rel_path):
                            existing = {str(r["path"]) for r in owned_artifacts_lists.get(art.name, ())}
                            if rel_path not in existing:
                                owned_artifacts_lists.setdefault(art.name, []).append(item)

            raw_coverage = handoff.get("coverage")
            if isinstance(raw_coverage, Mapping) and "disposition" in raw_coverage:
                disposition = str(raw_coverage["disposition"])
                gap_count = int(raw_coverage.get("gap_count", 0))
            else:
                gap_count = sum(int(st.get("gap_count", 0)) for _i, _d, st in instances)
                if gap_count > 0 or handoff.get("completion_status") == "completed_with_gaps":
                    disposition = "partial"
                else:
                    disposition = "complete"

            owned_artifacts = {
                kind: tuple(sorted(items, key=lambda r: str(r["path"])))
                for kind, items in owned_artifacts_lists.items()
                if items
            }
            found = _Producer(
                accepted.sha256, disposition, gap_count,
                MappingProxyType(artifact_digests),
                MappingProxyType({kind: tuple(items) for kind, items in owned.items()}),
                MappingProxyType(owned_artifacts),
                MappingProxyType(directories))
        self._producers[producer] = found
        return found

    def _disabled(self, producer: str) -> bool:
        """Whether the attempt/run's resolved configuration disables ``producer`` (unknown is ``False``)."""
        if self._disabled_jobs is None:
            disabled = set()
            try:
                from appsec_review.graph.settings import _active_config_sha256
                from appsec_review.storage import file_sha256
                target_sha = _active_config_sha256(self.run_root, self._resolved_config_sha256)
                base_resolved = safe_path(self.run_root, "data/configuration/resolved.json")
                if isinstance(target_sha, str) and target_sha and (
                    not base_resolved.is_file() or file_sha256(base_resolved) != target_sha
                ):
                    from appsec_review.runtime.configuration import configuration_snapshot
                    document = configuration_snapshot(self.run_root, target_sha).document
                else:
                    document = json.loads(base_resolved.read_bytes())
                jobs = document["jobs"]
                for name, value in jobs.items():
                    try:
                        if isinstance(value, Mapping) and not resolved_job_is_enabled(str(name), value):
                            disabled.add(str(name))
                    except ValueError:
                        continue
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                disabled = set()
            self._disabled_jobs = frozenset(disabled)
        return producer in self._disabled_jobs

    def _open(self, found: _Producer, shard: Mapping[str, Any]) -> sqlite3.Connection:
        relative, digest = str(shard["relative_path"]), str(shard["sha256"])
        if found.artifacts.get(relative) != digest:
            raise UpstreamIntegrityError(f"index shard is not bound to its admitted handoff: {relative}")
        with validation_scope(self.run_root):
            path = safe_path(self.run_root, relative)
            if not path.is_file() or path.is_symlink() or observed_digest(self.run_root, path) != digest:
                raise UpstreamIntegrityError(f"index shard bytes changed after acceptance: {relative}")
            database = open_shard(self.run_root, shard)
        database.execute("PRAGMA query_only=ON")
        return database

    def _read_artifact_json(self, found: _Producer, producer: str, output_kind: str,
                            ref: Mapping[str, Any]) -> Any:
        relative, digest = str(ref["path"]), str(ref["sha256"])
        if found.artifacts.get(relative) != digest:
            raise UpstreamIntegrityError(f"artifact is not bound to its admitted handoff: {relative}")
        with validation_scope(self.run_root):
            raw_path = safe_path(self.run_root, relative)
            if not raw_path.is_file() or raw_path.is_symlink() \
                    or observed_digest(self.run_root, raw_path) != digest:
                raise UpstreamIntegrityError(f"artifact bytes changed after acceptance: {relative}")
            try:
                text = raw_path.read_text(encoding="utf-8")
                return _clean(json.loads(text, parse_constant=lambda _name: None))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise UpstreamIntegrityError(f"malformed JSON artifact {relative}: {exc}") from exc

    # -- EvidenceView ----------------------------------------------------------------------------

    def input_status(self, producer: str, output_kind: str) -> InputStatus:
        """State of one declared input.

        ``absent``: the attempt admitted no handoff of the producer. ``disabled``: no handoff, or a
        handoff that published no shard or owned artifact of the output kind, and the run's frozen
        ``data/configuration/resolved.json`` sets the producer's ``settings.enabled`` to false (the
        rule of ``runtime.selection.resolved_job_is_enabled``); when that file is missing or
        unreadable the answer is ``absent``/``empty``, never a guess. ``empty``: handoff admitted,
        no shard or artifact owned by the output kind. ``partial``: the handoff's
        ``coverage.disposition`` is not ``complete`` or its ``coverage.gap_count`` (the count joined
        from its outcomes) is not zero. ``not_registered`` is never returned: a handler cannot tell
        an unregistered producer from an unsupplied one without the job registry.
        """
        self._declared(producer, output_kind)
        found = self._producer(producer)
        if found is None:
            return InputStatus(InputState.DISABLED if self._disabled(producer) else InputState.ABSENT)
        if not (found.owned.get(output_kind) or found.owned_artifacts.get(output_kind)
                or found.directories.get(output_kind)):
            state = InputState.DISABLED if self._disabled(producer) else InputState.EMPTY
        elif found.coverage_disposition != "complete" or found.gap_count:
            state = InputState.PARTIAL
        else:
            state = InputState.READ
        return InputStatus(state, found.sha256, found.coverage_disposition, found.gap_count)

    def entities(self, producer: str, output_kind: str, kind: str, *, limit: int) -> Page:
        """Entities (or, failing those, relations) of ``kind`` in ``(entity_id, shard sha256)`` order."""
        self._declared(producer, output_kind)
        bound = self._limit(limit)
        if not isinstance(kind, str) or not kind:
            return Page()
        found = self._producer(producer)
        records: list[EvidenceRecord] = []
        for shard in () if found is None else found.owned.get(output_kind, ()):
            publication = self._publication(producer, output_kind, shard)
            with closing(self._open(found, shard)) as database:
                rows = database.execute(f"{_ENTITIES} WHERE e.kind = ? ORDER BY e.identity LIMIT ?",
                                        (kind, bound + 1)).fetchall()
                if rows:
                    records.extend(self._entity(row, publication) for row in rows)
                    continue
                records.extend(self._relation(row, publication) for row in database.execute(
                    f"{_RELATIONS} WHERE kind = ? ORDER BY relation_id LIMIT ?", (kind, bound + 1)))
        return self._page(records, bound)

    def entity_batches(self, producer: str, output_kind: str, kind: str, *, batch: int,
                       containing: str | None = None) -> Iterator[tuple[EvidenceRecord, ...]]:
        """What ``entities`` would list with no limit, in shard order and at most ``batch`` at a time.

        ``containing`` keeps only the entities whose payload has this text somewhere.
        """
        self._declared(producer, output_kind)
        size = self._limit(batch)
        found = self._producer(producer)
        for shard in () if found is None or not kind else found.owned.get(output_kind, ()):
            publication = self._publication(producer, output_kind, shard)
            with closing(self._open(found, shard)) as database:
                if containing is not None:
                    after = ""
                    while rows := database.execute(
                            f"{_ENTITIES} WHERE e.kind = ? AND e.identity > ? AND instr(e.payload_json, ?) > 0 "
                            "ORDER BY e.identity LIMIT ?", (kind, after, containing, size)).fetchall():
                        after = str(rows[-1]["identity"])
                        yield tuple(self._entity(row, publication) for row in rows)
                    continue
                for query, key, build in (
                        (f"{_ENTITIES} WHERE e.kind = ? AND e.identity > ? ORDER BY e.identity LIMIT ?",
                         "identity", self._entity),
                        (f"{_RELATIONS} WHERE kind = ? AND relation_id > ? ORDER BY relation_id LIMIT ?",
                         "relation_id", self._relation)):
                    after, any_row = "", False
                    while rows := database.execute(query, (kind, after, size)).fetchall():
                        any_row, after = True, str(rows[-1][key])
                        yield tuple(build(row, publication) for row in rows)
                    if any_row:
                        break

    def search_calls(self, name: str, *, limit: int, languages: tuple[str, ...] | None = None) -> Page:
        """Tree-sitter ``call_expression`` nodes whose ``syntax.written_name`` is exactly ``name``.

        ``name`` is data: it is only ever a bound SQL parameter or a quoted FTS5 phrase. A name with
        an ASCII letter or digit and no control character is found through ``search_fts`` (the
        phrase is a superset filter) and then matched exactly with ``json_extract``; any other name
        is matched by ``json_extract`` alone. Every returned record is checked again on its decoded
        payload, so a non-exact match is never returned. Language exclusions apply before the
        query bound; missing/mistyped languages remain visible for the lane's diagnostic gap.
        Languages match on their canonical form, because the index stores ``C/C++`` where a caller
        may ask for ``cpp``.
        """
        bound = self._limit(limit)
        if not isinstance(name, str) or not name:
            return Page()
        found = self._producer(SYNTAX_INPUT[0]) if SYNTAX_INPUT in self._inputs else None
        indexed = bool(_ASCII_TOKEN.search(name)) and not _CONTROL.search(name)
        records: list[EvidenceRecord] = []
        overflow = False
        for shard in () if found is None else found.owned.get(SYNTAX_INPUT[1], ()):
            publication = self._publication(*SYNTAX_INPUT, shard)
            with closing(self._open(found, shard)) as database:
                sql = _CALLS_FTS if indexed else _CALLS_SCAN
                parameters: list[Any] = [_fts_phrase(name), name] if indexed else [name]
                if languages is not None:
                    allowed = tuple(sorted({canonical_language(language) for language in languages}))
                    database.create_function("canonical_language", 1, canonical_language, deterministic=True)
                    language_filter = (
                        " AND (coalesce(json_type(e.payload_json, '$.language'), 'null') != 'text'"
                        " OR trim(json_extract(e.payload_json, '$.language')) = ''"
                        " OR canonical_language(json_extract(e.payload_json, '$.language')) IN ("
                        + ",".join("?" for _ in allowed) + "))")
                    sql = sql.replace(" ORDER BY", language_filter + " ORDER BY")
                    parameters.extend(allowed)
                rows = database.execute(sql, (*parameters, bound + 1)).fetchall()
            overflow = overflow or len(rows) > bound
            for row in rows:
                record = self._entity(row, publication)
                syntax = record.payload.get("syntax")
                if isinstance(syntax, Mapping) and syntax.get("category") == "call_expression" \
                        and syntax.get("written_name") == name:
                    records.append(record)
        page = self._page(records, bound)
        return Page(page.records, page.truncated or overflow)

    def call_arguments(self, records: tuple[EvidenceRecord, ...]) -> dict[str, tuple[CallArgument, ...]]:
        """The written arguments of tree-sitter calls, read from the syntax tree in the calls' own shards."""
        found = self._producer(SYNTAX_INPUT[0]) if SYNTAX_INPUT in self._inputs else None
        wanted: dict[Publication, list[str]] = {}
        for record in records:
            wanted.setdefault(record.publication, []).append(record.entity_id)
        arguments: dict[str, list[tuple[int, CallArgument]]] = {}
        for shard in () if found is None else found.owned.get(SYNTAX_INPUT[1], ()):
            calls = sorted(wanted.get(self._publication(*SYNTAX_INPUT, shard), ()))
            if not calls:
                continue
            with closing(self._open(found, shard)) as database:
                for start in range(0, len(calls), _ARGUMENT_BATCH):
                    batch = calls[start:start + _ARGUMENT_BATCH]
                    for row in database.execute(_CALL_ARGUMENTS.format(",".join("?" * len(batch))), batch):
                        listed = arguments.setdefault(str(row["call"]), [])
                        node_type = row["node_type"]
                        if node_type is None or row["named"] == 0 or node_type == "comment":
                            continue
                        listed.append((int(row["position"] or 0), CallArgument(
                            str(node_type), row["callee"] if isinstance(row["callee"], str) else None,
                            bool(row["scoped"]))))
        return {call: tuple(item for _position, item in sorted(listed, key=lambda pair: pair[0]))
                for call, listed in arguments.items()}

    def owasp_records(self, family: str, *, limit: int) -> Page:
        """Records from ``job_owasp_control_assessment/owasp_workbench`` shards of ``family``."""
        bound = self._limit(limit)
        ordered = sorted((record for records in self.owasp_batches(family, batch=bound) for record in records),
                         key=lambda item: (item.entity_id, item.name, item.publication.sha256))
        return Page(tuple(ordered[:bound]), len(ordered) > bound)

    def owasp_batches(self, family: str, *, batch: int) -> Iterator[tuple[EvidenceRecord, ...]]:
        """What ``owasp_records`` would list with no limit, in path order and at most ``batch`` at a time."""
        self._declared(*OWASP_INPUT)
        size = self._limit(batch)
        found = self._producer(OWASP_INPUT[0]) if isinstance(family, str) and family else None
        if found is None:
            return
        legacy_prefix = f"data/indexes/owasp/{family}/"
        candidate_refs = [
            ref for ref in found.owned_artifacts.get(OWASP_INPUT[1], ())
            if str(ref["path"]).endswith(".json")
            and (
                str(ref["path"]).startswith(legacy_prefix)
                or f"/out/owasp_workbench/{family}/" in str(ref["path"])
                or f"/out/owasp_documents/{family}/" in str(ref["path"])
                or "/out/owasp_documents/" in str(ref["path"])
                or "/out/owasp_workbench/" in str(ref["path"])
            )
        ]
        for ref in candidate_refs:
            records: list[EvidenceRecord] = []
            rel_path = str(ref["path"])
            explicit_family_dir = (
                rel_path.startswith(legacy_prefix)
                or f"/out/owasp_workbench/{family}/" in rel_path
                or f"/out/owasp_documents/{family}/" in rel_path
            )
            doc = self._read_artifact_json(found, *OWASP_INPUT, ref)
            if not explicit_family_dir and isinstance(doc, Mapping) and doc.get("family") != family:
                continue
            raw_records = doc.get("records") if isinstance(doc, Mapping) else None
            if not isinstance(doc, Mapping) or doc.get("schema") != OWASP_SHARD_SCHEMA \
                    or doc.get("family") != family or (raw_records is not None and not isinstance(raw_records, list)):
                raise UpstreamIntegrityError(
                    f"malformed OWASP index shard {ref['path']}: expected {OWASP_SHARD_SCHEMA} family={family}")
            publication = Publication(OWASP_INPUT[0], OWASP_INPUT[1], "owasp", family, str(ref["sha256"]))
            for idx, item in enumerate(raw_records or ()):
                if not isinstance(item, Mapping):
                    continue
                rec_name = str(
                    item.get("id") or item.get("control_id") or item.get("work_item_id")
                    or item.get("row_id") or item.get("package_id") or item.get("component_id")
                    or item.get("control_identity") or f"{ref['path']}#{idx}"
                )
                records.append(EvidenceRecord(
                    entity_id=str(ref["path"]),
                    entity_kind=f"owasp_{family}",
                    name=rec_name,
                    payload=item,
                    publication=publication,
                    artifact_pointer=f"/records/{idx}",
                ))
            for start in range(0, len(records), size):
                yield tuple(records[start:start + size])

    @staticmethod
    def _normalize_owasp_control_gaps_payload(decoded: Mapping[str, Any]) -> dict[str, Any]:
        payload = dict(decoded)
        if "gaps" in payload or not isinstance(payload.get("control_gaps"), list):
            return payload
        normalized_gaps: list[dict[str, Any]] = []
        payload["unconfirmed_gap_count"] = 0
        for raw_item in payload["control_gaps"]:
            if not isinstance(raw_item, Mapping):
                continue
            # The model states every failure it takes over as verified; one with not_shown rests on two models'
            # agreement. A gap without the list of its functions counts as one failure.
            places = [item for item in raw_item.get("failures") or () if isinstance(item, Mapping)]
            confirmed = [item for item in places or (raw_item,) if item.get("untrusted_input") != "not_shown"]
            payload["unconfirmed_gap_count"] += len(places or (raw_item,)) - len(confirmed)
            if not confirmed:
                continue
            entry = dict(raw_item)
            if places:
                unconfirmed_paths = {item.get("path") for item in places if item not in confirmed}
                entry["path"] = next((item["path"] for item in confirmed if item.get("path")), None) or next(
                    (span["path"] for span in entry.get("subject_spans") or () if isinstance(span, Mapping)
                     and span.get("path") and span["path"] not in unconfirmed_paths), None)
                entry["mechanisms"] = list(dict.fromkeys(
                    text for item in confirmed for text in item.get("mechanisms") or ()))
                entry["failures"] = confirmed
            asvs_id = str(entry.get("asvs_id") or "").strip()
            control_identity = str(entry.get("control_identity") or "").strip()
            if not entry.get("control_id"):
                entry["control_id"] = control_identity or asvs_id
            if entry.get("component_id") == "unknown":
                entry["component_id"] = None
            if not entry.get("path") and not places:
                for span_item in entry.get("subject_spans") or ():
                    if isinstance(span_item, Mapping):
                        span_path = span_item.get("path")
                        if isinstance(span_path, str) and span_path.strip():
                            entry["path"] = span_path.strip()
                            break
            if not entry.get("summary"):
                label = asvs_id or control_identity or str(entry.get("gap_id") or "control")
                verdict = str(entry.get("verdict") or entry.get("control_status") or "not_satisfied")
                qualifiers = [
                    str(tag).strip()
                    for group in (entry.get("cwe_ids") or (), entry.get("mechanisms") or ())
                    if isinstance(group, (list, tuple))
                    for tag in group
                    if isinstance(tag, str) and tag.strip()
                ]
                suffix = f" [{', '.join(qualifiers)}]" if qualifiers else ""
                entry["summary"] = f"Verified OWASP control gap {label} ({verdict}){suffix}"
            normalized_gaps.append(entry)
        payload["gaps"] = normalized_gaps
        return payload

    def native_results(self, record: EvidenceRecord) -> tuple[Any, ...] | None:
        # Records are frozen; the metadata parser takes plain JSON.
        return native_results(self.run_root, json.loads(canonical(record.payload)), self._native_report)

    def artifacts(self, producer: str, output_kind: str, *, limit: int) -> Page:
        """Artifact-level JSON records owned by ``(producer, output_kind)`` in ``entity_id`` order."""
        self._declared(producer, output_kind)
        bound = self._limit(limit)
        found = self._producer(producer)
        if found is None:
            return Page()
        records: list[EvidenceRecord] = []
        for ref in found.owned_artifacts.get(output_kind, ()):
            decoded = self._read_artifact_json(found, producer, output_kind, ref)
            if isinstance(decoded, Mapping):
                if (producer, output_kind) == OWASP_GAPS_INPUT:
                    payload = self._normalize_owasp_control_gaps_payload(decoded)
                else:
                    payload = dict(decoded)
            elif isinstance(decoded, list):
                payload = {"items": decoded}
            else:
                payload = {"value": decoded}
            rel_path = str(ref["path"])
            records.append(EvidenceRecord(
                entity_id=rel_path,
                entity_kind=output_kind,
                name=Path(rel_path).name,
                payload=payload,
                publication=Publication(producer, output_kind, None, None, str(ref["sha256"])),
            ))
        return self._page(records, bound)

    # -- captured builds -------------------------------------------------------------------------

    def _document(self, found: _Producer, key: tuple[str, str], name: str) -> tuple[Any, EvidenceRecord] | None:
        named = [item for item in found.owned_artifacts.get(key[1], ()) if Path(str(item["path"])).name == name]
        if not named:
            return None
        ref = min(named, key=lambda item: ("/default/" not in str(item["path"]), str(item["path"])))
        path = str(ref["path"])
        document = self._read_artifact_json(found, *key, ref)
        return document, EvidenceRecord(path, key[1], name, {}, Publication(*key, None, None, str(ref["sha256"])))

    def captured_builds(self) -> tuple[CapturedBuild, ...]:
        """Accepted builds joined to the CodeQL scope that read their capture.

        The join is the one CodeQL analysis makes itself: a scope's ``external_database_id`` is the
        capture id in the build receipt, and a scope that replayed a build names its build unit. The
        plan, the summary and the receipts are digest-checked. The capture is a folder with no
        published digest, so its file list counts only when it still holds exactly the number of
        files the accepted summary recorded for the scope.
        """
        for key in CAPTURE_INPUTS:
            self._declared(*key)
        codeql = self._producer(CODEQL_PLAN_INPUT[0])
        plan = None if codeql is None else self._document(codeql, CODEQL_PLAN_INPUT, "plan.json")
        if codeql is None or plan is None:
            return ()
        summary = self._document(codeql, CODEQL_PLAN_INPUT, "summary.json")
        builds = self._producer(BUILD_RECEIPTS_INPUT[0])
        receipts = None if builds is None else self._document(
            builds, BUILD_RECEIPTS_INPUT, "accepted-language-builds.json")
        units: dict[str, set[str]] = {}
        languages: dict[str, str | None] = {}
        for receipt in () if receipts is None else _maps(receipts[0], "receipts"):
            captured, unit = receipt.get("captured_codeql_database"), receipt.get("build_unit_id")
            if isinstance(captured, Mapping) and isinstance(unit, str) and unit:
                units.setdefault(str(captured.get("id") or unit), set()).add(unit)
                languages[unit] = _text_or_none(captured.get("language"))
        recorded: dict[str, list[Mapping[str, Any]]] = {}
        for row in () if summary is None else _maps(summary[0], "scopes"):
            coverage = row.get("source_coverage")
            if isinstance(coverage, Mapping):
                recorded.setdefault(str(row.get("scope_id")), []).append(coverage)
        captures: list[CapturedBuild] = []
        matched: set[str] = set()
        for scope in _maps(plan[0], "scopes"):
            scope_id, unit = str(scope.get("scope_id") or ""), scope.get("build_unit_id")
            evidence = (plan[1],) if summary is None else (plan[1], summary[1])
            if scope.get("mode") == "imported":
                found = units.get(str(scope.get("external_database_id") or ""), set())
                if len(found) != 1:  # a database the operator supplied has no accepted build here
                    continue
                unit, evidence = next(iter(found)), (*evidence, receipts[1])
            elif scope.get("mode") != "manual":
                continue
            if not scope_id or not isinstance(unit, str) or not unit:
                continue
            matched.add(unit)
            paths, problem = self._captured_paths(codeql, scope, recorded.get(scope_id, []))
            captures.append(CapturedBuild(unit, scope_id, paths, evidence, problem,
                                          _text_or_none(scope.get("language"))))
        for unit in sorted({unit for found in units.values() for unit in found} - matched):
            captures.append(CapturedBuild(unit, None, evidence=(receipts[1],),
                                          problem="no CodeQL scope read the sources its build captured",
                                          language=languages[unit]))
        return tuple(sorted(captures, key=lambda item: (item.build_unit_id, item.scope_id or "")))

    def build_projects(self) -> tuple[BuildProject, ...]:
        """The MSBuild projects in the catalog's digest-checked ``build-targets.json`` and source index."""
        self._declared(*CATALOG_DOCUMENTS_INPUT)
        catalog = self._producer(CATALOG_DOCUMENTS_INPUT[0])
        found = None if catalog is None else self._document(catalog, CATALOG_DOCUMENTS_INPUT, "build-targets.json")
        return () if found is None else read_build_projects(*found, self._settings_files(catalog))

    def _settings_files(self, catalog: _Producer) -> dict[str, str] | None:
        """The text of the target's MSBuild settings files, which projects import, from the source index."""
        shards = catalog.owned.get(SOURCE_FILES_INPUT[1], ()) if SOURCE_FILES_INPUT in self._inputs else ()
        if not shards:
            return None
        texts: dict[str, str] = {}
        for shard in shards:
            with closing(self._open(catalog, shard)) as database:
                texts.update((str(path), str(text)) for path, text in database.execute(_SETTINGS_FILES))
        return texts

    def symbol_binaries(self, paths: tuple[str, ...]) -> dict[str, frozenset[str]]:
        """The binaries whose PDB or DWARF records are bound to these files, from every accepted shard."""
        self._declared(*DEBUG_SYMBOL_INPUT)
        found = self._producer(DEBUG_SYMBOL_INPUT[0]) if paths else None
        binaries: dict[str, set[str]] = {}
        for shard in () if found is None else found.owned.get(DEBUG_SYMBOL_INPUT[1], ()):
            with closing(self._open(found, shard)) as database:
                for start in range(0, len(paths), _ARGUMENT_BATCH):
                    batch = paths[start:start + _ARGUMENT_BATCH]
                    for path, binary in database.execute(_SYMBOL_BINARIES.format(",".join("?" * len(batch))), batch):
                        binaries.setdefault(str(path), set()).add(str(binary))
        return {path: frozenset(found_in) for path, found_in in sorted(binaries.items())}

    def captured_sources(self, scope_id: str, paths: tuple[str, ...]) -> CapturedText:
        """The text of these target files in the scope's database.

        The database has no published digest, so a file counts only when its bytes have the SHA-256
        the digest-checked plan recorded for that target file.
        """
        return self._archived(scope_id, paths, by_any_scope=False)

    def _archived(self, scope_id: str, paths: tuple[str, ...], *, by_any_scope: bool) -> CapturedText:
        """``by_any_scope`` also accepts the digest other scopes recorded for a file, when they all agree on it."""
        from appsec_review.jobs.job_codeql_analysis.source_coverage import archived_texts

        for key in (CODEQL_DATABASE_INPUT, CODEQL_PLAN_INPUT):
            self._declared(*key)
        codeql = self._producer(CODEQL_PLAN_INPUT[0])
        plan = None if codeql is None else self._document(codeql, CODEQL_PLAN_INPUT, "plan.json")
        scopes = () if plan is None else tuple(_maps(plan[0], "scopes"))
        scope = next((item for item in scopes if item.get("scope_id") == scope_id), None)
        found = None if codeql is None or scope is None else self._scope_database(codeql, scope)
        asked = set(paths)
        if scope is None or found is None:
            return CapturedText({}, len(asked))
        recorded: dict[str, set[str]] = {}
        for item in (item for planned in (scopes if by_any_scope else (scope,)) for item in _maps(planned, "files")):
            if item.get("path") in asked and isinstance(item.get("sha256"), str):
                recorded.setdefault(str(item["path"]), set()).add(item["sha256"])
        digests = {path: next(iter(known)) for path, known in recorded.items() if len(known) == 1}
        texts = archived_texts(found[0], digests, source_prefix=found[1])
        return CapturedText(texts, len(asked) - len(texts))

    def build_presence(self, ranges: tuple[LineRange, ...]) -> dict[LineRange, BuildPresence]:
        """Which captured builds compiled these lines, from CodeQL facts and each build's compiler settings.

        One build's records are held at a time. They are what its CodeQL extractor logged and
        archived, which has no published digest: the log count must be the accepted one, and a file's
        text counts only with the digest the plan recorded. A build whose records cannot be used, or
        whose capture no scope read, settles nothing. Only a file no compiler run read is left out as
        a whole; one read from outside the scope's own folder is not.
        """
        from appsec_review.threat_model import build_presence as presence

        builds = [item for item in self.captured_builds() if item.language in {None, "cpp"}]
        read = {item.scope_id or item.build_unit_id: set(item.paths) for item in builds}
        compiled = set().union(*read.values())
        asked: dict[str, set[LineRange]] = {}
        for item in ranges:
            if item[0] in compiled and Path(item[0]).suffix.lower() in _C_FAMILY_FILES:
                asked.setdefault(item[0], set()).add(item)
        if not asked:
            return {}
        paths = tuple(sorted(asked))
        states: dict[LineRange, dict[str, str]] = {item: {} for found in asked.values() for item in found}
        for captured in builds:
            scope = captured.scope_id or captured.build_unit_id
            build = None if captured.problem else self._recorded_build(scope)
            held = {path for path in paths if path in read[scope] or build is not None and build.was_read(path)}
            texts = {} if build is None else self._archived(scope, tuple(sorted(held)), by_any_scope=True).texts
            for path in paths:
                if build is None:
                    found: Any = presence.NO_RECORDS
                elif path in held:
                    found = presence.arms(build, path, texts[path]) if path in texts else presence.NOT_ACCEPTED_TEXT
                else:
                    found = presence.OUT
                for item in asked[path]:
                    states[item][scope] = presence.state(found, item[1], item[2])
            del build
        proven = self._codeql_fact_scopes(asked)
        return {item: presence.combined(states[item], sorted(proven.get(item, ()))) for item in sorted(states)}

    def _recorded_build(self, scope_id: str) -> Build | None:
        """What the scope's build recorded of its compiler runs; ``None`` when that is not accepted as complete."""
        from appsec_review.jobs.job_owasp_control_assessment.recorded_builds import recorded_build

        codeql = self._producer(CODEQL_PLAN_INPUT[0])
        plan = None if codeql is None else self._document(codeql, CODEQL_PLAN_INPUT, "plan.json")
        summary = None if codeql is None else self._document(codeql, CODEQL_PLAN_INPUT, "summary.json")
        if codeql is None or plan is None or summary is None:
            return None
        scope = next((item for item in _maps(plan[0], "scopes") if item.get("scope_id") == scope_id), None)
        found = None if scope is None else self._scope_database(codeql, scope)
        extractions = [coverage.get("extraction") for row in _maps(summary[0], "scopes")
                       if row.get("scope_id") == scope_id
                       and isinstance(coverage := row.get("source_coverage"), Mapping)]
        if found is None or not extractions or not isinstance(extractions[0], Mapping) \
                or any(item != extractions[0] for item in extractions):
            return None
        try:
            return recorded_build(found[0], source_prefix=found[1], extraction=extractions[0])
        except (KeyError, OSError, TypeError, ValueError):
            return None  # not accepted as complete, or a damaged or oversized log or archive

    def _codeql_fact_scopes(self, asked: Mapping[str, set[LineRange]]) -> dict[LineRange, set[str]]:
        """The CodeQL scopes that published a graph fact inside each range."""
        if GRAPH_INPUT not in self._inputs:
            return {}
        graph = self._producer(GRAPH_INPUT[0])
        paths, scopes = sorted(asked), {}
        for shard in () if graph is None else graph.owned.get(GRAPH_INPUT[1], ()):
            with closing(self._open(graph, shard)) as database:
                for start in range(0, len(paths), _ARGUMENT_BATCH):
                    batch = paths[start:start + _ARGUMENT_BATCH]
                    for path, first, last, scope in database.execute(
                            _CODEQL_FACT_LINES.format(",".join("?" * len(batch))), batch):
                        for item in asked[str(path)] if isinstance(scope, str) else ():
                            if item[1] <= first and last <= item[2]:
                                scopes.setdefault(item, set()).add(scope)
        return scopes

    @staticmethod
    def _scope_database(codeql: _Producer, scope: Mapping[str, Any]) -> tuple[Path, str | None] | None:
        """The scope's published CodeQL database and the prefix of its source files."""
        folder = codeql.directories.get(CODEQL_DATABASE_INPUT[1], {}).get(sanitize_instance_slug(scope["scope_id"]))
        prefix = scope.get("external_source_prefix")
        return None if folder is None else (folder / "database", prefix if isinstance(prefix, str) else None)

    def _captured_paths(self, codeql: _Producer, scope: Mapping[str, Any],
                        recorded: list[Mapping[str, Any]]) -> tuple[tuple[str, ...], str | None]:
        """The scope's target files its database archived, or none and why the list cannot be used."""
        from appsec_review.jobs.job_codeql_analysis.source_coverage import target_files_in_database

        found = self._scope_database(codeql, scope)
        if found is None:
            return (), "its CodeQL database was not published"
        held, problem = target_files_in_database(
            found[0], (str(item.get("path")) for item in _maps(scope, "files")),
            source_prefix=found[1], recorded=recorded)
        return tuple(sorted(held)), problem

    # -- citation resolver -----------------------------------------------------------------------

    def _control_pointer_resolves(self, found: _Producer, ref: EvidenceRef) -> bool:
        if (ref.publication.job, ref.publication.output_kind) != OWASP_INPUT or OWASP_INPUT not in self._inputs:
            return False
        suffix = "obligation/subject" if ref.rule == "owasp.recognized_route" else "final_outcome"
        pointer = re.fullmatch(rf"/records/([0-9]{{1,9}})/obligations/([0-9]{{1,9}})/{suffix}", ref.locator or "")
        if not pointer or ref.entity_kind != "owasp_control-result":
            return False
        if self._control_rows_cache is None or self._control_rows_cache[0] != ref.publication.sha256:
            artifact = next((a for a in found.owned_artifacts.get(OWASP_INPUT[1], ())
                             if a["path"] == ref.entity_id and a["sha256"] == ref.publication.sha256), None)
            if artifact is None:
                return False
            doc = self._read_artifact_json(found, *OWASP_INPUT, artifact)
            if (not isinstance(doc, Mapping) or doc.get("schema") != OWASP_SHARD_SCHEMA
                    or doc.get("family") != "control-result" or not isinstance(doc.get("records"), list)):
                return False
            self._control_rows_cache = ref.publication.sha256, doc["records"]
        rows = self._control_rows_cache[1]
        row_no, item_no = map(int, pointer.groups())
        if row_no >= len(rows) or not isinstance(rows[row_no], Mapping):
            return False
        obligations = rows[row_no].get("obligations")
        if not isinstance(obligations, list) or item_no >= len(obligations):
            return False
        item = obligations[item_no]
        if not isinstance(item, Mapping):
            return False
        if suffix == "final_outcome":
            return item.get("final_outcome") == "satisfied" and item.get("disposition") == "independently_assessed"
        return isinstance(item.get("obligation"), Mapping) and isinstance(item["obligation"].get("subject"), Mapping)

    def resolves(self, ref: EvidenceRef) -> bool:
        """Whether a citation still points at admitted evidence. A bad reference is ``False``.

        ``index_entity``: the publication names a declared input, its shard is one this view admitted
        for that output kind with the same index, shard id and SHA-256, the entity (or relation)
        with that identity exists there with the same kind, the reference's locator (when it has
        one) equals the locator of the entity's location, and the reference carries no content
        digest (the shards store none to compare). ``run_artifact``: ``entity_id`` is a run-relative
        path bound, with ``publication.sha256``, in the admitted handoff of the declared producer
        ``publication.job``. Reviewed HTTP operation citations also resolve their JSON pointer
        inside the hash-verified control-result shard. An integrity failure of admitted
        material (a changed shard or handoff) is not a bad reference and raises.
        """
        if not isinstance(ref, EvidenceRef) or not isinstance(ref.publication, Publication) \
                or not isinstance(ref.entity_id, str) or not isinstance(ref.entity_kind, str):
            return False
        publication = ref.publication
        if not isinstance(publication.sha256, str) or not _SHA256.fullmatch(publication.sha256):
            return False
        if ref.kind == "run_artifact":
            if publication.job not in {producer for producer, _ in self._inputs}:
                return False
            found = self._producer(publication.job)
            if found is None or found.artifacts.get(ref.entity_id) != publication.sha256:
                return False
            if ref.rule in {"owasp.recognized_route", "owasp.reviewed_permission", "owasp.reviewed_function"}:
                return self._control_pointer_resolves(found, ref)
            return True
        if ref.kind != "index_entity" or (publication.job, publication.output_kind) not in self._inputs \
                or ref.content_sha256 is not None or (ref.locator is not None and not isinstance(ref.locator, str)):
            return False
        found = self._producer(publication.job)
        shard = None if found is None else next(
            (item for item in found.owned.get(publication.output_kind, ())
             if str(item["sha256"]) == publication.sha256 and str(item["name"]) == publication.index
             and _shard_id(item) == publication.shard_id), None)
        if found is None or shard is None:
            return False
        with closing(self._open(found, shard)) as database:
            row = database.execute(f"{_ENTITIES} WHERE e.identity = ?", (ref.entity_id,)).fetchone()
            if row is not None:
                span = _span(row)
                return row["kind"] == ref.entity_kind and (
                    ref.locator is None or (span is not None and span.locator == ref.locator))
            relation = database.execute(f"{_RELATIONS} WHERE relation_id = ?", (ref.entity_id,)).fetchone()
        return relation is not None and relation["kind"] == ref.entity_kind and ref.locator is None

    # -- records ---------------------------------------------------------------------------------

    @staticmethod
    def _limit(limit: int) -> int:
        if type(limit) is not int or limit < 1:
            raise ValueError("query limit must be a positive integer")
        return limit

    @staticmethod
    def _publication(producer: str, output_kind: str, shard: Mapping[str, Any]) -> Publication:
        return Publication(producer, output_kind, str(shard["name"]), _shard_id(shard), str(shard["sha256"]))

    @staticmethod
    def _entity(row: sqlite3.Row, publication: Publication) -> EvidenceRecord:
        return EvidenceRecord(str(row["identity"]), str(row["kind"]), str(row["name"]), _payload(row["payload_json"]),
                              publication, _span(row), None)

    @staticmethod
    def _relation(row: sqlite3.Row, publication: Publication) -> EvidenceRecord:
        source, target = str(row["source_id"]), str(row["target_id"])
        return EvidenceRecord(str(row["relation_id"]), str(row["kind"]), f"{source} -> {target}",
                              {**_payload(row["payload_json"]), "source_id": source, "target_id": target},
                              publication, None, None)

    @staticmethod
    def _page(records: list[EvidenceRecord], bound: int) -> Page:
        ordered = sorted(records, key=lambda item: (item.entity_id, item.publication.sha256))
        return Page(tuple(ordered[:bound]), len(ordered) > bound)
