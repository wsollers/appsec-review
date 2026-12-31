"""Hash-bound reads of run-owned artifacts and shared source-context artifact sets."""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, Mapping, TYPE_CHECKING

from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import Artifact
from appsec_review.storage import file_sha256

if TYPE_CHECKING:
    from appsec_review.retrieval.core import RetrievalCore

_ATTEMPT_TARGET_RE = re.compile(r"^attempt_[0-9]{4,}$")


def _is_canonical_current_symlink(candidate: Path, parts: tuple[str, ...], index: int) -> bool:
    if index != 3 or len(parts) < 4 or parts[0] != "jobs" or parts[3] != "current":
        return False
    try:
        target = os.readlink(candidate)
    except OSError:
        return False
    return bool(_ATTEMPT_TARGET_RE.fullmatch(target))


def artifact_ref(run_root: Path, path: Path) -> dict[str, str]:
    """``{path, sha256}`` of a run-owned file, preserving canonical ``current/`` relative paths when given."""
    from appsec_review.storage.validation import current_validation

    root = Path(run_root).resolve()
    val = current_validation(root)
    if val is not None and val.snapshot is not None:
        try:
            rel_cand = Path(path).absolute().relative_to(Path(run_root).absolute()).as_posix()
        except ValueError:
            rel_cand = val.snapshot.run_relative(path) or ""
        if rel_cand:
            try:
                verified = val.snapshot.verify_run_file(rel_cand)
            except (FileNotFoundError, ValueError) as exc:
                raise IntegrityError(f"run-owned artifact failed verification: {rel_cand}") from exc
            if verified is not None:
                return {"path": rel_cand, "sha256": verified[1].sha256}
    resolved = Path(path).resolve()
    if root not in resolved.parents:
        raise IntegrityError(f"artifact is outside the run: {path}")
    try:
        rel = Path(path).absolute().relative_to(Path(run_root).absolute()).as_posix()
        pure = PurePosixPath(rel)
        for idx, _ in enumerate(pure.parts):
            comp = Path(run_root).absolute() / Path(*pure.parts[: idx + 1])
            if comp.is_symlink() and not _is_canonical_current_symlink(comp, pure.parts, idx):
                raise IntegrityError(f"run-owned artifact traverses a non-canonical symlink: {rel}")
        rel_path = rel
    except ValueError:
        rel_path = resolved.relative_to(root).as_posix()
    if val is not None:
        try:
            digest = val.observe(resolved)
        except ValueError as exc:
            raise IntegrityError(f"run-owned artifact failed verification: {rel_path}") from exc
        return {"path": rel_path, "sha256": digest}
    return {"path": rel_path, "sha256": file_sha256(resolved)}


def resolve_bound(run_root: Path, reference: Mapping[str, Any]) -> Path:
    """The file a reference names, after proving it is a regular run-owned file with that hash."""
    from appsec_review.storage.validation import _alias_key, current_validation

    root = Path(run_root).resolve()
    name = reference.get("path")
    digest = reference.get("sha256")
    if not isinstance(name, str) or not isinstance(digest, str):
        raise IntegrityError("artifact reference is malformed")
    pure = PurePosixPath(name)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise IntegrityError(f"run-owned artifact is outside the run: {name}")
    val = current_validation(root)
    if val is not None and val.snapshot is not None and name in val.snapshot.files:
        try:
            verified = val.snapshot.verify_run_file(name, expected_sha256=digest)
            if verified is not None:
                return verified[0].resolve()
        except FileNotFoundError as exc:
            raise IntegrityError(f"run-owned artifact is missing or outside the run: {name}") from exc
        except ValueError as exc:
            if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                from appsec_review.indexing.store import accepted_handoff

                acc = accepted_handoff(root, pure.parts[1])
                if acc is not None and acc.sha256 == digest:
                    verified_status = val.snapshot.verify_run_file(name)
                    if verified_status is not None and verified_status[0].resolve() == (root / acc.path).resolve():
                        return verified_status[0].resolve()
            raise IntegrityError(f"run-owned artifact changed after acceptance: {name}") from exc
    current = root
    for index, part in enumerate(pure.parts):
        current = current / part
        if current.is_symlink() and not _is_canonical_current_symlink(current, pure.parts, index):
            raise IntegrityError(f"run-owned artifact is a symbolic link: {name}")
    resolved = current.resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise IntegrityError(f"run-owned artifact is missing or outside the run: {name}")
    if val is not None:
        with val.lock:
            if (resolved, digest) in val.hashes and not val.admitted and _alias_key(resolved) not in val.aliases:
                val.hashes.pop((resolved, digest), None)
        try:
            val.digest(resolved, digest)
            return resolved
        except ValueError as exc:
            if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                from appsec_review.indexing.store import accepted_handoff

                acc = accepted_handoff(root, pure.parts[1])
                if acc is not None and acc.sha256 == digest and resolved == (root / acc.path).resolve():
                    return resolved
            raise IntegrityError(f"run-owned artifact changed after acceptance: {name}") from exc
    if file_sha256(resolved) != digest:
        if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
            from appsec_review.indexing.store import accepted_handoff

            acc = accepted_handoff(root, pure.parts[1])
            if acc is not None and acc.sha256 == digest and resolved == (root / acc.path).resolve():
                return resolved
        raise IntegrityError(f"run-owned artifact changed after acceptance: {name}")
    return resolved


def read_bound(run_root: Path, reference: Mapping[str, Any]) -> bytes:
    return resolve_bound(run_root, reference).read_bytes()


def read_bound_json(run_root: Path, reference: Mapping[str, Any]) -> Any:
    try:
        return json.loads(read_bound(run_root, reference).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise IntegrityError(f"run-owned artifact is not valid JSON: {reference.get('path')}") from exc


def source_context_artifacts() -> tuple[Artifact, ...]:
    """Evidence and index artifacts readable by downstream source/context consumers."""
    from appsec_review.jobs import artifacts as A

    return (
        A.ARTIFACT_CATALOG,
        A.ARCHIVE_MEMBERS,
        A.ARTIFACT_RELATIONSHIPS,
        A.ARTIFACT_INDEX_SUMMARY,
        A.ARTIFACT_SECURITY_OBSERVATIONS,
        A.BINARY_FUNCTIONS,
        A.BINARY_PSEUDO_C,
        A.BINARY_EVIDENCE_SUMMARY,
        A.CBMC_PLAN,
        A.CBMC_RESULTS,
        A.CBMC_COVERAGE,
        A.CBMC_SUMMARY,
        A.CBMC_RAW,
        A.ESBMC_PLAN,
        A.ESBMC_RESULTS,
        A.ESBMC_COVERAGE,
        A.ESBMC_SUMMARY,
        A.ESBMC_RAW,
        A.CHANGE_CONTEXT,
        A.CHANGE_CONTEXT_DOCUMENTS,
        A.CHANGE_OPERATOR_EXPORTS,
        A.CI_OBSERVATIONS,
        A.CI_FINDINGS,
        A.CI_DOCUMENTS,
        A.CLANG_STATIC_OBSERVATIONS,
        A.CLANG_STATIC_SCOPE_COVERAGE,
        A.CODE_GRAPH_FACTS,
        A.ALTERNATE_CPG_INDEX,
        A.CODEQL_PREDECESSOR_IMPORT,
        A.CODEQL_GRAPH_EXPORT,
        A.CODEQL_OBSERVATIONS,
        A.CODEQL_PLAN_AND_SUMMARY,
        A.CPG_GRAPH_COVERAGE,
        A.CPG_SCOPE_COVERAGE,
        A.CPP_BUILD_GRAPH,
        A.CLANG_AST,
        A.LLVM_IR,
        A.INFER_OBSERVATIONS,
        A.CPP_BINARY_SYMBOLS,
        A.CPP_BLOCKED_BRANCHES,
        A.CLANGD_SYMBOLS,
        A.CLANGD_COVERAGE,
        A.NORMALIZED_SYMBOLS,
        A.SYMBOL_COVERAGE,
        A.NATIVE_ADVISORY_OBSERVATIONS,
        A.LIBRARY_REACHABILITY_OBSERVATIONS,
        A.DEPENDENCY_CONTEXT,
        A.DEPENDENCY_HANDOFF,
        A.STATIC_TOOL_OBSERVATIONS,
        A.LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
        A.BUILD_ACTIONS,
        A.JVM_BUILD_ACTIONS,
        A.LANGUAGE_BUILD_RECEIPTS,
        A.BUILD_WORKSPACES,
        A.SANITIZER_BUILD_INDEX,
        A.BUILD_SECURITY,
        A.BUILD_SECURITY_DOCUMENTS,
        A.PROFILE_DATA,
        A.PROFILE_DATA_HANDOFF,
        A.ACCEPTED_INPUT_SUMMARY,
        A.CROSS_DOMAIN_LINKS,
        A.PRECOMPUTED_PRODUCTS,
        A.DATASET_INVENTORY,
        A.REVIEW_INDEX_MANIFEST,
        A.VALIDATION_SNAPSHOT,
        A.DOCUMENT_NAVIGATION,
        A.DOCUMENT_VALIDATION_SNAPSHOT,
        A.OWASP_WORKBENCH,
        A.PRIORITY_ITEMS,
        A.PRIORITIZATION_DOCUMENTS,
        A.TAG_ASSIGNMENTS,
        A.TAGGING_DOCUMENTS,
        A.HISTORY_SIGNALS,
        A.HISTORY_DOCUMENTS,
        A.SVF_ALIAS_SETS,
        A.SVF_ALIAS_SCOPE_COVERAGE,
        A.PLANNING_FEEDBACK_CACHE,
        A.ANALYSIS_PLAN,
        A.ANALYSIS_PLAN_DOCUMENTS,
        A.TARGET_ARTIFACT_INPUTS,
        A.SOURCE_FILES,
        A.DECLARATION_SYMBOLS,
        A.COMPONENTS,
        A.TARGET_DOCUMENTS,
        A.BUILD_UNITS,
        A.CATALOG_DOCUMENTS,
        A.TEST_COVERAGE,
        A.TEST_COVERAGE_HANDOFF,
        A.GENERATED_DFD,
        A.GENERATED_THREAT_MODEL,
        A.GENERATED_MODEL_EVIDENCE,
        A.GENERATED_MODEL_VIEWS,
        A.GENERATED_TM7,
        A.GENERATED_OTM,
        A.GENERATED_THREAT_SARIF,
        A.THREAT_MODEL_DOCUMENTS,
        A.THREAT_MODEL_OBSERVATIONS,
        A.TREE_SITTER_AST,
        A.TREE_SITTER_CFG,
        A.TREE_SITTER_COVERAGE,
        A.TREE_SITTER_NODE_SHARDS,
        A.GENERATED_SOURCE_BACKING,
    )


SOURCE_CONTEXT_INDEX_NAMES = frozenset({
    # Logical index families (excluding raw build/history producer-only shards)
    "source",
    "analysis",
    "graph",
    "observations",
    "triage",
    "links",
    "precomputed",
    "components",
    "documents",
    "artifacts",
    "build_security",
    "compiled",
    "evidence",
    "tags",
    "priority",
    "inventory",
    "debug_symbols",
    "binary",
    "standards",
    "component-classification",
    "applicability",
    "validation-work",
    "control-result",
    "finding-package",
    # Concrete SQLite index shard names across source/context producers
    "source_files",
    "declaration_symbols",
    "target_documents",
    "build_units",
    "analysis_plan",
    "ci_observations",
    "ci_findings",
    "history_signals",
    "change_context",
    "build_actions",
    "jvm_build_actions",
    "sanitizer_build_index",
    "tree_sitter_ast",
    "ast_nodes",
    "cfg",
    "coverage",
    "symbols",
    "binary_symbols",
    "infer_observations",
    "blocked_branches",
    "clangd_symbols",
    "svf_alias_sets",
    "alias_sets",
    "code_graph_facts",
    "code_graph",
    "alternate_cpg_index",
    "alternate_cpg",
    "normalized_symbols",
    "codeql_observations",
    "static_tool_observations",
    "clang_static_observations",
    "archive_members",
    "artifact_relationships",
    "artifact_security_observations",
    "binary_functions",
    "test_coverage",
    "profile_data",
    "build_graph",
    "clang_ast",
    "llvm_ir",
    "cbmc_results",
    "esbmc_results",
    "dependency_context",
    "priority_items",
    "tag_assignments",
    "security_tags",
    "threat_model_observations",
    "threat_model",
    "owasp_workbench",
    "cross_domain_links",
    "precomputed_products",
    "dataset_inventory",
    "document_navigation",
})

SOURCE_CONTEXT_TIMEOUT_MS = 30_000


def source_context_core(run_root: Path, manifest: Mapping[str, Any] | Path | None = None, *,
                        limits: Any = None, log: Any = None) -> RetrievalCore:
    """Open a ``RetrievalCore`` scoped to the declared source-context index shards."""
    from appsec_review.retrieval.core import RetrievalCore, RetrievalLimits
    from appsec_review.storage.validation import validation_scope
    resolved_root = Path(run_root).resolve()
    allowed_jobs = {item.job for item in source_context_artifacts()}

    def selected(shard: Mapping[str, Any]) -> bool:
        producer = shard.get("producer", {}).get("job")
        if producer is not None and producer not in allowed_jobs:
            return False
        return shard["name"] in SOURCE_CONTEXT_INDEX_NAMES

    manifest_path: Path | None = None
    manifest_sha256: str | None = None
    if isinstance(manifest, Path):
        manifest_path = manifest
    elif isinstance(manifest, Mapping) and "path" in manifest:
        manifest_path = resolved_root / str(manifest["path"])
        manifest_sha256 = str(manifest["sha256"]) if "sha256" in manifest else None

    effective_limits = limits if limits is not None else RetrievalLimits(timeout_ms=SOURCE_CONTEXT_TIMEOUT_MS)
    from appsec_review.storage.validation import current_validation

    outer = current_validation(resolved_root)
    snap = outer.snapshot.copy() if (outer is not None and outer.snapshot is not None) else None
    with validation_scope(resolved_root, snapshot=snap) as scoped:
        return RetrievalCore(resolved_root.parent, resolved_root.name,
                             manifest_path=manifest_path,
                             manifest_sha256=manifest_sha256,
                             shard_filter=selected,
                             limits=effective_limits, log=log,
                             snapshot=scoped.snapshot)
