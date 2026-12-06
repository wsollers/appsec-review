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
    root = Path(run_root).resolve()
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
    return {"path": rel_path, "sha256": file_sha256(resolved)}


def resolve_bound(run_root: Path, reference: Mapping[str, Any]) -> Path:
    """The file a reference names, after proving it is a regular run-owned file with that hash."""
    root = Path(run_root).resolve()
    name = reference.get("path")
    digest = reference.get("sha256")
    if not isinstance(name, str) or not isinstance(digest, str):
        raise IntegrityError("artifact reference is malformed")
    pure = PurePosixPath(name)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise IntegrityError(f"run-owned artifact is outside the run: {name}")
    current = root
    for index, part in enumerate(pure.parts):
        current = current / part
        if current.is_symlink() and not _is_canonical_current_symlink(current, pure.parts, index):
            raise IntegrityError(f"run-owned artifact is a symbolic link: {name}")
    resolved = current.resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise IntegrityError(f"run-owned artifact is missing or outside the run: {name}")
    if file_sha256(resolved) != digest:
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
        A.SOURCE_FILES_INDEX,
        A.DECLARATION_SYMBOLS_INDEX,
        A.TARGET_DOCUMENTS_INDEX,
        A.TREE_SITTER_AST_INDEX,
        A.TREE_SITTER_COVERAGE,
        A.CLANG_AST_INDEX,
        A.LLVM_IR_INDEX,
        A.BINARY_SYMBOLS_INDEX,
        A.INFER_OBSERVATIONS_INDEX,
        A.CPP_BLOCKED_BRANCHES,
        A.CLANGD_SYMBOLS_INDEX,
        A.CLANGD_COVERAGE,
        A.SVF_ALIAS_SETS_INDEX,
        A.SVF_ALIAS_SCOPE_COVERAGE,
        A.CODE_GRAPH_FACTS_INDEX,
        A.ALTERNATE_CPG_INDEX,
        A.NORMALIZED_SYMBOLS_INDEX,
        A.CODEQL_OBSERVATIONS_INDEX,
        A.STATIC_TOOL_OBSERVATIONS_INDEX,
        A.CLANG_STATIC_OBSERVATIONS_INDEX,
        A.CLANG_STATIC_SCOPE_COVERAGE,
        A.CPG_GRAPH_COVERAGE,
        A.CPG_SCOPE_COVERAGE,
        A.CI_OBSERVATIONS_INDEX,
        A.CI_FINDINGS_INDEX,
        A.ARTIFACT_SECURITY_OBSERVATIONS_INDEX,
        A.BINARY_FUNCTIONS_INDEX,
        A.DEPENDENCY_CONTEXT,
        A.PRIORITY_ITEMS_INDEX,
        A.TAG_ASSIGNMENTS_INDEX,
        A.THREAT_MODEL_OBSERVATIONS_INDEX,
        A.CROSS_DOMAIN_LINKS_INDEX,
        A.PRECOMPUTED_PRODUCTS_INDEX,
        A.INDEX_MANIFEST,
    )


SOURCE_CONTEXT_INDEX_NAMES = frozenset({
    "source", "analysis", "graph", "observations", "triage", "links", "precomputed",
    "source_files", "declaration_symbols", "target_documents", "tree_sitter_ast",
    "clang_ast", "llvm_ir", "binary_symbols", "infer_observations", "clangd_symbols",
    "svf_alias_sets", "code_graph_facts", "alternate_cpg_index", "normalized_symbols",
    "codeql_observations", "static_tool_observations", "clang_static_observations",
    "ci_observations", "ci_findings", "artifact_security_observations", "binary_functions",
    "dependency_context", "priority_items", "tag_assignments", "threat_model_observations",
    "cross_domain_links", "precomputed_products",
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
    with validation_scope(resolved_root):
        return RetrievalCore(resolved_root.parent, resolved_root.name,
                             manifest_path=manifest_path,
                             manifest_sha256=manifest_sha256,
                             shard_filter=selected,
                             limits=effective_limits, log=log)
