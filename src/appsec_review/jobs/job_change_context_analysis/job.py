from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing, nullcontext
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from appsec_review.container_runtime import ContainerExecutor, load_catalog
from appsec_review.jobs.job_source_history_analysis import load_accepted_history
from appsec_review.jobs.job_source_history_analysis import signals as history_signals
from appsec_review.jobs.job_source_history_analysis.git import (
    _PROTECTED_CONFIG, GitLimits, GitRunner, parse_log, parse_log_stream, run_git_indexed,
)
from appsec_review.jobs.job_source_history_analysis.sources import GitSource
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.jobs.source_lanes import (
    map_commits, per_source, source_identity, source_key, source_of,
)
from appsec_review.storage import atomic as _storage_atomic
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage import validation as _storage_validation
from appsec_review.storage.validation import (
    ValidationContext,
    current_validation,
    observed_digest,
    validation_scope,
    verified_digest,
)

from . import metrics as change_metrics
from .attribution import (
    ATTRIBUTION_IDENTITY, callable_span_support, function_spans, innermost_function, parse_blame_commits,
    parse_blame_lines, parse_old_hunks,
)
from .settings import ChangeContextSettings, parse_settings
from .sources import (
    deployments_from_export, identity_hash, load_export, normalize_review_record, organization_from_export,
    review_records_from_export,
)
from appsec_review.indexing.store import accepted_handoff, gap_reason_text
from appsec_review.jobs.artifacts import (
    BUILD_UNITS, CATALOG_DOCUMENTS, CHANGE_CONTEXT, CHANGE_CONTEXT_DOCUMENTS,
    CHANGE_CONTEXT_TOOL_IO, CHANGE_OPERATOR_EXPORTS, COMPONENTS, DECLARATION_SYMBOLS,
    GENERATED_SOURCE_BACKING, HISTORY_DOCUMENTS, HISTORY_SIGNALS, HISTORY_TOOL_IO,
    RAW_GIT_HISTORY, SOURCE_FILES, TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS, TREE_SITTER_ACCEPTANCE, TREE_SITTER_AST, TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS, TREE_SITTER_TOOL_IO,
)
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess

OPERATOR_EXPORTS = CHANGE_OPERATOR_EXPORTS
PRODUCES = (CHANGE_CONTEXT, CHANGE_CONTEXT_DOCUMENTS, CHANGE_OPERATOR_EXPORTS, CHANGE_CONTEXT_TOOL_IO)
CONSUMES = (
    TARGET_ARTIFACT_INPUTS, SOURCE_FILES, DECLARATION_SYMBOLS,
    COMPONENTS, TARGET_DOCUMENTS, BUILD_UNITS, CATALOG_DOCUMENTS,
    HISTORY_SIGNALS, HISTORY_DOCUMENTS, RAW_GIT_HISTORY, HISTORY_TOOL_IO,
    TREE_SITTER_AST, TREE_SITTER_COVERAGE, TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_ACCEPTANCE, GENERATED_SOURCE_BACKING, TREE_SITTER_TOOL_IO,
)


SCHEMA = "appsec-review/change-context-analysis/1"
PRODUCER = "job_change_context_analysis"
SHARD_ID = "change-context"
FIX_ON_FIX_MAX_HUNKS = 200
AUTHORITY = "change-context priorities order review work; they are never vulnerability findings or evidence"
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "load": ("accepted_history", "external_sources"),
    "attribute": ("line_attribution", "fix_on_fix"),
    "analyze": ("change_signals", "unit_signals", "rank"),
    "publish": ("index_change_context", "publish_handoff"),
}
SKIPPED = {"SKIPPED_NA", "SKIPPED_POLICY"}
ExecutorFactory = Callable[[UnitContext], ContainerExecutor]


_HEX64_CHARS = frozenset("0123456789abcdef")
_ORIG_ATOMIC_SHA = _storage_atomic.file_sha256
_ORIG_STORE_ACCEPTED_HANDOFF = accepted_handoff
_DEFAULT_GIT_RUNNER = GitRunner


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64_CHARS


def _run_validation_scope(root: Path | None):
    if not isinstance(root, Path):
        return nullcontext()
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _wrap_unit_validation_scope(fn: Callable[[UnitContext], Mapping[str, Any]]) -> Callable[[UnitContext], Mapping[str, Any]]:
    def _wrapped(unit: UnitContext) -> Mapping[str, Any]:
        run_root = getattr(getattr(unit, "job", None), "run_root", None)
        with _run_validation_scope(run_root):
            return fn(unit)
    return _wrapped


def _is_within_validation_root(validation: ValidationContext, path: Path) -> bool:
    real = os.path.realpath(path)
    return real != validation._run_root_real and real.startswith(validation._run_root_prefix)


def _resolve_active_validation(path: Path, run_root: Path | None = None) -> tuple[Path, ValidationContext] | None:
    if run_root is not None:
        val = current_validation(run_root)
        if val is not None and _is_within_validation_root(val, path):
            return val.run_root, val
        return None
    val = _storage_validation._ACTIVE.get()
    if val is not None and _is_within_validation_root(val, path):
        return val.run_root, val
    return None


def _evict_validation_entry(
    validation: ValidationContext,
    real_path: Path,
    *aliases: tuple[int, int, int, int, int],
) -> None:
    for alias in aliases:
        validation.aliases.pop(alias, None)
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    try:
        rel_posix = real_path.relative_to(validation.run_root).as_posix()
        for akey in [k for k in validation.admitted if k[0] == rel_posix]:
            validation.admitted.pop(akey, None)
    except ValueError:
        pass
    validation.records[("cc-bypass-snapshot", str(real_path))] = True
    for rkey in [
        k for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest", "accepted-handoff", "resolved-job-settings"}
    ]:
        validation.records.pop(rkey, None)


def _sync_validation_guard(
    validation: ValidationContext,
    path: Path,
) -> tuple[Path, os.stat_result, tuple[int, int, int, int, int], int, tuple[int, int, int, int, int, int], bool]:
    real_path = Path(os.path.realpath(path))
    st = path.stat()
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    mode_val = stat.S_IMODE(st.st_mode)
    guard = (*alias, mode_val)
    path_key = ("cc-path-guard", str(real_path))
    ino_key = ("cc-ino-guard", f"{st.st_dev}:{st.st_ino}")
    prev_path = validation.records.get(path_key)
    prev_ino = validation.records.get(ino_key)
    evicted = False
    if prev_path is not None and prev_path != guard:
        _evict_validation_entry(validation, real_path, alias, prev_path[:5])
        evicted = True
    if prev_ino is not None and prev_ino != guard:
        _evict_validation_entry(validation, real_path, alias, prev_ino[:5])
        evicted = True
    bypass_snapshot = bool(
        evicted
        or validation.records.get(("cc-bypass-snapshot", str(real_path)))
        or (validation.snapshot is not None and (mode_val & 0o222) != 0)
    )
    return real_path, st, alias, mode_val, guard, bypass_snapshot


def _record_validation_guard(
    validation: ValidationContext,
    real_path: Path,
    st: os.stat_result,
    guard: tuple[int, int, int, int, int, int],
) -> None:
    validation.records[("cc-path-guard", str(real_path))] = guard
    validation.records[("cc-ino-guard", f"{st.st_dev}:{st.st_ino}")] = guard


def _compute_file_sha256(path: Path) -> str:
    if file_sha256 is not _ORIG_ATOMIC_SHA:
        return file_sha256(path)
    return _storage_atomic.file_sha256(path)


def _has_custom_sha256() -> bool:
    return (
        file_sha256 is not _ORIG_ATOMIC_SHA
        or _storage_atomic.file_sha256 is not _storage_validation.file_sha256
    )


def _observed_file_digest(run_root: Path | None, path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        return _compute_file_sha256(path)
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        return _compute_file_sha256(path)
    eff_root, validation = resolved_ctx
    with validation.lock:
        real_path, st, alias, _mode_val, guard, bypass_snapshot = _sync_validation_guard(validation, path)
        cached = validation.aliases.get(alias)
        if cached is not None:
            validation.hashes[(real_path, cached)] = cached
            _record_validation_guard(validation, real_path, st, guard)
            return cached
        if not bypass_snapshot and not _has_custom_sha256():
            digest = observed_digest(eff_root, path)
        else:
            digest = _compute_file_sha256(path)
        cur = path.stat()
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if cur_alias == alias and cur_mode == guard[5]:
            validation.aliases[alias] = digest
            validation.hashes[(real_path, digest)] = digest
            _record_validation_guard(validation, real_path, cur, guard)
        return digest


def _verified_file_digest(
    run_root: Path | None,
    path: Path,
    expected: str,
    *,
    error_message: str = "change context artifact identity mismatch",
) -> str:
    if not _is_hex64(expected) or path.is_symlink() or not path.is_file():
        raise ValueError(error_message)
    resolved_ctx = _resolve_active_validation(path, run_root)
    if resolved_ctx is None:
        actual = _compute_file_sha256(path)
        if actual != expected:
            raise ValueError(error_message)
        return actual
    eff_root, validation = resolved_ctx
    with validation.lock:
        real_path, st, alias, _mode_val, guard, bypass_snapshot = _sync_validation_guard(validation, path)
        hkey = (real_path, expected)
        if hkey in validation.hashes:
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        cached_alias = validation.aliases.get(alias)
        if cached_alias is not None:
            if cached_alias != expected:
                raise ValueError(error_message)
            validation.hashes[hkey] = expected
            _record_validation_guard(validation, real_path, st, guard)
            return expected
        if not bypass_snapshot and not _has_custom_sha256():
            try:
                digest = verified_digest(eff_root, path, expected)
            except ValueError as exc:
                raise ValueError(error_message) from exc
        else:
            digest = _compute_file_sha256(path)
            if digest != expected:
                raise ValueError(error_message)
        cur = path.stat()
        cur_alias = (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns)
        cur_mode = stat.S_IMODE(cur.st_mode)
        if cur_alias == alias and cur_mode == guard[5]:
            validation.aliases[alias] = digest
            validation.hashes[hkey] = digest
            _record_validation_guard(validation, real_path, cur, guard)
        return digest


def _sync_manifest_shard_guards(run_root: Path, indexes: Iterable[IndexIdentity | Mapping[str, Any]]) -> None:
    val = current_validation(run_root)
    if val is None:
        return
    resolved_root = run_root.resolve()
    with val.lock:
        for item in indexes:
            rel = item.relative_path if isinstance(item, IndexIdentity) else str(item.get("relative_path", ""))
            expected = item.sha256 if isinstance(item, IndexIdentity) else str(item.get("sha256", ""))
            if not rel:
                continue
            cand = (resolved_root / rel).resolve()
            if resolved_root in cand.parents and cand.is_file():
                _verified_file_digest(resolved_root, cand, expected, error_message="target evidence integrity mismatch")


def _rel(run_root: Path, path: Path) -> str:
    return path.resolve().relative_to(run_root.resolve()).as_posix()


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": _rel(run_root, path), "sha256": _observed_file_digest(run_root, path), "size_bytes": path.stat().st_size}


def _lane_tag(unit: UnitContext) -> str:
    return unit.unit_root.name if unit.unit_root.parent.name == "sources" else ""


def _write(unit: UnitContext, name: str, value: Any) -> dict[str, Any]:
    lane = _lane_tag(unit)
    if not lane and unit.unit_id == "publish.publish_handoff" and name == "change-context.json":
        filename = name
    else:
        prefix = f"{lane}-{unit.unit_id.replace('.', '-')}" if lane else unit.unit_id.replace(".", "-")
        filename = f"{prefix}-{name}"
    path = unit.job.write_json(CHANGE_CONTEXT_DOCUMENTS, filename, value)
    return _artifact(unit.job.run_root, path)


def _combine_change_context_indexes(unit: UnitContext, output: Mapping[str, Any]) -> Mapping[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        job_id = unit.job.config.job_id
        indexes = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                   for item in upstream["indexes"] if item.get("producer", {}).get("job") != job_id]
        indexes.extend(IndexIdentity(**{**value["index_identity"],
                                        "gaps": tuple(value["index_identity"].get("gaps", ()))})
                       for value in output["by_source"].values())
        path = unit.job.output_file(CHANGE_CONTEXT_DOCUMENTS, "index-manifest.json")
        write_manifest(path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                       target_root=(unit.job.target_root or Path()).resolve(), indexes=indexes,
                       upstream_manifests=({"path": _rel(unit.job.run_root, upstream_path),
                                            "sha256": upstream_sha},))
        digest = _observed_file_digest(unit.job.run_root, path)
        _sync_manifest_shard_guards(unit.job.run_root, indexes)
        load_verified_manifest(unit.job.run_root, path, digest)
        return {"manifest": {"path": _rel(unit.job.run_root, path), "sha256": digest, "size_bytes": path.stat().st_size}}


def _verified_run_path(run_root: Path, identity: Mapping[str, Any]) -> Path:
    candidate = run_root / str(identity.get("path", ""))
    path = candidate.resolve()
    if run_root.resolve() not in path.parents or candidate.is_symlink() or not path.is_file():
        raise ValueError("change context artifact identity mismatch")
    _verified_file_digest(run_root, path, str(identity.get("sha256") or ""),
                          error_message="change context artifact identity mismatch")
    return path


def _read_bytes(run_root: Path, identity: Mapping[str, Any]) -> bytes:
    return _verified_run_path(run_root, identity).read_bytes()


def _read(run_root: Path, identity: Mapping[str, Any]) -> Any:
    return json.loads(_read_bytes(run_root, identity).decode("utf-8"))


def _handoff_control_stamp(run_root: Path, job_id: str) -> tuple[Any, ...]:
    from appsec_review.runtime.artifacts import completed_instances

    resolved_root = Path(run_root).resolve()
    stamps: list[Any] = []
    for inst, cur_dir, _st in completed_instances(resolved_root, job_id):
        cur_resolved = Path(cur_dir).resolve()
        for fname in ("status.json", "result.json", "claim.json"):
            fp = cur_resolved / fname
            if fp.is_file():
                s = fp.stat()
                stamps.append((inst, fname, s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, stat.S_IMODE(s.st_mode)))
    latest_path = resolved_root / "data" / "jobs" / job_id / "latest.json"
    if latest_path.is_file():
        ls = latest_path.stat()
        stamps.append(("latest", ls.st_dev, ls.st_ino, ls.st_size, ls.st_mtime_ns, ls.st_ctime_ns))
    return tuple(stamps)


def _cached_store_handoff(run_root: Path, job_id: str) -> Any:
    if accepted_handoff is not _ORIG_STORE_ACCEPTED_HANDOFF:
        return accepted_handoff(run_root, job_id)
    val = current_validation(Path(run_root))
    if val is None:
        return accepted_handoff(run_root, job_id)
    stamp = _handoff_control_stamp(run_root, job_id)
    rkey = ("accepted-handoff", job_id, "")
    with val.lock:
        cached = val.records.get(rkey)
        if cached is not None and cached[0] == stamp:
            return cached[1]
    result = accepted_handoff(run_root, job_id)
    with val.lock:
        if _handoff_control_stamp(run_root, job_id) == stamp:
            val.records[rkey] = (stamp, result)
    return result


def _accepted_handoff(run_root: Path, job_id: str, *, required: bool) -> tuple[Mapping[str, Any], str] | None:
    accepted = _cached_store_handoff(run_root, job_id)
    if accepted is None:
        if required:
            raise ValueError(f"accepted upstream output is unavailable: {job_id}")
        return None
    if hasattr(accepted, "as_tuple"):
        return accepted.as_tuple()
    return accepted.handoff, accepted.sha256


_DEFAULT_ACCEPTED_HANDOFF_FN = _accepted_handoff


def _is_handoff_patched() -> bool:
    return (
        _accepted_handoff is not _DEFAULT_ACCEPTED_HANDOFF_FN
        or accepted_handoff is not _ORIG_STORE_ACCEPTED_HANDOFF
    )


def _accepted_outputs(run_root: Path, handoff: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return the full unit outputs of an accepted attempt, verified through its handoff."""
    result_path = str(handoff.get("resolving_paths", {}).get("result", ""))
    if result_path:
        entry = next((item for item in handoff.get("artifacts", ()) if item.get("path") == result_path), None)
        if entry is not None:
            return _read(run_root, entry)["outputs"]
        candidate = (run_root / result_path).resolve()
        if run_root.resolve() in candidate.parents and candidate.is_file():
            return json.loads(candidate.read_text(encoding="utf-8"))["outputs"]
    if isinstance(handoff.get("outputs"), Mapping) and handoff["outputs"]:
        return handoff["outputs"]
    raise ValueError("accepted handoff does not pin its result")


def _lang_family(language: str) -> str:
    if language in {"C", "C++", "C/C++"}:
        return "c-family"
    if language in {"JavaScript", "TypeScript", "TSX"}:
        return "js-family"
    return language


def _wanted_language_families(
    callable_selected: Sequence[str],
    eligible: Mapping[str, Mapping[str, Any]],
) -> frozenset[str] | None:
    families: set[str] = set()
    for path in callable_selected:
        lang = eligible.get(path, {}).get("language")
        if not isinstance(lang, str) or not lang:
            return None
        families.add(_lang_family(lang))
    return frozenset(families)


def _iter_tree_sitter_lines(
    run_root: Path,
    accepted_tree: Mapping[str, Any],
    *,
    wanted_families: frozenset[str] | None = None,
) -> Iterator[bytes]:
    from appsec_review.storage.shared import safe_path, verify_reference
    for value in accepted_tree.get("dispositions", ()):
        if isinstance(value, Mapping) and isinstance(value.get("artifact"), Mapping):
            disp_lang = value.get("language")
            if (
                wanted_families is not None
                and isinstance(disp_lang, str)
                and disp_lang
                and _lang_family(disp_lang) not in wanted_families
            ):
                continue
            shard_artifact = value["artifact"]
            rel = str(shard_artifact.get("path", ""))
            expected = str(shard_artifact.get("sha256", ""))
            if rel and expected:
                checked_path = safe_path(run_root, rel)
                if checked_path.is_file():
                    _verified_file_digest(
                        run_root,
                        checked_path,
                        expected,
                        error_message=f"shared artifact integrity mismatch: {rel}",
                    )
            with verify_reference(run_root, shard_artifact).open("rb") as handle:
                yield from handle


def _upstream_resolved_config_sha(run_root: Path, job_id: str) -> str | None:
    if _is_handoff_patched():
        accepted = _accepted_handoff(run_root, job_id, required=False)
        return (
            str(accepted[0].get("resolved_config_sha256"))
            if accepted is not None and isinstance(accepted[0], Mapping) and accepted[0].get("resolved_config_sha256")
            else None
        )
    from appsec_review.runtime.artifacts import completed_instances

    resolved_root = Path(run_root).resolve()
    instances = completed_instances(resolved_root, job_id)
    if instances:
        _inst, cur_dir_raw, status_doc = next((item for item in instances if item[0] == "default"), instances[0])
        if isinstance(status_doc, Mapping) and status_doc.get("resolved_config_sha256"):
            return str(status_doc["resolved_config_sha256"])
        claim_path = Path(cur_dir_raw).resolve() / "claim.json"
        if claim_path.is_file():
            try:
                claim_doc = json.loads(claim_path.read_text(encoding="utf-8"))
                if isinstance(claim_doc, Mapping) and claim_doc.get("resolved_config_sha256"):
                    return str(claim_doc["resolved_config_sha256"])
            except (OSError, ValueError):
                pass
        return None
    if (resolved_root / "data" / "jobs" / job_id / "latest.json").is_file():
        accepted = _accepted_handoff(run_root, job_id, required=False)
        if accepted is not None and isinstance(accepted[0], Mapping) and accepted[0].get("resolved_config_sha256"):
            return str(accepted[0]["resolved_config_sha256"])
    return None


def _resolved_job_settings(run_root: Path, job_id: str, repository_root: Path | None = None) -> Mapping[str, Any]:
    """Read another job's settings from the run-owned, hash-verified resolved configuration."""
    from appsec_review.runtime.configuration import configuration_snapshot
    config_sha = _upstream_resolved_config_sha(run_root, job_id)
    configuration = run_root / "data" / "configuration"
    manifest_path = configuration / "manifest.json"
    resolved_path = configuration / "resolved.json"
    val = current_validation(run_root)
    if isinstance(config_sha, str) and config_sha:
        if val is not None and manifest_path.is_file() and resolved_path.is_file():
            rkey = ("resolved-job-settings", config_sha, job_id)
            with val.lock:
                if rkey in val.records:
                    _verified_file_digest(run_root, resolved_path, config_sha,
                                          error_message="configuration snapshot hash mismatch")
                    return val.records[rkey]
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if config_sha == manifest.get("resolved_sha256") and manifest.get("schema") is None:
                _verified_file_digest(run_root, resolved_path, config_sha,
                                      error_message="configuration snapshot hash mismatch")
                settings = json.loads(resolved_path.read_text(encoding="utf-8"))["jobs"][job_id]["settings"]
                if val is not None:
                    with val.lock:
                        val.records[("resolved-job-settings", config_sha, job_id)] = settings
                return settings
        snapshot = configuration_snapshot(run_root, config_sha)
        settings = snapshot.document["jobs"][job_id]["settings"]
        if val is not None:
            with val.lock:
                val.records[("resolved-job-settings", config_sha, job_id)] = settings
        return settings
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_sha = str(manifest.get("resolved_sha256") or "")
        _verified_file_digest(run_root, resolved_path, expected_sha,
                              error_message="configuration snapshot hash mismatch")
        settings = json.loads(resolved_path.read_text(encoding="utf-8"))["jobs"][job_id]["settings"]
        if val is not None and expected_sha:
            with val.lock:
                val.records[("resolved-job-settings", expected_sha, job_id)] = settings
        return settings
    if repository_root is not None:
        from appsec_review.config import load_config
        return load_config(repository_root).job(job_id).settings
    raise ValueError("configuration snapshot manifest is unavailable")


def _load_catalog(run_root: Path) -> dict[str, Any]:
    catalog = load_accepted_catalog(run_root)
    return {"source_fingerprint": catalog["source_fingerprint"],
            "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
            "components": [{"component_id": item["component_id"], "root": item.get("root") or "."}
                           for item in catalog.get("components", ())]}


def _settings(context) -> ChangeContextSettings:
    return parse_settings(context.config.settings)


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("change context topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"change context task order mismatch: {step}")
    settings = _settings(context)
    for pattern in (*settings.test_association.test_patterns, *settings.test_association.contract_patterns):
        change_metrics.glob_regex(pattern)


def _status(gaps: list[str]) -> str:
    return "PARTIAL" if gaps else "SUCCEEDED"


def _source_status(gaps: list[str], available: bool) -> str:
    return "unavailable" if not available else "partial" if gaps else "complete"


def _load_accepted_tree_sitter_publication(
    run_root: Path,
    *,
    need_document: bool,
) -> tuple[bool, Mapping[str, Any] | None]:
    """Check whether ``job_tree_sitter_ast`` is accepted and load ``accepted-tree-sitter-ast.json`` without hashing shards."""
    if _is_handoff_patched():
        tree = _accepted_handoff(run_root, "job_tree_sitter_ast", required=False)
        if tree is None:
            return False, None
        if not need_document:
            return True, None
        published_tree = tree[0].get("outputs", {}).get("acceptance.publish_handoff", {})
        if isinstance(published_tree, Mapping) and isinstance(published_tree.get("artifact"), Mapping):
            return True, _read(run_root, published_tree["artifact"])
        resolved_trees = resolve_artifact_inputs(run_root, TREE_SITTER_ACCEPTANCE)
        chosen_tree = next(
            (item for item in resolved_trees if item.path.name == "accepted-tree-sitter-ast.json"),
            resolved_trees[0] if resolved_trees else None,
        )
        if chosen_tree is None:
            raise ValueError("accepted Tree-sitter AST document is unavailable")
        return True, _read(run_root, _artifact(run_root, chosen_tree.path))

    from appsec_review.runtime.artifacts import completed_instances

    resolved_root = Path(run_root).resolve()
    instances = completed_instances(resolved_root, "job_tree_sitter_ast")
    if instances:
        if not need_document:
            return True, None
        _inst, cur_dir_raw, _status_doc = next((item for item in instances if item[0] == "default"), instances[0])
        result_path = Path(cur_dir_raw).resolve() / "result.json"
        if result_path.is_file():
            _observed_file_digest(run_root, result_path)
            res_doc = json.loads(result_path.read_text(encoding="utf-8"))
            published_tree = (res_doc.get("outputs") or {}).get("acceptance.publish_handoff", {})
            if isinstance(published_tree, Mapping) and isinstance(published_tree.get("artifact"), Mapping):
                return True, _read(run_root, published_tree["artifact"])
        resolved_trees = resolve_artifact_inputs(run_root, TREE_SITTER_ACCEPTANCE)
        chosen_tree = next(
            (item for item in resolved_trees if item.path.name == "accepted-tree-sitter-ast.json"),
            resolved_trees[0] if resolved_trees else None,
        )
        if chosen_tree is None:
            raise ValueError("accepted Tree-sitter AST document is unavailable")
        return True, _read(run_root, _artifact(run_root, chosen_tree.path))

    if (resolved_root / "data" / "jobs" / "job_tree_sitter_ast" / "latest.json").is_file():
        tree = _accepted_handoff(run_root, "job_tree_sitter_ast", required=False)
        if tree is None:
            return False, None
        if not need_document:
            return True, None
        published_tree = tree[0].get("outputs", {}).get("acceptance.publish_handoff", {})
        if isinstance(published_tree, Mapping) and isinstance(published_tree.get("artifact"), Mapping):
            return True, _read(run_root, published_tree["artifact"])
        raise ValueError("accepted Tree-sitter AST document is unavailable")
    return False, None


def _load_verified_upstream_blames(
    unit: UnitContext,
    *,
    executor_factory: ExecutorFactory | None,
    snapshot_commit: Any,
    selected: Sequence[str],
) -> dict[str, bytes]:
    """Reuse SHA-256-verified ``git blame`` porcelain outputs from accepted ``HISTORY_TOOL_IO``."""
    if (
        GitRunner is not _DEFAULT_GIT_RUNNER
        or not isinstance(snapshot_commit, str)
        or not snapshot_commit
        or not selected
    ):
        return {}
    run_root = unit.job.run_root
    inputs = (
        unit.job.inputs(HISTORY_TOOL_IO)
        if hasattr(unit.job, "inputs")
        else resolve_artifact_inputs(run_root, HISTORY_TOOL_IO)
    )
    if not inputs:
        return {}
    lane = _lane_tag(unit) or "default"
    path_prefix = str(source_of(unit).get("root", ".") or ".")
    head_rel = f"analyze_blame_age/{lane}/gitdir/HEAD"
    exec_prefix = f"analyze_blame_age/{lane}/executions/"
    expected_argv_prefix = (*_PROTECTED_CONFIG, "--no-pager", "blame", "--porcelain", "-w", "--no-progress", "HEAD", "--")
    wanted_set = set(selected)

    by_instance: dict[str, dict[str, Any]] = {}
    for item in inputs:
        by_instance.setdefault(item.instance, {})[item.relative_path] = item

    reused: dict[str, bytes] = {}
    resolved_root = run_root.resolve()
    for _inst, by_rel in sorted(by_instance.items()):
        head_item = by_rel.get(head_rel)
        if head_item is None or not head_item.path.is_file():
            continue
        _observed_file_digest(run_root, head_item.path)
        if head_item.path.read_text(encoding="ascii").strip() != snapshot_commit:
            continue
        for rel, item in sorted(by_rel.items()):
            if not (rel.startswith(exec_prefix) and rel.endswith("/execution.json")):
                continue
            stdout_rel = rel[:-len("execution.json")] + "raw/stdout.bin"
            stdout_item = by_rel.get(stdout_rel)
            if stdout_item is None:
                continue
            _observed_file_digest(run_root, item.path)
            receipt = json.loads(item.path.read_text(encoding="utf-8"))
            if (
                not isinstance(receipt, Mapping)
                or receipt.get("schema") != "appsec-review/container-execution/1"
                or receipt.get("tool_id") != "tool-git"
                or receipt.get("exit_code") != 0
                or receipt.get("timed_out")
                or receipt.get("oom_killed")
                or receipt.get("stdout_truncated")
                or receipt.get("file_size_limit_reached")
            ):
                continue
            argv = tuple(receipt.get("argv") or ())
            if len(argv) != len(expected_argv_prefix) + 2 or argv[1:-1] != expected_argv_prefix:
                continue
            git_path = str(argv[-1])
            target_rel = git_path if path_prefix == "." else f"{path_prefix}/{git_path}"
            if target_rel not in wanted_set or target_rel in reused:
                continue
            receipt_stdout = str(receipt.get("stdout_path") or "")
            expected_stdout_sha = str(receipt.get("stdout_sha256") or "")
            if not receipt_stdout:
                continue
            receipt_resolved = (resolved_root / receipt_stdout).resolve()
            if resolved_root not in receipt_resolved.parents or stdout_item.path.resolve() != receipt_resolved:
                continue
            _verified_file_digest(
                run_root,
                stdout_item.path,
                expected_stdout_sha,
                error_message="change context artifact identity mismatch",
            )
            reused[target_rel] = stdout_item.path.read_bytes()
    return reused


def build_job(*, executor_factory: ExecutorFactory | None = None) -> Job:
    def factory(unit: UnitContext) -> ContainerExecutor:
        return executor_factory(unit) if executor_factory is not None else ContainerExecutor(
            load_catalog(unit.job.repository_root), unit.job.run_root)

    def history(unit: UnitContext) -> Mapping[str, Any]:
        return unit.output("load.accepted_history")

    def git_source(unit: UnitContext) -> GitSource | None:
        value = history(unit).get("git")
        if not value or value.get("decision") != "SUCCEEDED":
            return None
        return GitSource(**{**value, "shallow": tuple(value["shallow"]), "observations": tuple(value["observations"])})

    def runner(unit: UnitContext) -> GitRunner:
        source = git_source(unit)
        assert source is not None
        history_settings = _resolved_job_settings(
            unit.job.run_root, "job_source_history_analysis", unit.job.repository_root,
        )
        limits = GitLimits.from_settings(history_settings["git"])
        lane = _lane_tag(unit) or "default"
        scratch = unit.job.output_dir(CHANGE_CONTEXT_TOOL_IO) / unit.unit_id.replace(".", "_") / lane
        return GitRunner(factory(unit), unit.job.target_root or Path(), scratch, source,
                         limits, path_prefix=source_of(unit).get("root", "."))

    def load_history(unit: UnitContext) -> Mapping[str, Any]:
        _settings(unit.job)
        run_root = unit.job.run_root
        catalog = _load_catalog(run_root)
        if catalog["source_fingerprint"] != unit.job.source_fingerprint:
            raise ValueError("graph target fingerprint does not match the accepted catalog")
        accepted = _accepted_handoff(run_root, "job_source_history_analysis", required=False)
        document = load_accepted_history(run_root) if accepted is not None else None
        if accepted is None or document is None:
            reason = "source_history_unavailable"
            unit.job.events.write("CHANGE_CONTEXT_HISTORY_UNAVAILABLE", reason=reason)
            return {
                "available": False, "reason": reason, "gaps": [], "history_gaps": [],
                "terminal_status": "SKIPPED_NA",
                "history_handoff_sha256": None, "history_identity": None,
                "git": {"decision": "UNAVAILABLE", "reason": reason},
                "source": {}, "review_records": None,
                "components": catalog["components"],
                "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
                "snapshot_commit": None,
            }
        handoff, handoff_sha = accepted
        outputs = _accepted_outputs(run_root, handoff)
        resolved = outputs["resolve_sources.resolve_history_source"]
        if "by_source" not in resolved:
            return load_history_source(unit, catalog, handoff_sha, document, outputs)
        results = {}
        for key, value in resolved["by_source"].items():
            lane_outputs = {name: item["by_source"][key] for name, item in outputs.items()}
            try:
                results[key] = load_history_source(
                    replace(unit, unit_root=unit.unit_root / "sources" / source_key(value["source"])),
                    catalog, handoff_sha, document, lane_outputs)
            except (OSError, ValueError) as exc:
                gap = f"history_source_unavailable:{type(exc).__name__}"
                unit.job.events.write("CHANGE_CONTEXT_SOURCE_UNAVAILABLE", source_id=key, error_type=type(exc).__name__)
                results[key] = {
                    "available": False, "reason": gap, "gaps": [gap], "terminal_status": "PARTIAL",
                    "source": value["source"], "git": value["git"],
                    "history_handoff_sha256": handoff_sha, "history_identity": document["history_identity"],
                }
        gaps = sorted({f"{key}:{gap}" for key, value in results.items() for gap in value.get("gaps", ())})
        return {"by_source": results, "gaps": gaps, "terminal_status": _status(gaps)}

    def load_history_source(unit: UnitContext, catalog: Mapping[str, Any], handoff_sha: str,
                            document: Mapping[str, Any], outputs: Mapping[str, Any]) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        resolved = outputs["resolve_sources.resolve_history_source"]
        git = dict(resolved["git"])
        normalized = outputs["acquire.normalize_changes"]
        source_gaps = [gap_reason_text(g) for g in outputs["publish.publish_handoff"].get("gaps", ())]
        base = {"history_handoff_sha256": handoff_sha, "history_identity": document["history_identity"],
                "history_gaps": source_gaps, "git": git,
                "source": resolved.get("source", {}), "review_records": resolved.get("review_records"),
                "components": catalog["components"], "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
                "snapshot_commit": git.get("snapshot_commit")}
        if git["decision"] != "SUCCEEDED" or "artifact" not in normalized:
            reason = git.get("reason") if git["decision"] != "SUCCEEDED" else "no_bound_history"
            unit.job.events.write("CHANGE_CONTEXT_HISTORY_UNAVAILABLE", reason=reason)
            return {**base, "available": False, "reason": reason,
                    "gaps": source_gaps, "terminal_status": "PARTIAL" if source_gaps else "SKIPPED_NA"}
        eligible = outputs["resolve_sources.bind_snapshot"]["eligible"]
        history_settings = _resolved_job_settings(run_root, "job_source_history_analysis", unit.job.repository_root)
        raw_log = outputs["acquire.git_history"]["raw_log"]
        raw_log_path = _verified_run_path(run_root, raw_log)
        with raw_log_path.open("rb") as raw_log_stream:
            parsed_commits = parse_log_stream(raw_log_stream, max_record_bytes=1 << 24, max_changed_paths=1 << 30)
        commits = map_commits(parsed_commits, resolved.get("source", {}).get("root", "."))
        walked = int(normalized["walked_change_count"])
        lifetime = history_signals.normalize(
            commits[:walked], current_paths=eligible, shallow=(), window_months=None, max_changes=walked,
            bulk_threshold=int(history_settings["bulk_change_file_threshold"]))
        ordinals: dict[str, str] = {}
        for commit in commits[:walked]:
            ordinals.setdefault(str(commit["author_key"]), f"author-{len(ordinals) + 1:04d}")
        roots = history_signals.component_roots(catalog["components"])
        files: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        components: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for change in lifetime["changes"]:
            if change["bulk"]:
                continue
            touched = {entry["current_path"] for entry in change["files"] if entry.get("current_path") in eligible}
            for path in touched:
                files[path][change["author"]] += 1
            for component in {change_metrics.component_of(path, roots) for path in touched} - {None}:
                components[str(component)][change["author"]] += 1
        gaps = list(source_gaps)
        if len(commits) > walked:
            gaps.append("lifetime_history_truncated")
        if git.get("shallow"):
            gaps.append("lifetime_history_shallow")
        lifetime_doc = {
            "schema": "appsec-review/change-context-lifetime/1", "walked_change_count": walked,
            # The oldest commit with a readable date; the gaps name the commits without one.
            "first_commit_time": next((int(commit["commit_time"]) for commit in reversed(commits[:walked])
                                       if commit["commit_time"] is not None), None),
            "files": {path: dict(sorted(value.items())) for path, value in sorted(files.items())},
            "components": {key: dict(sorted(value.items())) for key, value in sorted(components.items())},
            # Pseudonymous keys for organization matching only; never indexed.
            "identities": {ordinal: identity_hash(email) for email, ordinal in sorted(ordinals.items(), key=lambda i: i[1])},
            "gaps": gaps,
        }
        rank_output = outputs.get("analyze.rank", {})
        return {**base, "available": True, "eligible": eligible, "changes": normalized["artifact"],
                "classification": outputs["analyze.classify_changes"].get("artifact"),
                "classification_gaps": [gap_reason_text(g) for g in outputs["analyze.classify_changes"].get("gaps", ())],
                "github": outputs["acquire.github_enrichment"].get("artifact"),
                "github_status": outputs["acquire.github_enrichment"].get("terminal_status"),
                "github_reason": outputs["acquire.github_enrichment"].get("reason"),
                "github_gaps": [gap_reason_text(g) for g in outputs["acquire.github_enrichment"].get("gaps", ())],
                "history_signals": rank_output.get("artifact"), "lifetime": _write(unit, "lifetime.json", lifetime_doc),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def external(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        repository, target = unit.job.repository_root, unit.job.target_root
        sources: dict[str, Any] = {}
        raw_copies: dict[str, Any] = {}

        def keep(name: str, data: bytes | None) -> None:
            if data is not None:
                lane = _lane_tag(unit)
                filename = f"{lane}-{name}.json" if lane else f"{name}.json"
                path = unit.job.write_bytes(CHANGE_OPERATOR_EXPORTS, filename, data)
                raw_copies[name] = _artifact(unit.job.run_root, path)

        review_source = settings.review.source
        reviews, review_gaps = None, []
        if review_source == "none":
            review_gaps = ["review_records_disabled"]
        elif review_source == "export":
            if loaded.get("source", {}).get("source_count", 1) > 1:
                review_gaps = ["review_export_source_ambiguous"]
            else:
                document, data, review_gaps = load_export(repository, target, settings.review.export, "review")
                keep("review", data)
                if document is not None:
                    reviews, review_gaps = review_records_from_export(document)
                    reviews = reviews if not review_gaps else None
        elif loaded.get("review_records"):
            document = _read(unit.job.run_root, loaded["review_records"])
            reviews, review_gaps = review_records_from_export(document)
            reviews = reviews if not review_gaps else None
            review_source = "acquired_export"
        elif not loaded.get("available"):
            review_gaps = ["review_records_unavailable:no_git_history"]
        elif loaded.get("github") is None:
            review_gaps = [f"review_records_unavailable:{loaded.get('github_reason') or 'github_enrichment_missing'}"]
        else:
            facts = _read(unit.job.run_root, loaded["github"])["facts"]
            reviews = {commit: normalize_review_record(value) for commit, value in sorted(facts.items())}
            review_gaps = [f"review_records_partial:{gap}" for gap in loaded.get("github_gaps", ())]
        review_gaps.extend(gap for record in (reviews or {}).values() for gap in record.get("gaps", ()))
        sources["review"] = {"source": review_source, "status": _source_status(review_gaps, reviews is not None),
                             "gaps": sorted(set(review_gaps)), "record_count": len(reviews or {})}
        deployments, deployment_gaps = None, []
        if settings.deployments.export.enabled and loaded.get("source", {}).get("source_count", 1) > 1:
            deployment_gaps = ["deployment_export_source_ambiguous"]
        else:
            document, data, deployment_gaps = load_export(repository, target, settings.deployments.export, "deployment")
            keep("deployment", data)
            if document is not None:
                deployments, deployment_gaps = deployments_from_export(document, settings.deployments.environments)
        sources["deployment"] = {"status": _source_status(deployment_gaps, deployments is not None),
                                 "gaps": deployment_gaps, "event_count": len((deployments or {}).get("events", ())),
                                 "environments": list(settings.deployments.environments)}
        organization, organization_gaps = None, []
        document, data, organization_gaps = load_export(repository, target, settings.organization, "organization")
        keep("organization", data)
        if document is not None:
            organization, organization_gaps = organization_from_export(document)
        sources["organization"] = {"status": _source_status(organization_gaps, organization is not None),
                                   "gaps": organization_gaps, "member_count": len((organization or {}).get("members", {}))}
        zone_name, zone_gaps = settings.schedule.time_zone, []
        if not zone_name:
            zone_gaps = ["time_zone_not_configured"]
        else:
            try:
                ZoneInfo(zone_name)
            except (ZoneInfoNotFoundError, ValueError):
                zone_gaps = ["time_zone_database_unavailable"]
        sources["schedule"] = {"status": "unavailable" if zone_gaps else "complete", "gaps": zone_gaps,
                               "time_zone": zone_name or None}
        sources["test_association"] = {"status": "complete" if settings.test_association.enabled else "unavailable",
                                       "gaps": [] if settings.test_association.enabled else ["test_association_disabled"]}
        document = {"schema": "appsec-review/change-context-sources/1", "sources": sources,
                    "reviews": reviews, "deployments": deployments, "organization": organization}
        gaps = sorted({gap for value in sources.values() for gap in value["gaps"]})
        unit.job.events.write("CHANGE_CONTEXT_SOURCES_LOADED",
                              **{f"{name}_status": value["status"] for name, value in sources.items()})
        return {"artifact": _write(unit, "external-sources.json", document), "raw_exports": raw_copies,
                "sources": sources, "gaps": gaps, "terminal_status": _status(gaps)}

    def attribute_lines(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        if not loaded.get("available"):
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "reason": "no_bound_history"}
        run_root = unit.job.run_root
        eligible = loaded["eligible"]
        ranking = _read(run_root, loaded["history_signals"])["files"] if loaded.get("history_signals") else {}
        candidates = sorted((path for path, value in ranking.items()
                             if value.get("rank_eligibility", "eligible") == "eligible" and
                             eligible.get(path, {}).get("exact") and
                             int(eligible[path]["size_bytes"]) <= settings.ownership.line_attribution_max_file_bytes),
                            key=lambda path: (-int(ranking[path]["churn_lines"]), path))
        limit = settings.ownership.line_attribution_max_files
        gaps = ["line_attribution_bound_reached"] if len(candidates) > limit else []
        selected = candidates[:limit]
        support = {path: callable_span_support(path, eligible[path]) for path in selected}
        callable_selected = [path for path in selected if support[path] == "supported"]
        unsupported_selected = [path for path in selected if support[path] == "unsupported"]
        tree_accepted, accepted_tree = _load_accepted_tree_sitter_publication(
            run_root, need_document=bool(selected)
        )
        spans: dict[str, list[dict[str, Any]]] = {}
        unreliable: dict[str, str] = {}
        if not tree_accepted:
            gaps.append("function_spans_unavailable:tree_sitter_not_accepted")
            unreliable = {path: "function_spans_unavailable" for path in callable_selected}
        elif selected:
            assert accepted_tree is not None
            if accepted_tree.get("target_snapshot") != unit.job.source_fingerprint:
                raise ValueError("Tree-sitter snapshot does not match the change context target")
            if callable_selected:
                families = _wanted_language_families(callable_selected, eligible)
                with closing(_iter_tree_sitter_lines(run_root, accepted_tree, wanted_families=families)) as lines:
                    spans, unreliable = function_spans(
                        lines,
                        {path: eligible[path]["sha256"] for path in callable_selected},
                        unit.job.target_root or Path(),
                    )
                if unreliable:
                    gaps.append("function_mapping_unreliable")
        if unsupported_selected:
            for path in unsupported_selected:
                unreliable[path] = "symbol_language_unsupported"
            gaps.append("symbol_language_unsupported")
        lifetime = _read(run_root, loaded["lifetime"])
        ordinal_of = {value: key for key, value in lifetime["identities"].items()}
        extra: dict[str, str] = {}
        files: dict[str, Any] = {}
        failures = 0
        reused_blames = _load_verified_upstream_blames(
            unit,
            executor_factory=executor_factory,
            snapshot_commit=loaded.get("snapshot_commit"),
            selected=selected,
        )
        missing_indices = [idx for idx, path in enumerate(selected) if path not in reused_blames]
        git = runner(unit) if missing_indices else None
        fallback_runs = (
            run_git_indexed(
                git,
                missing_indices,
                lambda g, _pos, orig_idx: g.run(
                    f"attr-blame-{orig_idx:05d}",
                    ("blame", "--porcelain", "-w", "--no-progress", "HEAD", "--", selected[orig_idx]),
                ),
            )
            if missing_indices
            else []
        )
        runs_by_index = dict(zip(missing_indices, fallback_runs))
        for index, path in enumerate(selected):
            if path in reused_blames:
                porcelain_bytes = reused_blames[path]
            else:
                run = runs_by_index[index]
                if run.exit_code != 0 or run.timed_out or run.truncated:
                    failures += 1
                    continue
                porcelain_bytes = run.stdout
            blamed = parse_blame_lines(porcelain_bytes)

            def author(email: str) -> str:
                key = identity_hash(email)
                if key not in ordinal_of:
                    extra.setdefault(key, f"author-x{len(extra) + 1:04d}")
                    return extra[key]
                return ordinal_of[key]

            line_authors: dict[str, int] = defaultdict(int)
            functions: dict[str, dict[str, Any]] = {}
            for number, (commit, email) in enumerate(blamed, 1):
                who = author(email)
                line_authors[who] += 1
                span = innermost_function(spans.get(path, []), number) if path not in unreliable else None
                if span is None:
                    continue
                key = f"{path}#{span['start_line']}-{span['end_line']}:{span['type']}"
                item = functions.setdefault(key, {**span, "key": key, "commits": defaultdict(int),
                                                  "line_authors": defaultdict(int)})
                item["commits"][commit] += 1
                item["line_authors"][who] += 1
            mapping_status = (
                "not_applicable" if support[path] == "not_applicable"
                else ("unreliable" if path in unreliable else "surviving-line")
            )
            files[path] = {"line_count": len(blamed), "line_authors": dict(sorted(line_authors.items())),
                           "function_mapping": mapping_status,
                           "unreliable_reason": unreliable.get(path),
                           "functions": [{**value, "commits": dict(sorted(value["commits"].items())),
                                          "line_authors": dict(sorted(value["line_authors"].items()))}
                                         for _, value in sorted(functions.items())]}
        if failures:
            gaps.append("line_attribution_execution_failed")
        document = {"schema": "appsec-review/change-context-attribution/1", "method": ATTRIBUTION_IDENTITY,
                    "files": files, "unreliable": dict(sorted(unreliable.items())),
                    "unmapped_identities": dict(sorted(extra.items()))}
        return {"artifact": _write(unit, "attribution.json", document), "attributed_file_count": len(files),
                "function_count": sum(len(value["functions"]) for value in files.values()),
                "candidate_count": len(candidates), "gaps": sorted(set(gaps)), "terminal_status": _status(gaps)}

    def fix_on_fix(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        if not loaded.get("available") or loaded.get("classification") is None:
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "status": "unavailable", "reason": "no_bound_history"}
        limit = settings.repeated_repairs.fix_on_fix_max_checks
        if limit == 0:
            return {"terminal_status": "SKIPPED_POLICY", "gaps": ["fix_on_fix_disabled"], "status": "unavailable"}
        run_root = unit.job.run_root
        changes = _read(run_root, loaded["changes"])["changes"]
        classes = _read(run_root, loaded["classification"])["classes"]
        times = {str(change["change_id"]): int(change["effective_time"]) for change in changes}
        fix_interval = int(_resolved_job_settings(run_root, "job_source_history_analysis")[
            "fix_on_fix"]["interval_days"]) * history_signals.DAY
        eligible = loaded["eligible"]
        fixes = {change_id for change_id, value in classes.items() if value.get("fix")}
        candidates = []
        for change in changes:
            if change["change_id"] not in fixes or change["bulk"] or not change["parents"]:
                continue
            for entry in change["files"]:
                if entry.get("current_path") in eligible and int(entry["deleted"]) > 0 and not entry["binary"]:
                    candidates.append((int(change["position"]), entry["current_path"], change, entry))
        candidates.sort(key=lambda item: (item[0], item[1]))
        gaps = ["fix_on_fix_bound_reached"] if len(candidates) > limit else []
        events: list[dict[str, Any]] = []
        unclassified = failures = 0
        hunk_count = checked_hunks = omitted_hunks = 0
        selected_candidates = candidates[:limit]
        git = runner(unit) if selected_candidates else None

        def _check_fof(g: Any, index: int, item: tuple[int, str, Mapping[str, Any], Mapping[str, Any]]) -> tuple[str, Any, Any]:
            _, current, change, entry = item
            parent, commit = str(change["parents"][0]), str(change["change_id"])
            before = entry.get("renamed_from") or entry["path"]
            paths = (before, entry["path"]) if before != entry["path"] else (entry["path"],)
            diff = g.run(f"fof-diff-{index:05d}", ("diff", "-U0", "--no-ext-diff", "--no-textconv", "--no-color",
                                                   "-M", parent, commit, "--", *paths))
            if diff.exit_code != 0 or diff.timed_out or diff.truncated:
                return ("failed", 0, 0)
            all_hunks = parse_old_hunks(diff.stdout)
            total_h = len(all_hunks)
            omitted_h = max(0, total_h - FIX_ON_FIX_MAX_HUNKS)
            kept_hunks = all_hunks[:FIX_ON_FIX_MAX_HUNKS]
            if not kept_hunks:
                return ("empty", total_h, omitted_h)
            ranges = tuple(tok for start, count in kept_hunks for tok in ("-L", f"{start},+{count}"))
            blame = g.run(f"fof-blame-{index:05d}", ("blame", "--porcelain", "-w", "--no-progress", *ranges,
                                                     parent, "--", before))
            if blame.exit_code != 0 or blame.timed_out or blame.truncated:
                return ("blame_failed", total_h, omitted_h)
            return ("ok", (total_h, omitted_h, len(kept_hunks), current, commit), blame.stdout)

        fof_outcomes = run_git_indexed(git, selected_candidates, _check_fof) if selected_candidates else []
        for state_tag, meta, payload in fof_outcomes:
            if state_tag == "failed":
                failures += 1
                continue
            if state_tag == "empty":
                hunk_count += meta
                omitted_hunks += payload
                continue
            if state_tag == "blame_failed":
                hunk_count += meta
                omitted_hunks += payload
                failures += 1
                continue
            total_h, omitted_h, kept_len, current, commit = meta
            hunk_count += total_h
            omitted_hunks += omitted_h
            checked_hunks += kept_len
            prior: dict[str, int] = defaultdict(int)
            for origin in parse_blame_commits(payload):
                if (origin in fixes and origin != commit and origin in times and
                        0 <= times[commit] - times[origin] <= fix_interval):
                    prior[origin] += 1
                elif origin not in classes:
                    unclassified += 1
            for origin, count in sorted(prior.items()):
                events.append({"fix_change": commit, "prior_fix_change": origin, "path": current, "line_count": count,
                               "basis": "exact_line_blame_at_parent"})
        if failures:
            gaps.append("fix_on_fix_execution_failed")
        if omitted_hunks:
            gaps.append("fix_on_fix_hunk_bound_reached")
        document = {"schema": "appsec-review/change-context-fix-on-fix/1", "events": events,
                    "checked": min(len(candidates), limit), "candidate_count": len(candidates),
                    "omitted_checks": max(0, len(candidates) - limit),
                    "hunk_limit_per_check": FIX_ON_FIX_MAX_HUNKS, "hunk_count": hunk_count,
                    "checked_hunks": checked_hunks, "omitted_hunks": omitted_hunks,
                    "prior_lines_outside_window": unclassified}
        return {"artifact": _write(unit, "fix-on-fix.json", document), "event_count": len(events),
                "status": "partial" if gaps else "available", "gaps": gaps, "terminal_status": _status(gaps)}

    def change_signals(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        if not loaded.get("available"):
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "change_count": 0}
        run_root = unit.job.run_root
        changes_doc = _read(run_root, loaded["changes"])
        classes = _read(run_root, loaded["classification"])["classes"] if loaded.get("classification") else {}
        sources = _read(run_root, unit.output("load.external_sources")["artifact"])
        zone = None
        if sources["sources"]["schedule"]["status"] == "complete":
            zone = ZoneInfo(settings.schedule.time_zone)
        roots = history_signals.component_roots(loaded["components"])
        records, gaps = change_metrics.change_records(
            changes_doc["changes"], classes, reviews=sources["reviews"], deployments=sources["deployments"],
            walked=list(changes_doc["walked_commits"]), zone=zone, roots=roots, settings=settings)
        missing = sum(1 for value in records.values() if value["review"]["status"] == "missing")
        if sources["reviews"] is not None and missing:
            gaps.append("review_records_missing_for_changes")
        if any(value["review"]["status"] == "incomplete" for value in records.values()):
            gaps.append("review_records_incomplete")
        document = {"schema": "appsec-review/change-context-changes/1", "rules": change_metrics.RULES_IDENTITY,
                    "snapshot_commit": loaded["snapshot_commit"], "time_zone": settings.schedule.time_zone or None,
                    "changes": records}
        return {"artifact": _write(unit, "change-records.json", document), "change_count": len(records),
                "flag_counts": {
                    "sprawling": sum(1 for value in records.values() if value["sprawl"]["sprawling"]),
                    "off_hours": sum(1 for value in records.values() if value["schedule"].get("off_hours")),
                    "pre_deployment": sum(1 for value in records.values() if value["deployment"].get("pre_deployment")),
                    "unapproved_mainline": sum(1 for value in records.values() if value["review"].get("unapproved_mainline")),
                    "untested_production": sum(1 for value in records.values() if value["tests"].get("untested_production")),
                }, "gaps": sorted(set(gaps)), "terminal_status": _status(gaps)}

    def unit_signals(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        produced = unit.output("analyze.change_signals")
        if "artifact" not in produced:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        run_root = unit.job.run_root
        records = _read(run_root, produced["artifact"])["changes"]
        changes = _read(run_root, loaded["changes"])["changes"]
        sources = _read(run_root, unit.output("load.external_sources")["artifact"])
        lifetime = _read(run_root, loaded["lifetime"])
        organization = sources["organization"]
        identities = lifetime["identities"]
        eligible = loaded["eligible"]
        roots = history_signals.component_roots(loaded["components"])
        classification_status = "partial" if loaded["classification_gaps"] else "available"
        owner_status = "partial" if lifetime["gaps"] else "available"
        fof_output = unit.output("attribute.fix_on_fix")
        fof_status = fof_output.get("status", "unavailable")
        fof_events = _read(run_root, fof_output["artifact"])["events"] if "artifact" in fof_output else []
        fof_by_file: dict[str, int] = defaultdict(int)
        fof_by_component: dict[str, int] = defaultdict(int)
        for event in fof_events:
            fof_by_file[event["path"]] += 1
            component = change_metrics.component_of(event["path"], roots)
            if component is not None:
                fof_by_component[component] += 1
        by_file: dict[str, list[str]] = defaultdict(list)
        by_component: dict[str, list[str]] = defaultdict(list)
        for change in changes:
            for entry in change["files"]:
                path = entry.get("current_path")
                if path in eligible:
                    by_file[path].append(change["change_id"])
                    component = change_metrics.component_of(path, roots)
                    if component is not None:
                        by_component[component].append(change["change_id"])
        bus = settings.ownership.bus_factor_share
        files, components, functions = {}, {}, {}
        for path in sorted(by_file):
            owner = change_metrics.ownership(lifetime["files"].get(path, {}), bus)
            value = change_metrics.aggregate(
                by_file[path], records, fix_events=fof_by_file.get(path, 0), fix_on_fix_status=fof_status,
                owner=owner, owner_status=owner_status, organization=organization, identity_of=identities,
                classification_status=classification_status, settings=settings)
            files[path] = {"scope": "file", "key": path, "path": path, "file_sha256": eligible[path]["sha256"],
                           "binding": "exact" if eligible[path]["exact"] else "divergent",
                           "component_id": change_metrics.component_of(path, roots), **value}
        for component_id in sorted(by_component):
            owner = change_metrics.ownership(lifetime["components"].get(component_id, {}), bus)
            value = change_metrics.aggregate(
                by_component[component_id], records, fix_events=fof_by_component.get(component_id, 0),
                fix_on_fix_status=fof_status, owner=owner, owner_status=owner_status, organization=organization,
                identity_of=identities, classification_status=classification_status, settings=settings)
            components[component_id] = {"scope": "component", "key": component_id, "component_id": component_id, **value}
        attribution_output = unit.output("attribute.line_attribution")
        if "artifact" in attribution_output:
            attribution = _read(run_root, attribution_output["artifact"])
            for path, value in sorted(attribution["files"].items()):
                for function in value["functions"]:
                    attributed = [commit for commit in function["commits"] if commit in records]
                    if not attributed:
                        continue
                    owner = change_metrics.ownership(function["line_authors"], bus)
                    aggregated = change_metrics.aggregate(
                        attributed, records, fix_events=None, fix_on_fix_status="unavailable", owner=owner,
                        owner_status="available", organization=organization, identity_of=identities,
                        classification_status=classification_status, settings=settings)
                    aggregated["details"]["ownership"]["basis"] = "surviving_line_authorship"
                    functions[function["key"]] = {
                        "scope": "function", "key": function["key"], "path": path,
                        "file_sha256": eligible[path]["sha256"],
                        "component_id": change_metrics.component_of(path, roots),
                        "function": {key: function[key] for key in ("name", "type", "start_line", "end_line", "identity")},
                        "location": function["location"], "attribution": "surviving-line", **aggregated}
            for item in files.values():
                blamed = attribution["files"].get(item["path"])
                if blamed is not None:
                    item["details"]["ownership"]["surviving_line_ownership"] = change_metrics.ownership(
                        blamed["line_authors"], bus)
        history_files = (_read(run_root, loaded["history_signals"]) if loaded.get("history_signals") else {})
        for key, item in files.items():
            sii = history_files.get("files", {}).get(key, {}).get("sii")
            item["history_hotspot"] = ({"rank": sii["rank"], "tier": sii["tier"], "score": sii["score"]}
                                       if sii else None)
        for key, item in components.items():
            priority = history_files.get("components", {}).get(key, {}).get("priority")
            item["history_hotspot"] = ({"rank": priority["rank"], "score": priority["score"]}
                                       if priority else None)
        by_span = {(value["path"], value["start_byte"], value["end_byte"]): value["sii"]
                   for value in history_files.get("symbols", {}).values() if value.get("sii")}
        for item in functions.values():
            location = item.get("location") or {}
            matched = by_span.get((item["path"], location.get("start_byte"), location.get("end_byte")))
            item["history_hotspot"] = ({"rank": matched["rank"], "tier": matched["tier"],
                                        "score": matched["score"]} if matched else None)
        document = {"schema": "appsec-review/change-context-units/1", "files": files, "functions": functions,
                    "components": components}
        return {"artifact": _write(unit, "units.json", document), "file_count": len(files),
                "function_count": len(functions), "component_count": len(components),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def rank(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        produced = unit.output("analyze.unit_signals")
        if "artifact" not in produced:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        document = _read(unit.job.run_root, produced["artifact"])
        rankings = {}
        for scope in ("files", "functions", "components"):
            ranked = change_metrics.rank(document[scope], settings.priority_weights)
            for item in ranked:
                document[scope][item["key"]]["priority"] = {key: item[key] for key in
                                                            ("rank", "score", "coverage", "normalized", "missing_signals")}
            rankings[scope] = [item["key"] for item in ranked]
        result = {"schema": "appsec-review/change-context-signals/1", "priority": change_metrics.PRIORITY_IDENTITY,
                  "rules": change_metrics.RULES_IDENTITY, "weights": dict(settings.priority_weights),
                  "authority": AUTHORITY, **document, "rankings": rankings}
        return {"artifact": _write(unit, "signals.json", result),
                "ranked": {scope: len(value) for scope, value in rankings.items()}, "gaps": [], "terminal_status": "SUCCEEDED"}

    def all_gaps(unit: UnitContext) -> list[str]:
        gaps: list[str] = []
        for unit_id in ("load.accepted_history", "load.external_sources", "attribute.line_attribution",
                        "attribute.fix_on_fix", "analyze.change_signals"):
            gaps.extend(unit.output(unit_id).get("gaps", ()))
        if not history(unit).get("available"):
            gaps.append(f"git_history_unavailable:{history(unit).get('reason')}")
        return sorted(set(gaps))

    def coverage_rows(unit: UnitContext) -> list[tuple[str, str, str | None]]:
        loaded = history(unit)
        external = unit.output("load.external_sources")
        sources = external.get("sources", {})
        available = bool(loaded.get("available"))
        rows = [("git-change-context",
                 "unavailable" if not available else "partial" if loaded.get("gaps") or loaded.get("classification_gaps") else "complete",
                 "; ".join([*loaded.get("gaps", ()), *loaded.get("classification_gaps", ())]) or
                 (None if available else str(loaded.get("reason"))))]
        for name, area in (("review", "review-records"), ("deployment", "deployment-events"),
                           ("schedule", "off-hours-schedule"), ("test_association", "test-association"),
                           ("organization", "organization-membership")):
            value = sources.get(name, {"status": "unavailable", "gaps": external.get("gaps", ())})
            status = value["status"] if available else "unavailable"
            gaps = list(value["gaps"])
            if name == "review":
                gaps.extend(gap for gap in unit.output("analyze.change_signals").get("gaps", ())
                            if gap.startswith("review_"))
                if status == "complete" and gaps:
                    status = "partial"
            rows.append((area, status, "; ".join(sorted(set(gaps))) or (None if available else "no_git_history")))
        attribution = unit.output("attribute.line_attribution")
        rows.append(("function-attribution",
                     "unavailable" if "artifact" not in attribution or not attribution.get("function_count") else
                     "partial" if attribution["gaps"] else "complete",
                     "; ".join(attribution.get("gaps", ())) or attribution.get("reason") or
                     (None if attribution.get("function_count") else "no_functions_attributed")))
        fof = unit.output("attribute.fix_on_fix")
        rows.append(("fix-on-fix", "unavailable" if "artifact" not in fof else "partial" if fof["gaps"] else "complete",
                     "; ".join(fof.get("gaps", ())) or fof.get("reason")))
        return rows

    def index(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        snapshot = unit.job.source_fingerprint
        run_root = unit.job.run_root
        loaded = history(unit)
        ranked = unit.output("analyze.rank")
        signals_doc = _read(run_root, ranked["artifact"]) if "artifact" in ranked else None
        records = (_read(run_root, unit.output("analyze.change_signals")["artifact"])["changes"]
                   if "artifact" in unit.output("analyze.change_signals") else {})
        external = unit.output("load.external_sources")
        sources_doc = _read(run_root, external["artifact"]) if "artifact" in external else {}
        gaps = all_gaps(unit)
        producer_artifacts = [value["artifact"] for value in (ranked, unit.output("analyze.change_signals"),
                                                              unit.output("load.external_sources")) if "artifact" in value]
        fingerprint = index_fingerprint(
            name="history", target_snapshot=snapshot, producer_artifacts=producer_artifacts,
            tool_identity={"history_handoff": loaded["history_handoff_sha256"], "rules": change_metrics.RULES_IDENTITY,
                           "priority": change_metrics.PRIORITY_IDENTITY, "attribution": ATTRIBUTION_IDENTITY,
                           "config": hashlib.sha256(canonical_json(dict(unit.job.config.settings))).hexdigest()},
            parser_identity="change-context-records/1", normalizer_identity=change_metrics.TEST_ASSOCIATION_IDENTITY,
            mapping_identity="git-blob-binding+tree-sitter-span/1")
        source = source_of(unit)
        shard_id = SHARD_ID + (f"-{source_key(source)}" if source.get("root", ".") != "." else "")
        path = unit.job.open_sqlite_output(CHANGE_CONTEXT, f"{shard_id}-{fingerprint}.sqlite")
        eligible = loaded.get("eligible", {})
        builder = IndexBuilder(path, name="history", fingerprint=fingerprint, target_snapshot=snapshot, shard_id=shard_id)
        change_ids: dict[str, str] = {}
        review_ids: dict[int, str] = {}
        review_system = sources_doc.get("sources", {}).get("review", {}).get("source", settings.review.source)
        deployment_ids: dict[str, str] = {}
        deployments = {item["deployment_id"]: item for item in (sources_doc.get("deployments") or {}).get("events", ())}

        def change_entity(change_id: str) -> str:
            if change_id in change_ids:
                return change_ids[change_id]
            record = records[change_id]
            identity = LogicalIdentity.derive(EntityKind.CHANGE, snapshot, {
                "vcs": "git", **source_identity(source), "change_id": change_id})
            change_ids[change_id] = identity.value
            flags = [name for name, value in (
                ("sprawling", record["sprawl"]["sprawling"]), ("off_hours", record["schedule"].get("off_hours")),
                ("pre_deployment", record["deployment"].get("pre_deployment")),
                ("unapproved_mainline", record["review"].get("unapproved_mainline")),
                ("stale_approval", record["review"].get("stale_approval")),
                ("fast_review", record["review"].get("fast_approval") or record["review"].get("fast_merge")),
                ("untested_production", record["tests"].get("untested_production"))) if value]
            payload = {**record, "producer": PRODUCER, "rules": change_metrics.RULES_IDENTITY,
                       "snapshot_commit": loaded["snapshot_commit"], "flags": flags, "source": source}
            builder.add_entity(EntityRecord(identity, change_id, change_id[:12],
                                            " ".join(["change context change", change_id, *flags]), payload))
            review = (record["facts"].get("review_record") or {})
            if review.get("pull_request"):
                number = int(review["pull_request"])
                if number not in review_ids:
                    review_identity = LogicalIdentity.derive(EntityKind.REVIEW_UNIT, snapshot,
                                                             {"system": review_system, "pull_request": number,
                                                              **source_identity(source)})
                    review_ids[number] = review_identity.value
                    builder.add_entity(EntityRecord(review_identity, f"pr:{number}", f"pull request {number}",
                                                    f"review unit pull request {number}",
                                                    {**review, "producer": PRODUCER, "source": review_system,
                                                     "repository_source": source}))
                builder.add_relation(RelationRecord(RelationKind.SUPPORTS, review_ids[number], identity.value, True, 1.0))
            deployment_id = record["deployment"].get("deployment_id")
            if deployment_id in deployments:
                if deployment_id not in deployment_ids:
                    deployment_identity = LogicalIdentity.derive(EntityKind.DEPLOYMENT_EVENT, snapshot,
                                                                 {"deployment_id": deployment_id})
                    deployment_ids[deployment_id] = deployment_identity.value
                    builder.add_entity(EntityRecord(deployment_identity, deployment_id, deployment_id,
                                                    f"deployment event {deployments[deployment_id]['environment']}",
                                                    {**deployments[deployment_id], "producer": PRODUCER}))
                builder.add_relation(RelationRecord(RelationKind.SUPPORTS, deployment_ids[deployment_id],
                                                    identity.value, True, 1.0, payload={"relation": "shipped"}))
            return identity.value

        unit_ids: dict[tuple[str, str], str] = {}
        limits = {"files": settings.ranking_top_files, "functions": settings.ranking_top_functions,
                  "components": settings.ranking_top_components}
        for scope, limit in limits.items():
            for key in (signals_doc or {}).get("rankings", {}).get(scope, [])[:limit]:
                value = signals_doc[scope][key]
                location = None
                if scope == "files":
                    facts = eligible[key]
                    location = SourceLocation(
                        target_snapshot=snapshot, path=key, file_sha256=facts["sha256"], start_byte=0,
                        end_byte=int(facts["size_bytes"]), start_line=1, end_line=int(facts["span_lines"]),
                        start_column=1, end_column=1, producer_location={"vcs": "git", "scope": "file"},
                        mapping_method="git-blob-binding" if facts["exact"] else "git-path-binding",
                        confidence=1.0 if facts["exact"] else 0.5, ambiguous=not facts["exact"])
                elif scope == "functions":
                    span = value["location"]
                    location = SourceLocation(
                        target_snapshot=snapshot, path=value["path"], file_sha256=value["file_sha256"],
                        start_byte=int(span["start_byte"]), end_byte=int(span["end_byte"]),
                        start_line=int(span["start_line"]), end_line=int(span["end_line"]),
                        start_column=int(span["start_column"]), end_column=int(span["end_column"]),
                        producer_location={"tree_sitter_node": value["function"]["identity"],
                                           "attribution": "surviving-line"},
                        mapping_method="tree-sitter-span+git-blame", confidence=1.0)
                native = {"files": {"scope": "file", "path": key}, "components": {"scope": "component", "component_id": key},
                          "functions": {"scope": "function", "path": value.get("path"), "file_sha256": value.get("file_sha256"),
                                        "start_line": (value.get("function") or {}).get("start_line"),
                                        "end_line": (value.get("function") or {}).get("end_line"),
                                        "type": (value.get("function") or {}).get("type")}}[scope]
                identity = LogicalIdentity.derive(EntityKind.CHANGE_CONTEXT_SIGNAL, snapshot, {
                    **native, **source_identity(source)})
                unit_ids[(scope, key)] = identity.value
                flags = sorted(name for name, metric in value["metrics"].items() if metric)
                name = (value.get("function") or {}).get("name") or key
                payload = {key_: value[key_] for key_ in value if key_ != "location"}
                payload.update({"producer": PRODUCER, "rules": change_metrics.RULES_IDENTITY,
                                "priority_identity": change_metrics.PRIORITY_IDENTITY, "authority": AUTHORITY,
                                "snapshot_commit": loaded["snapshot_commit"], "rank": value["priority"]["rank"],
                                "score": value["priority"]["score"], "source": source,
                                "source_path": eligible.get(key, {}).get("source_path")})
                text = (f"change context {value['scope']} {name} rank {value['priority']['rank']} "
                        f"score {value['priority']['score']} " + " ".join(flags))
                builder.add_entity(EntityRecord(identity, f"{value['scope']}:{key}", name, text, payload, location))
                for change_id in value["supporting_changes"]:
                    builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                                                        change_entity(change_id), True, 1.0))
        for (scope, key), identity in unit_ids.items():
            value = signals_doc[scope][key]
            if scope == "files" and ("components", value.get("component_id")) in unit_ids:
                builder.add_relation(RelationRecord(RelationKind.CONTAINS, unit_ids[("components", value["component_id"])],
                                                    identity, True, 1.0))
            if scope == "functions" and ("files", value["path"]) in unit_ids:
                builder.add_relation(RelationRecord(RelationKind.CONTAINS, unit_ids[("files", value["path"])],
                                                    identity, True, 1.0))
        for area, status, gap in coverage_rows(unit):
            builder.add_coverage(area, status, gap)
        builder.build()
        shard_sha = _observed_file_digest(run_root, path)
        identity = IndexIdentity("history", "appsec-review/retrieval-index/2", shard_sha, fingerprint,
                                 _rel(run_root, path), {"job": PRODUCER, "vcs": "git", **source_identity(source)},
                                 tuple(gaps), shard_id)
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(run_root, upstream_path, upstream_sha)
        base = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != PRODUCER]
        manifest_path = unit.job.output_file(CHANGE_CONTEXT_DOCUMENTS, f"{shard_id}-index-manifest.json")
        combined_indexes = [*base, identity]
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=snapshot,
                       target_root=(unit.job.target_root or Path()).resolve(), indexes=combined_indexes,
                       upstream_manifests=({"path": _rel(run_root, upstream_path), "sha256": upstream_sha},))
        manifest_sha = _observed_file_digest(run_root, manifest_path)
        _sync_manifest_shard_guards(run_root, combined_indexes)
        load_verified_manifest(run_root, manifest_path, manifest_sha)
        return {"index_identity": asdict(identity), "shard_artifact": _artifact(run_root, path),
                "manifest": _artifact(run_root, manifest_path),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        loaded = history(unit)
        ranked = unit.output("analyze.rank")
        signals_doc = _read(unit.job.run_root, ranked["artifact"]) if "artifact" in ranked else {}
        gaps = all_gaps(unit)
        limits = {"files": settings.ranking_top_files, "functions": settings.ranking_top_functions,
                  "components": settings.ranking_top_components}
        top = {scope: [{"key": key, "rank": signals_doc[scope][key]["priority"]["rank"],
                        "score": signals_doc[scope][key]["priority"]["score"],
                        "coverage": signals_doc[scope][key]["priority"]["coverage"],
                        "path": signals_doc[scope][key].get("path"),
                        "component_id": signals_doc[scope][key].get("component_id"),
                        "file_sha256": signals_doc[scope][key].get("file_sha256"),
                        "source_id": loaded.get("source", {}).get("source_id"),
                        "snapshot_commit": loaded.get("snapshot_commit"),
                        **({"location": signals_doc[scope][key].get("location"),
                            **signals_doc[scope][key]["function"]} if scope == "functions" else {})}
                       for key in signals_doc.get("rankings", {}).get(scope, [])[:limit]]
               for scope, limit in limits.items()}
        document = {
            "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint, "authority": AUTHORITY,
            "history_handoff_sha256": loaded["history_handoff_sha256"], "history_identity": loaded["history_identity"],
            "snapshot_commit": loaded.get("snapshot_commit"), "source": loaded.get("source"),
            "sources": unit.output("load.external_sources").get("sources", {}),
            "raw_exports": unit.output("load.external_sources").get("raw_exports", {}),
            "rules": {"change": change_metrics.RULES_IDENTITY, "tests": change_metrics.TEST_ASSOCIATION_IDENTITY,
                      "attribution": ATTRIBUTION_IDENTITY, "priority": change_metrics.PRIORITY_IDENTITY},
            "priority": {"weights": dict(settings.priority_weights), "top": top, "signals": ranked.get("artifact")},
            "coverage": [{"area": area, "status": status, "gap": gap} for area, status, gap in coverage_rows(unit)],
            "gaps": gaps, "index_manifest": unit.output("publish.index_change_context")["manifest"],
        }
        artifact = _write(unit, "change-context.json", document)
        unit.job.events.write("CHANGE_CONTEXT_COMPLETED", ranked_file_count=len(top["files"]),
                              ranked_function_count=len(top["functions"]),
                              ranked_component_count=len(top["components"]), gap_count=len(gaps))
        terminal = _status(gaps) if (loaded.get("available") or loaded.get("gaps")) else "SKIPPED_NA"
        output = {"schema": SCHEMA, "artifact": artifact, "index_manifest": document["index_manifest"],
                  "item_count": sum(len(value) for value in top.values()), "gaps": gaps, "terminal_status": terminal}
        retriable = [{"disposition": "GAP", "reason": gap} for gap in gaps if gap.endswith("_execution_failed")]
        if retriable:
            output["dispositions"] = retriable
        return output

    def publish_sources(unit: UnitContext, output: Mapping[str, Any]) -> Mapping[str, Any]:
        documents = {key: _read(unit.job.run_root, value["artifact"])
                     for key, value in output["by_source"].items()}
        first = next(iter(documents.values()))
        manifest = unit.output("publish.index_change_context")["manifest"]
        document = {
            "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint, "authority": AUTHORITY,
            "history_handoff_sha256": first["history_handoff_sha256"], "history_identity": first["history_identity"],
            "sources": [{"source_id": key, "source": value["source"], "snapshot_commit": value["snapshot_commit"],
                         "coverage": value["coverage"], "artifact": output["by_source"][key]["artifact"]}
                        for key, value in documents.items()],
            "priority": {"scope": "per-source", "top": {
                scope: [{**item, "source_id": key} for key, value in documents.items()
                        for item in value["priority"]["top"][scope]]
                for scope in ("files", "functions", "components")}},
            "coverage": [{**item, "source_id": key} for key, value in documents.items() for item in value["coverage"]],
            "gaps": output["gaps"], "index_manifest": manifest,
        }
        return {"schema": SCHEMA, "artifact": _write(unit, "change-context.json", document),
                "index_manifest": manifest, "item_count": sum(value["item_count"] for value in output["by_source"].values())}

    units = (
        Unit("load.accepted_history", load_history),
        Unit("load.external_sources", external, ("load.accepted_history",)),
        Unit("attribute.line_attribution", attribute_lines, ("load.accepted_history",)),
        Unit("attribute.fix_on_fix", fix_on_fix, ("load.accepted_history",)),
        Unit("analyze.change_signals", change_signals, ("load.external_sources",)),
        Unit("analyze.unit_signals", unit_signals, ("analyze.change_signals", "attribute.line_attribution",
                                                     "attribute.fix_on_fix")),
        Unit("analyze.rank", rank, ("analyze.unit_signals",)),
        Unit("publish.index_change_context", index, ("analyze.rank",)),
        Unit("publish.publish_handoff", publish, ("publish.index_change_context",)),
    )
    units = tuple(replace(item, handler=per_source(
        item.handler, "load.accepted_history",
        _combine_change_context_indexes if item.unit_id == "publish.index_change_context" else
        publish_sources if item.unit_id == "publish.publish_handoff" else None))
        if item.unit_id != "load.accepted_history" else item for item in units)
    units = tuple(replace(item, handler=_wrap_unit_validation_scope(item.handler)) for item in units)
    unit_executor = UnitExecutor(units)

    def execute_job(context) -> dict[str, Any]:
        with _run_validation_scope(context.run_root):
            return unit_executor.execute(context)

    return Job(PRODUCER, "change_context_analysis", execute_job,
               produces=PRODUCES, consumes=CONSUMES,
               dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT,
               always_execute=False, propagate_handoff=True,
               input_validators=(_validate,), schema_identity=SCHEMA, units=units)
