from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
import urllib.error

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, load_catalog
from appsec_review.container_runtime.executor import _default_runner
from appsec_review.container_runtime.measurement import TreeSitterInvocation
from appsec_review.runtime.resources import reserve_execution
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.interchange import GapCode, bounded_gap_messages, producer_gap
from appsec_review.jobs.source_lanes import (
    lane_context, map_commits, per_source, source_identity, source_key, source_of as lane_source,
    target_path,
)
from appsec_review.storage import atomic as _storage_atomic
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage import validation as _storage_validation
from appsec_review.storage.validation import (
    ValidationContext,
    current_validation,
    observed_digest,
    validation_scope,
    verified_digest,
)
from appsec_review.swift_policy import (
    SWIFT_KNOWN_GAP, filter_swift_files, reject_swift_derived, swift_enabled_from_run,
    swift_inventory_count,
)

from . import changelog as history_changelog
from . import signals as history_signals
from .filters import FILTER_IDENTITY, FORMATTING_IDENTITY
from .git import (
    ARGV_VERSION, CHUNK_BYTES, MAX_LINE_HISTORY_BATCH_BYTES, MAX_LINE_HISTORY_BATCH_FILES,
    PARSER_IDENTITY, TOOL_ID, GitLimits, GitRunner, HistoryBoundError, HistoryFormatError, parse_blame,
    parse_log, parse_log_stream, parse_messages, parse_messages_stream, parse_tree,
    run_git_indexed,
)
from .github import PAGINATION_IDENTITY, GitHubClient, GitHubSettings, Transport, enrich
from .hotspots import SII_IDENTITY, TRANSFORMS, effective_hotspot_count, score as sii_score, select_proportional_hotspots
from .lines import (
    FIX_ON_FIX_IDENTITY, LINE_HISTORY_IDENTITY, FileLines, attribute, fix_on_fix,
    parse_batched_file_history_stream, parse_file_history, parse_rename_targets_stream,
)
from .settings import HistorySettings, parse_settings
from .sources import GitSource, blob_id, history_identity
from .discovery import discover_sources, read_pinned, unowned_coverage, unowned_source
from .symbols import COMPLEXITY_IDENTITY, SYMBOL_IDENTITY, extract, tree_sitter_language
from .window import WINDOW_IDENTITY
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    BINARY_EVIDENCE, BUILD_UNITS, CATALOG_DOCUMENTS, COMPONENTS, DECLARATION_SYMBOLS,
    HISTORY_DOCUMENTS, HISTORY_SIGNALS, HISTORY_TOOL_IO, MODEL_PREFLIGHT, RAW_GIT_HISTORY,
    REVIEW_INTAKE, SOURCE_FILES, TARGET_ARTIFACT_INPUTS, TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.jobs.lost_jobs import lost_steps
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess

PRODUCES = (HISTORY_SIGNALS, HISTORY_DOCUMENTS, RAW_GIT_HISTORY, HISTORY_TOOL_IO)
CONSUMES = (
    MODEL_PREFLIGHT, BINARY_EVIDENCE, REVIEW_INTAKE,
    TARGET_ARTIFACT_INPUTS, SOURCE_FILES, DECLARATION_SYMBOLS,
    COMPONENTS, TARGET_DOCUMENTS, BUILD_UNITS, CATALOG_DOCUMENTS,
)


SCHEMA = "appsec-review/source-history-analysis/2"
HOTSPOT_SCHEMA = "appsec-review/history-hotspots/2"
LEGACY_HOTSPOT_SCHEMA = "appsec-review/history-hotspots/1"
HOTSPOT_ENTRY_SCHEMA = "appsec-review/history-hotspot/1"
TREE_SITTER_TOOL = "tool-tree-sitter"
AUTHORITY = "history signals and hotspot scores prioritize review; they are never vulnerability evidence"
REVISION_SEMANTICS = ("change_count counts distinct first-parent commits on the mainline; a merged pull request "
                      "counts once as its merge commit, and individual commits on merged branches are not counted")
# Signals that need data this lane does not acquire.  They are reported as gaps, never inferred.
UNAVAILABLE_SIGNALS = {
    "pull_request_timing": "pr_timing_not_acquired",
    "deployment_timing": "deployment_timing_not_acquired",
}
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "resolve_sources": ("resolve_history_source", "bind_snapshot"),
    "acquire": ("git_history", "normalize_changes", "github_enrichment", "changelog_history"),
    "analyze": ("classify_changes", "compute_signals", "blame_age", "co_change", "line_history", "symbol_spans",
                "fix_on_fix", "symbol_signals", "rank"),
    "publish": ("index_history", "publish_handoff"),
}
SKIPPED = {"SKIPPED_NA", "SKIPPED_POLICY"}
CHANGELOG_UNIT = "acquire.changelog_history"
# Git gaps that leave the commit-derived ranking incomplete; with one of them, or with no Git
# ranking at all, the change log is the primary history source instead of a supplement.
GIT_INCOMPLETE = frozenset({"shallow_history", "history_window_truncated", "history_not_of_snapshot"})
CHANGELOG_GAP_CODES: Mapping[str, GapCode] = {
    "changelog_excluded_from_inventory": GapCode.INPUT_UNAVAILABLE,
    "changelog_file_bound_reached": GapCode.TRUNCATED,
    "changelog_bytes_truncated": GapCode.TRUNCATED,
    "changelog_entry_bound_reached": GapCode.TRUNCATED,
    "changelog_entry_paths_truncated": GapCode.TRUNCATED,
    "changelog_line_too_long": GapCode.TRUNCATED,
    "changelog_message_truncated": GapCode.TRUNCATED,
    "changelog_unreadable": GapCode.INPUT_UNAVAILABLE,
    "changelog_parser_failed": GapCode.PRODUCER_FAILED,
    "changelog_unit_failed": GapCode.PRODUCER_FAILED,
    "changelog_format_unrecognized": GapCode.PARSER_ERROR,
    "changelog_mixed_format": GapCode.PARSER_ERROR,
    "changelog_unparsed_lines": GapCode.PARSER_ERROR,
    "changelog_paths_unbound": GapCode.LOCATION_UNRESOLVED,
}
ExecutorFactory = Callable[[UnitContext], ContainerExecutor]


_HEX64_CHARS = frozenset("0123456789abcdef")
_ORIG_ATOMIC_SHA = _storage_atomic.file_sha256
_ORIG_ACCEPTED_HANDOFF = accepted_handoff
MAX_SYMBOL_BATCH_FILES = 32
MAX_SYMBOL_BATCH_BYTES = 512 * 1024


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
    validation.records[("history-bypass-snapshot", str(real_path))] = True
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
    path_key = ("history-path-guard", str(real_path))
    ino_key = ("history-ino-guard", f"{st.st_dev}:{st.st_ino}")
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
        or validation.records.get(("history-bypass-snapshot", str(real_path)))
        or (validation.snapshot is not None and (mode_val & 0o222) != 0)
    )
    return real_path, st, alias, mode_val, guard, bypass_snapshot


def _record_validation_guard(
    validation: ValidationContext,
    real_path: Path,
    st: os.stat_result,
    guard: tuple[int, int, int, int, int, int],
) -> None:
    validation.records[("history-path-guard", str(real_path))] = guard
    validation.records[("history-ino-guard", f"{st.st_dev}:{st.st_ino}")] = guard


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
    error_message: str = "source history artifact identity mismatch",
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
    if not lane and unit.unit_id == "publish.publish_handoff" and name in {"source-history.json", "hotspots.json"}:
        filename = name
    else:
        prefix = f"{lane}-{unit.unit_id.replace('.', '-')}" if lane else unit.unit_id.replace(".", "-")
        filename = f"{prefix}-{name}"
    path = unit.job.write_json(HISTORY_DOCUMENTS, filename, value)
    return _artifact(unit.job.run_root, path)


def _combine_history_indexes(unit: UnitContext, output: Mapping[str, Any]) -> Mapping[str, Any]:
    with _run_validation_scope(unit.job.run_root):
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        job_id = unit.job.config.job_id
        indexes = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                   for item in upstream["indexes"] if item.get("producer", {}).get("job") != job_id]
        indexes.extend(IndexIdentity(**{**value["index_identity"],
                                        "gaps": tuple(value["index_identity"].get("gaps", ()))})
                       for value in output["by_source"].values())
        path = unit.job.output_file(HISTORY_DOCUMENTS, "index-manifest.json")
        write_manifest(path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                       target_root=(unit.job.target_root or Path()).resolve(), indexes=indexes,
                       upstream_manifests=({"path": _rel(unit.job.run_root, upstream_path),
                                            "sha256": upstream_sha},))
        digest = _observed_file_digest(unit.job.run_root, path)
        _sync_manifest_shard_guards(unit.job.run_root, indexes)
        load_verified_manifest(unit.job.run_root, path, digest)
        return {"manifest": {"path": _rel(unit.job.run_root, path), "sha256": digest, "size_bytes": path.stat().st_size}}


def _read(run_root: Path, identity: Mapping[str, Any]) -> Any:
    candidate = run_root / str(identity.get("path", ""))
    path = candidate.resolve()
    if run_root.resolve() not in path.parents or candidate.is_symlink() or not path.is_file():
        raise ValueError("source history artifact identity mismatch")
    _verified_file_digest(run_root, path, str(identity.get("sha256") or ""),
                          error_message="source history artifact identity mismatch")
    return json.loads(path.read_text(encoding="utf-8"))


class _VerifiedReader:
    """Bounded chunk reads over a retained raw artifact whose SHA-256 is checked as it is consumed."""

    def __init__(self, run_root: Path, identity: Mapping[str, Any]):
        candidate = run_root / str(identity.get("path", ""))
        path = candidate.resolve()
        if (run_root.resolve() not in path.parents or candidate.is_symlink() or not path.is_file()
                or path.stat().st_size != identity.get("size_bytes")):
            raise ValueError("source history raw artifact identity mismatch")
        self.expected = identity.get("sha256")
        self.digest = hashlib.sha256()
        self.stream = path.open("rb")

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0 or size > CHUNK_BYTES:
            raise ValueError("source history raw artifacts are read in bounded chunks only")
        data = self.stream.read(size)
        self.digest.update(data)
        return data

    def finish(self) -> None:
        try:
            for chunk in iter(lambda: self.stream.read(CHUNK_BYTES), b""):
                self.digest.update(chunk)
        finally:
            self.stream.close()
        if self.digest.hexdigest() != self.expected:
            raise ValueError("source history raw artifact identity mismatch")


@contextmanager
def _verified_stream(run_root: Path, identity: Mapping[str, Any]) -> Iterator[_VerifiedReader]:
    """Yield a chunked reader; the artifact hash is verified over every byte when the block exits."""
    reader = _VerifiedReader(run_root, identity)
    try:
        yield reader
    finally:
        reader.finish()


def _retain(run_root: Path, source: Path, destination: Path, limit: int) -> dict[str, Any]:
    """Stream a completed producer output into protected storage, hashing it without loading it."""
    if source.is_symlink() or not source.is_file():
        raise ValueError("git output is not a regular run-owned file")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp")
    digest, size = hashlib.sha256(), 0
    with source.open("rb") as reader, temporary.open("wb") as writer:
        for chunk in iter(lambda: reader.read(CHUNK_BYTES), b""):
            size += len(chunk)
            if size > limit:
                writer.close()
                temporary.unlink()
                raise HistoryBoundError("git_output_limit_reached")
            digest.update(chunk)
            writer.write(chunk)
        writer.flush()
        os.fsync(writer.fileno())
    os.replace(temporary, destination)
    source.unlink()
    retained = _artifact(run_root, destination)
    if retained["sha256"] != digest.hexdigest() or retained["size_bytes"] != size:
        raise ValueError("retained git output changed while it was stored")
    return retained


def _unpack_handoff(accepted: Any) -> tuple[Mapping[str, Any], str]:
    if hasattr(accepted, "as_tuple"):
        return accepted.as_tuple()
    return accepted.handoff, accepted.sha256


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


def _cached_accepted_handoff(run_root: Path, job_id: str) -> Any:
    if accepted_handoff is not _ORIG_ACCEPTED_HANDOFF:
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


def _accepted_handoff(run_root: Path, job_id: str) -> tuple[Mapping[str, Any], str]:
    accepted = _cached_accepted_handoff(run_root, job_id)
    if accepted is None:
        raise ValueError(f"accepted upstream output is unavailable: {job_id}")
    return _unpack_handoff(accepted)


def _load_intake_document(run_root: Path) -> Mapping[str, Any]:
    intake_handoff, _ = _accepted_handoff(run_root, "job_review_intake")
    published = intake_handoff.get("outputs", {}).get("publish_intake.publish_handoff", {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        return _read(run_root, published["artifact"])
    resolved = resolve_artifact_inputs(run_root, REVIEW_INTAKE)
    selected = next((item for item in resolved if item.path.name == "review-intake.json"),
                    resolved[0] if resolved else None)
    if selected is None:
        raise ValueError("accepted review intake document is unavailable")
    return _read(run_root, _artifact(run_root, selected.path))


def _load_inputs(run_root: Path) -> dict[str, Any]:
    intake = _load_intake_document(run_root)
    catalog = load_accepted_catalog(run_root)
    if intake.get("schema") != "appsec-review/review-intake/1":
        raise ValueError("source history inputs use unsupported schemas")
    if catalog.get("source_fingerprint") != intake.get("fingerprint", {}).get("sha256"):
        raise ValueError("target snapshot and catalog identities disagree")
    acquisition = intake.get("fingerprint", {}).get("acquisition")
    acquisition_document = _read(run_root, {"path": acquisition["manifest"],
                                           "sha256": acquisition["manifest_sha256"]}) if acquisition else None
    return {"source_fingerprint": catalog["source_fingerprint"],
            "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
            "acquisition": acquisition_document,
            "acquisition_sha256": acquisition.get("manifest_sha256") if acquisition else None,
            "changelog_exclusions": [{"path": str(item["path"]), "reason": str(item.get("reason") or "excluded")}
                                     for item in catalog.get("gaps", ())
                                     if isinstance(item, Mapping) and item.get("path")
                                     and history_changelog.is_changelog_name(str(item["path"]))],
            "files": [{**{key: item[key] for key in ("path", "sha256", "size_bytes")}, "language": item.get("language")}
                      for item in catalog.get("files", ())],
            "components": [{"component_id": item["component_id"], "root": item.get("root") or "."}
                           for item in catalog.get("components", ())]}


def load_accepted_history(run_root: Path) -> Mapping[str, Any] | None:
    """Return the accepted history document, or ``None`` when the job has not run in this graph or failed."""
    run_path = Path(run_root)
    with _run_validation_scope(run_path):
        accepted = _cached_accepted_handoff(run_path, "job_source_history_analysis")
        if accepted is None or lost_steps(run_path, "job_source_history_analysis") is not None:
            return None
        handoff, handoff_sha = _unpack_handoff(accepted)
        published = handoff.get("outputs", {}).get("publish.publish_handoff", {})
        if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
            document = _read(run_path, published["artifact"])
        else:
            resolved = resolve_artifact_inputs(run_path, HISTORY_DOCUMENTS)
            selected = next((item for item in resolved if item.path.name == "source-history.json"), None)
            if selected is None:
                raise ValueError("accepted source history document is unavailable")
            document = _read(run_path, _artifact(run_path, selected.path))
        if document.get("schema") != SCHEMA:
            raise ValueError("accepted source history schema is unsupported")
        reject_swift_derived(
            document, enabled=swift_enabled_from_run(run_path),
            context="accepted source history handoff")
        return {**document, "handoff_sha256": handoff_sha}


def load_accepted_hotspots(run_root: Path) -> Mapping[str, Any] | None:
    """Return the accepted, hash-verified hotspot index, or ``None`` when history is not in this graph.

    Consumers read this bounded index (or query ``kind="hotspot"`` in the ``history`` retrieval
    index) instead of rescanning Git or the target tree.
    """
    run_path = Path(run_root)
    with _run_validation_scope(run_path):
        history = load_accepted_history(run_path)
        if history is None:
            return None
        identity = history.get("hotspots", {}).get("artifact")
        if identity is None:
            return {"schema": HOTSPOT_SCHEMA, "status": "unavailable",
                    "reason": history["sources"].get("git", {}).get("reason", "no_bound_history"),
                    "entries": [], "handoff_sha256": history["handoff_sha256"]}
        document = _read(run_path, identity)
        if (document.get("schema") not in {LEGACY_HOTSPOT_SCHEMA, HOTSPOT_SCHEMA}
                or document.get("target_snapshot") != history["target_snapshot"]):
            raise ValueError("accepted hotspot index identity is unsupported or stale")
        return {**document, "handoff_sha256": history["handoff_sha256"]}


def _settings(context) -> HistorySettings:
    return parse_settings(context.config.settings)


def _hotspot_policy(settings: HistorySettings) -> dict[str, Any]:
    return {
        "mode": "fixed" if settings.proportional_ratio is None else "proportional",
        "configured": {key: getattr(settings, key) for key in (
            "hotspot_count", "proportional_ratio", "min_hotspots", "max_hotspots")},
    }


def _hotspot_counts(entries: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts = {"file": 0, "symbol": 0}
    for entry in entries:
        counts[entry["scope"]] += 1
    return counts


def _run_history_identity(target_root: Path | None, run_root: Path) -> str:
    with _run_validation_scope(run_root):
        if _cached_accepted_handoff(run_root, "job_target_catalog") is None:
            return history_identity(target_root)
        inputs = _load_inputs(run_root)
        roots = tuple(str(item["root"]) for item in inputs["components"])
        return history_identity(target_root, roots)


def _github_settings(github: Mapping[str, Any], token: str | None) -> GitHubSettings:
    return GitHubSettings(str(github["api_base"]), str(github["repository"]), token,
                          int(github["max_requests"]), int(github["timeout_seconds"]),
                          github["per_page"], github["max_pages"], github["max_records"])


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("source history topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"source history task order mismatch: {step}")
    _settings(context)


def _status(gaps: list[str]) -> str:
    return "PARTIAL" if gaps else "SUCCEEDED"


def _limits(unit: UnitContext) -> GitLimits:
    return GitLimits.from_settings(_settings(unit.job).git)


def _history_index_fingerprint(
    *, snapshot: str, source_identity: str, settings: Mapping[str, Any],
    ranked: Mapping[str, Any], normalized: Mapping[str, Any],
    acquired: Mapping[str, Any], github: Mapping[str, Any], changelog: Mapping[str, Any] | None = None,
) -> str:
    artifacts = [value[key] for value, key in (
        (ranked, "artifact"), (ranked, "hotspots"), (normalized, "artifact"), (github, "artifact"),
        (changelog or {}, "artifact"),
    ) if key in value]
    artifacts.extend(
        {key: acquired[name][key] for key in ("path", "sha256", "size_bytes")}
        for name in ("raw_log", "raw_messages") if name in acquired
    )
    return index_fingerprint(
        name="history", target_snapshot=snapshot, producer_artifacts=artifacts,
        tool_identity={
            "history_identity": source_identity, "rules": history_signals.RULES_IDENTITY,
            "ranking": SII_IDENTITY, "symbols": SYMBOL_IDENTITY, "complexity": COMPLEXITY_IDENTITY,
            "argv": ARGV_VERSION, "image": acquired.get("image_id"),
            "git_limits": GitLimits.from_settings(settings["git"]).as_dict(),
            "config": hashlib.sha256(canonical_json(dict(settings))).hexdigest(),
        },
        parser_identity=f"{PARSER_IDENTITY}+git-log-u0/1",
        normalizer_identity=history_signals.NORMALIZER_IDENTITY,
        mapping_identity="git-blob-binding/1+tree-sitter-spans/1",
    )


def _ranking_candidates(files: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Rank-eligible files, most churn first; the order every bounded per-file step uses."""
    return sorted((path for path, value in files.items() if value["rank_eligibility"] == "eligible"),
                  key=lambda path: (-int(files[path]["churn_lines"]), path))


def _reason(status: str) -> str:
    return status.split(":", 1)[1] if ":" in status else status


class ChangelogIntegrityError(ValueError):
    """An accepted change log is no longer the file the catalog accepted; never contained as a gap."""


def _read_bounded(target: Path, item: Mapping[str, Any], limit: int) -> tuple[bytes, int]:
    """Read at most ``limit`` leading bytes of an accepted target file, verifying its catalog SHA-256 over all of it.

    A file that became a symlink, left the target, vanished or changed is an integrity refusal
    (:class:`ChangelogIntegrityError`), like changed bytes anywhere else in the job.  An ``OSError``
    while reading propagates for the caller to report as a gap.
    """
    candidate = target / str(item["path"])
    path = candidate.resolve()
    if candidate.is_symlink() or target.resolve() not in path.parents or not path.is_file():
        raise ChangelogIntegrityError(f"accepted target file is unavailable: {item['path']}")
    digest, kept, size = hashlib.sha256(), bytearray(), 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
            digest.update(chunk)
            size += len(chunk)
            if len(kept) < limit:
                kept += chunk[:limit - len(kept)]
    if digest.hexdigest() != item["sha256"]:
        raise ChangelogIntegrityError(f"accepted target bytes changed: {item['path']}")
    return bytes(kept), size


def changelog_role(git_ranked: bool, git_gaps: Iterable[str]) -> str:
    """Git signals are authoritative while they are complete; otherwise the change log leads."""
    return "supplement" if git_ranked and not GIT_INCOMPLETE & set(git_gaps) else "primary"


def changelog_section(run_root: Path, output: Mapping[str, Any] | None, *, git_ranked: bool,
                      git_gaps: Iterable[str], source_id: str, top_n: int) -> dict[str, Any]:
    """The accepted document's change-log section: its own provenance, never merged into the Git ranking."""
    output = output or {"terminal_status": "SKIPPED_NA", "reason": "changelog_unit_not_run"}
    section: dict[str, Any] = {
        "source": history_changelog.SOURCE, "identity": history_changelog.IDENTITY,
        "decision": output["terminal_status"], "reason": output.get("reason"), "role": None,
        "authority": history_changelog.AUTHORITY, "semantics": history_changelog.SEMANTICS,
        "artifact": output.get("artifact"), "window": output.get("window"),
        "formats": list(output.get("formats", ())), "entry_count": output.get("entry_count", 0),
        "bound_file_count": output.get("bound_file_count", 0), "files": [],
        "gaps": list(output.get("gap_codes", ()))}
    # A role is a statement about a file ranking: a change log that ranks no file (no file lists,
    # or nothing bound) is reported with its entry counts but neither leads nor supplements.
    if "artifact" not in output or not output.get("ranked_file_count"):
        return section
    section["role"] = changelog_role(git_ranked, git_gaps)
    document = _read(run_root, output["artifact"])
    section["files"] = [
        {**{key: document["files"][path][key] for key in (
            "path", "sha256", "rank", "change_count", "lifetime_change_count", "last_change_date",
            "fix_change_count", "security_fix_change_count", "source")},
         "role": section["role"], "source_id": source_id}
        for path in document["ranking"][:top_n]]
    return section


def index_changelog(builder: IndexBuilder, run_root: Path, output: Mapping[str, Any] | None, *, snapshot: str,
                    source: Mapping[str, Any], top_n: int) -> None:
    """Add the change-log file signals and the ``changelog-history`` coverage row to the history shard.

    The entities carry no location: a change-log path is bound by name only, so they never join the
    commit-derived file signals that consumers match by location.  The payload holds the accepted
    file identity and the change-log lines that name it.
    """
    output = output or {}
    if "artifact" in output:
        document = _read(run_root, output["artifact"])
        for path in document["ranking"][:top_n]:
            value = document["files"][path]
            identity = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, snapshot, {
                "scope": "changelog_file", "path": path, **source_identity(source)})
            builder.add_entity(EntityRecord(
                identity, f"changelog:{path}", path,
                f"changelog file {path} rank {value['rank']} entries {value['change_count']} "
                f"lifetime {value['lifetime_change_count']}",
                {**value, "repository": dict(source), "window": document["window"],
                 "authority": history_changelog.AUTHORITY}))
    builder.add_coverage("changelog-history",
                         "complete" if output.get("terminal_status") == "SUCCEEDED" else
                         "partial" if "artifact" in output else "unavailable",
                         "; ".join(list(output.get("gap_codes", ()))[:20]) or output.get("reason")
                         or ("changelog_unit_not_run" if not output else None))


def _changelog_gap(unit_id: str, source_id: str, gap: Mapping[str, Any]) -> dict[str, Any]:
    scope = str(gap.get("path") or f"source:{source_id}")
    detail = f" ({gap['detail']})" if gap.get("detail") else ""
    return producer_gap(CHANGELOG_GAP_CODES[gap["gap"]],
                        f"{gap['gap']}: {scope}: {gap['count']} {gap['unit']}{detail}",
                        unit_id=unit_id, scope_id=scope)


def _chunk_line_history_batches(
    paths: Sequence[str],
    eligible: Mapping[str, Mapping[str, Any]],
) -> list[list[str]]:
    batches: list[list[str]] = []
    current: list[str] = []
    current_bytes = 0
    for path in paths:
        size = int(eligible[path].get("size_bytes", 0))
        if current and (
            len(current) >= MAX_LINE_HISTORY_BATCH_FILES
            or current_bytes + size > MAX_LINE_HISTORY_BATCH_BYTES
        ):
            batches.append(current)
            current = []
            current_bytes = 0
        current.append(path)
        current_bytes += size
    if current:
        batches.append(current)
    return batches


def _chunk_symbol_batches(
    paths: Sequence[str],
    eligible: Mapping[str, Mapping[str, Any]],
    *,
    allow_batch: bool,
) -> list[list[str]]:
    if not allow_batch or len(paths) <= 1:
        return [[path] for path in paths]
    batches: list[list[str]] = []
    current: list[str] = []
    current_bytes = 0
    for path in paths:
        size = int(eligible[path].get("size_bytes", 0))
        if current and (
            len(current) >= MAX_SYMBOL_BATCH_FILES
            or current_bytes + size > MAX_SYMBOL_BATCH_BYTES
        ):
            batches.append(current)
            current = []
            current_bytes = 0
        current.append(path)
        current_bytes += size
    if current:
        batches.append(current)
    return batches


@contextmanager
def _tree_sitter_batch_scope(executor: Any) -> Iterator[None]:
    tool = None
    timeout_s = None
    if isinstance(executor, ContainerExecutor):
        try:
            tool = executor.catalog.tool(TREE_SITTER_TOOL)
            timeout_s = executor.catalog.admission_timeout_seconds
        except (AttributeError, KeyError, TypeError, ValueError):
            tool = None
    can_reserve = (
        tool is not None
        and isinstance(getattr(tool, "cpus", None), str)
        and isinstance(getattr(tool, "memory", None), str)
        and isinstance(timeout_s, int)
    )
    cm = (
        reserve_execution(
            cpu=tool.cpus,
            memory=tool.memory,
            action=f"scanner.{TREE_SITTER_TOOL}",
            timeout_seconds=timeout_s,
        )
        if can_reserve
        else nullcontext()
    )
    with cm:
        yield


def _execute_line_history(
    git: Any,
    selected: list[str],
    eligible: Mapping[str, Mapping[str, Any]],
    *,
    max_changes: int,
    max_record_bytes: int,
    path_prefix: str,
) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]], bool]:
    statuses: dict[str, str] = {}
    histories: dict[str, list[dict[str, Any]]] = {}
    failed = False
    if not selected:
        return statuses, histories, failed
    use_batch = (
        len(selected) >= 3
        and isinstance(git, GitRunner)
        and isinstance(git.executor, ContainerExecutor)
    )
    remaining_indices = list(range(len(selected)))
    if use_batch:
        with git.batch_scope():
            ren_run = git.batched_file_history_renames(max_changes + 1)
            try:
                if (
                    ren_run.exit_code == 0
                    and not ren_run.timed_out
                    and not ren_run.output_limit_reached
                    and ren_run.output is not None
                ):
                    try:
                        with ren_run.output.open("rb") as ren_stream:
                            renamed_paths = parse_rename_targets_stream(
                                ren_stream,
                                max_record_bytes=max_record_bytes,
                                path_prefix=path_prefix,
                            )
                    except (HistoryBoundError, HistoryFormatError):
                        renamed_paths = set(selected)
                    batchable = [
                        path for path in selected
                        if path not in renamed_paths and "\n" not in path and "\r" not in path
                    ]
                    fallback_set = set(selected) - set(batchable)
                    max_stdout = getattr(git.tool, "output_bytes", None)
                    max_file_out = max_stdout if isinstance(max_stdout, int) and max_stdout > 0 else None
                    for batch_idx, batch_paths in enumerate(_chunk_line_history_batches(batchable, eligible)):
                        b_run = git.batched_file_history(batch_idx, batch_paths, max_changes + 1)
                        try:
                            if (
                                b_run.exit_code != 0
                                or b_run.timed_out
                                or b_run.output_limit_reached
                                or b_run.output is None
                            ):
                                fallback_set.update(batch_paths)
                                continue
                            try:
                                with b_run.output.open("rb") as b_stream:
                                    parsed_map, batch_fb, commits_seen = parse_batched_file_history_stream(
                                        b_stream,
                                        batch_paths,
                                        path_prefix=path_prefix,
                                        max_file_output_bytes=max_file_out,
                                    )
                            except HistoryFormatError:
                                fallback_set.update(batch_paths)
                                continue
                            fallback_set.update(batch_fb)
                            for path in batch_paths:
                                if path in fallback_set:
                                    continue
                                entries = parsed_map.get(path, [])
                                if commits_seen > max_changes and len(entries) < max_changes:
                                    fallback_set.add(path)
                                    continue
                                histories[path] = entries[:max_changes]
                                statuses[path] = "complete"
                        finally:
                            if b_run.output is not None:
                                b_run.output.unlink(missing_ok=True)
                    remaining_indices = [idx for idx, path in enumerate(selected) if path not in statuses]
            finally:
                if ren_run.output is not None:
                    ren_run.output.unlink(missing_ok=True)
    if remaining_indices:
        runs = run_git_indexed(
            git,
            remaining_indices,
            lambda g, _pos, orig_idx: g.file_history(orig_idx, selected[orig_idx], max_changes),
        )
        for orig_idx, run in zip(remaining_indices, runs):
            path = selected[orig_idx]
            if run.exit_code != 0 or run.timed_out:
                statuses[path] = "unavailable:git_execution_failed"
                failed = True
            elif run.truncated:
                statuses[path] = "unavailable:line_history_truncated"
            else:
                try:
                    histories[path] = parse_file_history(run.stdout)
                    statuses[path] = "complete"
                except ValueError:
                    from appsec_review.runtime import execution_safety as safety
                    safety.fail("Git line-history output is malformed", action="history.lines")
                    statuses[path] = "unavailable:line_history_unparseable"
    return statuses, histories, failed


def build_job(*, executor_factory: ExecutorFactory | None = None,
              github_transport: Transport | None = None) -> Job:
    def factory(unit: UnitContext) -> ContainerExecutor:
        return executor_factory(unit) if executor_factory is not None else ContainerExecutor(
            load_catalog(unit.job.repository_root), unit.job.run_root)

    def source_of(unit: UnitContext) -> GitSource:
        value = dict(unit.output("resolve_sources.resolve_history_source")["git"])
        value["shallow"] = tuple(value["shallow"])
        value["observations"] = tuple(value["observations"])
        return GitSource(**value)

    def git_ready(unit: UnitContext) -> bool:
        binding = unit.output("resolve_sources.bind_snapshot")
        return binding["terminal_status"] not in SKIPPED and bool(binding.get("eligible"))

    def runner(unit: UnitContext) -> GitRunner:
        lane = _lane_tag(unit) or "default"
        scratch = unit.job.output_dir(HISTORY_TOOL_IO) / unit.unit_id.replace(".", "_") / lane
        return GitRunner(factory(unit), unit.job.target_root or Path(), scratch, source_of(unit),
                         _limits(unit), path_prefix=lane_source(unit).get("root", "."))

    def eligible_of(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
        return unit.output("resolve_sources.bind_snapshot")["eligible"]

    def resolve(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        inputs = _load_inputs(unit.job.run_root)
        swift_count = swift_inventory_count(inputs["files"])
        if not unit.job.tools.enable_swift:
            inputs["files"] = list(filter_swift_files(inputs["files"], enabled=False))
        # Global exclusions already left the catalog; the job's own patterns apply here.
        exclusions = unit.job.config.exclusions
        configured = [{"path": str(item["path"]), **rule.as_dict()} for item in inputs["files"]
                      if (rule := exclusions.match(str(item["path"]))) is not None]
        excluded_paths = {item["path"] for item in configured}
        inputs["files"] = [item for item in inputs["files"] if str(item["path"]) not in excluded_paths]
        if inputs["source_fingerprint"] != unit.job.source_fingerprint:
            raise ValueError("graph target fingerprint does not match the accepted catalog")
        target = unit.job.target_root
        if target is None:
            descriptors = [{"source_id": ".", "root": ".", "git": GitSource("SKIPPED_NA", "no_target").as_dict()}]
        else:
            try:
                descriptors = discover_sources(
                    target=target, repository=unit.job.repository_root, acquisition=inputs["acquisition"],
                    components=inputs["components"], api_base=str(settings.github["api_base"]),
                    acquisition_sha256=inputs.get("acquisition_sha256"))
            except (OSError, ValueError) as exc:
                reason = (str(exc) if str(exc) in {"history_metadata_discovery_bound_reached",
                                                  "history_source_count_bound_reached"} else
                          "source_discovery_unavailable:" + type(exc).__name__)
                unit.job.events.write("SOURCE_HISTORY_DISCOVERY_FAILED", error_type=type(exc).__name__)
                descriptors = [{"source_id": ".", "root": ".", "git": GitSource("GAP", reason).as_dict()}]
        identity = _run_history_identity(target, unit.job.run_root)
        repository_count = len(descriptors)
        root_set = {descriptor["root"] for descriptor in descriptors}
        files_by_root: dict[str, list[Mapping[str, Any]]] = {}
        unowned: list[Mapping[str, Any]] = []
        if root_set:
            has_dot = "." in root_set
            for item in inputs["files"]:
                path = item["path"]
                owner_root: str | None = None
                idx = path.rfind("/")
                while idx != -1:
                    cand = path[:idx]
                    if cand in root_set:
                        owner_root = cand
                        break
                    idx = path.rfind("/", 0, idx)
                if owner_root is None and has_dot:
                    owner_root = "."
                (unowned if owner_root is None else files_by_root.setdefault(owner_root, [])).append(item)
        coverage = None
        if unowned:
            coverage = unowned_coverage(len(unowned), len(inputs["files"]))
            descriptors = [unowned_source(inputs["components"], coverage), *descriptors]
            files_by_root["."] = unowned
        results = {}
        for descriptor in descriptors:
            root = descriptor["root"]
            git = GitSource(**descriptor["git"])
            if swift_count and not inputs["files"] and not unit.job.tools.enable_swift:
                git = GitSource("SKIPPED_POLICY", "swift_execution_disabled")
            elif not settings.git_enabled:
                git = GitSource("SKIPPED_POLICY", "git_history_disabled")
            repository = descriptor.get("github_repository")
            # A singular operator override remains valid only for a single source. Files outside
            # every repository are neither a repository nor a reason to drop the override.
            if repository_count == 1 and not (coverage and root == ".") and settings.github["repository"]:
                repository = settings.github["repository"]
            github = (("SKIPPED_POLICY", "github_enrichment_disabled") if settings.github["enabled"] is False else
                      ("GAP", "no_git_history") if git.decision == "GAP" else
                      ("SKIPPED_NA", "no_git_history") if git.decision != "SUCCEEDED" else
                      ("SKIPPED_NA", "github_repository_unavailable") if not repository else
                      ("PENDING", "awaiting_git_history"))
            owned_files = list(files_by_root.get(root, ()))
            gaps = [git.reason] if git.decision == "GAP" else []
            if swift_count and not unit.job.tools.enable_swift:
                gaps.append(SWIFT_KNOWN_GAP)
            source = {key: value for key, value in descriptor.items() if key != "git"}
            source["github_repository"] = repository
            source["source_count"] = repository_count
            result = {"identity": identity, "source": source, "git": git.as_dict(),
                      "github": {"decision": github[0], "reason": github[1]},
                      "inputs": {**inputs, "files": owned_files},
                      "configured_exclusions": configured, "gaps": gaps,
                      "terminal_status": git.decision if git.decision in SKIPPED else _status(gaps)}
            export = descriptor.get("review_export")
            if export:
                try:
                    document = read_pinned(unit.job.repository_root, export["export_path"],
                                           export["export_sha256"], limit=64 * 1024 * 1024)
                    result["review_records"] = _write(
                        replace(unit, unit_root=unit.unit_root / "sources" / source_key(source)),
                        "acquired-review-records.json", document)
                except (KeyError, OSError, ValueError) as exc:
                    gaps.append(f"acquired_review_records_unavailable:{type(exc).__name__}")
                    result["terminal_status"] = "PARTIAL"
            results[source["source_id"]] = result
            unit.job.events.write("SOURCE_HISTORY_RESOLVED", source_id=source["source_id"],
                                  git_decision=git.decision, git_reason=git.reason, github_decision=github[0])
        if len(results) == 1 and descriptors[0]["root"] == ".":
            return next(iter(results.values()))
        gaps = sorted({f"{key}:{gap}" for key, value in results.items() for gap in value["gaps"]})
        combined = {"identity": identity, "by_source": results, "gaps": gaps, "terminal_status": _status(gaps)}
        # A policy skip replaces the gap, so incomplete coverage is only claimed while the gap stands.
        if coverage and results["."]["git"]["decision"] == "GAP":
            combined["coverage"] = coverage
        return combined

    def bind(unit: UnitContext) -> Mapping[str, Any]:
        resolved = unit.output("resolve_sources.resolve_history_source")
        source = source_of(unit)
        if source.decision != "SUCCEEDED":
            terminal = source.decision if source.decision in SKIPPED else "PARTIAL"
            return {"binding": "not_applicable", "eligible": {}, "gaps": list(resolved["gaps"]),
                    "terminal_status": terminal}
        git = runner(unit)
        tree_run = git.tree()
        if tree_run.exit_code != 0 or tree_run.timed_out:
            from appsec_review.runtime import execution_safety as safety
            safety.fail("Git tree acquisition failed", action="history.tree")
            return {"binding": "unavailable", "eligible": {}, "gaps": ["git_execution_failed:ls-tree"],
                    "executions": [tree_run.execution], "terminal_status": "PARTIAL",
                    "dispositions": [{"disposition": "GAP", "reason": "git_execution_failed"}]}
        root = lane_source(unit).get("root", ".")
        listing = tree_run.stdout
        if tree_run.truncated:
            listing = listing[:listing.rfind(b"\0") + 1]
        try:
            entries = parse_tree(listing)
        except HistoryFormatError:
            unit.job.events.write("SOURCE_HISTORY_UNPARSEABLE", producer="tree")
            return {"binding": "unavailable", "eligible": {}, "gaps": ["git_tree_unparseable"],
                    "executions": [tree_run.execution], "terminal_status": "PARTIAL",
                    "dispositions": [{"disposition": "GAP", "reason": "git_tree_unparseable"}]}
        tree = {target_path(root, path): value for path, value in entries.items()}
        target = (unit.job.target_root or Path()).resolve()
        eligible: dict[str, dict[str, Any]] = {}
        divergent: list[str] = []
        untracked: list[str] = []
        matched = 0
        for item in resolved["inputs"]["files"]:
            path = str(item["path"])
            data = (target / path).read_bytes()
            if hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError(f"accepted target bytes changed: {path}")
            entry = tree.get(path)
            if entry is None or entry["type"] != "blob":
                untracked.append(path)
                continue
            exact = blob_id(data, source.object_format) == entry["oid"]
            matched += exact
            if not exact:
                divergent.append(path)
            eligible[path] = {"sha256": item["sha256"], "size_bytes": len(data), "exact": exact,
                              "source_id": lane_source(unit).get("source_id", "."),
                              "source_path": path if root == "." else path[len(root) + 1:],
                              "source_root": root, "pinned_revision": lane_source(unit).get("pinned_revision"),
                              "blob_id": entry["oid"], "language": item.get("language"),
                              "line_count": sum(1 for line in data.splitlines() if line.strip()),
                              "span_lines": max(1, data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1))}
        gaps: list[str] = []
        if tree_run.truncated:
            gaps.append("tree_listing_truncated")
        submodules = sorted(path for path, entry in tree.items() if entry["type"] == "commit")
        if submodules:
            gaps.append("submodule_history_not_followed")
        if resolved["inputs"]["files"] and not matched:
            binding = "unrelated"
            gaps.append("history_not_of_snapshot")
            eligible = {}
        else:
            binding = "exact" if not divergent and not untracked else "partial"
        if divergent:
            gaps.append("working_tree_divergent")
        if untracked:
            gaps.append("untracked_path")
        document = {"schema": "appsec-review/source-history-binding/1", "binding": binding,
                    "source": lane_source(unit),
                    "snapshot_commit": source.snapshot_commit, "object_format": source.object_format,
                    "divergent_paths": divergent, "untracked_paths": untracked, "submodule_paths": submodules,
                    "tree_entry_count": len(tree), "matched_count": matched}
        return {"binding": binding, "eligible": eligible, "artifact": _write(unit, "binding.json", document),
                "gaps": sorted(set(gaps)), "executions": [tree_run.execution],
                "counts": {"divergent_count": len(divergent), "untracked_count": len(untracked),
                           "matched_count": matched, "submodule_count": len(submodules)},
                "terminal_status": _status(gaps)}

    def acquire(unit: UnitContext) -> Mapping[str, Any]:
        if not git_ready(unit):
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "reason": "no_bound_history"}
        settings = _settings(unit.job)
        limits = _limits(unit)
        git = runner(unit)
        count = settings.max_changes + 1
        from appsec_review.runtime import execution_safety as safety
        runs = []
        for name, producer in (("log", git.log), ("messages", git.messages)):
            run = producer(count)
            runs.append((name, run))
            if run.output_limit_reached:
                safety.fail("Git output bound reached; partial output retained",
                            action=f"history.{name}", expected=True)
            safety.failed_result(run.exit_code != 0 or run.timed_out or run.output is None,
                                 f"Git {name} producer failed; partial output retained",
                                 action=f"history.{name}")
        executions = [run.execution for _, run in runs]
        limited = [name for name, run in runs if run.output_limit_reached]
        failed = [name for name, run in runs if name not in limited and
                  (run.exit_code != 0 or run.timed_out or run.output is None)]
        if limited or failed:
            from appsec_review.runtime import execution_safety as safety
            safety.fail("Git history acquisition failed or exceeded its bound; partial output retained",
                        action="history.acquire", expected=bool(limited) and not failed)
            for _, run in runs:
                if run.output is not None:
                    run.output.unlink(missing_ok=True)
        if limited:
            unit.job.events.write("SOURCE_HISTORY_RESOURCE_LIMIT_REACHED", producers=limited,
                                  max_output_bytes=limits.max_output_bytes)
            return {"terminal_status": "PARTIAL", "executions": executions, "resource_limits": limits.as_dict(),
                    "resource_limit": {"disposition": "LIMIT_REACHED", "mechanism": "RLIMIT_FSIZE",
                                       "producers": limited, "partial_output": "discarded"},
                    "gaps": sorted([f"git_output_limit_reached:{name}" for name in limited] +
                                   [f"git_execution_failed:{name}" for name in failed])}
        if failed:
            return {"terminal_status": "PARTIAL", "gaps": [f"git_execution_failed:{name}" for name in failed],
                    "executions": executions, "dispositions": [{"disposition": "GAP", "reason": "git_execution_failed"}]}
        source = source_of(unit)
        raw = unit.job.output_dir(RAW_GIT_HISTORY) / (_lane_tag(unit) or "default")
        retained: dict[str, dict[str, Any]] = {}
        for name, run in runs:
            assert run.output is not None
            try:
                artifact = _retain(unit.job.run_root, run.output, raw / f"{name}.bin", limits.max_output_bytes)
            except HistoryBoundError as exc:
                return {"terminal_status": "PARTIAL", "gaps": [f"{exc.gap}:{name}"], "executions": executions,
                        "resource_limits": limits.as_dict()}
            retained[name] = {**artifact, "execution": {
                "status": "COMPLETED", "exit_code": run.exit_code, "image_id": run.execution["image_id"],
                "argv_identity": run.execution["argv_identity"],
                "file_size_limit_bytes": run.execution["file_size_limit_bytes"],
                "receipt": _artifact(unit.job.run_root, unit.job.run_root / run.execution["receipt_path"])},
                "source": {**lane_source(unit), "snapshot_commit": source.snapshot_commit, "object_format": source.object_format,
                           "history_identity": unit.output("resolve_sources.resolve_history_source")["identity"]}}
        return {"raw_log": retained["log"], "raw_messages": retained["messages"],
                "executions": executions, "image_id": runs[0][1].execution["image_id"],
                "argv_version": ARGV_VERSION, "parser": PARSER_IDENTITY, "resource_limits": limits.as_dict(),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def normalize(unit: UnitContext) -> Mapping[str, Any]:
        acquired = unit.output("acquire.git_history")
        if "raw_log" not in acquired:
            return {"terminal_status": acquired["terminal_status"], "gaps": list(acquired["gaps"]), "change_count": 0}
        settings = _settings(unit.job)
        try:
            with _verified_stream(unit.job.run_root, acquired["raw_log"]) as stream:
                commits = parse_log_stream(stream, max_record_bytes=_limits(unit).max_record_bytes,
                                           max_changed_paths=_limits(unit).max_changed_paths)
        except HistoryBoundError as exc:
            unit.job.events.write("SOURCE_HISTORY_RESOURCE_LIMIT_REACHED", producers=["log"], bound=exc.gap)
            return {"terminal_status": "PARTIAL", "gaps": [exc.gap], "change_count": 0,
                    "resource_limits": _limits(unit).as_dict(),
                    "resource_limit": {"disposition": "LIMIT_REACHED", "mechanism": "bounded-record-parser",
                                       "producers": ["log"], "partial_output": "rejected"}}
        except HistoryFormatError as exc:
            unit.job.events.write("SOURCE_HISTORY_UNPARSEABLE", producer="log", detail=str(exc))
            return {"terminal_status": "PARTIAL", "gaps": ["git_log_unparseable"], "change_count": 0}
        map_commits(commits, lane_source(unit).get("root", "."))
        normalized = history_signals.normalize(
            commits, current_paths=eligible_of(unit), shallow=source_of(unit).shallow,
            window_months=settings.history_window_months, max_changes=settings.max_changes,
            bulk_threshold=settings.bulk_change_file_threshold)
        walked = [str(item["commit"]) for item in commits[:settings.max_changes]]
        document = {"schema": "appsec-review/source-history-changes/2", "normalizer": history_signals.NORMALIZER_IDENTITY,
                    "source": lane_source(unit),
                    "window": WINDOW_IDENTITY, "anchor_time": normalized["anchor_time"],
                    "window_start": normalized.get("window_start"), "walked_commits": walked,
                    "message_boundary_commit": (str(commits[settings.max_changes]["commit"])
                                                if len(commits) > settings.max_changes else None),
                    "changes": normalized["changes"]}
        return {"artifact": _write(unit, "changes.json", document), "change_count": len(normalized["changes"]),
                "walked_change_count": normalized["walked_change_count"], "anchor_time": normalized["anchor_time"],
                "window_start": normalized.get("window_start"),
                "author_count": normalized["author_count"], "observations": normalized["observations"],
                "gaps": normalized["gaps"], "terminal_status": _status(normalized["gaps"])}

    def github_enrichment(unit: UnitContext) -> Mapping[str, Any]:
        resolved = unit.output("resolve_sources.resolve_history_source")["github"]
        normalized = unit.output("acquire.normalize_changes")
        if resolved["decision"] == "GAP":
            return {"terminal_status": "PARTIAL", "reason": resolved["reason"],
                    "gaps": [resolved["reason"]], "facts_count": 0}
        if resolved["decision"] in SKIPPED:
            return {"terminal_status": resolved["decision"], "reason": resolved["reason"], "gaps": [], "facts_count": 0}
        if "artifact" not in normalized:
            if source_of(unit).decision == "GAP":
                return {"terminal_status": "PARTIAL", "reason": "no_git_history",
                        "gaps": ["no_git_history"], "facts_count": 0}
            return {"terminal_status": "SKIPPED_NA", "reason": "no_git_history", "gaps": [], "facts_count": 0}
        configured = {**_settings(unit.job).github,
                      "repository": lane_source(unit).get("github_repository") or _settings(unit.job).github["repository"]}
        if not os.environ.get(str(configured["token_env"])):
            return {"terminal_status": "PARTIAL", "reason": "github_credentials_missing",
                    "gaps": ["github_credentials_missing"], "facts_count": 0}
        changes = _read(unit.job.run_root, normalized["artifact"])["changes"]
        snapshot_commit = str(source_of(unit).snapshot_commit)
        commit_ids = [str(item["change_id"]) for item in changes]
        try:
            settings = _github_settings(configured, os.environ.get(str(configured["token_env"])) or None)
            result = enrich(GitHubClient(settings, github_transport), snapshot_commit, commit_ids)
            repository = settings.repository
            api_base = settings.api_base
        except (OSError, urllib.error.URLError, http.client.HTTPException, ValueError) as exc:
            repository = str(configured["repository"])
            api_base = str(configured["api_base"])
            result = {
                "facts": {},
                "gaps": ["github_transport_unavailable"],
                "retriable": True,
                "missing_commit_count": len(commit_ids),
                "indeterminate_count": 0,
                "pagination": {
                    "identity": PAGINATION_IDENTITY,
                    "per_page": configured["per_page"],
                    "max_pages": configured["max_pages"],
                    "max_records": configured["max_records"],
                },
                "snapshot_response": {},
                "requests": 0,
                "statuses": {},
            }
            unit.job.events.write("SOURCE_HISTORY_GITHUB_FAILED", error_type=type(exc).__name__)
        document = {"schema": "appsec-review/source-history-github/1", "repository": repository,
                    "api_base": api_base, **result}
        output = {"artifact": _write(unit, "github-enrichment.json", document), "facts_count": len(result["facts"]),
                  "indeterminate_count": result["indeterminate_count"], "pagination": result["pagination"],
                  "requests": result["requests"], "gaps": list(result["gaps"]),
                  "terminal_status": _status(list(result["gaps"]))}
        if result["retriable"]:
            output["dispositions"] = [{"disposition": "GAP", "reason": "github_enrichment_retriable"}]
        unit.job.events.write("SOURCE_HISTORY_GITHUB_ENRICHED", facts_count=len(result["facts"]),
                              requests=result["requests"], gap_count=len(result["gaps"]))
        return output

    def github_facts(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
        output = unit.output("acquire.github_enrichment")
        return _read(unit.job.run_root, output["artifact"])["facts"] if "artifact" in output else {}

    def classes_of(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
        output = unit.output("analyze.classify_changes")
        return _read(unit.job.run_root, output["artifact"])["classes"] if "artifact" in output else {}

    def classify(unit: UnitContext) -> Mapping[str, Any]:
        normalized = unit.output("acquire.normalize_changes")
        if "artifact" not in normalized:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        settings = _settings(unit.job)
        changes = _read(unit.job.run_root, normalized["artifact"])
        with _verified_stream(unit.job.run_root, unit.output("acquire.git_history")["raw_messages"]) as stream:
            messages, gaps, oversized = parse_messages_stream(
                stream, changes["walked_commits"], max_message_bytes=_limits(unit).max_message_bytes,
                boundary_commit=changes.get("message_boundary_commit"))
        classes = history_signals.classify(
            changes["changes"], messages, github_facts(unit), known_commits=changes["walked_commits"],
            fix_labels=settings.fix_labels, security_labels=settings.security_labels,
            formatting_tolerance=settings.filters.formatting_balance_tolerance,
            incomplete_messages=oversized)
        counts = {key: sum(1 for value in classes.values() if value.get(key))
                  for key in ("fix", "security_fix", "revert", "formatting")}
        counts["message_incomplete"] = sum(1 for value in classes.values() if not value["message_complete"])
        document = {"schema": "appsec-review/source-history-classification/2",
                    "rules": history_signals.RULES_IDENTITY, "formatting_rules": FORMATTING_IDENTITY,
                    "parser": PARSER_IDENTITY, "max_message_bytes": _limits(unit).max_message_bytes,
                    "classes": classes}
        return {"artifact": _write(unit, "classification.json", document), "counts": counts,
                "gaps": gaps, "terminal_status": _status(gaps)}

    def compute(unit: UnitContext) -> Mapping[str, Any]:
        normalized = unit.output("acquire.normalize_changes")
        if "artifact" not in normalized:
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "files": {}, "components": {}}
        settings = _settings(unit.job)
        changes = _read(unit.job.run_root, normalized["artifact"])
        roots = history_signals.component_roots(
            unit.output("resolve_sources.resolve_history_source")["inputs"]["components"])
        values = history_signals.compute_signals(
            changes["changes"], classes_of(unit), github_facts(unit), eligible=eligible_of(unit), roots=roots,
            anchor_time=changes["anchor_time"], window_months=settings.history_window_months,
            half_life_days=settings.recency_half_life_days, minor_author_share=settings.minor_author_share,
            fix_interval_days=settings.fix_on_fix_interval_days, filters=settings.filters)
        excluded: dict[str, int] = {}
        for value in values["files"].values():
            if value["rank_eligibility"] != "eligible":
                excluded[value["rank_eligibility"]] = excluded.get(value["rank_eligibility"], 0) + 1
        return {"artifact": _write(unit, "raw-signals.json", values), "file_count": len(values["files"]),
                "component_count": len(values["components"]), "rank_exclusions": dict(sorted(excluded.items())),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def file_signals(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
        return _read(unit.job.run_root, unit.output("analyze.compute_signals")["artifact"])["files"]

    def blame(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "young_line_share": {}}
        settings = _settings(unit.job)
        files = file_signals(unit)
        eligible = eligible_of(unit)
        candidates = [path for path in _ranking_candidates(files)
                      if eligible[path]["exact"] and eligible[path]["size_bytes"] <= settings.blame_max_file_bytes]
        limit = settings.blame_max_files
        gaps = ["blame_bound_reached"] if len(candidates) > limit else []
        anchor = unit.output("acquire.normalize_changes")["anchor_time"]
        if anchor is None:  # No commit has a readable date, so no line has an age.
            gaps = ["blame_skipped:no_dated_commit"]
            return {"young_line_share": {}, "blamed_file_count": 0, "candidate_count": len(candidates),
                    "gaps": gaps, "terminal_status": _status(gaps)}
        threshold = int(anchor) - settings.young_line_days * history_signals.DAY
        shares: dict[str, float] = {}
        failures = 0
        selected = candidates[:limit]
        git = runner(unit) if selected else None
        runs = run_git_indexed(git, selected, lambda g, index, path: g.blame(index, path)) if selected else []
        for path, run in zip(selected, runs):
            if run.exit_code != 0 or run.timed_out or run.truncated:
                failures += 1
                continue
            try:
                times = parse_blame(run.stdout)
            except HistoryFormatError:
                failures += 1
                continue
            if times:
                shares[path] = round(sum(1 for value in times if value >= threshold) / len(times), 6)
        if failures:
            gaps.append("blame_execution_failed")
        return {"young_line_share": dict(sorted(shares.items())), "blamed_file_count": len(shares),
                "candidate_count": len(candidates), "gaps": gaps, "terminal_status": _status(gaps)}

    def coupling(unit: UnitContext) -> Mapping[str, Any]:
        normalized = unit.output("acquire.normalize_changes")
        if "artifact" not in normalized:
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "partners": {}}
        settings = _settings(unit.job)
        partners = history_signals.co_change(
            _read(unit.job.run_root, normalized["artifact"])["changes"], classes_of(unit),
            eligible=eligible_of(unit),
            roots=history_signals.component_roots(
                unit.output("resolve_sources.resolve_history_source")["inputs"]["components"]),
            top_k=settings.co_change_top_k, min_support=settings.co_change_min_support)
        return {"artifact": _write(unit, "co-change.json", partners), "file_count": len(partners),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def line_history(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        settings = _settings(unit.job)
        eligible = eligible_of(unit)
        statuses: dict[str, str] = {}
        candidates = []
        for path in _ranking_candidates(file_signals(unit)):
            if not eligible[path]["exact"]:
                statuses[path] = "unavailable:working_tree_divergent"
            elif eligible[path]["size_bytes"] > settings.line_history_max_file_bytes:
                statuses[path] = "unavailable:line_history_file_too_large"
            else:
                candidates.append(path)
        for path in candidates[settings.line_history_max_files:]:
            statuses[path] = "unavailable:line_history_bound_reached"
        selected = candidates[:settings.line_history_max_files]
        git = runner(unit) if selected else None
        exec_statuses, histories, failed = _execute_line_history(
            git,
            selected,
            eligible,
            max_changes=settings.max_changes,
            max_record_bytes=_limits(unit).max_record_bytes,
            path_prefix=lane_source(unit).get("root", "."),
        )
        statuses.update(exec_statuses)
        gaps = sorted({f"line_history:{_reason(value)}" if _reason(value) == "git_execution_failed" else _reason(value)
                       for value in statuses.values() if value != "complete"} - {"working_tree_divergent"})
        document = {"schema": "appsec-review/source-history-lines/1", "identity": LINE_HISTORY_IDENTITY,
                    "statuses": dict(sorted(statuses.items())), "files": dict(sorted(histories.items()))}
        output = {"artifact": _write(unit, "line-history.json", document), "file_count": len(histories),
                  "gaps": gaps, "terminal_status": _status(gaps)}
        if failed:
            output["dispositions"] = [{"disposition": "GAP", "reason": "git_execution_failed"}]
        return output

    def symbol_spans(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        settings = _settings(unit.job)
        eligible = eligible_of(unit)
        ranked = _ranking_candidates(file_signals(unit))
        statuses: dict[str, str] = {}
        results: dict[str, dict[str, Any]] = {}
        output: dict[str, Any] = {}

        def finish(gaps: list[str], terminal: str | None = None) -> Mapping[str, Any]:
            document = {"schema": "appsec-review/source-history-symbols/1", "identity": SYMBOL_IDENTITY,
                        "complexity_rules": COMPLEXITY_IDENTITY, "statuses": dict(sorted(statuses.items())),
                        "files": dict(sorted(results.items()))}
            return {**output, "artifact": _write(unit, "symbols.json", document), "file_count": len(results),
                    "gaps": gaps, "terminal_status": terminal or _status(gaps)}

        if not settings.symbols_enabled:
            statuses.update({path: "unavailable:symbol_spans_disabled" for path in ranked})
            return finish(["symbol_spans_disabled"] if ranked else [])
        languages: dict[str, str] = {}
        candidates = []
        for path in ranked:
            language = tree_sitter_language(eligible[path].get("language"), path)
            if not eligible[path]["exact"]:
                statuses[path] = "unavailable:working_tree_divergent"
            elif language is None:
                statuses[path] = "unavailable:symbol_language_unsupported"
            elif eligible[path]["size_bytes"] > settings.symbols_max_file_bytes:
                statuses[path] = "unavailable:symbol_file_too_large"
            else:
                languages[path] = language
                candidates.append(path)
        for path in candidates[settings.symbols_max_files:]:
            statuses[path] = "unavailable:symbol_spans_bound_reached"
        selected = candidates[:settings.symbols_max_files]
        if selected:
            from appsec_review.jobs.job_tree_sitter_ast.job import _grammar_locks
            from appsec_review.jobs.job_tree_sitter_ast.scope_execution import _validate_container_output
            try:
                locks, asset_lock = _grammar_locks(unit.job.repository_root)
                executor = factory(unit)
                image_id = executor.resolve_image(executor.catalog.tool(TREE_SITTER_TOOL))
            except (KeyError, OSError, RuntimeError, ValueError):
                from appsec_review.runtime import execution_safety as safety
                safety.fail("source-history parser image is unavailable", action="history.parser")
                statuses.update({path: "unavailable:tree_sitter_unavailable" for path in selected})
                output["dispositions"] = [{"disposition": "GAP", "reason": "tree_sitter_unavailable"}]
                selected = []
            groups: dict[str, list[str]] = {}
            for path in selected:
                if languages[path] in locks:
                    groups.setdefault(languages[path], []).append(path)
                else:
                    statuses[path] = "unavailable:symbol_language_unsupported"
            target = (unit.job.target_root or Path()).resolve()
            allow_batch = (
                groups
                and isinstance(executor, ContainerExecutor)
                and (executor.runner is _default_runner or getattr(executor.runner, "supports_batch_parse", False))
            )

            def parse_batch(language: str, batch_paths: Sequence[str]) -> None:
                if len(batch_paths) == 1:
                    leaf_id = hashlib.sha256(batch_paths[0].encode("utf-8")).hexdigest()
                    scope_id = f"history-{language}-{leaf_id}"
                else:
                    batch_hash = hashlib.sha256("\0".join(batch_paths).encode("utf-8")).hexdigest()
                    leaf_id = f"batch-{batch_hash}"
                    scope_id = f"history-{language}-batch-{batch_hash}"
                scratch = (unit.job.output_dir(HISTORY_TOOL_IO) / "tree-sitter" / (_lane_tag(unit) or "default") /
                           re.sub(r"[^a-z0-9]+", "-", language.lower()) / leaf_id)
                scratch.mkdir(parents=True, exist_ok=True)
                request = {"schema": "appsec-review/tree-sitter-request/1", "scope_id": scope_id,
                           "language": language, "max_nodes": settings.symbols_max_nodes_per_file,
                           "max_scope_nodes": settings.symbols_max_nodes_per_file * len(batch_paths),
                           "max_file_bytes": settings.symbols_max_file_bytes,
                           "files": [{"path": p, "sha256": eligible[p]["sha256"]} for p in batch_paths]}
                request_path = scratch / "request.json"
                atomic_json(request_path, request)
                # The parser runs as a different non-root UID: it may read the request and create its output.
                request_path.chmod(0o444)
                scratch.chmod(0o733)
                measurement = TreeSitterInvocation.for_unit(unit, request)
                try:
                    execution = executor.execute(ExecutionRequest(
                        TREE_SITTER_TOOL, ("/opt/appsec/parser.py", "parse", "--request", "/scratch/request.json",
                                           "--output", "/scratch/output.json"),
                        unit.job.target_root or Path(), scratch, working_directory="/scratch", measurement=measurement))
                except (OSError, RuntimeError, ValueError):
                    from appsec_review.runtime import execution_safety as safety
                    safety.fail("source-history parser execution failed", action="history.parser")
                    execution = None
                output_path = scratch / "output.json"
                if (execution is None or execution.exit_code != 0 or execution.timed_out or execution.oom_killed
                        or not output_path.is_file()):
                    if len(batch_paths) > 1:
                        for single in batch_paths:
                            parse_batch(language, (single,))
                        return
                    from appsec_review.runtime import execution_safety as safety
                    safety.fail("source-history parser failed or omitted output", action="history.parser")
                    statuses[batch_paths[0]] = "unavailable:tree_sitter_execution_failed"
                    output["dispositions"] = [{"disposition": "GAP", "reason": "tree_sitter_execution_failed"}]
                    return
                container_output = json.loads(output_path.read_text(encoding="utf-8"))
                _validate_container_output(container_output, scope=None, grammar=locks[language],
                                           asset_lock=asset_lock, image_id=image_id,
                                           execution_image_id=execution.image_id)
                if container_output.get("scope_id") != request["scope_id"] or container_output.get("language") != language:
                    raise ValueError("Tree-sitter output scope identity mismatch")
                requested_shas = {p: eligible[p]["sha256"] for p in batch_paths}
                seen: set[str] = set()
                for record in container_output.get("records", ()):
                    rec_path = record.get("path")
                    if (
                        not isinstance(rec_path, str)
                        or rec_path not in requested_shas
                        or rec_path in seen
                        or record.get("sha256") != requested_shas[rec_path]
                    ):
                        raise ValueError("Tree-sitter output names an unrequested path or a changed source hash")
                    seen.add(rec_path)
                    if record.get("status") == "TRUNCATED":
                        statuses[rec_path] = "unavailable:symbol_file_truncated"
                        continue
                    source = (target / rec_path).read_bytes()
                    if hashlib.sha256(source).hexdigest() != requested_shas[rec_path]:
                        raise ValueError(f"accepted target bytes changed: {rec_path}")
                    results[rec_path] = extract(record, source, language, rec_path)
                    statuses[rec_path] = results[rec_path]["status"]
                    if isinstance(record, dict) and len(batch_paths) > 1:
                        record["nodes"] = ()
                for req_path in batch_paths:
                    if req_path not in seen:
                        statuses[req_path] = "unavailable:tree_sitter_omitted_file"
                measurement.record_output(unit.job.run_root, container_output)

            def header_fallback(language: str, path: str) -> str | None:
                if not path.lower().endswith(".h"):
                    return None
                candidate = "C++" if language == "C" else "C" if language in {"C++", "C/C++"} else None
                return candidate if candidate in locks else None

            if groups:
                with _tree_sitter_batch_scope(executor):
                    for language, paths in sorted(groups.items()):
                        for batch in _chunk_symbol_batches(paths, eligible, allow_batch=bool(allow_batch)):
                            parse_batch(language, batch)
                        retry_by_lang: dict[str, list[str]] = {}
                        prior_by_path: dict[str, tuple[dict[str, Any], str]] = {}
                        for path in paths:
                            retry = header_fallback(language, path)
                            if retry is not None and path in results and "parse_errors_present" in results[path]["gaps"]:
                                prior_by_path[path] = (results[path], statuses[path])
                                retry_by_lang.setdefault(retry, []).append(path)
                        for retry_lang, retry_paths in sorted(retry_by_lang.items()):
                            for batch in _chunk_symbol_batches(retry_paths, eligible, allow_batch=bool(allow_batch)):
                                parse_batch(retry_lang, batch)
                            for path in retry_paths:
                                prior_result, prior_status = prior_by_path[path]
                                if statuses[path].startswith("unavailable:tree_sitter_execution_failed"):
                                    results.pop(path, None)
                                elif statuses[path].startswith("unavailable:") or "parse_errors_present" in results[path]["gaps"]:
                                    results[path], statuses[path] = prior_result, prior_status
        gaps = sorted({_reason(value) for value in statuses.values() if value.startswith("unavailable:")} -
                      {"working_tree_divergent"} |
                      {gap for value in results.values() for gap in value["gaps"]})
        return finish(gaps)

    def lines_of(unit: UnitContext) -> tuple[Mapping[str, str], Mapping[str, Any]]:
        output = unit.output("analyze.line_history")
        if "artifact" not in output:
            return {}, {}
        document = _read(unit.job.run_root, output["artifact"])
        return document["statuses"], document["files"]

    def symbols_of(unit: UnitContext) -> tuple[Mapping[str, str], Mapping[str, Any]]:
        output = unit.output("analyze.symbol_spans")
        if "artifact" not in output:
            return {}, {}
        document = _read(unit.job.run_root, output["artifact"])
        return document["statuses"], document["files"]

    def file_lines(path: str, statuses: Mapping[str, str], histories: Mapping[str, Any],
                   eligible: Mapping[str, Mapping[str, Any]]) -> FileLines | None:
        if statuses.get(path) != "complete":
            return None
        return FileLines(histories[path], int(eligible[path]["span_lines"]))

    def fix_detection(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        settings = _settings(unit.job)
        eligible = eligible_of(unit)
        files = file_signals(unit)
        line_statuses, histories = lines_of(unit)
        symbol_statuses, symbol_files = symbols_of(unit)
        results: dict[str, dict[str, Any]] = {}
        for path in _ranking_candidates(files):
            changes = [change for change in files[path]["changes"] if not change["excluded"]]
            if sum(1 for change in changes if change["fix"]) < 2:
                continue
            available = path in symbol_files and symbol_files[path]["status"] != "unavailable"
            results[path] = fix_on_fix(
                changes, lines=file_lines(path, line_statuses, histories, eligible),
                lines_reason=_reason(line_statuses.get(path, "unavailable:line_history_unavailable")),
                symbols=symbol_files[path]["symbols"] if available else None,
                symbols_reason=_reason(symbol_statuses.get(path, "unavailable:symbol_spans_unavailable")),
                interval_days=settings.fix_on_fix_interval_days)
        gaps = ["fix_on_fix_undetermined"] if any(value["undetermined"] for value in results.values()) else []
        document = {"schema": "appsec-review/source-history-fix-on-fix/1", "rules": FIX_ON_FIX_IDENTITY,
                    "interval_days": settings.fix_on_fix_interval_days, "files": dict(sorted(results.items()))}
        return {"artifact": _write(unit, "fix-on-fix.json", document),
                "event_count": sum(len(value["events"]) for value in results.values()),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def symbol_signals(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": []}
        settings = _settings(unit.job)
        eligible = eligible_of(unit)
        files = file_signals(unit)
        line_statuses, histories = lines_of(unit)
        _, symbol_files = symbols_of(unit)
        fixes = _read(unit.job.run_root, unit.output("analyze.fix_on_fix")["artifact"])["files"]
        symbols: dict[str, dict[str, Any]] = {}
        incomplete: dict[str, list[str]] = {}
        for path in _ranking_candidates(files):
            extracted = symbol_files.get(path)
            lines = file_lines(path, line_statuses, histories, eligible)
            if extracted is None or extracted["status"] == "unavailable" or lines is None:
                continue
            changes = {change["change_id"]: change for change in files[path]["changes"] if not change["excluded"]}
            attributed, unmapped = attribute(list(changes.values()), lines, extracted["symbols"])
            if unmapped:
                incomplete[path] = unmapped
            events = fixes.get(path, {}).get("events", ())
            for symbol in extracted["symbols"]:
                records = attributed.get(symbol["symbol_id"], [])
                if not records:
                    continue
                authors: dict[str, int] = {}
                for record in records:
                    author = changes[record["change_id"]]["author"]
                    authors[author] = authors.get(author, 0) + 1
                added = sum(record["added"] for record in records)
                deleted = sum(record["deleted"] for record in records)
                lines_count = int(symbol["nonblank_lines"])
                symbols[symbol["symbol_id"]] = {
                    "source": lane_source(unit), "source_path": eligible[path]["source_path"],
                    **{key: symbol[key] for key in ("symbol_id", "qualified_name", "name", "kind", "language",
                                                    "start_line", "end_line", "start_column", "end_column",
                                                    "start_byte", "end_byte", "cyclomatic_complexity",
                                                    "cognitive_complexity", "complexity_gaps")},
                    "path": path, "component_id": files[path]["component_id"], "nonblank_lines": lines_count,
                    "change_count": len(records),
                    "revision_frequency": round(len(records) / settings.history_window_months, 6),
                    "lines_added": added, "lines_deleted": deleted, "churn_lines": added + deleted,
                    "relative_churn": round((added + deleted) / lines_count, 6) if lines_count else None,
                    "author_count": len(authors),
                    "author_commit_shares": {key: round(value / len(records), 6) for key, value in sorted(authors.items())},
                    "author_entropy": round(history_signals.entropy(authors.values()), 6),
                    "fix_change_count": sum(1 for record in records if changes[record["change_id"]]["fix"]),
                    "fix_on_fix_count": sum(1 for event in events if symbol["symbol_id"] in event.get("symbols", ())),
                    "last_change_time": max(changes[record["change_id"]]["effective_time"] for record in records),
                    "changes": records, "attribution": "hunk-region-to-innermost-symbol",
                    "attribution_gaps": ["symbol_attribution_incomplete"] if unmapped else [],
                }
        gaps = ["symbol_attribution_incomplete"] if incomplete else []
        document = {"schema": "appsec-review/source-history-symbol-signals/1", "symbols": dict(sorted(symbols.items())),
                    "unmapped_changes": dict(sorted(incomplete.items()))}
        return {"artifact": _write(unit, "symbol-signals.json", document), "symbol_count": len(symbols),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def changelog_lane(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit.job)
        if not settings.changelog_enabled:
            return {"terminal_status": "SKIPPED_POLICY", "reason": "changelog_history_disabled", "gaps": []}
        target = unit.job.target_root
        if target is None:
            return {"terminal_status": "SKIPPED_NA", "reason": "no_target", "gaps": []}
        limits = settings.changelog
        inputs = unit.output("resolve_sources.resolve_history_source")["inputs"]
        source = lane_source(unit)
        root, source_id = str(source.get("root", ".")), str(source.get("source_id", "."))
        # Candidates come from the accepted inventory only; the target tree is never scanned for them.
        catalog = {str(item["path"]): str(item["sha256"]) for item in inputs["files"]}
        candidates = sorted((path for path in catalog if history_changelog.is_changelog_name(path)),
                            key=lambda path: (path.count("/"), path))
        excluded = [dict(item) for item in inputs.get("changelog_exclusions", ())
                    if root == "." or str(item["path"]).startswith(root + "/")]
        if not candidates and not excluded:
            return {"terminal_status": "SKIPPED_NA", "reason": "no_changelog_files", "gaps": []}
        gaps: list[dict[str, Any]] = [
            {"gap": "changelog_excluded_from_inventory", "path": item["path"], "count": 1, "unit": "files",
             "detail": item["reason"]} for item in excluded]
        if len(candidates) > limits.max_files:
            gaps.append({"gap": "changelog_file_bound_reached", "path": None,
                         "count": len(candidates) - limits.max_files, "unit": "files"})
        read, parsed_files = [], []
        for path in candidates[:limits.max_files]:
            # One unreadable or unparseable file is a named gap; the other files and the Git lane go on.
            # Only the exception type is recorded: its message may quote target text.
            try:
                data, size = _read_bounded(target, {"path": path, "sha256": catalog[path]}, limits.max_file_bytes)
            except OSError as exc:
                gaps.append({"gap": "changelog_unreadable", "path": path, "count": 1, "unit": "files",
                             "detail": type(exc).__name__})
                continue
            unparsed_bytes = 0
            if size > limits.max_file_bytes:
                data = data[:data.rfind(b"\n") + 1]
                unparsed_bytes = size - len(data)
            try:
                parsed = history_changelog.parse(data, limits, history_signals.classify_text)
            except Exception as exc:  # noqa: BLE001 - untrusted input must not fail the history job
                gaps.append({"gap": "changelog_parser_failed", "path": path, "count": 1, "unit": "files",
                             "detail": type(exc).__name__})
                continue
            found = history_changelog.file_gaps(path, parsed, unparsed_bytes)
            gaps.extend(found)
            read.append({"path": path, "sha256": catalog[path], "size_bytes": size, "parsed_bytes": len(data),
                         "format": parsed["format"], "detected_format": parsed["detected_format"],
                         "status": parsed["status"], "counts": parsed["counts"],
                         "gaps": [item["gap"] for item in found]})
            parsed_files.append({"path": path, "parsed": parsed})
        summary = history_changelog.summarize(
            parsed_files, catalog=catalog, root=root, window_months=settings.history_window_months,
            bulk_threshold=settings.bulk_change_file_threshold)
        mentions = summary["totals"]["path_mentions"]
        unbound = mentions["ambiguous"] + mentions["unmatched"] + mentions["invalid"]
        if unbound:
            gaps.append({"gap": "changelog_paths_unbound", "path": None, "count": unbound, "unit": "path mentions",
                         "detail": f"ambiguous {mentions['ambiguous']}, unmatched {mentions['unmatched']}, "
                                   f"invalid {mentions['invalid']}"})
        document = {"schema": history_changelog.SCHEMA, "identity": history_changelog.IDENTITY,
                    "source": history_changelog.SOURCE, "repository": source,
                    "target_snapshot": unit.job.source_fingerprint, "authority": history_changelog.AUTHORITY,
                    "semantics": history_changelog.SEMANTICS, "rules": history_signals.RULES_IDENTITY,
                    "limits": limits.as_dict(), "bulk_change_file_threshold": settings.bulk_change_file_threshold,
                    "changelogs": read, "excluded": excluded, **summary, "gaps": gaps}
        records = [_changelog_gap(unit.unit_id, source_id, gap) for gap in gaps]
        totals = summary["totals"]
        unit.job.events.write("SOURCE_HISTORY_CHANGELOG_PARSED", source_id=source_id, file_count=len(read),
                              entry_count=totals["entry_count"], bound_file_count=totals["bound_file_count"],
                              gap_count=len(records))
        return {"artifact": _write(unit, "changelog.json", document), "source": history_changelog.SOURCE,
                "file_count": len(read), "formats": sorted({item["format"] for item in read if item["format"]}),
                "entry_count": totals["entry_count"], "bound_file_count": totals["bound_file_count"],
                "ranked_file_count": totals["ranked_file_count"], "window": summary["window"],
                "gap_codes": sorted({gap["gap"] for gap in gaps}), "gaps": records,
                "terminal_status": "PARTIAL" if records else "SUCCEEDED"}

    def changelog_history(unit: UnitContext) -> Mapping[str, Any]:
        """One bounded unit for every source lane; its gaps stay ``producer-gap/1`` records."""
        def contained(lane: UnitContext) -> Mapping[str, Any]:
            # The change log supplements the history; nothing it does may fail the Git lanes. Only a
            # change log that is no longer the accepted file stays a hard integrity refusal.
            try:
                return changelog_lane(lane)
            except ChangelogIntegrityError:
                raise
            except Exception as exc:  # noqa: BLE001
                source_id = str(lane_source(lane).get("source_id", "."))
                unit.job.events.write("SOURCE_HISTORY_CHANGELOG_FAILED", source_id=source_id,
                                      error_type=type(exc).__name__)
                gap = {"gap": "changelog_unit_failed", "path": None, "count": 1, "unit": "sources",
                       "detail": type(exc).__name__}
                return {"terminal_status": "PARTIAL", "reason": "changelog_unit_failed",
                        "source": history_changelog.SOURCE, "gap_codes": [gap["gap"]],
                        "gaps": [_changelog_gap(unit.unit_id, source_id, gap)]}

        first = unit.output("resolve_sources.resolve_history_source")
        if "by_source" not in first:
            return contained(unit)
        results = {key: dict(contained(lane_context(unit, key))) for key in first["by_source"]}
        gaps = [gap for value in results.values() for gap in value["gaps"]]
        statuses = {value["terminal_status"] for value in results.values()}
        terminal = ("PARTIAL" if gaps else "SUCCEEDED" if statuses - SKIPPED else
                    "SKIPPED_POLICY" if statuses == {"SKIPPED_POLICY"} else "SKIPPED_NA")
        return {"by_source": results, "gaps": gaps, "terminal_status": terminal}

    history_units = ("resolve_sources.resolve_history_source", "resolve_sources.bind_snapshot", "acquire.git_history",
                     "acquire.normalize_changes", "acquire.github_enrichment", "analyze.classify_changes",
                     "analyze.blame_age")
    analysis_units = ("analyze.line_history", "analyze.symbol_spans", "analyze.fix_on_fix", "analyze.symbol_signals")

    def gaps_and_observations(unit: UnitContext, *, history_only: bool = False) -> tuple[list[str], list[str]]:
        gaps: list[str] = []
        for unit_id in history_units if history_only else (*history_units, *analysis_units):
            gaps.extend(unit.output(unit_id).get("gaps", ()))
        observations = [*source_of(unit).observations,
                        *unit.output("acquire.normalize_changes").get("observations", ())]
        return sorted(set(gaps)), sorted(set(observations))

    def rank(unit: UnitContext) -> Mapping[str, Any]:
        computed = unit.output("analyze.compute_signals")
        if "artifact" not in computed:
            return {"terminal_status": "SKIPPED_NA", "gaps": [], "files": [], "components": []}
        settings = _settings(unit.job)
        sii = settings.sii
        metric = sii.complexity_metric
        values = _read(unit.job.run_root, computed["artifact"])
        eligible = eligible_of(unit)
        shares = unit.output("analyze.blame_age")["young_line_share"]
        partners = _read(unit.job.run_root, unit.output("analyze.co_change")["artifact"])
        line_statuses, _ = lines_of(unit)
        symbol_statuses, symbol_files = symbols_of(unit)
        fixes = _read(unit.job.run_root, unit.output("analyze.fix_on_fix")["artifact"])["files"]
        symbols = _read(unit.job.run_root, unit.output("analyze.symbol_signals")["artifact"])["symbols"]
        github = unit.output("acquire.github_enrichment")
        normalized = unit.output("acquire.normalize_changes")
        history_gaps = [*normalized.get("gaps", ()), *unit.output("analyze.classify_changes").get("gaps", ())]
        unavailable = [f"{name}:{reason}" for name, reason in sorted(UNAVAILABLE_SIGNALS.items())]
        if github["terminal_status"] in SKIPPED:
            unavailable.append(f"review_bypass:{github.get('reason')}")
        files: dict[str, dict[str, Any]] = {}
        for path, value in values["files"].items():
            extracted = symbol_files.get(path)
            complexity = extracted.get("file_complexity") if extracted else None
            fix = fixes.get(path)
            if fix is None:
                fix = {"status": "complete", "count": 0, "events": [], "undetermined": [], "candidate_pair_count": 0}
            files[path] = {
                **value, "source": lane_source(unit), "source_path": eligible[path]["source_path"],
                "young_line_share": shares.get(path), "co_change_partners": partners.get(path, []),
                "line_history_status": line_statuses.get(path, "not_requested"),
                "symbol_status": symbol_statuses.get(path, "not_requested"),
                "cyclomatic_complexity": complexity["cyclomatic"] if complexity else None,
                "cognitive_complexity": complexity["cognitive"] if complexity else None,
                "function_count": complexity["function_count"] if complexity else None,
                "complexity_gaps": complexity["gaps"] if complexity else [],
                "fix_on_fix_count": fix["count"], "fix_on_fix_status": fix["status"],
                "fix_on_fix_events": fix["events"], "fix_on_fix_undetermined": fix["undetermined"],
            }

        def coverage_gaps(path: str, symbol: Mapping[str, Any] | None = None) -> list[str]:
            item = files[path]
            gaps = list(history_gaps)
            if not eligible[path]["exact"]:
                gaps.append("working_tree_divergent")
            if item["line_history_status"] != "complete":
                gaps.append(f"line_history_unavailable:{_reason(item['line_history_status'])}")
            if item["cyclomatic_complexity"] is None:
                gaps.append(f"complexity_unavailable:{_reason(item['symbol_status'])}")
            gaps.extend(f"complexity:{gap}" for gap in item["complexity_gaps"])
            if item["fix_on_fix_status"] != "complete":
                gaps.append(f"fix_on_fix_{item['fix_on_fix_status']}")
            if item["young_line_share"] is None:
                gaps.append("young_line_share_unavailable")
            if symbol is not None:
                gaps.extend(f"complexity:{gap}" for gap in symbol["complexity_gaps"])
                gaps.extend(symbol["attribution_gaps"])
            gaps.extend(f"signal_unavailable:{entry}" for entry in unavailable)
            return sorted(set(gaps))

        population = {path: {"relative_churn": item["relative_churn"], "revision_frequency": item["revision_frequency"],
                             "author_entropy": item["author_entropy"], "complexity": item[f"{metric}_complexity"],
                             "churn_lines": item["churn_lines"], "change_count": item["change_count"]}
                      for path, item in files.items() if item["rank_eligibility"] == "eligible"}
        weights = dict(sii.weights)
        file_scores = sii_score(population, weights=weights, tier_1_share=sii.tier_1_share, tier_2_share=sii.tier_2_share)
        for item in file_scores["ranked"]:
            files[item["key"]]["sii"] = {key: item[key] for key in ("rank", "tier", "score", "inputs", "missing_inputs",
                                                                     "weight_coverage")}
        symbol_population = {key: {"relative_churn": item["relative_churn"],
                                   "revision_frequency": item["revision_frequency"],
                                   "author_entropy": item["author_entropy"], "complexity": item[f"{metric}_complexity"],
                                   "churn_lines": item["churn_lines"], "change_count": item["change_count"]}
                             for key, item in symbols.items() if item["nonblank_lines"] > 0}
        symbol_scores = sii_score(symbol_population, weights=weights, tier_1_share=sii.tier_1_share,
                                  tier_2_share=sii.tier_2_share)
        for item in symbol_scores["ranked"]:
            symbols[item["key"]]["sii"] = {key: item[key] for key in ("rank", "tier", "score", "inputs",
                                                                       "missing_inputs", "weight_coverage")}
        # A component's priority is its highest-scoring ranked file.
        components = dict(values["components"])
        best: dict[str, float] = {}
        for item in file_scores["ranked"]:
            component_id = files[item["key"]]["component_id"]
            if component_id in components and component_id not in best:
                best[component_id] = item["score"]
        component_order = sorted(best, key=lambda key: (-best[key], -int(components[key]["churn_lines"]),
                                                        -int(components[key]["change_count"]), key))
        for position, key in enumerate(component_order, 1):
            components[key]["priority"] = {"rank": position, "score": best[key], "basis": "max_file_sii"}
        window = {"identity": WINDOW_IDENTITY, "months": settings.history_window_months,
                  "start_time": normalized.get("window_start"), "anchor_time": normalized.get("anchor_time"),
                  "anchor": "mainline snapshot commit committer time"}
        sii_metadata = {"identity": SII_IDENTITY, "weights": weights, "complexity_metric": metric,
                        "transforms": TRANSFORMS, "tie_break": ["score desc", "churn_lines desc",
                                                                "change_count desc", "identity asc"]}

        def metadata(scores: Mapping[str, Any]) -> dict[str, Any]:
            return {key: value for key, value in scores.items() if key != "ranked"}

        document = {"schema": "appsec-review/source-history-signals/2", "sii": sii_metadata, "window": window,
                    "revision_semantics": REVISION_SEMANTICS, "filters": FILTER_IDENTITY,
                    "file_population": metadata(file_scores), "symbol_population": metadata(symbol_scores),
                    "files": files, "components": components, "symbols": symbols,
                    "file_ranking": [item["key"] for item in file_scores["ranked"]],
                    "component_ranking": component_order,
                    "symbol_ranking": [item["key"] for item in symbol_scores["ranked"]],
                    "unavailable_signals": unavailable}
        signals_artifact = _write(unit, "signals.json", document)
        snapshot = {"target_snapshot": unit.job.source_fingerprint, "snapshot_commit": source_of(unit).snapshot_commit,
                    "object_format": source_of(unit).object_format}

        def scalar(item: Mapping[str, Any]) -> dict[str, Any]:
            return {key: value for key, value in item.items()
                    if key not in {"changes", "sii", "recent_changes", "fix_on_fix_events"}}

        def entry(scope: str, key: str, item: Mapping[str, Any], scores: Mapping[str, Any]) -> dict[str, Any]:
            path = str(item["path"])
            facts = eligible[path]
            if scope == "file":
                location = {"start_line": 1, "end_line": int(facts["span_lines"]), "start_byte": 0,
                            "end_byte": int(facts["size_bytes"]), "start_column": 1, "end_column": 1,
                            "mapping_method": "git-blob-binding" if facts["exact"] else "git-path-binding",
                            "exact": bool(facts["exact"])}
                identity = {"path": path, "symbol_id": None, "component_id": item["component_id"]}
                gaps = coverage_gaps(path)
            else:
                location = {key_: item[key_] for key_ in ("start_line", "end_line", "start_byte", "end_byte",
                                                          "start_column", "end_column")}
                location.update({"mapping_method": "tree-sitter-byte-and-point-exact", "exact": True})
                identity = {"path": path, "symbol_id": key, "qualified_name": item["qualified_name"],
                            "kind": item["kind"], "component_id": item["component_id"]}
                gaps = coverage_gaps(path, item)
            changes = list(item["changes"])
            return {"schema": HOTSPOT_ENTRY_SCHEMA, "scope": scope, "identity": identity,
                    "rank": item["sii"]["rank"], "tier": item["sii"]["tier"], "score": item["sii"]["score"],
                    "sii": SII_IDENTITY, "metrics": scalar(item), "changes": changes[:100],
                    "changes_truncated": len(changes) > 100,
                    "fix_on_fix_events": item.get("fix_on_fix_events", [])[:20],
                    "inputs": {"values": item["sii"]["inputs"], "missing_inputs": item["sii"]["missing_inputs"],
                               "weight_coverage": item["sii"]["weight_coverage"],
                               "normalization": scores["normalization"], "constant_metrics": scores["constant_metrics"],
                               "weights": weights, "complexity_metric": metric, "population": scores["population"],
                               "tiers": scores["tiers"]},
                    "snapshot": snapshot, "source": {"repository": lane_source(unit), "path": path,
                                                     "source_path": facts["source_path"],
                                                     "sha256": facts["sha256"], "blob_id": facts["blob_id"]},
                    "location": location, "window": window, "coverage_gaps": gaps, "authority": AUTHORITY}

        top_n = effective_hotspot_count(
            file_scores["population"],
            hotspot_count=settings.hotspot_count,
            proportional_ratio=settings.proportional_ratio,
            min_hotspots=settings.min_hotspots,
            max_hotspots=settings.max_hotspots,
        )
        selected_files = select_proportional_hotspots(
            file_scores["ranked"],
            modules={k: str(v.get("component_id") or ".") for k, v in files.items()},
            hotspot_count=settings.hotspot_count,
            proportional_ratio=settings.proportional_ratio,
            min_hotspots=settings.min_hotspots if settings.min_hotspots is not None else 50,
            max_hotspots=settings.max_hotspots if settings.max_hotspots is not None else 2000,
        )
        symbol_top_n = effective_hotspot_count(
            symbol_scores["population"],
            hotspot_count=settings.hotspot_count,
            proportional_ratio=settings.proportional_ratio,
            min_hotspots=settings.min_hotspots,
            max_hotspots=settings.max_hotspots,
        )
        entries = [entry("file", item["key"], files[item["key"]], file_scores) for item in selected_files]
        entries += [entry("symbol", item["key"], symbols[item["key"]], symbol_scores)
                    for item in symbol_scores["ranked"][:symbol_top_n]]
        hotspots = {"schema": HOTSPOT_SCHEMA, "target_snapshot": unit.job.source_fingerprint, "snapshot": snapshot,
                    "scope": "source", "sii": sii_metadata, "window": window,
                    "selection": {**_hotspot_policy(settings),
                                  "effective_caps": {"file": top_n, "symbol": symbol_top_n},
                                  "selected_counts": _hotspot_counts(entries)},
                    "revision_semantics": REVISION_SEMANTICS, "authority": AUTHORITY,
                    "populations": {"file": metadata(file_scores), "symbol": metadata(symbol_scores)},
                    "exclusions": computed.get("rank_exclusions", {}), "unavailable_signals": unavailable,
                    "signals": signals_artifact, "entries": entries}
        return {"artifact": signals_artifact, "hotspots": _write(unit, "hotspots.json", hotspots),
                "ranked_file_count": file_scores["population"], "ranked_symbol_count": symbol_scores["population"],
                "ranked_component_count": len(component_order), "hotspot_entry_count": len(entries),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    def index(unit: UnitContext) -> Mapping[str, Any]:
        snapshot = unit.job.source_fingerprint
        resolved = unit.output("resolve_sources.resolve_history_source")
        ranked = unit.output("analyze.rank")
        gaps, observations = gaps_and_observations(unit)
        history_gaps, _ = gaps_and_observations(unit, history_only=True)
        signals_doc = _read(unit.job.run_root, ranked["artifact"]) if "artifact" in ranked else None
        hotspots_doc = _read(unit.job.run_root, ranked["hotspots"]) if "hotspots" in ranked else None
        normalized = unit.output("acquire.normalize_changes")
        changes_doc = _read(unit.job.run_root, normalized["artifact"]) if "artifact" in normalized else {"changes": []}
        classes = classes_of(unit)
        fingerprint = _history_index_fingerprint(
            snapshot=snapshot, source_identity=resolved["identity"], settings=unit.job.config.settings,
            ranked=ranked, normalized=normalized, acquired=unit.output("acquire.git_history"),
            github=unit.output("acquire.github_enrichment"), changelog=unit.outputs.get(CHANGELOG_UNIT),
        )
        changelog_output = unit.outputs.get(CHANGELOG_UNIT, {})
        source = lane_source(unit)
        shard_id = "git-history" + (f"-{source_key(source)}" if source.get("root", ".") != "." else "")
        path = unit.job.open_sqlite_output(HISTORY_SIGNALS, f"{shard_id}-{fingerprint}.sqlite")
        eligible = eligible_of(unit)
        target = (unit.job.target_root or Path()).resolve()

        def file_location(file_path: str, scope: str) -> SourceLocation:
            facts = eligible[file_path]
            return SourceLocation(
                target_snapshot=snapshot, path=file_path, file_sha256=facts["sha256"], start_byte=0,
                end_byte=int(facts["size_bytes"]), start_line=1, end_line=int(facts["span_lines"]),
                start_column=1, end_column=1, producer_location={"vcs": "git", "scope": scope,
                    **source_identity(source), "source_path": facts["source_path"],
                    "snapshot_commit": source_of(unit).snapshot_commit},
                mapping_method="git-blob-binding" if facts["exact"] else "git-path-binding",
                confidence=1.0 if facts["exact"] else 0.5, ambiguous=not facts["exact"])

        def symbol_location(value: Mapping[str, Any], scope: str) -> SourceLocation:
            return SourceLocation(
                target_snapshot=snapshot, path=str(value["path"]), file_sha256=eligible[value["path"]]["sha256"],
                start_byte=int(value["start_byte"]), end_byte=int(value["end_byte"]),
                start_line=int(value["start_line"]), end_line=int(value["end_line"]),
                start_column=int(value["start_column"]), end_column=int(value["end_column"]),
                producer_location={"vcs": "git", "scope": scope, "symbol_id": value["symbol_id"],
                                   **source_identity(source), "source_path": eligible[value["path"]]["source_path"]},
                mapping_method="tree-sitter-byte-and-point-exact", confidence=1.0)

        if not path.exists():
            builder = IndexBuilder(path, name="history", fingerprint=fingerprint, target_snapshot=snapshot,
                                   shard_id=shard_id)
            change_ids: dict[str, str] = {}
            relevant = {change_id for value in (signals_doc or {}).get("files", {}).values()
                        for change_id in value["recent_changes"]}
            for change in changes_doc["changes"]:
                if change["change_id"] not in relevant:
                    continue
                identity = LogicalIdentity.derive(EntityKind.CHANGE, snapshot, {
                    "vcs": "git", **source_identity(source), "change_id": change["change_id"]})
                change_ids[change["change_id"]] = identity.value
                label = classes.get(change["change_id"], {})
                payload = {"vcs": "git", "change_id": change["change_id"], "commit_time": change["commit_time"],
                           "author": change["author"], "file_count": change["file_count"], "bulk": change["bulk"],
                           "classification": label, "source": source}
                text = " ".join(["change", change["change_id"],
                                 *(key for key in ("fix", "security_fix", "revert", "formatting") if label.get(key)),
                                 *label.get("security_references", ())])
                builder.add_entity(EntityRecord(identity, change["change_id"], change["change_id"][:12], text, payload))
            components: dict[str, str] = {}
            for component_id, value in sorted((signals_doc or {}).get("components", {}).items()):
                identity = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, snapshot,
                                                  {"scope": "component", "component_id": component_id,
                                                   **source_identity(source)})
                components[component_id] = identity.value
                builder.add_entity(EntityRecord(identity, f"component:{component_id}", component_id,
                    f"history component {component_id} churn {value['churn_lines']} changes {value['change_count']}",
                    {**value, "source": source}))
            file_ids: dict[str, str] = {}
            for file_path, value in sorted((signals_doc or {}).get("files", {}).items()):
                identity = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, snapshot, {"scope": "file", "path": file_path})
                file_ids[file_path] = identity.value
                rank_text = (f"sii rank {value['sii']['rank']} tier {value['sii']['tier']}" if value.get("sii")
                             else value["rank_eligibility"])
                payload = {key: item for key, item in value.items() if key != "changes"}
                builder.add_entity(EntityRecord(identity, f"file:{file_path}", file_path,
                    f"history file {file_path} {rank_text} churn {value['churn_lines']} changes {value['change_count']}",
                    payload, file_location(file_path, "file")))
                for change_id in value["recent_changes"]:
                    if change_id in change_ids:
                        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                                                            change_ids[change_id], True, 1.0))
                if value.get("component_id") in components:
                    builder.add_relation(RelationRecord(RelationKind.CONTAINS, components[value["component_id"]],
                                                        identity.value, True, 1.0))
            symbol_ids: dict[str, str] = {}
            for symbol_id, value in sorted((signals_doc or {}).get("symbols", {}).items()):
                identity = LogicalIdentity.derive(EntityKind.HISTORY_SIGNAL, snapshot,
                                                  {"scope": "symbol", "symbol_id": symbol_id})
                symbol_ids[symbol_id] = identity.value
                builder.add_entity(EntityRecord(identity, f"symbol:{symbol_id}", symbol_id,
                    f"history symbol {value['qualified_name']} in {value['path']} churn {value['churn_lines']} "
                    f"changes {value['change_count']}", value, symbol_location(value, "symbol")))
                if value["path"] in file_ids:
                    builder.add_relation(RelationRecord(RelationKind.CONTAINS, file_ids[value["path"]],
                                                        identity.value, True, 1.0))
            for item in (hotspots_doc or {}).get("entries", ()):
                key = item["identity"]["symbol_id"] or item["identity"]["path"]
                identity = LogicalIdentity.derive(EntityKind.HOTSPOT, snapshot, {
                    "scope": item["scope"], "key": key, "sii": SII_IDENTITY, "window_months": item["window"]["months"]})
                location = (file_location(item["identity"]["path"], "hotspot") if item["scope"] == "file"
                            else symbol_location((signals_doc or {})["symbols"][key], "hotspot"))
                builder.add_entity(EntityRecord(identity, f"hotspot:{item['scope']}:{key}", key,
                    f"hotspot {item['scope']} {key} tier {item['tier']} rank {item['rank']} sii {item['score']}",
                    item, location))
                signal_id = file_ids.get(key) if item["scope"] == "file" else symbol_ids.get(key)
                if signal_id is not None:
                    builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value, signal_id, True, 1.0))
            git_status = resolved["git"]["decision"]
            status = ("unavailable" if git_status != "SUCCEEDED" or signals_doc is None
                      else "partial" if history_gaps else "complete")
            builder.add_coverage("git-history", status, "; ".join([*history_gaps, *observations][:20]) or
                                 (resolved["git"]["reason"] if status == "unavailable" else None))
            github = unit.output("acquire.github_enrichment")
            builder.add_coverage("github-enrichment",
                                 "complete" if github["terminal_status"] == "SUCCEEDED" else
                                 "partial" if "artifact" in github else "unavailable",
                                 "; ".join(github.get("gaps", ())) or github.get("reason"))
            for area, unit_id in (("line-history", "analyze.line_history"), ("symbol-spans", "analyze.symbol_spans"),
                                  ("fix-on-fix", "analyze.fix_on_fix")):
                output = unit.output(unit_id)
                area_status = ("unavailable" if "artifact" not in output else
                               "partial" if output.get("gaps") else "complete")
                builder.add_coverage(area, area_status, "; ".join(output.get("gaps", ())[:20]) or
                                     (resolved["git"]["reason"] if area_status == "unavailable" else None))
            builder.add_coverage("history-hotspots", "unavailable" if hotspots_doc is None else
                                 "partial" if gaps else "complete",
                                 resolved["git"]["reason"] if hotspots_doc is None else
                                 ("; ".join(bounded_gap_messages(gaps, 20)) or None))
            for name, reason in sorted(UNAVAILABLE_SIGNALS.items()):
                builder.add_coverage(name.replace("_", "-"), "unavailable", reason)
            index_changelog(builder, unit.job.run_root, changelog_output, snapshot=snapshot, source=source,
                            top_n=_settings(unit.job).ranking_top_n)
            builder.build()
        shard_sha = _observed_file_digest(unit.job.run_root, path)
        identity = IndexIdentity("history", "appsec-review/retrieval-index/2", shard_sha, fingerprint,
                                 _rel(unit.job.run_root, path), {"job": "job_source_history_analysis", "vcs": "git",
                                                               **source_identity(source)},
                                 tuple(gaps), shard_id)
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        base = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))}) for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != "job_source_history_analysis"]
        manifest_path = unit.job.output_file(HISTORY_DOCUMENTS, f"{shard_id}-index-manifest.json")
        combined_indexes = [*base, identity]
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=snapshot, target_root=target,
                       indexes=combined_indexes,
                       upstream_manifests=({"path": _rel(unit.job.run_root, upstream_path), "sha256": upstream_sha},))
        manifest_sha = _observed_file_digest(unit.job.run_root, manifest_path)
        _sync_manifest_shard_guards(unit.job.run_root, combined_indexes)
        load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
        return {"index_identity": asdict(identity), "manifest": _artifact(unit.job.run_root, manifest_path),
                "gaps": gaps, "terminal_status": _status(gaps)}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        resolved = unit.output("resolve_sources.resolve_history_source")
        if resolved["identity"] != _run_history_identity(unit.job.target_root, unit.job.run_root):
            raise ValueError("target history changed during source history analysis")
        settings = _settings(unit.job)
        gaps, observations = gaps_and_observations(unit)
        ranked = unit.output("analyze.rank")
        signals_doc = _read(unit.job.run_root, ranked["artifact"]) if "artifact" in ranked else {}
        hotspots_doc = _read(unit.job.run_root, ranked["hotspots"]) if "hotspots" in ranked else None
        eligible = eligible_of(unit)
        files = signals_doc.get("files", {})
        components = signals_doc.get("components", {})
        file_ranking = [{"path": path, "sha256": eligible[path]["sha256"], "rank": files[path]["sii"]["rank"],
                         "tier": files[path]["sii"]["tier"], "score": files[path]["sii"]["score"],
                         "churn_lines": files[path]["churn_lines"], "change_count": files[path]["change_count"],
                         "source_id": lane_source(unit).get("source_id", "."),
                         "source_path": eligible[path]["source_path"],
                         "pinned_revision": lane_source(unit).get("pinned_revision"),
                         "component_id": files[path]["component_id"]}
                        for path in signals_doc.get("file_ranking", [])[:settings.ranking_top_n]]
        component_ranking = [{"component_id": key, "rank": components[key]["priority"]["rank"],
                              "score": components[key]["priority"]["score"],
                              "churn_lines": components[key]["churn_lines"],
                              "change_count": components[key]["change_count"]}
                             for key in signals_doc.get("component_ranking", [])]
        git = resolved["git"]
        normalized = unit.output("acquire.normalize_changes")
        decision = git["decision"] if git["decision"] != "SUCCEEDED" or not gaps else "SUCCEEDED"
        changelog = changelog_section(
            unit.job.run_root, unit.outputs.get(CHANGELOG_UNIT),
            git_ranked=bool(signals_doc.get("file_ranking")), git_gaps=gaps,
            source_id=lane_source(unit).get("source_id", "."), top_n=settings.ranking_top_n)
        document = {
            "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint, "history_identity": resolved["identity"],
            "authority": AUTHORITY, "source": lane_source(unit),
            "review_records": resolved.get("review_records"),
            "sources": {"git": {key: git[key] for key in ("decision", "reason", "object_format", "mainline_ref",
                                                          "snapshot_commit", "head_commit")},
                        "github": {"decision": unit.output("acquire.github_enrichment")["terminal_status"],
                                   "reason": unit.output("acquire.github_enrichment").get("reason")}},
            "binding": unit.output("resolve_sources.bind_snapshot")["binding"],
            "window": {"identity": WINDOW_IDENTITY, "months": settings.history_window_months,
                       "start_time": normalized.get("window_start"), "anchor_time": normalized.get("anchor_time"),
                       "change_count": normalized.get("change_count", 0), "revision_semantics": REVISION_SEMANTICS},
            "ranking": {"identity": SII_IDENTITY, "weights": dict(settings.sii.weights),
                        "complexity_metric": settings.sii.complexity_metric,
                        "files": file_ranking, "components": component_ranking, "signals": ranked.get("artifact")},
            "hotspots": {"schema": hotspots_doc["schema"] if hotspots_doc else HOTSPOT_SCHEMA,
                         "selection": hotspots_doc["selection"] if hotspots_doc else None,
                         "artifact": ranked.get("hotspots"),
                         "entries": [{key: item[key] for key in ("scope", "rank", "tier", "score")} |
                                     {"path": item["identity"]["path"], "symbol_id": item["identity"]["symbol_id"]}
                                     for item in (hotspots_doc or {}).get("entries", ())]},
            "unavailable_signals": dict(sorted(UNAVAILABLE_SIGNALS.items())),
            "changelog": changelog,
            "rules": history_signals.RULES_IDENTITY, "gaps": gaps, "observations": observations,
            "index_manifest": unit.output("publish.index_history")["manifest"], "decision": decision,
        }
        artifact = _write(unit, "source-history.json", document)
        unit.job.events.write("SOURCE_HISTORY_COMPLETED", ranked_file_count=len(signals_doc.get("file_ranking", [])),
                              ranked_component_count=len(component_ranking), gap_count=len(gaps),
                              hotspot_entry_count=len(document["hotspots"]["entries"]))
        output = {"schema": SCHEMA, "artifact": artifact, "index_manifest": document["index_manifest"],
                  "item_count": len(files), "gaps": gaps,
                  # A change log that yielded entries is history even when Git does not apply.
                  "terminal_status": (git["decision"] if git["decision"] in SKIPPED and changelog["role"] is None
                                      else _status(gaps))}
        retriable = [item for unit_id in ("resolve_sources.bind_snapshot", "acquire.git_history", "acquire.github_enrichment",
                                          "analyze.line_history", "analyze.symbol_spans")
                     for item in unit.output(unit_id).get("dispositions", ())]
        if retriable:
            output["dispositions"] = retriable
        return output

    def publish_sources(unit: UnitContext, output: Mapping[str, Any]) -> Mapping[str, Any]:
        documents = {key: _read(unit.job.run_root, value["artifact"])
                     for key, value in output["by_source"].items()}
        settings = _settings(unit.job)
        entries = [entry for value in documents.values() if value["hotspots"]["artifact"]
                   for entry in _read(unit.job.run_root, value["hotspots"]["artifact"])["entries"]]
        hotspots = {"schema": HOTSPOT_SCHEMA, "target_snapshot": unit.job.source_fingerprint,
                    "scope": "per-source",
                    "selection": {**_hotspot_policy(settings), "selected_counts": _hotspot_counts(entries)},
                    "entries": entries, "authority": AUTHORITY,
                    "sources": [{"source_id": key, "artifact": value["hotspots"]["artifact"],
                                 "selection": value["hotspots"]["selection"]}
                                for key, value in documents.items() if value["hotspots"]["artifact"]]}
        manifest = unit.output("publish.index_history")["manifest"]
        resolved = unit.output("resolve_sources.resolve_history_source")
        coverage = resolved.get("coverage")
        document = {
            "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint,
            "history_identity": resolved["identity"],
            "authority": AUTHORITY, "decision": ("PARTIAL" if coverage else "SUCCEEDED") if any(
                value["sources"]["git"]["decision"] == "SUCCEEDED" for value in documents.values()) else "GAP",
            **({"coverage": coverage} if coverage else {}),
            "sources": {"repositories": [{"source_id": key, "source": value["source"],
                                         **value["sources"], "artifact": output["by_source"][key]["artifact"]}
                                        for key, value in documents.items()]},
            "ranking": {"identity": SII_IDENTITY, "scope": "per-source",
                        "files": [{**item, "source_id": key} for key, value in documents.items()
                                  for item in value["ranking"]["files"]],
                        "components": [{**item, "source_id": key} for key, value in documents.items()
                                       for item in value["ranking"]["components"]]},
            "hotspots": {"schema": HOTSPOT_SCHEMA, "artifact": _write(unit, "hotspots.json", hotspots),
                         "selection": hotspots["selection"], "sources": hotspots["sources"]},
            "changelog": {"source": history_changelog.SOURCE, "identity": history_changelog.IDENTITY,
                          "scope": "per-source", "role": None, "reason": None,
                          "authority": history_changelog.AUTHORITY, "semantics": history_changelog.SEMANTICS,
                          "sources": [{"source_id": key, **{name: value["changelog"][name] for name in (
                              "decision", "reason", "role", "artifact", "window", "entry_count", "gaps")}}
                                      for key, value in documents.items()],
                          "files": [item for value in documents.values() for item in value["changelog"]["files"]]},
            "gaps": output["gaps"], "index_manifest": manifest,
        }
        return {"schema": SCHEMA, "artifact": _write(unit, "source-history.json", document),
                "index_manifest": manifest, "item_count": sum(value["item_count"] for value in output["by_source"].values())}

    units = (
        Unit("resolve_sources.resolve_history_source", resolve),
        Unit("resolve_sources.bind_snapshot", bind, ("resolve_sources.resolve_history_source",)),
        Unit("acquire.git_history", acquire, ("resolve_sources.bind_snapshot",)),
        Unit("acquire.normalize_changes", normalize, ("acquire.git_history",)),
        Unit("acquire.github_enrichment", github_enrichment, ("acquire.normalize_changes",)),
        Unit("analyze.classify_changes", classify, ("acquire.normalize_changes", "acquire.github_enrichment")),
        Unit("analyze.compute_signals", compute, ("analyze.classify_changes",)),
        Unit("analyze.blame_age", blame, ("analyze.compute_signals",)),
        Unit("analyze.co_change", coupling, ("analyze.classify_changes",)),
        Unit("analyze.line_history", line_history, ("analyze.compute_signals",)),
        Unit("analyze.symbol_spans", symbol_spans, ("analyze.compute_signals",)),
        Unit("analyze.fix_on_fix", fix_detection, ("analyze.line_history", "analyze.symbol_spans")),
        Unit("analyze.symbol_signals", symbol_signals, ("analyze.fix_on_fix",)),
        Unit("analyze.rank", rank, ("analyze.blame_age", "analyze.co_change", "analyze.symbol_signals")),
        Unit("publish.index_history", index, ("analyze.rank", CHANGELOG_UNIT)),
        Unit("publish.publish_handoff", publish, ("publish.index_history",)),
    )
    units = tuple(replace(item, handler=per_source(
        item.handler, "resolve_sources.resolve_history_source",
        _combine_history_indexes if item.unit_id == "publish.index_history" else
        publish_sources if item.unit_id == "publish.publish_handoff" else None))
        if item.unit_id != "resolve_sources.resolve_history_source" else item for item in units)
    # The change-log unit walks the source lanes itself so its gaps stay producer-gap/1 records.
    units = (*units[:5], Unit(CHANGELOG_UNIT, changelog_history, ("resolve_sources.resolve_history_source",)),
             *units[5:])
    units = tuple(replace(item, handler=_wrap_unit_validation_scope(item.handler)) for item in units)
    unit_executor = UnitExecutor(units)

    def execute_job(context) -> dict[str, Any]:
        with _run_validation_scope(context.run_root):
            return unit_executor.execute(context)

    return Job("job_source_history_analysis", "source_history_analysis", execute_job,
               produces=PRODUCES, consumes=CONSUMES,
               dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT,
               always_execute=False, propagate_handoff=True,
               input_validators=(_validate,), schema_identity=SCHEMA,
               units=units,
               run_input_identity=_run_history_identity)
