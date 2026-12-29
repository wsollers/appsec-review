"""Accepted document hunts and multi-language API spec drift to bounded candidate artifacts."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import nullcontext
from dataclasses import asdict, fields
import hashlib
import heapq
import inspect
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from appsec_review.config.timeouts import retrieval_limits
from appsec_review.application_paths import application_asset
from appsec_review.config.loader import DocumentIssueSettings
from appsec_review.document_issues import (
    DRIFT_SCHEMA,
    SCHEMA,
    _CLOSED_COVERAGE_STATES,
    _CLOSED_PRODUCERS,
    _CLOSED_SCOPES,
    _LOGICAL_ID_RE,
    _SUMMARIZED_FIRST_HEX_RE,
    analyze_api_spec_drift,
    analyze_document_hunts,
    format_gap_id_refs,
    format_upstream_coverage_gap,
    is_hex_gap_ref,
    verify_document_drift_issues,
    verify_document_issue_inputs,
    verify_document_issue_ledger,
)
from appsec_review.indexing.derive import Derived, fact, publish_derived
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS, dedup_artifacts
from appsec_review.jobs.artifacts import (
    ASSEMBLED_REVIEW_PACKAGES,
    DOCUMENT_DRIFT_ISSUES,
    DOCUMENT_ISSUE_LEDGER,
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
)
from appsec_review.observability.spans import count_work
from appsec_review.retrieval import EntityKind, LogicalIdentity, RetrievalCore
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import IndexIdentity, load_verified_manifest, write_manifest
from appsec_review.runtime import Job, JobContext, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts, immutable_bytes, reference, verify_reference
from appsec_review.storage.validation import (
    current_validation,
    observed_digest,
    remember_digest,
    validation_scope,
    verified_digest,
)


JOB_ID = "job_document_issue_analysis"
PRODUCES = (DOCUMENT_NAVIGATION, DOCUMENT_ISSUE_LEDGER, DOCUMENT_DRIFT_ISSUES, DOCUMENT_VALIDATION_SNAPSHOT)
CONSUMES = dedup_artifacts(
    *SOURCE_CONTEXT_ARTIFACTS,
    ASSEMBLED_REVIEW_PACKAGES,
)
UNADJUDICATED_GAP = ("document issue candidates are not adjudicated: finding publication is not "
                     "implemented, so an empty ledger says nothing about target security")
PROJECTION_RULE = "appsec-review/document-navigation/1"

MAX_COMMENTS_PER_FILE = 4000
MAX_COMMENT_BYTES = 32_768
MAX_PROSE_RECORDS = 40_000
MAX_PROSE_BYTES = 32_768
MAX_ISSUE_RECORDS = 40_000
MAX_INLINE_RESULT_GAPS = 2_000


_DEFAULT_FILE_SHA256 = file_sha256
_HEX64_CHARS = frozenset("0123456789abcdef")
_LEGACY_DRIFT_UPSTREAM_HEX_RE = re.compile(
    r"^drift upstream (source|documents) (.+?):\s*"
    r"([0-9a-f]{64}(?:\s*,\s*[0-9a-f]{64})*(?:(?:\s*,\s*[0-9a-f]{0,64})?\.\.\.)?)$"
)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64_CHARS


def _run_validation_scope(root: Path):
    resolved = Path(root)
    return validation_scope(resolved) if resolved.is_dir() else nullcontext()


def _evict_validation_path(
    validation: Any,
    real_path: Path,
    alias: tuple[int, int, int, int, int] | None = None,
) -> None:
    if alias is not None:
        validation.aliases.pop(alias, None)
        ino_pair = alias[:2]
        for akey in [k for k in validation.aliases if k[:2] == ino_pair]:
            validation.aliases.pop(akey, None)
    for hkey in [k for k in validation.hashes if k[0] == real_path]:
        validation.hashes.pop(hkey, None)
    for rkey in [
        k for k in validation.records
        if isinstance(k, tuple) and k and k[0] in {"shard", "manifest", "admitted-summary"}
    ]:
        validation.records.pop(rkey, None)
    snap = getattr(validation, "snapshot", None)
    if snap is not None:
        rel = snap.run_relative(real_path)
        if rel is not None:
            for fkey in [
                k for k, rec in snap.files.items()
                if k == rel or getattr(rec, "resolved_rel_path", None) == rel
            ]:
                snap.files.pop(fkey, None)
            for skey in [k for k in snap.shards if k[0] == rel]:
                snap.shards.pop(skey, None)
        snap.manifests.clear()


def _sync_path_stat_guard(
    validation: Any,
    path: Path,
) -> tuple[int, int, int, int, int] | None:
    real_str = os.path.realpath(path)
    real_path = Path(real_str)
    stamp_key = ("doc-issue-stat", real_str)
    if path.is_symlink() or not path.is_file():
        prev = validation.records.pop(stamp_key, None)
        _evict_validation_path(validation, real_path, prev[:5] if prev is not None else None)
        return None
    try:
        st = path.stat()
    except OSError:
        prev = validation.records.pop(stamp_key, None)
        _evict_validation_path(validation, real_path, prev[:5] if prev is not None else None)
        return None
    alias = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    stamp = (*alias, stat.S_IMODE(st.st_mode))
    prev = validation.records.get(stamp_key)
    if prev is not None and prev != stamp:
        _evict_validation_path(validation, real_path, prev[:5])
        _evict_validation_path(validation, real_path, alias)
    validation.records[stamp_key] = stamp
    return alias


def _record_manifest_stat_guards(
    run_root: Path,
    manifest_path: Path,
    manifest_doc: Mapping[str, Any],
) -> None:
    validation = current_validation(run_root)
    if validation is None:
        return
    with validation.lock:
        _sync_path_stat_guard(validation, manifest_path)
        for item in manifest_doc.get("indexes", ()):
            rel = item.get("relative_path") if isinstance(item, Mapping) else None
            if isinstance(rel, str) and rel:
                _sync_path_stat_guard(validation, run_root / rel)
        for up in manifest_doc.get("upstream_manifests", ()):
            up_rel = up.get("path") if isinstance(up, Mapping) else None
            if isinstance(up_rel, str) and up_rel:
                _sync_path_stat_guard(validation, run_root / up_rel)


def _sync_manifest_and_shards_stat_guard(run_root: Path, manifest_path: Path) -> None:
    validation = current_validation(run_root)
    if validation is None:
        return
    with validation.lock:
        _sync_path_stat_guard(validation, manifest_path)
        cached_docs = [
            val for key, val in list(validation.records.items())
            if isinstance(key, tuple) and key and key[0] == "manifest" and isinstance(val, Mapping)
        ]
        for doc in cached_docs:
            for item in doc.get("indexes", ()):
                rel = item.get("relative_path") if isinstance(item, Mapping) else None
                if isinstance(rel, str) and rel:
                    _sync_path_stat_guard(validation, run_root / rel)
            for up in doc.get("upstream_manifests", ()):
                up_rel = up.get("path") if isinstance(up, Mapping) else None
                if isinstance(up_rel, str) and up_rel:
                    _sync_path_stat_guard(validation, run_root / up_rel)
        snap = getattr(validation, "snapshot", None)
        if snap is not None:
            for rel_path, _sha in list(snap.shards):
                _sync_path_stat_guard(validation, run_root / rel_path)
            for rel_path, _sha in list(snap.manifests):
                _sync_path_stat_guard(validation, run_root / rel_path)


def _observed_file_digest(run_root: Path, path: Path) -> str:
    validation = current_validation(run_root)
    if validation is None:
        return file_sha256(path)
    with validation.lock:
        alias = _sync_path_stat_guard(validation, path)
        if alias is None:
            return file_sha256(path)
        if file_sha256 is _DEFAULT_FILE_SHA256:
            try:
                return observed_digest(run_root, path)
            except ValueError:
                return file_sha256(path)
        cached = validation.aliases.get(alias)
        if cached is not None:
            return cached
        digest = file_sha256(path)
        cur = path.stat()
        if (cur.st_dev, cur.st_ino, cur.st_size, cur.st_mtime_ns, cur.st_ctime_ns) == alias:
            try:
                remember_digest(run_root, path, digest)
            except ValueError:
                pass
            _sync_path_stat_guard(validation, path)
        return digest


def _verified_file_digest(run_root: Path, path: Path, expected: str) -> str:
    if not _is_hex64(expected):
        raise ValueError("target evidence integrity mismatch")
    validation = current_validation(run_root)
    if validation is None:
        if path.is_symlink() or not path.is_file():
            raise ValueError("target evidence integrity mismatch")
        actual = file_sha256(path)
        if actual != expected:
            raise ValueError("target evidence integrity mismatch")
        return actual
    with validation.lock:
        alias = _sync_path_stat_guard(validation, path)
        if alias is None:
            raise ValueError("target evidence integrity mismatch")
        if file_sha256 is _DEFAULT_FILE_SHA256:
            return verified_digest(run_root, path, expected)
        actual = _observed_file_digest(run_root, path)
        if actual != expected:
            raise ValueError("target evidence integrity mismatch")
        real_path = Path(os.path.realpath(path))
        validation.hashes[(real_path, expected)] = actual
        return actual


def _record_post_seal_digest(run_root: Path, path: Path, digest: str) -> None:
    if not _is_hex64(digest):
        return
    validation = current_validation(run_root)
    if validation is None or path.is_symlink() or not path.is_file():
        return
    with validation.lock:
        try:
            remember_digest(run_root, path, digest)
        except ValueError:
            return
        real_str = os.path.realpath(path)
        real_path = Path(real_str)
        validation.hashes[(real_path, digest)] = digest
        try:
            st = path.stat()
        except OSError:
            return
        validation.records[("doc-issue-stat", real_str)] = (
            st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, stat.S_IMODE(st.st_mode)
        )


def _format_readable_gap_text(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if is_hex_gap_ref(text):
        return f"upstream coverage_gap_ref ({format_gap_id_refs(text)})"
    legacy = _LEGACY_DRIFT_UPSTREAM_HEX_RE.fullmatch(text)
    if legacy is not None:
        idx_name, area, hex_ids = legacy.groups()
        inferred_status = (
            "unavailable"
            if area.strip() in {"target-documents:dfd", "target-documents:threat_model"}
            else "partial"
        )
        return format_upstream_coverage_gap(
            index_name=idx_name, area=area, status=inferred_status, raw_gap_ids=hex_ids
        )
    summarized = _SUMMARIZED_FIRST_HEX_RE.fullmatch(text)
    if summarized is not None:
        prefix, hex_ids = summarized.groups()
        return f"{prefix}(first: {format_gap_id_refs(hex_ids)})"
    return text


def _candidate_gap_reason(gap: Mapping[str, Any]) -> str:
    reason = str(gap.get("reason") or "").strip()
    if is_hex_gap_ref(reason):
        raw_prod = str(gap.get("producer") or "").strip()
        producer = raw_prod if raw_prod in _CLOSED_PRODUCERS else "upstream"
        raw_state = str(gap.get("state") or "").strip().lower()
        state = raw_state if raw_state in _CLOSED_COVERAGE_STATES else "partial"
        raw_scope = str(gap.get("scope") or "").strip()
        if not raw_scope:
            scope_label = "default"
        elif raw_scope in _CLOSED_SCOPES:
            scope_label = raw_scope
        elif _LOGICAL_ID_RE.fullmatch(raw_scope):
            parts = raw_scope.split(":")
            scope_label = f"{parts[0]}:{parts[1]}:{parts[2][:12]}"
        else:
            scope_hash = hashlib.sha256(raw_scope.encode("utf-8")).hexdigest()[:12]
            scope_label = f"scope_sha256={scope_hash}"
        return f"{producer} coverage gap ({state}) in {scope_label}: {format_gap_id_refs(reason)}"
    return _format_readable_gap_text(reason)


def _summarize_inline_gaps(raw_gaps: Iterable[str], *, limit: int = MAX_INLINE_RESULT_GAPS) -> list[str]:
    unique = list(dict.fromkeys(formatted for gap in raw_gaps if (formatted := _format_readable_gap_text(gap))))
    if len(unique) <= limit:
        return unique
    if limit <= 1:
        return unique[:limit]
    omitted = len(unique) - (limit - 1)
    return [
        *unique[: limit - 1],
        f"document issue gaps summarized: {omitted} additional unique gap(s) recorded in ledger and drift artifacts",
    ]

_DOC_ISSUE_REQUIRED_KEYS = frozenset({"max_source_files", "max_source_file_bytes"})
_DOC_ISSUE_ALLOWED_KEYS = frozenset(item.name for item in fields(DocumentIssueSettings))


def _resolve_settings(config: Any) -> DocumentIssueSettings:
    typed = getattr(config, "typed_settings", None)
    settings = getattr(config, "settings", None)
    if isinstance(typed, DocumentIssueSettings) and settings is None:
        return typed
    if not isinstance(settings, Mapping):
        raise ValueError("document issue analysis requires positive bounded source settings")
    if not _DOC_ISSUE_REQUIRED_KEYS <= set(settings) or set(settings) - _DOC_ISSUE_ALLOWED_KEYS:
        raise ValueError("document issue analysis requires positive bounded source settings")
    for key, value in settings.items():
        if type(value) is not int or value < 1:
            raise ValueError(f"document issue analysis requires positive bounded source settings: {key}")
    base: dict[str, Any] = {}
    if isinstance(typed, DocumentIssueSettings):
        base.update(asdict(typed))
    base.update(dict(settings))
    try:
        return DocumentIssueSettings(**base)
    except ValueError as exc:
        raise ValueError(f"document issue analysis requires positive bounded source settings: {exc}") from exc


def _call_with_supported_bounds(fn: Any, *args: Any, **kwargs: Any) -> Any:
    sig = inspect.signature(fn)
    if any(param.kind is inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()):
        return fn(*args, **kwargs)
    filtered = {key: value for key, value in kwargs.items() if key in sig.parameters}
    return fn(*args, **filtered)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _publish_projection(unit: UnitContext, core: RetrievalCore, ledger: Mapping[str, Any],
                        drift: Mapping[str, Any], artifact: Mapping[str, Any],
                        drift_artifact: Mapping[str, Any], *,
                        shared: SharedArtifacts | None = None,
                        max_comments_per_file: int = MAX_COMMENTS_PER_FILE,
                        max_comment_bytes: int = MAX_COMMENT_BYTES,
                        max_prose_records: int = MAX_PROSE_RECORDS,
                        max_prose_bytes: int = MAX_PROSE_BYTES,
                        max_issue_records: int = MAX_ISSUE_RECORDS) -> Mapping[str, Any]:
    """Project bounded navigation records, never claims or adjudicated findings, after package assembly."""
    derived = Derived()
    derived.gap(UNADJUDICATED_GAP)
    for gap in drift["gaps"]:
        derived.gap(_format_readable_gap_text(gap))
    candidates = list(ledger["candidates"])
    if len(candidates) > max_prose_records:
        derived.gap(
            f"document prose candidates truncated: {len(candidates) - max_prose_records} records beyond {max_prose_records}"
        )
        candidates = candidates[:max_prose_records]
    rows = [("drift", item["drift_id"], item) for item in drift["mismatches"]]
    rows.extend(("mapping", item["candidate_id"], item) for item in candidates)
    typed = _resolve_settings(unit.job.config)
    explicit_issue_cap = (
        max_issue_records != MAX_ISSUE_RECORDS
        or "max_issue_records" in unit.job.config.settings
        or typed.max_issue_records != MAX_ISSUE_RECORDS
    )
    effective_issue_records = (
        max_issue_records if max_issue_records != MAX_ISSUE_RECORDS else typed.max_issue_records
    )
    bound = (
        effective_issue_records
        if explicit_issue_cap
        else min(typed.max_source_files, effective_issue_records)
    )
    if len(rows) > bound:
        derived.gap(f"document navigation projection truncated: {len(rows) - bound} records beyond {bound}")
        ordered = heapq.nsmallest(bound, rows, key=lambda row: (row[0], row[1])) if bound > 0 else []
    else:
        ordered = sorted(rows, key=lambda row: (row[0], row[1]))
    resolved: dict[str, Mapping[str, Any]] = {}
    shard_hashes = {(name, item.get("shard_id", "default")): item["sha256"]
                    for name, items in core.indexes.items() for item in items}

    def evidence(identity: str) -> Mapping[str, Any]:
        if identity not in resolved:
            found = core.find(identity=identity, indexes=("source", "documents"), limit=2)
            if len(found["results"]) != 1 or found["truncated"]:
                raise ValueError("document navigation source is not uniquely bound to accepted catalog evidence")
            row = found["results"][0]
            resolved[identity] = {"identity": identity, "index": row["index"],
                                  "shard_id": row["shard_id"],
                                  "shard_sha256": shard_hashes[(row["index"], row["shard_id"])],
                                  "location": row.get("location")}
        return resolved[identity]

    for kind, key, item in ordered:
        gaps = [UNADJUDICATED_GAP]
        if kind == "drift":
            ids = [value for value in (item["handler_source_id"], item["spec_source_id"]) if value]
            result = dict(item)
            if isinstance(result.get("comments"), list) and len(result["comments"]) > max_comments_per_file:
                result["comments"] = [
                    _truncate_utf8(str(entry), max_comment_bytes) if isinstance(entry, str) else entry
                    for entry in result["comments"][:max_comments_per_file]
                ]
            path = item["handler_path"] or item["spec_path"]
            payload = drift_artifact
            summary = _truncate_utf8(str(item["summary"]), max_prose_bytes)
        else:
            ids = sorted({entry["entity_id"] for entry in item["implementation_evidence"]})
            ids.extend(sorted({entry["entity_id"] for entry in item["document_evidence"]
                               if LogicalIdentity.parse(entry["entity_id"]).kind is EntityKind.DOCUMENT_RECORD}))
            result = {name: item[name] for name in ("candidate_id", "package_id", "subject", "mapping_status")}
            result["state"] = "insufficient_evidence"
            doc_ev_cap = min(32, max_comments_per_file)
            result["document_evidence"] = item["document_evidence"][:doc_ev_cap]
            if len(item["document_evidence"]) > doc_ev_cap:
                gaps.append(
                    f"document evidence references truncated: {len(item['document_evidence']) - doc_ev_cap} omitted"
                )
            path = next((entry["path"] for entry in item["implementation_evidence"]), None)
            payload = artifact
            summary = _truncate_utf8(
                "Verify document-to-implementation mapping; no behavior conclusion",
                max_prose_bytes,
            )
            gaps.extend(_candidate_gap_reason(gap) for gap in item["coverage_gaps"])
        if len(ids) > 32:
            gaps.append(f"document navigation source references truncated: {len(ids) - 32} omitted")
        sources = [evidence(identity) for identity in ids[:32]]
        result.update(authority="provisional_navigation_lead", source_evidence=sources,
                      payload_artifact=dict(payload), accepted_manifest_sha256=core.manifest_sha256)
        if path is None:
            derived.gap(f"document mapping {key}: no implementation path; not admitted to a source hunt")
        derived.entities.append(fact(
            core.manifest["target_snapshot"], "document_context", PROJECTION_RULE,
            {"kind": kind, "id": key}, name=f"document {kind}: {summary}", text=summary,
            result=result, basis="provisional document navigation only; independent adjudication required",
            upstream=sources, subject_identity=ids[0] if ids else None, subject_path=path,
            status="partial", gaps=_summarize_inline_gaps(gaps), fact_type=f"document_{kind}"))
    derived.gaps = _summarize_inline_gaps(derived.gaps)
    derived.coverage.append(("document_navigation", "partial", "; ".join(derived.gaps[:20])[:1000]))
    nav_dir = unit.job.output_dir(DOCUMENT_NAVIGATION)
    published = publish_derived(
        unit.job.run_root, index="precomputed", shard_id="document-issues", job_id=JOB_ID,
        unit_id=unit.unit_id, rule="document_navigation", rule_version=PROJECTION_RULE,
        snapshot=unit.job.source_fingerprint,
        inputs={"ledger": dict(artifact), "drift": dict(drift_artifact),
                "manifest_sha256": core.manifest_sha256, "max_records": bound},
        build=lambda: derived, producer={"query_set": "document_context", "authority": "provisional"},
        shared=shared,
        output_dir=nav_dir)
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    path = unit.job.output_file(DOCUMENT_NAVIGATION, "retrieval-manifest.json")
    identities = [IndexIdentity(**item) for item in core.manifest["indexes"]
                  if item.get("producer", {}).get("job") != JOB_ID]
    identities.append(IndexIdentity(**published["index_identity"]))
    write_manifest(path, run_id=core.run_id, target_snapshot=core.manifest["target_snapshot"],
                   target_root=core.target_root, indexes=identities,
                   upstream_manifests=({"path": manifest_path.relative_to(core.run_root).as_posix(),
                                        "sha256": manifest_sha},))
    shard_path = core.run_root / published["index_identity"]["relative_path"]
    _record_post_seal_digest(core.run_root, shard_path, str(published["index_identity"]["sha256"]))
    checkpoint_file = nav_dir / "checkpoints/precomputed/document-issues" / f"{published['fingerprint']}.json"
    return {"index_identity": published["index_identity"],
            "index_manifest": {
                "path": path.relative_to(core.run_root).as_posix(),
                "sha256": _observed_file_digest(core.run_root, path),
            },
            "shard_artifact": reference(
                core.run_root,
                shard_path,
                expected_sha256=str(published["index_identity"]["sha256"]),
            ),
            "checkpoint": (published["shared_receipt"] if published.get("shared_receipt") is not None else
                           reference(core.run_root, checkpoint_file)),
            "gaps": published["gaps"]}


def _schema_path() -> Path:
    return application_asset("docs/schemas/document-issue-ledger.schema.json")


def _drift_schema_path() -> Path:
    return application_asset("docs/schemas/document-issues/document-drift-issue.schema.json")


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != ("analysis",) or tuple(context.config.step("analysis").tasks) != ("map_and_adjudicate",):
        raise ValueError("document issue analysis topology differs from central configuration")
    _resolve_settings(context.config)


def _validate_output(unit: UnitContext, result: Mapping[str, Any] | None) -> None:
    if result is None:
        raise ValueError("document issue ledger is unavailable")
    run_root = unit.job.run_root
    with _run_validation_scope(run_root):
        path = (run_root / result["artifact"]["path"]).resolve()
        if run_root.resolve() not in path.parents:
            raise ValueError("document issue ledger receipt failed verification")
        try:
            _verified_file_digest(run_root, path, str(result["artifact"]["sha256"]))
        except ValueError as exc:
            raise ValueError("document issue ledger receipt failed verification") from exc
        manifest_path, manifest_sha = resolve_context_manifest(unit.job)
        _sync_manifest_and_shards_stat_guard(run_root, manifest_path)
        with RetrievalCore(run_root.parent, unit.job.run_id,
                           manifest_sha256=manifest_sha, manifest_path=manifest_path,
                           limits=retrieval_limits(unit.job)) as core:
            _record_manifest_stat_guards(run_root, manifest_path, core.manifest)
            ledger = verify_document_issue_ledger(core, path)
            if ledger["counts"] != result["counts"]:
                raise ValueError("document issue ledger counts differ from receipt")
            if "drift_artifact" in result:
                drift_path = (run_root / result["drift_artifact"]["path"]).resolve()
                if run_root.resolve() not in drift_path.parents:
                    raise ValueError("document drift report receipt failed verification")
                try:
                    _verified_file_digest(run_root, drift_path, str(result["drift_artifact"]["sha256"]))
                except ValueError as exc:
                    raise ValueError("document drift report receipt failed verification") from exc
                verify_document_drift_issues(core, drift_path)
        if "index_manifest" in result:
            manifest = result["index_manifest"]
            proj_manifest_path = run_root / manifest["path"]
            _sync_manifest_and_shards_stat_guard(run_root, proj_manifest_path)
            document, _ = load_verified_manifest(run_root, proj_manifest_path, manifest["sha256"])
            _record_manifest_stat_guards(run_root, proj_manifest_path, document)
            if not any(canonical_json(result["index_identity"]) == canonical_json(item) for item in document["indexes"]):
                raise ValueError("document projection shard is not bound to its manifest")


def build_job() -> Job:
    def analyze(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with _run_validation_scope(run_root):
            manifest_path, manifest_sha = resolve_context_manifest(unit.job)
            _sync_manifest_and_shards_stat_guard(run_root, manifest_path)
            core = RetrievalCore(run_root.parent, unit.job.run_id,
                                 manifest_sha256=manifest_sha, manifest_path=manifest_path,
                                 limits=retrieval_limits(unit.job))
            return _analyze_with_core(unit, run_root, manifest_path, core)

    def _analyze_with_core(
        unit: UnitContext, run_root: Path, manifest_path: Path, core: RetrievalCore
    ) -> Mapping[str, Any]:
        try:
            _record_manifest_stat_guards(run_root, manifest_path, core.manifest)
            if core.manifest["target_snapshot"] != unit.job.source_fingerprint:
                raise ValueError("document issue analysis target snapshot changed")
            handoff = accepted_handoff(run_root, "job_review_package_assembly")
            if handoff is None:
                raise ValueError("accepted review package handoff is unavailable")
            result_path = (run_root / handoff.handoff["resolving_paths"]["result"]).resolve()
            if run_root.resolve() not in result_path.parents or not result_path.is_file():
                raise ValueError("accepted review package result failed verification")
            if handoff.path.startswith("data/"):
                result_sha = _observed_file_digest(run_root, result_path)
                if not any(
                    (run_root / str(item["path"])).resolve() == result_path
                    and item["sha256"] == result_sha
                    for item in handoff.handoff.get("artifacts", ())
                    if item.get("path")
                ):
                    raise ValueError("accepted review package result failed verification")
            result_doc = json.loads(result_path.read_text(encoding="utf-8"))
            output = result_doc["outputs"]["publication.publish_packages"]
            directory = run_root / output["package_directory"]
            if run_root.resolve() not in directory.resolve().parents:
                raise ValueError("review package path escapes run")
            if output["accepted_manifest_sha256"] != core.manifest_sha256:
                raise ValueError("review package manifest is not the accepted index set")
            pkg_manifest_file = (directory / "manifest.json").resolve()
            pkg_manifest_sha = _observed_file_digest(run_root, pkg_manifest_file)
            if not any(
                (run_root / str(item["path"])).resolve() == pkg_manifest_file
                and item["sha256"] == pkg_manifest_sha
                for item in handoff.handoff.get("artifacts", ())
                if item.get("path")
            ):
                raise ValueError("review package manifest is not bound to its accepted handoff")
            typed = _resolve_settings(unit.job.config)
            default_typed = DocumentIssueSettings(
                max_source_files=typed.max_source_files,
                max_source_file_bytes=typed.max_source_file_bytes,
            )
            effective_settings = dict(unit.job.config.settings)
            if typed != default_typed:
                effective_settings = asdict(typed)
            shared = SharedArtifacts.for_job(unit.job)
            releases = unit.job.review_policy.releases
            implementation_key = JOB_ID if JOB_ID in releases.values else "platform"
            reusable, miss_reason = releases.require(implementation_key, "validation")
            computation = {"accepted_manifest_sha256": core.manifest_sha256,
                           "package_manifest_sha256": pkg_manifest_sha,
                           "settings": effective_settings,
                           "schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint,
                           "component_releases": {
                               key: releases.values.get(key) for key in (implementation_key, "validation")}}
            fingerprint = hashlib.sha256(canonical_json(computation)).hexdigest()
            hit = shared.lookup("document-issues", fingerprint) if reusable else None
            count_work("cache_hits" if hit is not None else "cache_misses")
            unit.job.events.write("CHECKPOINT_REUSED" if hit is not None else "CHECKPOINT_MISSED",
                                  unit_id=unit.unit_id, action="document-issues", fingerprint=fingerprint,
                                  reason=None if hit is not None else (miss_reason or "missing"))
            bound_kwargs = {
                "max_files": typed.max_source_files,
                "max_file_bytes": typed.max_source_file_bytes,
                "max_comments_per_file": typed.max_comments_per_file,
                "max_comment_bytes": typed.max_comment_bytes,
                "max_prose_records": typed.max_prose_records,
                "max_prose_bytes": typed.max_prose_bytes,
                "max_issue_records": typed.max_issue_records,
            }
            if hit is None:
                ledger = _call_with_supported_bounds(analyze_document_hunts, core, directory, **bound_kwargs)
            else:
                value, receipt = hit
                _call_with_supported_bounds(verify_document_issue_inputs, core, directory, **bound_kwargs)
                ledger = verify_document_issue_ledger(core, verify_reference(run_root, value["object"]))
            schema = json.loads(_schema_path().read_text(encoding="utf-8"))
            Draft202012Validator(schema).validate(ledger)
            ledger_file = unit.job.output_file(DOCUMENT_ISSUE_LEDGER, "ledger.json")
            ledger_rel = ledger_file.relative_to(run_root).as_posix()
            artifact = immutable_bytes(run_root, ledger_rel, canonical_json(ledger))
            if hit is None:
                receipt = shared.computed("document-issues", fingerprint, artifact, computation=computation)

            drift_report = _call_with_supported_bounds(analyze_api_spec_drift, core, **bound_kwargs)
            drift_schema = json.loads(_drift_schema_path().read_text(encoding="utf-8"))
            Draft202012Validator(drift_schema).validate(drift_report)
            drift_file = unit.job.output_file(DOCUMENT_DRIFT_ISSUES, "drift-issues.json")
            drift_rel = drift_file.relative_to(run_root).as_posix()
            drift_artifact = immutable_bytes(run_root, drift_rel, canonical_json(drift_report))
            projection = _publish_projection(
                unit,
                core,
                ledger,
                drift_report,
                artifact,
                drift_artifact,
                shared=shared,
                max_comments_per_file=typed.max_comments_per_file,
                max_comment_bytes=typed.max_comment_bytes,
                max_prose_records=typed.max_prose_records,
                max_prose_bytes=typed.max_prose_bytes,
                max_issue_records=typed.max_issue_records,
            )
            proj_manifest = projection["index_manifest"]
            proj_manifest_path = run_root / proj_manifest["path"]
            proj_doc, _ = load_verified_manifest(run_root, proj_manifest_path, proj_manifest["sha256"])
            _record_manifest_stat_guards(run_root, proj_manifest_path, proj_doc)
            from appsec_review.storage.validation_snapshot import extend_validation_snapshot

            snapshot_dest = unit.job.output_file(DOCUMENT_VALIDATION_SNAPSHOT, "validation-snapshot.json")
            extended_snap, _, snapshot_sha = extend_validation_snapshot(
                run_root=run_root,
                attempt_root=unit.job.attempt_root,
                gather_job_id=JOB_ID,
                manifest_path=proj_manifest_path,
                manifest_sha256=str(proj_manifest["sha256"]),
                newly_completed_jobs=("job_review_data_indexing", "job_review_package_assembly"),
                destination=snapshot_dest,
                resolved_config_sha256=str(getattr(unit.job, "resolved_config_sha256", None) or ""),
            )
            nav_shard_path = run_root / projection["shard_artifact"]["path"]
            _record_post_seal_digest(run_root, ledger_file, str(artifact["sha256"]))
            _record_post_seal_digest(run_root, drift_file, str(drift_artifact["sha256"]))
            _record_post_seal_digest(run_root, proj_manifest_path, str(proj_manifest["sha256"]))
            _record_post_seal_digest(run_root, nav_shard_path, str(projection["shard_artifact"]["sha256"]))
            val = current_validation(run_root)
            if val is not None and val.snapshot is None:
                val.snapshot = extended_snap.copy()
            validation_snapshot_ref = {
                "path": snapshot_dest.relative_to(run_root).as_posix(),
                "sha256": snapshot_sha,
                "size_bytes": snapshot_dest.stat().st_size,
            }

            unit.job.events.write("DOCUMENT_ISSUES_PUBLISHED", **ledger["counts"])
            unit.job.events.write(
                "DOCUMENT_DRIFT_PUBLISHED",
                specs_parsed=drift_report["specs_parsed"],
                handler_mismatches_found=len(drift_report["mismatches"]),
                telemetry=drift_report["telemetry"],
            )
            return {
                "schema": SCHEMA,
                "drift_schema": DRIFT_SCHEMA,
                "artifact": artifact,
                "drift_artifact": drift_artifact,
                "validation_snapshot": validation_snapshot_ref,
                "artifacts": [
                    artifact,
                    drift_artifact,
                    projection["shard_artifact"],
                    projection["checkpoint"],
                    validation_snapshot_ref,
                ],
                "index_identity": projection["index_identity"],
                "index_manifest": projection["index_manifest"],
                "shared_receipt": receipt,
                "reused": hit is not None,
                "counts": ledger["counts"],
                "drift_counts": {
                    "specs_parsed": drift_report["specs_parsed"],
                    "handlers_scanned": drift_report["handlers_scanned"],
                    "mismatches": len(drift_report["mismatches"]),
                },
                "telemetry": drift_report["telemetry"],
                "gaps": _summarize_inline_gaps(
                    (
                        UNADJUDICATED_GAP,
                        *(_candidate_gap_reason(gap) for candidate in ledger["candidates"] for gap in candidate["coverage_gaps"]),
                        *drift_report["gaps"],
                        *projection["gaps"][1:],
                    )
                ),
                "terminal_status": "COMPLETED_WITH_GAPS",
            }
        finally:
            core.close()

    units = (Unit("analysis.map_and_adjudicate", analyze, output_validators=(_validate_output,)),)
    executor = UnitExecutor(units)

    def execute(context: JobContext) -> Mapping[str, Any]:
        with _run_validation_scope(context.run_root):
            return executor.execute(context)

    return Job(JOB_ID, "document_issue_analysis", execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA,
               units=units,
               produces=PRODUCES, consumes=CONSUMES,
               schedule_after=("job_review_package_assembly",),
               dispatch=DispatchClass.REVIEW_GRAPH,
               target_access=TargetAccess.CHECKOUT,
               always_execute=False,
               propagate_handoff=True)
