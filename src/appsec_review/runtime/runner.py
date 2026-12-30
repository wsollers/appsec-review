"""Immutable directory JobRunner with atomic current-symlink publication."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Mapping as _MappingBase
from contextlib import suppress
from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import traceback
from types import MappingProxyType
from typing import Any, Callable, TypeVar

from appsec_review.config import AppConfig
from appsec_review.inference.recording import unit_scope
from appsec_review.interchange import GapCode, ProducerStatus, TASK_RECEIPT_SCHEMA, producer_gap
from appsec_review.observability import EventLog, PipelineLog
from appsec_review.observability.diagnostics import inventory_error_fields
from appsec_review.observability.spans import configure_operation_sampling, operation_span
from appsec_review.runtime import capacity
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime import oom_guard as oom_guard_mod
from appsec_review.runtime.artifacts import (
    ATTEMPT_DIR_RE,
    FINISH_STARTED,
    Artifact,
    flip_current_symlink,
    iter_instance_gaps,
    mark_finish_started,
    read_instance_status,
    resolve_artifact_inputs,
    resolve_current_attempt,
    seal_tree,
    split_unit_task_step,
    unit_step_dir,
    unlink_current_symlink,
    unseal_tree,
    validate_instance_name,
    write_instance_status,
    write_run_metadata,
)
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.job import Job, JobContext
from appsec_review.runtime.resources import ResourceAdmission
from appsec_review.runtime.resume import (
    ResumePlanner,
    current_instance_attempts,
    job_config_sha256,
)
from appsec_review.runtime.unit_results import reference_internal_outputs, unit_result_reference
from appsec_review.runtime.units import (
    DEGRADED_KEY,
    UnitContext,
    UnitExecutor,
    result_is_degraded,
    stored_result_is_degraded,
)
from appsec_review.storage import FileLock, LockUnavailable, RunStore, atomic_bytes, atomic_json, file_sha256
from appsec_review.storage.shard_receipts import may_have_receipt
from appsec_review.storage.shared import publication_scope
from appsec_review.storage.whole_file import read_file_bytes, read_file_text

_T = TypeVar("_T")
INDEX_MANIFEST_SCHEMA = "appsec-review/index-manifest/1"
_NOFILE_SOFT_TARGET = 65_536


def _ensure_nofile_soft_limit(ceiling: int = _NOFILE_SOFT_TARGET) -> None:
    try:
        import resource
    except ImportError:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard == resource.RLIM_INFINITY or hard < 0 or hard > ceiling:
            target = ceiling
        else:
            target = hard
        if soft != resource.RLIM_INFINITY and 0 <= soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (ValueError, OSError):
        pass


class _LazyUnitOutputs(_MappingBase[str, Mapping[str, Any]]):
    """Lazily decode verified predecessor unit results on first read."""

    __slots__ = ("_entries", "_decoded")

    def __init__(self, entries: Mapping[str, tuple[Path, str | None]]) -> None:
        self._entries = dict(entries)
        self._decoded: dict[str, Mapping[str, Any]] = {}

    def __getitem__(self, key: str) -> Mapping[str, Any]:
        if key not in self._entries:
            raise KeyError(key)
        cached = self._decoded.get(key)
        if cached is not None:
            return cached
        result_path, expected_sha256 = self._entries[key]
        if not result_path.is_file():
            raise ValueError(f"completed unit result missing: {key}")
        raw = read_file_bytes(result_path)
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError(f"completed unit result hash mismatch: {key}")
        decoded = json.loads(raw.decode("utf-8"))
        self._decoded[key] = decoded
        return decoded

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)


def _extract_counts(payload: Mapping[str, Any]) -> dict[str, int | float]:
    counts: dict[str, int | float] = {}
    for key, val in payload.items():
        if isinstance(val, (int, float)) and not isinstance(val, bool) and (
            str(key).endswith(("_count", "_total", "_ms", "_bytes"))
        ):
            counts[str(key)] = val
    outputs = payload.get("outputs")
    if isinstance(outputs, Mapping):
        for unit_id, unit_out in outputs.items():
            if isinstance(unit_out, Mapping):
                for key, val in unit_out.items():
                    if isinstance(val, (int, float)) and not isinstance(val, bool) and (
                        str(key).endswith(("_count", "_total"))
                    ):
                        counts[f"{unit_id}.{key}"] = val
    return dict(list(counts.items())[:32])


def _read_sqlite_index_metadata(sqlite_path: Path) -> dict[str, Any] | None:
    try:
        uri = f"file:{sqlite_path.as_posix()}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        try:
            tables = {
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('metadata', 'index_metadata', 'coverage')"
                ).fetchall()
            }
            if "metadata" in tables:
                meta = {
                    str(k): str(v)
                    for k, v in conn.execute("SELECT key, value FROM metadata").fetchall()
                }
                gaps: tuple[str, ...] = ()
                if "coverage" in tables:
                    gaps = tuple(
                        dict.fromkeys(
                            str(r[0])
                            for r in conn.execute(
                                "SELECT gap FROM coverage WHERE gap IS NOT NULL AND gap != ''"
                            ).fetchall()
                        )
                    )
                if "name" not in meta or "fingerprint" not in meta:
                    return None
                return {
                    "name": meta["name"],
                    "schema": meta.get("schema", "appsec-review/retrieval-index/2"),
                    "fingerprint": meta["fingerprint"],
                    "shard_id": meta.get("shard_id", "default"),
                    "target_snapshot": meta.get("target_snapshot", "none"),
                    "gaps": gaps,
                }
            if "index_metadata" in tables:
                meta = {
                    str(k): str(v)
                    for k, v in conn.execute("SELECT key, value FROM index_metadata").fetchall()
                }
                if "index_name" not in meta:
                    return None
                return {
                    "name": meta["index_name"],
                    "schema": meta.get("schema", "appsec-review/retrieval-index/2"),
                    "fingerprint": meta.get("fingerprint", ""),
                    "shard_id": meta.get("shard_id", "default"),
                    "target_snapshot": meta.get("target_snapshot", "none"),
                    "gaps": (),
                }
            return None
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def _resolve_run_target_context(
    run_root: Path,
    target_root: Path | None,
    source_fingerprint: str,
    upstream_jobs: Sequence[str],
) -> tuple[Path | None, str]:
    effective_target = target_root
    effective_snapshot = source_fingerprint
    run_json = run_root / "run.json"
    if run_json.is_file():
        try:
            meta = json.loads(run_json.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        if isinstance(meta, Mapping):
            if effective_target is None and isinstance(meta.get("target_root"), str) and meta["target_root"]:
                effective_target = Path(meta["target_root"]).resolve()
            if effective_snapshot == "none":
                sha = meta.get("target_sha")
                if isinstance(sha, str) and sha and sha != "none":
                    effective_snapshot = sha
    if effective_snapshot == "none":
        for up_job in upstream_jobs:
            status = read_instance_status(run_root, up_job, "default")
            if isinstance(status, Mapping):
                fp = status.get("source_fingerprint")
                if isinstance(fp, str) and fp and fp != "none":
                    effective_snapshot = fp
                    break
    return effective_target, effective_snapshot


def _materialize_retrieval_manifest(
    run_root: Path,
    attempt_root: Path,
    run_id: str,
    source_fingerprint: str,
    target_root: Path | None,
    consumes: Sequence[Artifact],
    *,
    snapshot: Any = None,
) -> tuple[Path | None, str | None, str]:
    from appsec_review.retrieval.index import MANIFEST_SCHEMA, IndexIdentity, write_manifest
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.storage.validation import observed_digest, validation_scope, verified_digest

    resolved_run_root = Path(run_root).resolve()
    with validation_scope(
        resolved_run_root,
        snapshot=snapshot,
        use_run_snapshot=snapshot is not None,
    ):
        if any(
            artifact.job == "job_document_issue_analysis" and artifact.name == "document_navigation"
            for artifact in consumes
        ):
            for _inst, cur_dir, _st in completed_instances(
                resolved_run_root, "job_document_issue_analysis"
            ):
                doc_nav_manifest = (
                    cur_dir / "out" / "document_navigation" / "retrieval-manifest.json"
                ).resolve()
                if not doc_nav_manifest.is_file() or resolved_run_root not in doc_nav_manifest.parents:
                    continue
                try:
                    doc = json.loads(doc_nav_manifest.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(doc, Mapping) and doc.get("schema") == MANIFEST_SCHEMA:
                    snap = (
                        doc["target_snapshot"]
                        if isinstance(doc.get("target_snapshot"), str)
                        else source_fingerprint
                    )
                    return doc_nav_manifest, observed_digest(resolved_run_root, doc_nav_manifest), snap

        for artifact in consumes:
            if artifact.job == "job_review_data_indexing" and artifact.name == "index_manifest":
                resolved = resolve_artifact_inputs(run_root, artifact)
                if resolved:
                    manifest_path = resolved[0].path.resolve()
                    manifest_sha = observed_digest(resolved_run_root, manifest_path)
                    snap = source_fingerprint
                    try:
                        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
                        if isinstance(doc, Mapping) and isinstance(doc.get("target_snapshot"), str):
                            snap = doc["target_snapshot"]
                    except (OSError, ValueError):
                        pass
                    return manifest_path, manifest_sha, snap

        return _materialize_retrieval_manifest_slow(
            resolved_run_root=resolved_run_root,
            run_root=run_root,
            attempt_root=attempt_root,
            run_id=run_id,
            source_fingerprint=source_fingerprint,
            target_root=target_root,
            consumes=consumes,
            observed_digest=observed_digest,
            verified_digest=verified_digest,
        )


def _materialize_retrieval_manifest_slow(
    *,
    resolved_run_root: Path,
    run_root: Path,
    attempt_root: Path,
    run_id: str,
    source_fingerprint: str,
    target_root: Path | None,
    consumes: Sequence[Artifact],
    observed_digest: Callable[[Path, Path], str],
    verified_digest: Callable[[Path, Path, str], str],
) -> tuple[Path | None, str | None, str]:
    from appsec_review.retrieval.index import MANIFEST_SCHEMA, IndexIdentity, write_manifest
    from appsec_review.runtime.artifacts import completed_instances
    from dataclasses import replace as dc_replace

    sqlite_artifacts = [
        dc_replace(
            a,
            optional=True if a.job != "job_review_data_indexing" else a.optional,
            pattern="**/*.sqlite" if a.pattern == "*.sqlite" else a.pattern,
        )
        for a in consumes
        if a.kind == "sqlite"
    ]
    catalog_manifests = [
        dc_replace(a, optional=True)
        for a in consumes
        if a.job == "job_target_catalog" and a.name in {"catalog_index_manifest", "catalog_documents"}
    ]
    if not sqlite_artifacts and not catalog_manifests:
        return None, None, source_fingerprint

    rich_by_sha: dict[str, dict[str, Any]] = {}
    rich_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    gaps_by_sha: dict[str, tuple[str, ...]] = {}
    gaps_by_key: dict[tuple[str, str], tuple[str, ...]] = {}

    def _collect_producer_meta(obj: Any, depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(obj, Mapping):
            sha = obj.get("sha256")
            nm, sid = obj.get("name"), obj.get("shard_id")
            prod = obj.get("producer")
            if isinstance(prod, Mapping) and len(prod) > 1:
                prod_dict = dict(prod)
                if isinstance(sha, str) and sha:
                    if len(prod_dict) >= len(rich_by_sha.get(sha, {})):
                        rich_by_sha[sha] = prod_dict
                if isinstance(nm, str) and isinstance(sid, str) and nm and sid:
                    if len(prod_dict) >= len(rich_by_key.get((nm, sid), {})):
                        rich_by_key[(nm, sid)] = prod_dict
            raw_gaps = obj.get("gaps")
            if (
                isinstance(raw_gaps, list)
                and raw_gaps
                and all(isinstance(g, str) for g in raw_gaps)
            ):
                gaps_tuple = tuple(raw_gaps)
                if isinstance(sha, str) and sha:
                    if len(gaps_tuple) >= len(gaps_by_sha.get(sha, ())):
                        gaps_by_sha[sha] = gaps_tuple
                if isinstance(nm, str) and isinstance(sid, str) and nm and sid:
                    if len(gaps_tuple) >= len(gaps_by_key.get((nm, sid), ())):
                        gaps_by_key[(nm, sid)] = gaps_tuple
            for val in obj.values():
                if isinstance(val, (Mapping, list)):
                    _collect_producer_meta(val, depth + 1)
        elif isinstance(obj, list):
            for val in obj:
                if isinstance(val, (Mapping, list)):
                    _collect_producer_meta(val, depth + 1)

    upstream_manifests: list[Mapping[str, Any]] = []
    direct_manifest_refs: set[tuple[str, str]] = set()
    visited_manifest_paths: set[Path] = set()

    def _ingest_manifest_file(mpath: Path, *, record_direct_ref: bool) -> None:
        resolved_mpath = mpath.resolve()
        if resolved_run_root not in resolved_mpath.parents or not resolved_mpath.is_file():
            return
        if record_direct_ref:
            mrel = resolved_mpath.relative_to(resolved_run_root).as_posix()
            direct_manifest_refs.add((mrel, observed_digest(resolved_run_root, resolved_mpath)))
        if resolved_mpath in visited_manifest_paths:
            return
        visited_manifest_paths.add(resolved_mpath)
        try:
            if resolved_mpath.stat().st_size > 8_000_000:
                return
            mdoc = json.loads(resolved_mpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(mdoc, Mapping) or mdoc.get("schema") != MANIFEST_SCHEMA:
            return
        _collect_producer_meta(mdoc)
        upstream_manifests.append(mdoc)
        for uref in mdoc.get("upstream_manifests", ()):
            if isinstance(uref, Mapping) and isinstance(uref.get("path"), str) and uref["path"]:
                _ingest_manifest_file(resolved_run_root / uref["path"], record_direct_ref=False)

    upstream_jobs = sorted({a.job for a in consumes})
    for up_job in upstream_jobs:
        for _inst, cur_dir, _st in completed_instances(resolved_run_root, up_job):
            cand_files = [cur_dir / "result.json"]
            out_dir = cur_dir / "out"
            if out_dir.is_dir():
                cand_files.extend(sorted(out_dir.glob("**/*.json")))
            for jf in cand_files:
                if not jf.is_file():
                    continue
                try:
                    if jf.stat().st_size > 8_000_000:
                        continue
                    jdoc = json.loads(jf.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                _collect_producer_meta(jdoc)
                if isinstance(jdoc, Mapping) and jdoc.get("schema") == MANIFEST_SCHEMA:
                    _ingest_manifest_file(jf, record_direct_ref=jf != (cur_dir / "result.json"))

    identities: list[IndexIdentity] = []
    seen_keys: set[tuple[str, str]] = set()
    target_snapshot = source_fingerprint
    inferred_target_root = target_root

    for cm_art in catalog_manifests:
        for item in resolve_artifact_inputs(run_root, cm_art):
            try:
                doc = json.loads(item.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, Mapping):
                continue
            if doc.get("schema") == MANIFEST_SCHEMA:
                _ingest_manifest_file(item.path, record_direct_ref=True)
            if target_snapshot == "none" and isinstance(doc.get("target_snapshot"), str):
                target_snapshot = doc["target_snapshot"]
            if inferred_target_root is None and isinstance(doc.get("target_root"), str) and doc["target_root"]:
                inferred_target_root = Path(doc["target_root"]).resolve()
            if not sqlite_artifacts:
                for raw in doc.get("indexes", ()):
                    if not isinstance(raw, Mapping):
                        continue
                    raw_rel = str(raw["relative_path"])
                    concrete = (resolved_run_root / raw_rel).resolve()
                    if resolved_run_root in concrete.parents and concrete.is_file():
                        raw_rel = concrete.relative_to(resolved_run_root).as_posix()
                    ident = IndexIdentity(
                        **{**raw, "relative_path": raw_rel, "gaps": tuple(raw.get("gaps", ()))}
                    )
                    key = (ident.name, ident.shard_id)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        identities.append(ident)

    for artifact in sqlite_artifacts:
        for item in resolve_artifact_inputs(run_root, artifact):
            meta = _read_sqlite_index_metadata(item.path)
            if meta is None:
                continue
            shard_id = meta["shard_id"]
            key = (meta["name"], shard_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            if target_snapshot == "none" and meta["target_snapshot"] != "none":
                target_snapshot = meta["target_snapshot"]
            concrete = item.path.resolve()
            if resolved_run_root in concrete.parents:
                rel_path = concrete.relative_to(resolved_run_root).as_posix()
            else:
                rel_path = (
                    f"jobs/{artifact.job}/{item.instance}/current/out/"
                    f"{artifact.name}/{item.relative_path}"
                )
            sha = observed_digest(resolved_run_root, item.path)
            base_producer: dict[str, Any] = {"job": artifact.job, "instance": item.instance}
            rich_prod = rich_by_sha.get(sha) or rich_by_key.get((meta["name"], shard_id))
            if rich_prod:
                base_producer = {**base_producer, **rich_prod}
            shard_gaps = (
                meta["gaps"]
                or gaps_by_sha.get(sha, ())
                or gaps_by_key.get((meta["name"], shard_id), ())
            )
            identities.append(
                IndexIdentity(
                    name=meta["name"],
                    schema=meta["schema"],
                    sha256=sha,
                    fingerprint=meta["fingerprint"],
                    relative_path=rel_path,
                    producer=base_producer,
                    gaps=shard_gaps,
                    shard_id=shard_id,
                )
            )

    for udoc in upstream_manifests:
        if target_snapshot == "none" and isinstance(udoc.get("target_snapshot"), str):
            target_snapshot = udoc["target_snapshot"]
        if (
            inferred_target_root is None
            and isinstance(udoc.get("target_root"), str)
            and udoc["target_root"]
        ):
            inferred_target_root = Path(udoc["target_root"]).resolve()
        for uix in udoc.get("indexes", ()):
            if not isinstance(uix, Mapping) or "name" not in uix:
                continue
            uname = str(uix["name"])
            uk = (uname, str(uix.get("shard_id", "default")))
            if uk in seen_keys:
                continue
            sp = (resolved_run_root / str(uix.get("relative_path", ""))).resolve()
            expected_uix_sha = str(uix.get("sha256") or "")
            try:
                uix_matches = (
                    resolved_run_root in sp.parents
                    and sp.is_file()
                    and bool(expected_uix_sha)
                    and verified_digest(resolved_run_root, sp, expected_uix_sha) == expected_uix_sha
                )
            except ValueError:
                uix_matches = False
            if uix_matches:
                seen_keys.add(uk)
                identities.append(
                    IndexIdentity(
                        **{
                            **uix,
                            "relative_path": sp.relative_to(resolved_run_root).as_posix(),
                            "gaps": tuple(uix.get("gaps", ())),
                        }
                    )
                )

    if not identities:
        return None, None, target_snapshot

    manifest_path = attempt_root / "inputs" / "retrieval-manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=target_snapshot,
        target_root=inferred_target_root or run_root,
        indexes=identities,
        upstream_manifests=tuple(
            {"path": rel, "sha256": sha} for rel, sha in sorted(direct_manifest_refs)
        ),
    )
    manifest_sha = file_sha256(manifest_path)
    return manifest_path, manifest_sha, target_snapshot


def _with_capacity(method: Callable[..., Any]) -> Callable[..., Any]:
    """Let one dispatcher per process decide how many model calls and workers a job may run."""
    @wraps(method)
    def run(self: "JobRunner", *args: Any, **kwargs: Any) -> Any:
        with capacity.active(getattr(self.config, "capacity", None)):
            return method(self, *args, **kwargs)
    return run


class JobRunner:
    def __init__(self, config: AppConfig, *, oom_guard: bool | None = None):
        _ensure_nofile_soft_limit()
        self.config = config
        self._oom_guard = oom_guard
        # Descriptive only: recorded in a new run's run.json, never part of a resume identity.
        self.target_git_sha: str | None = None
        self.runs = RunStore(config.runtime.runs_dir)
        configure_operation_sampling(
            progress_interval_seconds=getattr(
                config.runtime, "operation_progress_interval_seconds", 60.0
            ),
            sample_interval_seconds=getattr(
                config.runtime, "operation_sample_interval_seconds", 1.0
            ),
        )

    @staticmethod
    def _with_lock(path: Path, operation: Callable[[], _T]) -> _T:
        deadline = time.monotonic() + 30.0
        while True:
            try:
                with FileLock(path):
                    return operation()
            except LockUnavailable:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def _bind_configuration(
        self,
        run_root: Path,
        *,
        target_root: Path | None = None,
        source_fingerprint: str = "none",
    ) -> None:
        destination = run_root / "data" / "configuration"
        manifest_path = destination / "manifest.json"
        from appsec_review.config.collection import check_collection_binding
        check_collection_binding(run_root, self.config.collection_only, self.config.resolved_sha256)
        safety_path = destination / "execution-safety.json"
        envelope = safety.current_policy()
        if safety_path.exists():
            if envelope != json.loads(safety_path.read_text(encoding="utf-8")):
                raise ValueError("run is bound to another execution safety policy")
        elif envelope is not None:
            atomic_json(safety_path, envelope)
        if envelope is not None:
            safety.bind_run(run_root.name)

        run_json = run_root / "run.json"
        if not run_json.exists():
            write_run_metadata(
                run_root,
                run_id=run_root.name,
                target_sha=source_fingerprint,
                target_git_sha=self.target_git_sha,
                resolved_config_sha256=self.config.resolved_sha256,
                profile=self.config.profile,
                target_root=str(target_root.resolve()) if target_root is not None else None,
            )
        elif source_fingerprint != "none" or target_root is not None:
            try:
                existing_meta = json.loads(run_json.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                existing_meta = {}
            if isinstance(existing_meta, dict):
                updated = False
                if existing_meta.get("target_sha") in {None, "", "none"} and source_fingerprint != "none":
                    existing_meta["target_sha"] = source_fingerprint
                    updated = True
                if existing_meta.get("target_root") in {None, ""} and target_root is not None:
                    existing_meta["target_root"] = str(target_root.resolve())
                    updated = True
                if updated:
                    atomic_json(run_json, existing_meta)

        if manifest_path.exists():
            return
        destination.mkdir(parents=True, exist_ok=True)
        if self.config.source_path.is_file():
            source_bytes = self.config.source_path.read_bytes()
            if hashlib.sha256(source_bytes).hexdigest() != self.config.source_sha256:
                raise ValueError("configuration source changed before run admission")
            atomic_bytes(destination / "appsec-review.toml", source_bytes)
        atomic_bytes(destination / "resolved.json", self.config.resolved_json)
        if self.config.host_pins is not None:
            atomic_bytes(destination / "host-pins.toml", self.config.host_pins.content)
        source_layers: list[dict[str, str]] = []
        for name, source_path, expected in (
            ("profile", self.config.profile_path, self.config.profile_sha256),
            ("overlay", self.config.overlay_path, self.config.overlay_sha256),
            ("exclusions", self.config.exclusions_path, self.config.exclusions_sha256),
        ):
            if source_path is None:
                continue
            content = source_path.read_bytes()
            if not isinstance(expected, str) or hashlib.sha256(content).hexdigest() != expected:
                raise ValueError("configuration source layer changed before run admission")
            filename = f"{name}.toml"
            atomic_bytes(destination / filename, content)
            source_layers.append({"file": filename, "sha256": expected})
        atomic_json(
            manifest_path,
            {
                "schema": "appsec-review/run-configuration/3",
                "failure_finalization": "appsec-review/split-failure-finalization/1",
                "source_layers": source_layers,
                "source_sha256": self.config.source_sha256,
                "resolved_sha256": self.config.resolved_sha256,
                "resolved": {"path": "resolved.json", "sha256": self.config.resolved_sha256},
                "sources": [dict(layer) for layer in self.config.layers],
                "selection": {
                    "profile": self.config.profile,
                    "overlay": str(self.config.overlay_path) if self.config.overlay_path else None,
                    **({"exclusions": str(self.config.exclusions_path)} if self.config.exclusions_path else {}),
                    **({"product": self.config.product} if self.config.product else {}),
                    "compiler_target": self.config.compiler_target.value,
                    "source": self.config.selection_source,
                    **({"collection_only": True} if self.config.collection_only else {}),
                    **({"no_build": True} if self.config.no_build else {}),
                    **({"cbmc": self.config.cbmc_override} if self.config.cbmc_override is not None else {}),
                },
            },
        )

    def _allocate_job_attempt(self, run_root: Path, job_id: str) -> tuple[str, Path]:
        job_dir = run_root / "jobs" / job_id
        job_dir.mkdir(parents=True, exist_ok=True)

        def allocate() -> tuple[str, Path]:
            max_num = 0
            for inst_dir in job_dir.iterdir():
                if not inst_dir.is_dir() or inst_dir.name.startswith("."):
                    continue
                for child in inst_dir.iterdir():
                    match = ATTEMPT_DIR_RE.fullmatch(child.name)
                    if match:
                        max_num = max(max_num, int(match.group(1)))
            attempt_id = f"attempt_{max_num + 1:04d}"
            default_attempt = job_dir / "default" / attempt_id
            default_attempt.mkdir(parents=True, exist_ok=False)
            return attempt_id, default_attempt

        return self._with_lock(job_dir / ".attempt.lock", allocate)

    def _check_target_inputs(
        self, job: Job, target_root: Path | None, source_fingerprint: str
    ) -> None:
        if job.target_access is not TargetAccess.CHECKOUT:
            return
        if target_root is not None:
            self.config.review_policy.check_target(target_root)
        del source_fingerprint

    @staticmethod
    def _dead_worker_settler(context: JobContext) -> Callable[[int, str], None]:
        """Stop a dead isolated worker's containers and free the capacity it still holds."""
        def settle(pid: int, identity: str) -> None:
            from appsec_review.container_runtime.executor import _default_runner

            def docker(argv: tuple[str, ...], timeout: int) -> tuple[int | None, bytes, bytes, bool]:
                done = _default_runner(argv, timeout)
                return done.exit_code, done.stdout, done.stderr, done.timed_out

            try:
                settled = ResourceAdmission(
                    context.metadata_root, context.review_policy.resources,
                ).settle_dead_owner(pid, identity, docker)
                for lease_id, entry, retained in settled:
                    context.events.write(
                        "RESOURCE_QUARANTINED" if retained else "RESOURCE_RELEASED",
                        span_id=lease_id, operation_id=entry["action"], reason="owner_process_died")
            except Exception as exc:  # noqa: BLE001 - the worker's own failure is the one to report
                with suppress(OSError):
                    context.events.write("RESOURCE_SETTLEMENT_FAILED", owner_pid=pid,
                                         error=f"{type(exc).__name__}: {exc}"[:2048])
        return settle

    def _context(self, job: Job, claim: Mapping[str, Any]) -> JobContext:
        safety.check_running()
        run_root = self.runs.resolve(str(claim["run_id"]))
        attempt_root = (run_root / str(claim["attempt_path"])).resolve()
        if run_root.resolve() not in attempt_root.parents:
            raise ValueError("attempt path escapes run root")
        orchestration = dict(claim.get("orchestration", {}))
        events = EventLog(
            attempt_root / "logs" / "events.jsonl",
            PipelineLog(run_root),
            {
                "run_id": str(claim["run_id"]),
                "job_id": job.job_id,
                "attempt_id": str(claim["attempt_id"]),
                "trigger": str(claim.get("trigger", "manual")),
                "orchestrator": orchestration.get("system", "application"),
                "dagster_run_id": orchestration.get("run_id", "-"),
            },
        )
        job_cfg = (
            self.config.job(job.job_id)
            if job.job_id in self.config.jobs
            else self.config.jobs[next(iter(self.config.jobs))]
        )
        if job_cfg.job_id != job.job_id:
            from dataclasses import replace as dc_replace

            job_cfg = dc_replace(job_cfg, job_id=job.job_id, name=job.name)
        if oom_guard_mod.is_reduced_concurrency_enabled():
            job_cfg = oom_guard_mod.clamp_job_config_concurrency(job_cfg)
        target = claim.get("target_root")
        manifest_rel = claim.get("input_manifest_path")
        val_snap_rel = claim.get("validation_snapshot_path")
        return JobContext(
            run_id=str(claim["run_id"]),
            attempt_id=str(claim["attempt_id"]),
            trigger=str(claim.get("trigger", "manual")),
            repository_root=self.config.runtime.repository_root,
            run_root=run_root,
            attempt_root=attempt_root,
            metadata_root=self.config.runtime.metadata_dir,
            orchestration=MappingProxyType(orchestration),
            config=job_cfg,
            events=events,
            tools=self.config.tools,
            target_root=Path(str(target)).resolve() if target else None,
            source_fingerprint=str(claim.get("source_fingerprint", "none")),
            evidence_target_snapshot=claim.get(
                "evidence_target_snapshot", str(claim.get("source_fingerprint", "none"))
            ),
            input_manifest_path=(
                (run_root / str(manifest_rel)).resolve() if manifest_rel else None
            ),
            input_manifest_sha256=(
                str(claim["input_manifest_sha256"])
                if claim.get("input_manifest_sha256")
                else None
            ),
            validation_snapshot_path=(
                (run_root / str(val_snap_rel)) if val_snap_rel else None
            ),
            validation_snapshot_sha256=(
                str(claim["validation_snapshot_sha256"])
                if claim.get("validation_snapshot_sha256")
                else None
            ),
            review_policy=self.config.review_policy,
            resolved_config_sha256=str(
                claim.get("resolved_config_sha256") or self.config.resolved_sha256
            ),
            produces=job.produces,
            consumes=job.consumes,
            development_inputs=tuple(claim.get("development_inputs", ())),
        )

    def begin_attempt(
        self,
        job: Job,
        *,
        run_id: str | None = None,
        trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None,
        now: datetime | None = None,
        target_root: Path | None = None,
        source_fingerprint: str = "none",
        upstream_handoffs: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any]:
        _ensure_nofile_soft_limit()
        instant = now or datetime.now(timezone.utc)
        if self.config.collection_only:
            graph = self.config.collection_graph or {}
            # This is a request-bound child of language build, not a standalone graph node.
            iteration = (job.job_id == "job_build_iteration" and "job_language_build" in graph
                         and run_id is not None and (orchestration or {}).get("iteration_request"))
            if job.job_id not in graph and not iteration:
                raise ValueError(f"collection refuses job: {job.job_id}")
        if job.target_access is not TargetAccess.CHECKOUT:
            target_root = None
            source_fingerprint = "none"
        self._check_target_inputs(job, target_root, source_fingerprint)
        if run_id is None:
            run_id, run_root = self.runs.create(instant)
        else:
            run_root = self.runs.resolve(run_id)
        self._bind_configuration(
            run_root, target_root=target_root, source_fingerprint=source_fingerprint
        )
        correlation = {str(k): str(v) for k, v in dict(orchestration or {}).items()}
        attempt_id, attempt_root = self._allocate_job_attempt(run_root, job.job_id)

        upstream_attempts = {
            up_job: current_instance_attempts(run_root, up_job)
            for up_job in job.upstream_jobs
        }
        effective_target_root, effective_snapshot = _resolve_run_target_context(
            run_root,
            target_root=target_root,
            source_fingerprint=source_fingerprint,
            upstream_jobs=job.upstream_jobs,
        )
        input_identity = job.probe_input_identity(
            target_root, run_root, repository_root=self.config.runtime.repository_root
        )
        from appsec_review.storage.validation_snapshot import (
            POST_GATHER_JOBS,
            _PRE_DOC_NAV_JOBS,
            resolve_run_validation_snapshot_copy,
        )

        resolved_snap_info = (
            resolve_run_validation_snapshot_copy(
                run_root,
                include_document_navigation=job.job_id not in _PRE_DOC_NAV_JOBS,
            )
            if job.job_id in POST_GATHER_JOBS
            else None
        )
        snap_copy = resolved_snap_info[0] if resolved_snap_info is not None else None
        manifest_path, manifest_sha, manifest_snapshot = _materialize_retrieval_manifest(
            run_root=run_root,
            attempt_root=attempt_root,
            run_id=str(run_id),
            source_fingerprint=effective_snapshot,
            target_root=effective_target_root,
            consumes=job.consumes,
            snapshot=snap_copy,
        )
        if effective_snapshot == "none" and manifest_snapshot != "none":
            effective_snapshot = manifest_snapshot
        job_cfg_hash = (
            job_config_sha256(self.config, job.job_id)
            if job.job_id in self.config.jobs
            else hashlib.sha256(job.job_id.encode("utf-8")).hexdigest()
        )
        claim: dict[str, Any] = {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": str(run_id),
            "job_id": job.job_id,
            "attempt_id": attempt_id,
            "attempt_path": attempt_root.relative_to(run_root).as_posix(),
            "trigger": trigger,
            "orchestration": correlation,
            "target_root": str(target_root.resolve()) if target_root else None,
            "source_fingerprint": source_fingerprint,
            "evidence_target_snapshot": effective_snapshot,
            "repository_root": str(self.config.runtime.repository_root),
            "resolved_config_sha256": self.config.resolved_sha256,
            "job_config_sha256": job_cfg_hash,
            "upstream_attempts": upstream_attempts,
            "input_identity": input_identity,
            "recovery_boundary": "whole_job",
            "unit_ids": [u.unit_id for u in job.units],
            "unit_dependencies": {u.unit_id: list(u.dependencies) for u in job.units},
            "started_at": instant.isoformat(),
        }
        if upstream_handoffs is not None:
            claim["upstream_handoffs"] = {
                str(k): str(v) for k, v in dict(upstream_handoffs).items()
            }
        if manifest_path is not None:
            claim["input_manifest_path"] = manifest_path.relative_to(run_root).as_posix()
            claim["input_manifest_sha256"] = manifest_sha
        if resolved_snap_info is not None:
            claim["validation_snapshot_path"] = (
                resolved_snap_info[1].relative_to(run_root.resolve()).as_posix()
            )
            claim["validation_snapshot_sha256"] = resolved_snap_info[2]

        atomic_json(attempt_root / "claim.json", claim)
        context = self._context(job, claim)
        if not PipelineLog(run_root).contains(lambda item: item.get("event_type") == "RUN_STARTED"):
            PipelineLog(run_root).write(
                "RUN_STARTED",
                run_id=str(run_id),
                trigger=trigger,
                orchestrator=correlation.get("system", "application"),
                details={"dagster_run_id": correlation.get("run_id")},
            )
        context.events.write(
            "JOB_STARTED",
            job_id=job.job_id,
            run_id=str(run_id),
            attempt_id=attempt_id,
            trigger=trigger,
            orchestration=correlation,
        )
        try:
            with publication_scope(context):
                for validator in job.input_validators:
                    validator(context, None)
        except BaseException as exc:
            self._fail_attempt(context, claim, exc)
            raise
        return claim

    def begin_or_reuse_attempt(self, job: Job, **kwargs: Any) -> Mapping[str, Any]:
        kwargs.pop("revalidate", None)
        if self.config.collection_only:
            return self.begin_attempt(job, **kwargs)
        run_id = kwargs.get("run_id")
        if run_id is not None:
            run_root = self.runs.resolve(str(run_id))
            source_fp = (
                "none"
                if job.target_access is not TargetAccess.CHECKOUT
                else str(kwargs.get("source_fingerprint", "none"))
            )
            self._bind_configuration(
                run_root,
                target_root=kwargs.get("target_root"),
                source_fingerprint=source_fp,
            )
            planner = ResumePlanner(
                self.config,
                run_root,
                (job,),
                source_fp,
                target_root=kwargs.get("target_root"),
                orchestration=kwargs.get("orchestration"),
                dependencies={job.job_id: ()},
            )
            reasons, attempt_id = planner.accepted(job)
            if not reasons and attempt_id is not None:
                current_dir = resolve_current_attempt(run_root, job.job_id, "default")
                if current_dir is not None:
                    claim_path = current_dir / "claim.json"
                    base_claim = (
                        json.loads(claim_path.read_text(encoding="utf-8"))
                        if claim_path.is_file()
                        else {}
                    )
                    reused_claim = {
                        **base_claim,
                        "run_id": str(run_id),
                        "job_id": job.job_id,
                        "attempt_id": current_dir.name,
                        "attempt_path": current_dir.relative_to(run_root).as_posix(),
                        "trigger": str(kwargs.get("trigger", "manual")),
                        "orchestration": {
                            str(k): str(v)
                            for k, v in dict(kwargs.get("orchestration") or {}).items()
                        },
                        "source_fingerprint": source_fp,
                        "started_at": base_claim.get(
                            "started_at", datetime.now(timezone.utc).isoformat()
                        ),
                        "reused": True,
                        "handoff_sha256": current_dir.name,
                    }
                    PipelineLog(run_root).write(
                        "JOB_REUSED",
                        run_id=str(run_id),
                        job_id=job.job_id,
                        attempt_id=current_dir.name,
                        trigger=str(kwargs.get("trigger", "manual")),
                        orchestrator=reused_claim["orchestration"].get("system", "application"),
                    )
                    return reused_claim
        return self.begin_attempt(job, **kwargs)

    @staticmethod
    def _unit(job: Job, unit_id: str):
        for unit in job.units:
            if unit.unit_id == unit_id:
                return unit
        raise KeyError(f"unknown job unit: {job.job_id}.{unit_id}")

    def _oom_guard_enabled(
        self, claim: Mapping[str, Any], *, explicit: bool | None = None
    ) -> bool:
        if oom_guard_mod.in_isolated_worker():
            return False
        if explicit is not None:
            return bool(explicit)
        if self._oom_guard is not None:
            return bool(self._oom_guard)
        if "oom_guard" in claim:
            return bool(claim["oom_guard"])
        raw_env = os.environ.get(oom_guard_mod.OOM_GUARD_ENV, "").strip().lower()
        if raw_env in {"1", "true", "yes", "on"}:
            return True
        if raw_env in {"0", "false", "no", "off"}:
            return False
        orchestration = dict(claim.get("orchestration") or {})
        return orchestration.get("system") == "dagster" and not bool(
            claim.get("_in_process_dagster")
        )

    def execute_or_reuse_unit(
        self,
        job: Job,
        claim: Mapping[str, Any],
        unit_id: str,
        *,
        oom_guard: bool | None = None,
    ) -> Mapping[str, Any]:
        context = self._context(job, claim)
        if claim.get("reused"):
            root = unit_step_dir(context.attempt_root, unit_id)
            result_path = root / "result.json"
            if result_path.is_file():
                return json.loads(read_file_text(result_path))
            return {"terminal_status": "SUCCEEDED", "reused": True}
        return self.execute_unit(job, claim, unit_id, oom_guard=oom_guard)

    def _collect_unit_predecessors(
        self,
        job: Job,
        context: JobContext,
        unit_id: str,
    ) -> tuple[dict[str, tuple[Path, str | None]], list[str]]:
        by_unit_id = {candidate.unit_id: candidate for candidate in job.units}
        transitive_deps: list[str] = []
        seen_deps: set[str] = set()

        def _visit_dep(uid: str) -> None:
            candidate = by_unit_id.get(uid)
            if candidate is None:
                return
            for parent_uid in candidate.dependencies:
                if parent_uid not in seen_deps:
                    seen_deps.add(parent_uid)
                    _visit_dep(parent_uid)
                    transitive_deps.append(parent_uid)

        _visit_dep(unit_id)
        predecessor_entries: dict[str, tuple[Path, str | None]] = {}
        degraded_predecessors: list[str] = []
        for dep_id in transitive_deps:
            dep_root = unit_step_dir(context.attempt_root, dep_id)
            dep_status_path = dep_root / "status.json"
            dep_result_path = dep_root / "result.json"
            if not dep_status_path.is_file() or not dep_result_path.is_file():
                raise ValueError(f"predecessor unit {dep_id} did not complete before {unit_id}")
            dep_status = json.loads(dep_status_path.read_text(encoding="utf-8"))
            if dep_status.get("status") != "SUCCEEDED":
                raise ValueError(f"predecessor unit {dep_id} failed ({dep_status.get('status')})")
            predecessor_entries[dep_id] = (dep_result_path, dep_status.get("result_sha256"))
            degraded = dep_status.get(DEGRADED_KEY)
            if not isinstance(degraded, bool):
                # Receipts written before the flag was always recorded: only the result can tell.
                try:
                    degraded = stored_result_is_degraded(dep_result_path, dep_status.get("result_sha256"))
                except (OSError, ValueError) as exc:
                    raise ValueError(f"predecessor unit {dep_id} has an unreadable result") from exc
            if degraded:
                degraded_predecessors.append(dep_id)
        return predecessor_entries, degraded_predecessors

    def _write_degraded_unit_receipt(
        self,
        job: Job,
        context: JobContext,
        unit: Any,
        *,
        gap_record: Mapping[str, Any],
        started_at: str,
        traceback_text: str = "",
        upstream_degraded_units: Sequence[str] = (),
    ) -> dict[str, Any]:
        task_id, step_id = split_unit_task_step(unit.unit_id)
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        unit_events = EventLog(unit_root / "logs" / "events.jsonl")
        if traceback_text:
            (unit_root / "traceback.txt").write_text(traceback_text, encoding="utf-8")
        context.record_gap(
            gap_record,
            unit_id=unit.unit_id,
            code=GapCode.PRODUCER_REPORTED_GAP.value,
            retryable=False,
        )
        context.close_gap_streams()
        degraded_result = oom_guard_mod.build_degraded_unit_output(
            job=job,
            unit_id=unit.unit_id,
            gap_record=gap_record,
            upstream_degraded_units=upstream_degraded_units,
        )
        result_path = unit_root / "result.json"
        # A stop between the two writes must not leave an earlier receipt vouching for this result.
        (unit_root / "status.json").unlink(missing_ok=True)
        atomic_json(result_path, degraded_result)
        result_sha = file_sha256(result_path)
        completed = datetime.now(timezone.utc).isoformat()
        receipt = {
            "schema": TASK_RECEIPT_SCHEMA,
            "unit_id": unit.unit_id,
            "step_id": step_id,
            "task_id": task_id,
            "status": "SUCCEEDED",
            DEGRADED_KEY: True,
            "started_at": started_at,
            "completed_at": completed,
            "dependencies": list(unit.dependencies),
            "result_sha256": result_sha,
        }
        atomic_json(unit_root / "status.json", receipt)
        if job.job_id == "job_inference_security_review" and unit.unit_id in {
            "lead_review.teams",
            "hunt_review.teams",
        }:
            try:
                from appsec_review.jobs.job_inference_security_review.teams import (
                    write_lane_completed_marker,
                )

                lane_name = unit.unit_id.split("_review.", 1)[0]
                write_lane_completed_marker(context.attempt_root, lane_name, status="FAILED")
            except Exception:  # noqa: BLE001
                pass
        disposition = ProducerStatus.COMPLETED_WITH_GAPS.value
        context.events.write("TASK_COMPLETED_WITH_GAPS", unit_id=unit.unit_id, disposition=disposition)
        unit_events.write("TASK_COMPLETED_WITH_GAPS", unit_id=unit.unit_id, disposition=disposition)
        return degraded_result

    def _salvage_or_write_degraded_unit(
        self,
        job: Job,
        context: JobContext,
        unit: Any,
        predecessor_entries: Mapping[str, tuple[Path, str | None]],
        *,
        gap_record: Mapping[str, Any],
        started_at: str,
        traceback_text: str = "",
    ) -> Mapping[str, Any]:
        salvage_fn = getattr(unit.handler, "salvage_degraded", None)
        if not callable(salvage_fn):
            return self._write_degraded_unit_receipt(
                job,
                context,
                unit,
                gap_record=gap_record,
                started_at=started_at,
                traceback_text=traceback_text,
            )

        task_id, step_id = split_unit_task_step(unit.unit_id)
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        unit_root.mkdir(parents=True, exist_ok=True)
        unit_events = EventLog(unit_root / "logs" / "events.jsonl")
        if traceback_text:
            (unit_root / "traceback.txt").write_text(traceback_text, encoding="utf-8")
        context.record_gap(
            gap_record,
            unit_id=unit.unit_id,
            code=GapCode.PRODUCER_REPORTED_GAP.value,
            retryable=False,
        )
        unit_context = UnitContext(
            job=context,
            unit_id=unit.unit_id,
            step_id=step_id,
            task_id=task_id,
            unit_root=unit_root,
            outputs=_LazyUnitOutputs(predecessor_entries),
        )
        try:
            with (
                publication_scope(context),
                unit_scope(
                    run_root=context.run_root,
                    job_id=job.job_id,
                    repository_root=self.config.runtime.repository_root,
                    target_root=context.target_root,
                    run_id=context.run_id,
                    attempt_id=context.attempt_id,
                    unit_id=unit.unit_id,
                    events=context.events.write,
                ),
            ):
                salvaged = dict(
                    salvage_fn(
                        unit_context,
                        reason=str(gap_record.get("reason") or "degraded_after_retry_fault"),
                        gap_record=gap_record,
                    )
                )
                salvaged["terminal_status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
                salvaged.pop("degraded_after_retry_fault", None)
                for validator in unit.output_validators:
                    validator(unit_context, salvaged)
            raw_gaps = salvaged.get("gaps")
            if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)):
                for gap in raw_gaps:
                    context.record_gap(gap, unit_id=unit.unit_id)
            context.close_gap_streams()
            result_path = unit_root / "result.json"
            atomic_json(result_path, salvaged)
            result_sha = file_sha256(result_path)
            completed = datetime.now(timezone.utc).isoformat()
            receipt = {
                "schema": TASK_RECEIPT_SCHEMA,
                "unit_id": unit.unit_id,
                "step_id": step_id,
                "task_id": task_id,
                "status": "SUCCEEDED",
                DEGRADED_KEY: result_is_degraded(salvaged),
                "started_at": started_at,
                "completed_at": completed,
                "dependencies": list(unit.dependencies),
                "result_sha256": result_sha,
            }
            atomic_json(unit_root / "status.json", receipt)
            disposition = ProducerStatus.COMPLETED_WITH_GAPS.value
            context.events.write(
                "TASK_COMPLETED_WITH_GAPS", unit_id=unit.unit_id, disposition=disposition
            )
            unit_events.write(
                "TASK_COMPLETED_WITH_GAPS", unit_id=unit.unit_id, disposition=disposition
            )
            return salvaged
        except BaseException as exc:
            context.close_gap_streams()
            if oom_guard_mod.is_fail_closed_exception(exc):
                raise
            return self._write_degraded_unit_receipt(
                job,
                context,
                unit,
                gap_record=gap_record,
                started_at=started_at,
                traceback_text=traceback_text + "\n" + "".join(traceback.format_exception(exc)),
            )

    @_with_capacity
    def _execute_unit_core(
        self,
        job: Job,
        claim: Mapping[str, Any],
        unit_id: str,
        predecessor_entries: Mapping[str, tuple[Path, str | None]],
    ) -> Mapping[str, Any]:
        _ensure_nofile_soft_limit()
        context = self._context(job, claim)
        unit = self._unit(job, unit_id)
        task_id, step_id = split_unit_task_step(unit.unit_id)
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        unit_events = EventLog(unit_root / "logs" / "events.jsonl")

        for stale_name in ("result.json", "traceback.txt"):
            stale_file = unit_root / stale_name
            if stale_file.is_file():
                stale_file.unlink(missing_ok=True)

        started = datetime.now(timezone.utc).isoformat()
        running = {
            "schema": TASK_RECEIPT_SCHEMA,
            "unit_id": unit.unit_id,
            "step_id": step_id,
            "task_id": task_id,
            "status": "RUNNING",
            DEGRADED_KEY: False,
            "started_at": started,
            "dependencies": list(unit.dependencies),
        }
        atomic_json(unit_root / "status.json", running)
        context.events.write("TASK_STARTED", unit_id=unit.unit_id)
        unit_events.write("TASK_STARTED", unit_id=unit.unit_id)

        unit_context = UnitContext(
            job=context,
            unit_id=unit.unit_id,
            step_id=step_id,
            task_id=task_id,
            unit_root=unit_root,
            outputs=_LazyUnitOutputs(predecessor_entries),
        )
        try:
            with (
                publication_scope(context),
                unit_scope(
                    run_root=context.run_root,
                    job_id=job.job_id,
                    repository_root=self.config.runtime.repository_root,
                    target_root=context.target_root,
                    run_id=context.run_id,
                    attempt_id=context.attempt_id,
                    unit_id=unit.unit_id,
                    events=context.events.write,
                ),
                operation_span(context.events, f"unit.{unit.unit_id}"),
            ):
                for validator in unit.input_validators:
                    validator(unit_context, None)
                result = dict(unit.handler(unit_context))
                for validator in unit.output_validators:
                    validator(unit_context, result)
            raw_gaps = result.get("gaps")
            if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)):
                for gap in raw_gaps:
                    context.record_gap(gap, unit_id=unit.unit_id)
            context.close_gap_streams()
            result_path = unit_root / "result.json"
            atomic_json(result_path, result)
            result_sha = file_sha256(result_path)
            completed = datetime.now(timezone.utc).isoformat()
            receipt = {
                **running,
                "status": "SUCCEEDED",
                DEGRADED_KEY: result_is_degraded(result),
                "completed_at": completed,
                "result_sha256": result_sha,
            }
            atomic_json(unit_root / "status.json", receipt)
            disposition = result.get("terminal_status")
            terminal_event = (
                "TASK_COMPLETED_WITH_GAPS"
                if disposition
                not in {None, "SUCCEEDED", "NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED_POLICY"}
                else "TASK_SUCCEEDED"
            )
            context.events.write(terminal_event, unit_id=unit.unit_id, disposition=disposition)
            unit_events.write(terminal_event, unit_id=unit.unit_id, disposition=disposition)
            return result
        except BaseException as exc:
            context.close_gap_streams()
            (unit_root / "traceback.txt").write_text(traceback.format_exc(), encoding="utf-8")
            ref = inventory_error_fields(exc)
            receipt = {
                **running,
                "status": "FAILED",
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "error": {"type": type(exc).__name__, "message": str(exc), **ref},
            }
            atomic_json(unit_root / "status.json", receipt)
            context.events.write("TASK_FAILED", unit_id=unit.unit_id, error_type=type(exc).__name__, **ref)
            unit_events.write("TASK_FAILED", unit_id=unit.unit_id, error_type=type(exc).__name__, **ref)
            raise

    def execute_unit(
        self,
        job: Job,
        claim: Mapping[str, Any],
        unit_id: str,
        *,
        oom_guard: bool | None = None,
    ) -> Mapping[str, Any]:
        _ensure_nofile_soft_limit()
        context = self._context(job, claim)
        unit = self._unit(job, unit_id)
        predecessor_entries, degraded_predecessors = self._collect_unit_predecessors(
            job, context, unit.unit_id
        )
        if degraded_predecessors:
            started_at = datetime.now(timezone.utc).isoformat()
            unit_events = EventLog(unit_step_dir(context.attempt_root, unit.unit_id) / "logs" / "events.jsonl")
            context.events.write("TASK_STARTED", unit_id=unit.unit_id)
            unit_events.write("TASK_STARTED", unit_id=unit.unit_id)
            upstream_gap = producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                (
                    f"{job.job_id}.{unit.unit_id} degraded to COMPLETED_WITH_GAPS after retry fault "
                    f"in upstream unit(s): {', '.join(degraded_predecessors)}"
                ),
                unit_id=unit.unit_id,
                retryable=False,
            )
            return self._write_degraded_unit_receipt(
                job,
                context,
                unit,
                gap_record=upstream_gap,
                started_at=started_at,
                upstream_degraded_units=degraded_predecessors,
            )

        if not self._oom_guard_enabled(claim, explicit=oom_guard):
            return self._execute_unit_core(job, claim, unit_id, predecessor_entries)

        started_at = datetime.now(timezone.utc).isoformat()
        unit_root = unit_step_dir(context.attempt_root, unit.unit_id)
        orchestration = dict(claim.get("orchestration") or {})
        guarded = oom_guard_mod.execute_with_oom_guard(
            lambda: self._execute_unit_core(job, claim, unit_id, predecessor_entries),
            run_root=context.run_root,
            attempt_root=context.attempt_root,
            run_id=context.run_id,
            job_id=job.job_id,
            attempt_id=context.attempt_id,
            unit_id=unit.unit_id,
            trigger=context.trigger,
            orchestrator=str(orchestration.get("system") or "dagster"),
            stop_on_fault=job.stop_on_fault,
            cleanup_dirs=(unit_root,),
            scratch_root=unit_root / ".oom_guard",
            on_worker_death=self._dead_worker_settler(context),
        )
        if not guarded.degraded:
            return dict(guarded.value)

        assert guarded.first_fault is not None and guarded.second_fault is not None
        gap_record = oom_guard_mod.build_retry_fault_gap(
            job_id=job.job_id,
            unit_id=unit.unit_id,
            first_fault=guarded.first_fault,
            second_fault=guarded.second_fault,
        )
        combined_trace = "\n".join((
            f"=== Attempt 1 ({guarded.first_fault.fault_type}) ===",
            guarded.first_fault.traceback_text.rstrip("\n"),
            f"=== Attempt 2 ({guarded.second_fault.fault_type}) ===",
            guarded.second_fault.traceback_text.rstrip("\n"),
            "",
        ))
        return self._salvage_or_write_degraded_unit(
            job,
            context,
            unit,
            predecessor_entries,
            gap_record=gap_record,
            started_at=started_at,
            traceback_text=combined_trace,
        )

    def _seal_degraded_attempt(
        self,
        job: Job,
        context: JobContext,
        claim: Mapping[str, Any],
        base_result: Mapping[str, Any],
        *,
        degraded_units: Sequence[str],
        extra_gaps: Sequence[Mapping[str, Any]] = (),
        traceback_text: str = "",
        keep_sealed_shards: bool = False,
    ) -> Mapping[str, Any]:
        if traceback_text:
            trace = context.attempt_root / "logs" / "traceback.txt"
            trace.parent.mkdir(parents=True, exist_ok=True)
            trace.write_text(traceback_text, encoding="utf-8")
        for gap_rec in extra_gaps:
            context.record_gap(
                gap_rec,
                unit_id=degraded_units[0] if degraded_units else "job.execute",
                code=GapCode.PRODUCER_REPORTED_GAP.value,
                retryable=False,
            )
        context.close_gap_streams()
        oom_guard_mod.repair_truncated_gaps_stream(context.attempt_root)
        if (context.attempt_root / "out").exists():
            unseal_tree(context.attempt_root / "out", keep=may_have_receipt if keep_sealed_shards else None)
        recorded_gaps = [g.as_dict() for g in iter_instance_gaps(context.attempt_root)]
        if not recorded_gaps:
            fallback_gap = producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"{job.job_id} degraded to COMPLETED_WITH_GAPS after retry fault",
                unit_id=degraded_units[0] if degraded_units else "job.execute",
                retryable=False,
            )
            context.record_gap(
                fallback_gap,
                unit_id=degraded_units[0] if degraded_units else "job.execute",
                code=GapCode.PRODUCER_REPORTED_GAP.value,
                retryable=False,
            )
            context.close_gap_streams()
            recorded_gaps = [g.as_dict() for g in iter_instance_gaps(context.attempt_root)]

        with publication_scope(context):
            try:
                transformed = dict(job.finalize_result(context, base_result))
            except BaseException as exc:
                if oom_guard_mod.is_fail_closed_exception(exc):
                    raise
                transformed = dict(base_result)
            synthesized = oom_guard_mod.synthesize_degraded_job_artifacts(
                job, context, recorded_gaps
            )
            result: dict[str, Any] = {
                **transformed,
                "schema": transformed.get("schema") or job.schema_identity,
                "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "degraded_after_retry_fault": True,
                "degraded_units": list(degraded_units),
                "synthesized_artifacts": synthesized,
                "gaps": recorded_gaps,
            }
            if job.job_id == "job_inference_security_review":
                outputs_map = dict(result.get("outputs") or {})
                existing_pub = outputs_map.get("publication.publish_handoff")
                has_valid_pub = (
                    isinstance(existing_pub, Mapping)
                    and not existing_pub.get("degraded_after_retry_fault")
                    and isinstance(existing_pub.get("artifact"), Mapping)
                    and isinstance(existing_pub["artifact"].get("path"), str)
                    and isinstance(existing_pub["artifact"].get("sha256"), str)
                )
                if not has_valid_pub:
                    def _rel_ref(rel_under_out: str) -> dict[str, str] | None:
                        p = (context.attempt_root / "out" / rel_under_out).resolve()
                        if p.is_file():
                            return {
                                "path": p.relative_to(context.run_root.resolve()).as_posix(),
                                "sha256": file_sha256(p),
                            }
                        return None

                    outputs_map["publication.publish_handoff"] = {
                        "schema": oom_guard_mod.DEGRADED_REVIEW_HANDOFF_SCHEMA,
                        "job_id": job.job_id,
                        "unit_id": "publication.publish_handoff",
                        "status": "DEGRADED",
                        "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                        "degraded_after_retry_fault": True,
                        "degraded_units": list(degraded_units),
                        "review_incomplete": True,
                        "item_count": 0,
                        "artifact": _rel_ref("scores_and_findings/degraded-inference-review-handoff.json"),
                        "claim_ledger": _rel_ref("claim_ledger/claim-ledger.jsonl"),
                        "projection": _rel_ref("claim_ledger/projection.json"),
                        "coverage_matrix": _rel_ref("claim_ledger/coverage-matrix.json"),
                        "gaps": [
                            str(g.get("reason") or g)[:300] if isinstance(g, Mapping) else str(g)[:300]
                            for g in recorded_gaps
                        ],
                    }
                    result["outputs"] = outputs_map
            validator_notes: list[str] = []
            for validator in job.output_validators:
                try:
                    validator(context, result)
                except BaseException as val_exc:
                    if oom_guard_mod.is_fail_closed_exception(val_exc):
                        raise
                    validator_notes.append(f"{type(val_exc).__name__}: {val_exc}"[:256])
            if validator_notes:
                result["degraded_validator_notes"] = validator_notes
            atomic_json(context.attempt_root / "result.json", result)
            outcome = self._seal_and_publish_attempt(job, context, claim, result)

        orchestration = dict(claim.get("orchestration") or {})
        PipelineLog(context.run_root).write(
            "JOB_DEGRADED_PROCEED_WITH_GAPS",
            run_id=context.run_id,
            job_id=job.job_id,
            attempt_id=context.attempt_id,
            level="WARNING",
            trigger=context.trigger,
            orchestrator=str(orchestration.get("system") or "dagster"),
            message=(
                f"{job.job_id} ({context.attempt_id}) degraded to COMPLETED_WITH_GAPS "
                f"after retry fault; synthesized {len(synthesized)} placeholder artifact(s)"
            ),
            details={
                "job_id": job.job_id,
                "attempt_id": context.attempt_id,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "gap_count": outcome["status"]["gap_count"],
                "degraded_units": list(degraded_units),
                "synthesized_artifacts": synthesized,
            },
        )
        return outcome

    @_with_capacity
    def _execute_handler_attempt_core(
        self, job: Job, claim: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        _ensure_nofile_soft_limit()
        context = self._context(job, claim)
        committed = self._already_committed_outcome(job, context)
        if committed is not None:
            return committed
        try:
            with (
                publication_scope(context),
                unit_scope(
                    run_root=context.run_root,
                    job_id=job.job_id,
                    repository_root=self.config.runtime.repository_root,
                    target_root=context.target_root,
                    run_id=context.run_id,
                    attempt_id=context.attempt_id,
                    events=context.events.write,
                ),
            ):
                raw = job.handler(context)
                result = dict(job.finalize_result(context, raw))
                raw_gaps = result.get("gaps")
                if isinstance(raw_gaps, Sequence) and not isinstance(raw_gaps, (str, bytes)):
                    for gap in raw_gaps:
                        context.record_gap(gap, unit_id="job.handler")
                for validator in job.output_validators:
                    validator(context, result)
                result = reference_internal_outputs(
                    context.run_root, context.attempt_root, job.internal_units, result)
                atomic_json(context.attempt_root / "result.json", result)
                return self._seal_and_publish_attempt(job, context, claim, result)
        except BaseException as exc:
            self._fail_attempt(context, claim, exc)
            raise

    def _already_committed_outcome(
        self, job: Job, context: JobContext
    ) -> Mapping[str, Any] | None:
        current_dir = resolve_current_attempt(context.run_root, job.job_id, "default")
        if current_dir is None or current_dir.name != context.attempt_id:
            return None
        status_doc = read_instance_status(context.run_root, job.job_id, "default")
        if not isinstance(status_doc, Mapping):
            return None
        term = str(status_doc.get("terminal_status") or "")
        if term not in {"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}:
            return None
        result_path = context.attempt_root / "result.json"
        result_doc = (
            json.loads(read_file_text(result_path))
            if result_path.is_file()
            else {}
        )
        return {
            "run_id": context.run_id,
            "attempt_id": context.attempt_id,
            "status": {**status_doc, "status": term, "trigger": context.trigger},
            "result": result_doc,
            "attempt_root": str(context.attempt_root),
            "instances": ["default"],
            "handoff_sha256": context.attempt_id,
        }

    def _reset_failed_attempt_status_for_retry(self, attempt_root: Path) -> None:
        """Make the outputs of an unfinished attempt writable again before a finish.

        The first finish leaves large sealed shards alone: a chmod changes their ctime, and with it every
        validation receipt of this run is lost. A repeat makes everything writable, because the finish
        before it may have died while it sealed files that must now be rewritten.
        """
        oom_guard_mod.repair_truncated_gaps_stream(attempt_root)
        status_path = attempt_root / "status.json"
        repeat = status_path.is_file()
        failed = False
        if repeat:
            try:
                doc = json.loads(status_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                doc = {}
            terminal = doc.get("terminal_status") if isinstance(doc, Mapping) else None
            if terminal in {"SUCCEEDED", "COMPLETED_WITH_GAPS", "NOT_APPLICABLE"}:
                return
            failed = terminal == "FAILED"
        # Recorded before the failed status goes, so that a kill in between still counts as a repeat.
        repeat = mark_finish_started(attempt_root) or repeat
        if failed:
            try:
                os.chmod(status_path, 0o600)
            except OSError:
                pass
            status_path.unlink(missing_ok=True)
        if (attempt_root / "out").exists():
            unseal_tree(attempt_root / "out", keep=None if repeat else may_have_receipt)

    def execute_handler_attempt(
        self,
        job: Job,
        claim: Mapping[str, Any],
        *,
        oom_guard: bool | None = None,
    ) -> Mapping[str, Any]:
        if not self._oom_guard_enabled(claim, explicit=oom_guard):
            return self._execute_handler_attempt_core(job, claim)

        context = self._context(job, claim)
        orchestration = dict(claim.get("orchestration") or {})

        def _run_attempt() -> Mapping[str, Any]:
            self._reset_failed_attempt_status_for_retry(context.attempt_root)
            return self._execute_handler_attempt_core(job, claim)

        guarded = oom_guard_mod.execute_with_oom_guard(
            _run_attempt,
            run_root=context.run_root,
            attempt_root=context.attempt_root,
            run_id=context.run_id,
            job_id=job.job_id,
            attempt_id=context.attempt_id,
            unit_id="job.handler",
            trigger=context.trigger,
            orchestrator=str(orchestration.get("system") or "dagster"),
            stop_on_fault=job.stop_on_fault,
            cleanup_dirs=(context.attempt_root,),
            on_worker_death=self._dead_worker_settler(context),
        )
        if not guarded.degraded:
            return dict(guarded.value)

        assert guarded.first_fault is not None and guarded.second_fault is not None
        self._reset_failed_attempt_status_for_retry(context.attempt_root)
        gap_rec = oom_guard_mod.build_retry_fault_gap(
            job_id=job.job_id,
            unit_id="job.handler",
            first_fault=guarded.first_fault,
            second_fault=guarded.second_fault,
        )
        combined_trace = "\n".join((
            f"=== Attempt 1 ({guarded.first_fault.fault_type}) ===",
            guarded.first_fault.traceback_text.rstrip("\n"),
            f"=== Attempt 2 ({guarded.second_fault.fault_type}) ===",
            guarded.second_fault.traceback_text.rstrip("\n"),
            "",
        ))
        return self._seal_degraded_attempt(
            job,
            context,
            claim,
            {"schema": job.schema_identity},
            degraded_units=("job.handler",),
            extra_gaps=(gap_rec,),
            traceback_text=combined_trace,
        )

    def fail_attempt(self, job: Job, claim: Mapping[str, Any], exc: BaseException) -> None:
        self._fail_attempt(self._context(job, claim), claim, exc)

    def _fail_attempt(
        self, context: JobContext, claim: Mapping[str, Any], exc: BaseException
    ) -> None:
        context.close_gap_streams()
        completed_at = datetime.now(timezone.utc).isoformat()
        started_at = str(claim.get("started_at") or completed_at)
        duration_ms = max(
            0,
            int(
                (
                    datetime.fromisoformat(completed_at)
                    - datetime.fromisoformat(started_at)
                ).total_seconds()
                * 1000
            ),
        )
        trace = context.attempt_root / "logs" / "traceback.txt"
        trace.parent.mkdir(parents=True, exist_ok=True)
        if not trace.exists():
            trace.write_text("".join(traceback.format_exception(exc)), encoding="utf-8")

        gap_count = 0
        retryable_gap_count = 0
        for gap in iter_instance_gaps(context.attempt_root):
            gap_count += 1
            if gap.retryable is True:
                retryable_gap_count += 1
        ref = inventory_error_fields(exc)
        write_instance_status(
            context.attempt_root,
            run_id=context.run_id,
            job_id=context.config.job_id,
            instance="default",
            attempt_id=context.attempt_id,
            terminal_status="FAILED",
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            gap_count=gap_count,
            retryable_gap_count=retryable_gap_count,
            retry_required=True,
            source_fingerprint=context.source_fingerprint,
            error={"type": type(exc).__name__, "message": str(exc)[:512], **ref},
        )
        context.events.write(
            "JOB_FAILED",
            job_id=context.config.job_id,
            run_id=context.run_id,
            attempt_id=context.attempt_id,
            error_type=type(exc).__name__,
            **ref,
        )

    def _finalize_units_core(self, job: Job, claim: Mapping[str, Any]) -> Mapping[str, Any]:
        context = self._context(job, claim)
        committed = self._already_committed_outcome(job, context)
        if committed is not None:
            return committed
        receipts: dict[str, Mapping[str, Any]] = {}
        outputs: dict[str, Mapping[str, Any]] = {}
        degraded_units: list[str] = []
        try:
            for unit in job.units:
                root = unit_step_dir(context.attempt_root, unit.unit_id)
                status_path = root / "status.json"
                result_path = root / "result.json"
                if not status_path.is_file() or not result_path.is_file():
                    raise ValueError(f"unit has no terminal receipt: {unit.unit_id}")
                receipt = json.loads(status_path.read_text(encoding="utf-8"))
                expected_sha = receipt.get("result_sha256")
                raw = read_file_bytes(result_path)
                raw_sha, raw_size = hashlib.sha256(raw).hexdigest(), len(raw)
                if receipt.get("status") != "SUCCEEDED" or (
                    isinstance(expected_sha, str) and raw_sha != expected_sha
                ):
                    raise ValueError(f"unit result integrity failed: {unit.unit_id}")
                decoded_out = json.loads(raw.decode("utf-8"))
                del raw
                receipts[unit.unit_id] = receipt
                if unit.unit_id in job.internal_units:
                    decoded_out = unit_result_reference(
                        context.run_root, result_path, decoded_out, sha256=raw_sha, size_bytes=raw_size)
                outputs[unit.unit_id] = decoded_out
                if (
                    receipt.get("degraded_after_retry_fault") is True
                    or (isinstance(decoded_out, Mapping) and decoded_out.get("degraded_after_retry_fault") is True)
                ):
                    degraded_units.append(unit.unit_id)

            summarized = UnitExecutor.summarize(job.units, receipts, outputs)
            if degraded_units:
                if job.stop_on_fault:
                    # Its steps raise instead of leaving a placeholder, so this one is not theirs. Never seal it.
                    raise oom_guard_mod.JobStoppedByFaultError(
                        f"{job.job_id} has placeholder results of failed steps ({', '.join(degraded_units)}), "
                        "and the review cannot continue without this job")
                return self._seal_degraded_attempt(
                    job,
                    context,
                    claim,
                    summarized,
                    degraded_units=degraded_units,
                    # A guarded finish has already unsealed what this finish may have to rewrite.
                    keep_sealed_shards=(context.attempt_root / FINISH_STARTED).exists(),
                )

            with publication_scope(context):
                result = dict(job.finalize_result(context, summarized))
                for validator in job.output_validators:
                    validator(context, result)
                atomic_json(context.attempt_root / "result.json", result)
                return self._seal_and_publish_attempt(job, context, claim, result)
        except BaseException as exc:
            self._fail_attempt(context, claim, exc)
            raise

    def finalize_attempt(
        self,
        job: Job,
        claim: Mapping[str, Any],
        *,
        oom_guard: bool | None = None,
    ) -> Mapping[str, Any]:
        context = self._context(job, claim)
        if claim.get("reused"):
            status_doc = read_instance_status(context.run_root, job.job_id, "default") or {}
            result_path = context.attempt_root / "result.json"
            result_doc = (
                json.loads(read_file_text(result_path))
                if result_path.is_file()
                else {}
            )
            status_compat = {
                **status_doc,
                "status": status_doc.get("terminal_status", "SUCCEEDED"),
                "trigger": context.trigger,
            }
            return {
                "run_id": context.run_id,
                "attempt_id": context.attempt_id,
                "status": status_compat,
                "result": result_doc,
                "attempt_root": str(context.attempt_root),
                "handoff_sha256": context.attempt_id,
                "reused": True,
            }

        if not job.units:
            return self.execute_handler_attempt(job, claim, oom_guard=oom_guard)

        if not self._oom_guard_enabled(claim, explicit=oom_guard):
            return self._finalize_units_core(job, claim)

        orchestration = dict(claim.get("orchestration") or {})

        def _run_finalize() -> Mapping[str, Any]:
            self._reset_failed_attempt_status_for_retry(context.attempt_root)
            return self._finalize_units_core(job, claim)

        guarded = oom_guard_mod.execute_with_oom_guard(
            _run_finalize,
            run_root=context.run_root,
            attempt_root=context.attempt_root,
            run_id=context.run_id,
            job_id=job.job_id,
            attempt_id=context.attempt_id,
            unit_id="finalize",
            trigger=context.trigger,
            orchestrator=str(orchestration.get("system") or "dagster"),
            stop_on_fault=job.stop_on_fault,
            cleanup_dirs=(context.attempt_root,),
            on_worker_death=self._dead_worker_settler(context),
        )
        if not guarded.degraded:
            return dict(guarded.value)

        assert guarded.first_fault is not None and guarded.second_fault is not None
        self._reset_failed_attempt_status_for_retry(context.attempt_root)
        gap_rec = oom_guard_mod.build_retry_fault_gap(
            job_id=job.job_id,
            unit_id="finalize",
            first_fault=guarded.first_fault,
            second_fault=guarded.second_fault,
        )
        combined_trace = "\n".join((
            f"=== Attempt 1 ({guarded.first_fault.fault_type}) ===",
            guarded.first_fault.traceback_text.rstrip("\n"),
            f"=== Attempt 2 ({guarded.second_fault.fault_type}) ===",
            guarded.second_fault.traceback_text.rstrip("\n"),
            "",
        ))
        return self._seal_degraded_attempt(
            job,
            context,
            claim,
            {"schema": job.schema_identity},
            degraded_units=("finalize",),
            extra_gaps=(gap_rec,),
            traceback_text=combined_trace,
        )

    def _seal_and_publish_attempt(
        self,
        job: Job,
        context: JobContext,
        claim: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        job_dir = context.run_root / "jobs" / job.job_id

        def publish() -> Mapping[str, Any]:
            context.close_gap_streams()
            completed_at = datetime.now(timezone.utc).isoformat()
            started_at = str(claim.get("started_at") or completed_at)
            duration_ms = max(
                0,
                int(
                    (
                        datetime.fromisoformat(completed_at)
                        - datetime.fromisoformat(started_at)
                    ).total_seconds()
                    * 1000
                ),
            )
            raw_status = str(
                result.get("terminal_status") or result.get("status") or "SUCCEEDED"
            )
            if raw_status == "FAILED":
                raise ValueError("failed result cannot flip current symlink")

            active_instances: list[tuple[str, Path]] = []
            for inst_dir in sorted(job_dir.iterdir(), key=lambda p: p.name):
                if not inst_dir.is_dir() or inst_dir.name.startswith("."):
                    continue
                validate_instance_name(inst_dir.name)
                inst_attempt = inst_dir / context.attempt_id
                if inst_attempt.is_dir():
                    active_instances.append((inst_dir.name, inst_attempt))

            if not any(name == "default" for name, _ in active_instances):
                active_instances.insert(0, ("default", context.attempt_root))

            total_gaps = 0
            total_retryable_gaps = 0
            per_instance_gaps: dict[str, tuple[int, int]] = {}
            for inst_name, inst_attempt in active_instances:
                count = 0
                retryable_count = 0
                for gap in iter_instance_gaps(inst_attempt):
                    count += 1
                    if gap.retryable is True:
                        retryable_count += 1
                per_instance_gaps[inst_name] = (count, retryable_count)
                total_gaps += count
                total_retryable_gaps += retryable_count

            terminal_status = raw_status
            if terminal_status == "SUCCEEDED" and total_gaps > 0:
                terminal_status = "COMPLETED_WITH_GAPS"

            counts = _extract_counts(result)
            default_status_doc: dict[str, Any] = {}

            for inst_name, inst_attempt in active_instances:
                out_root = inst_attempt / "out"
                if out_root.exists():
                    seal_tree(out_root)
                inst_gaps, inst_retryable = per_instance_gaps[inst_name]
                inst_terminal = terminal_status
                if inst_name != "default" and inst_terminal == "COMPLETED_WITH_GAPS" and inst_gaps == 0:
                    inst_terminal = "SUCCEEDED"
                status_doc = write_instance_status(
                    inst_attempt,
                    run_id=context.run_id,
                    job_id=job.job_id,
                    instance=inst_name,
                    attempt_id=context.attempt_id,
                    terminal_status=inst_terminal,
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_ms=duration_ms,
                    counts=counts if inst_name == "default" else {},
                    gap_count=(total_gaps if inst_name == "default" else inst_gaps),
                    retryable_gap_count=(total_retryable_gaps if inst_name == "default" else inst_retryable),
                    retry_required=((total_retryable_gaps > 0) if inst_name == "default" else (inst_retryable > 0)),
                    source_fingerprint=context.source_fingerprint,
                    job_config_sha256=str(claim.get("job_config_sha256", "")),
                    resolved_config_sha256=str(context.resolved_config_sha256 or ""),
                )
                if inst_name == "default":
                    default_status_doc = status_doc
                flip_current_symlink(inst_attempt.parent, context.attempt_id)

            active_names = {name for name, _ in active_instances}
            for inst_dir in job_dir.iterdir():
                if inst_dir.is_dir() and not inst_dir.name.startswith(".") and inst_dir.name not in active_names:
                    unlink_current_symlink(inst_dir)

            context.events.write(
                "JOB_COMPLETED_WITH_GAPS"
                if terminal_status == "COMPLETED_WITH_GAPS"
                else "JOB_SUCCEEDED",
                completion_status=terminal_status,
                duration_ms=duration_ms,
                gap_count=total_gaps,
                instances=[name for name, _ in active_instances],
            )
            status_compat = {
                **default_status_doc,
                "status": terminal_status,
                "trigger": context.trigger,
            }
            return {
                "run_id": context.run_id,
                "attempt_id": context.attempt_id,
                "status": status_compat,
                "result": result,
                "attempt_root": str(context.attempt_root),
                "instances": [name for name, _ in active_instances],
                "handoff_sha256": context.attempt_id,
            }

        return self._with_lock(job_dir / ".publish.lock", publish)

    def run(
        self,
        job: Job,
        *,
        run_id: str | None = None,
        trigger: str = "manual",
        orchestration: Mapping[str, str] | None = None,
        now: datetime | None = None,
        target_root: Path | None = None,
        source_fingerprint: str = "none",
        upstream_handoffs: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any]:
        from appsec_review.runtime.launch import complete

        claim = self.begin_attempt(
            job,
            run_id=run_id,
            trigger=trigger,
            orchestration=orchestration,
            now=now,
            target_root=target_root,
            source_fingerprint=source_fingerprint,
            upstream_handoffs=upstream_handoffs,
        )
        return complete(self, job, claim)

    def run_or_reuse(self, job: Job, **kwargs: Any) -> Mapping[str, Any]:
        from appsec_review.runtime.launch import complete

        claim = self.begin_or_reuse_attempt(job, **kwargs)
        return complete(self, job, claim)
