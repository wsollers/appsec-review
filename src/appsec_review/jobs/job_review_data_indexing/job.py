"""Accepted dataset inventory, cross-domain links and stage-1 precomputed products.

The job runs after every producer in the review graph. It reads only the accepted retrieval
manifest, accepted handoffs and hash-verified run-owned artifacts; it never parses raw scanner
output, IR or a CPG and never executes target code. It restores shards that an upstream manifest
rewrite dropped, publishes typed link shards and one immutable shard per stage-1 query set, audits
every upstream dataset against its registered declaration, and publishes the
inventory as an indexed, queryable dataset. An audit violation blocks index acceptance; the audit
report remains on disk as run-owned evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
import gc
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from appsec_review import osv_matching
from appsec_review.indexing import fts_worker, input_matrix, matrix, products
from appsec_review.indexing.component_owners import accepted_component_owners
from appsec_review.indexing.behavior import PROJECTION_RULE as BEHAVIOR_PROJECTION_RULE
from appsec_review.indexing.build_facts import build_command_facts, capture_events
from appsec_review.indexing.compile_facts import (
    build_compile_facts, build_receipts as accepted_build_receipts, input_identity as compile_record_identity)
from appsec_review.indexing.derive import Derived, fact, publish_derived
from appsec_review.indexing.history_coverage import history_coverage
from appsec_review.indexing.inventory import (
    InventoryInputs, accepted_owasp_publication, build_inventory, dataset_id, truncation_count,
)
from appsec_review.indexing.links import LINK_RULES, LinkContext, rule_versions
from appsec_review.indexing.metrics import build_metric_vectors
from appsec_review.indexing.products_base import AcceptedShards, merge_product, to_derived
from appsec_review.indexing.sast import build_scanner_correlation
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.job_review_data_indexing.reference_intelligence import (
    build_reference_intelligence,
    load_owasp_mitre_crosswalk,
)
from appsec_review.indexing.store import (
    AcceptedHandoff,
    ShardSet,
    accepted_handoff,
    accepted_handoff_outline,
    admit_handoff_outlines,
    as_identity,
    clear_handoff_memo,
    digest,
    gap_reason_text,
    handoff_manifests,
    save_handoff_outlines,
    shard_key,
)
from appsec_review.jobs.artifacts import (
    ACCEPTED_INPUT_SUMMARY,
    ARTIFACTS_BY_JOB,
    COVERAGE_MATRICES,
    CROSS_DOMAIN_LINKS,
    DATASET_AUDIT_REPORT,
    DATASET_INVENTORY,
    DERIVED_CHECKPOINTS,
    FTS_IMAGE_VALIDATION,
    OWASP_CONTROL_GAPS,
    PRECOMPUTED_PRODUCTS,
    REVIEW_INDEX_MANIFEST,
    SANITIZER_BUILD_SUMMARY,
    VALIDATION_SNAPSHOT,
)
from appsec_review.private_index import PRIVATE_JOBS
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest, write_manifest
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor, resolved_job_is_enabled
from appsec_review.runtime.artifacts import Artifact, completed_instances, iter_instance_gaps
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import SharedArtifacts
from appsec_review.storage.whole_file import read_file_text


JOB_ID = "job_review_data_indexing"
SCHEMA = "appsec-review/review-data-indexing/1"
INVENTORY_RULE = "appsec-review/dataset-inventory-index/2"
INDEX_MANIFEST = REVIEW_INDEX_MANIFEST

PRODUCES = (
    ACCEPTED_INPUT_SUMMARY,
    CROSS_DOMAIN_LINKS,
    PRECOMPUTED_PRODUCTS,
    DERIVED_CHECKPOINTS,
    FTS_IMAGE_VALIDATION,
    DATASET_AUDIT_REPORT,
    COVERAGE_MATRICES,
    DATASET_INVENTORY,
    INDEX_MANIFEST,
    VALIDATION_SNAPSHOT,
)

_UPSTREAM_REVIEW_JOBS = (
    "job_model_connectivity",
    "job_image_pin_verification",
    "job_target_acquisition",
    "job_review_intake",
    "job_target_catalog",
    "job_target_analysis_plan",
    "job_build_environment_analysis",
    "job_ci_configuration_analysis",
    "job_source_history_analysis",
    "job_change_context_analysis",
    "job_project_build",
    "job_language_build",
    "job_sanitizer_build",
    "job_tree_sitter_ast",
    "job_dependency_intelligence",
    "job_artifact_indexing",
    "job_debug_symbol_indexing",
    "job_artifact_security_analysis",
    "job_post_build_security_assessment",
    "job_binary_evidence_indexing",
    "job_test_coverage",
    "job_profile_data",
    "job_cpp_compiled_analysis",
    "job_cpp_symbol_index",
    "job_clang_static_analysis",
    "job_cbmc_analysis",
    "job_esbmc_analysis",
    "job_cpg_analysis",
    "job_memory_introspection",
    "job_svf_alias_analysis",
    "job_evidence_collection",
    "job_codeql_analysis",
    "job_code_graph_index",
    "job_review_prioritization",
    "job_security_tagging",
    "job_owasp_control_assessment",
    "job_threat_model_generation",
    "job_library_reachability",
)

CONSUMES = tuple(
    artifact
    for upstream_job in _UPSTREAM_REVIEW_JOBS
    for artifact in ARTIFACTS_BY_JOB[upstream_job]
)

SCHEDULE_AFTER = (
    "job_binary_evidence_indexing",
    "job_dependency_intelligence",
    "job_library_reachability",
    "job_owasp_control_assessment",
    "job_profile_data",
    "job_sanitizer_build",
    "job_test_coverage",
    "job_threat_model_generation",
)

PRODUCT_SETS = ("build_provenance", "artifact_inventory", "dependency_advisories", "scanner_correlation",
                "ci_trust", "history_context", "control_evidence", "reference_intelligence", "symbol_links",
                "document_context", "threat_boundaries")
TOPOLOGY = {"load": ("accepted_inputs",), "links": ("cross_domain",), "precompute": PRODUCT_SETS,
            "fts": ("image_validation",), "audit": ("inventory",), "matrix": ("coverage",),
            "publish": ("inventory_index",)}
Providers = Callable[[], tuple[tuple[str, ...], Mapping[str, Sequence[Any]], Mapping[str, Sequence[str]]]]


def downstream_jobs() -> frozenset[str]:
    return frozenset(name for name, _ in input_matrix.downstream_consumers(JOB_ID))


def __getattr__(name: str):
    if name == "DOWNSTREAM_JOBS":
        return downstream_jobs()
    raise AttributeError(name)


def registry_providers() -> tuple[tuple[str, ...], dict[str, tuple[Any, ...]], dict[str, tuple[str, ...]]]:
    """All registered file owners, their declared Artifact outputs, and consumed upstream jobs."""
    from appsec_review.runtime.registry import builtin_registry
    registry = builtin_registry()
    job_ids = registry.job_ids()
    declarations: dict[str, tuple[Any, ...]] = {}
    consumes: dict[str, tuple[str, ...]] = {}
    for job_id in job_ids:
        job = registry.build(job_id)
        declarations[job_id] = job.produces
        consumes[job_id] = tuple(sorted(job.consumed_jobs))
    return job_ids, declarations, consumes


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _read(run_root: Path, reference: Mapping[str, Any]) -> Any:
    path = (run_root / str(reference["path"])).resolve()
    if run_root.resolve() not in path.parents or file_sha256(path) != reference["sha256"]:
        raise ValueError(f"run-owned artifact changed after acceptance: {reference['path']}")
    return json.loads(path.read_text(encoding="utf-8"))


def _stage_derived_output(
    unit: UnitContext,
    published: Mapping[str, Any],
    *,
    artifact: Artifact,
    index: str,
    shard_id: str,
) -> dict[str, Any]:
    """Expose a content-addressed derived SQLite shard and checkpoint in immutable ``out/``."""
    run_root = unit.job.run_root
    fp = str(published["fingerprint"])
    src_sqlite = (run_root / str(published["index_identity"]["relative_path"])).resolve()
    dest_sqlite = unit.job.output_file(artifact, f"{shard_id}-{fp[:16]}.sqlite")
    if not dest_sqlite.exists():
        try:
            os.link(src_sqlite, dest_sqlite)
        except OSError:
            atomic_bytes(dest_sqlite, src_sqlite.read_bytes())
            try:
                os.chmod(dest_sqlite, 0o444)
            except OSError:
                pass
    src_ckpt = run_root / "data" / "indexing" / "checkpoints" / index / shard_id / f"{fp}.json"
    if src_ckpt.is_file():
        dest_ckpt = unit.job.output_file(DERIVED_CHECKPOINTS, f"{index}-{shard_id}-{fp[:16]}.json")
        if not dest_ckpt.exists():
            atomic_bytes(dest_ckpt, src_ckpt.read_bytes())
    return {
        **published,
        "index_identity": {
            **dict(published["index_identity"]),
            "relative_path": dest_sqlite.relative_to(run_root).as_posix(),
        },
    }


def _bound_composed_product(derived: Derived, query_set: str, maximum: int) -> Derived:
    # Base facts retain their deterministic priority; supplemental facts use merge_product's order.
    unique = {}
    for record in derived.entities:
        unique.setdefault(record.identity.value, record)
    derived.entities = list(unique.values())[:maximum]
    kept = {record.identity.value for record in derived.entities}
    omitted = set(unique) - kept
    derived.counts["facts"] = len(kept)
    derived.counts["composed_candidate_facts"] = len(unique)
    derived.counts["omitted_facts"] = len(omitted)
    if omitted:
        before = len(derived.relations)
        derived.relations = [edge for edge in derived.relations
                             if edge.source_id not in omitted and edge.target_id not in omitted]
        derived.counts["omitted_relations"] = before - len(derived.relations)
        reason = f"truncated: {len(omitted)} composed {query_set} fact(s) exceeded the final bound of {maximum}"
        derived.gap(reason)
        derived.coverage.append((f"{query_set}:composition", "partial", reason))
    return derived


def _resolved_document(run_root: Path, expected_sha256: str | None = None) -> dict[str, Any]:
    from appsec_review.graph.settings import _active_config_sha256
    configuration = run_root / "data" / "configuration"
    manifest = json.loads((configuration / "manifest.json").read_text(encoding="utf-8"))
    resolved_path = configuration / "resolved.json"
    base_sha = manifest.get("resolved_sha256")
    if file_sha256(resolved_path) != base_sha:
        raise ValueError("run-owned resolved configuration hash mismatch")
    target_sha = _active_config_sha256(run_root, expected_sha256)
    if target_sha is not None and target_sha != base_sha:
        from appsec_review.runtime.configuration import configuration_snapshot
        return dict(configuration_snapshot(run_root, target_sha).document)
    if target_sha is not None and target_sha == base_sha and manifest.get("schema") is not None:
        from appsec_review.runtime.configuration import configuration_snapshot
        return dict(configuration_snapshot(run_root, target_sha).document)
    return json.loads(resolved_path.read_text(encoding="utf-8"))


def _resolved_steps(
    run_root: Path,
    *,
    include_disabled: bool = False,
    expected_sha256: str | None = None,
) -> dict[str, list[str]]:
    document = _resolved_document(run_root, expected_sha256)
    return {job_id: list((value.get("steps") or {}).keys())
            for job_id, value in sorted((document.get("jobs") or {}).items())
            if include_disabled or resolved_job_is_enabled(job_id, value)}


FEED_STEPS = {"nvd": "nvd_sync", "osv": "osv_sync", "mitre": "mitre_sync", "cve-bin-tool": "cve_bin_tool_db_build",
              "kev": "kev_sync", "epss": "epss_sync"}
# The index file each feed's snapshot manifest must hash for the feed to be pinned as queryable.
FEED_INDEXES = {"nvd": "index/nvd.sqlite", "osv": "index/osv.sqlite", "mitre": "index/mitre.sqlite",
                "kev": "index/kev.sqlite", "epss": "index/epss.sqlite"}


def _streaming_file_sha256(path: Path, *, drop_cache: bool = True) -> str:
    from appsec_review.observability.spans import count_work
    from appsec_review.runtime.scope import require_hashable_evidence

    candidate = Path(path)
    require_hashable_evidence(candidate)
    hasher = hashlib.sha256()
    buf = bytearray(262_144)
    mv = memoryview(buf)
    size = 0
    with candidate.open("rb") as stream:
        while True:
            n = stream.readinto(mv)
            if not n:
                break
            hasher.update(mv[:n])
            size += n
        if (
            drop_cache
            and size >= 1_048_576
            and hasattr(os, "posix_fadvise")
            and hasattr(os, "POSIX_FADV_DONTNEED")
        ):
            try:
                os.posix_fadvise(stream.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
    count_work("target_hash_bytes", size)
    count_work("target_hash_objects")
    return hasher.hexdigest()


def _verify_and_record_feed_current(root: Path, feed: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    from copy import deepcopy
    from appsec_review.jobs.job_third_party_data_sync.publication import (
        POINTER_SCHEMAS,
        matches_snapshot_content_id,
    )
    from appsec_review.storage import feed_provenance
    from appsec_review.storage.shared import REQUESTS, current, put_bytes, reference, safe_path, verify_reference
    from appsec_review.storage.validation import current_validation

    feed_provenance.check_root(root, feed)
    pointer_path = safe_path(root, "current.json")
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    if not isinstance(pointer, Mapping) or pointer.get("schema") not in POINTER_SCHEMAS or pointer.get("feed_id") != feed:
        raise ValueError(f"invalid {feed} current pointer")
    snapshot_id = pointer["snapshot_id"]
    if not isinstance(snapshot_id, str) or not snapshot_id:
        raise ValueError(f"invalid {feed} current pointer")
    directory = safe_path(root, f"snapshots/{snapshot_id}")
    manifest_rel = f"snapshots/{snapshot_id}/manifest.json"
    manifest_path = safe_path(root, manifest_rel)
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError(f"{feed} manifest is missing")
    manifest_sha = _streaming_file_sha256(manifest_path, drop_cache=False)
    if manifest_sha != pointer["manifest_sha256"]:
        raise ValueError(f"{feed} manifest hash mismatch")
    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw.decode("utf-8"))
    if not isinstance(manifest, Mapping) or manifest.get("snapshot_id") != snapshot_id or manifest.get("feed_id") != feed:
        raise ValueError(f"{feed} snapshot identity mismatch")
    if manifest.get("publication_provenance") not in {None, "required-v1"}:
        raise ValueError("unsupported public-feed provenance protocol")
    files_map = manifest.get("files")
    if not isinstance(files_map, Mapping):
        raise ValueError("invalid snapshot manifest")
    if feed in feed_provenance.STEPS and feed != "nvd":
        unsigned = {key: value for key, value in manifest.items() if key != "snapshot_id"}
        if not matches_snapshot_content_id(manifest["snapshot_id"], unsigned):
            raise ValueError("public-feed snapshot content identity mismatch")
    elif feed == "nvd":
        from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.feed import NvdPublisher
        unsigned = {key: value for key, value in manifest.items() if key != "snapshot_id"}
        if NvdPublisher._snapshot_id(unsigned) != manifest["snapshot_id"]:
            raise ValueError("public-feed NVD parent identity mismatch")

    manifest_ref = {"path": manifest_rel, "sha256": manifest_sha, "size_bytes": len(manifest_raw)}
    owner = current()
    mode = "reused"
    provenance: dict[str, Any] | None = None
    reused_without_rehash = False

    if owner is not None:
        claim = feed_provenance._claim(owner)
        _, config = feed_provenance._configured_root(owner.run_root, claim, feed)
        fingerprint = feed_provenance._digest({"feed_id": feed, "manifest": manifest_ref, "mode": mode})
        slot_rel = (
            owner._slot("feed-snapshot", fingerprint)
            if hasattr(owner, "_slot")
            else f"{REQUESTS}/feed-snapshot/{fingerprint}.json"
        )
        slot = safe_path(owner.run_root, slot_rel)
        vkey = ("feed-snapshot", f"{root.resolve()}:{feed}:{manifest_ref['path']}", manifest_sha)
        val = current_validation(owner.run_root)
        if slot.is_file() and not slot.is_symlink():
            stamps = feed_provenance._snapshot_stamps(root, manifest_path, manifest, feed)
            slot_mtime_ns = slot.stat().st_mtime_ns
            now_ns = time.time_ns()
            cached_ok = False
            if val is not None:
                with val.lock:
                    cached = val.records.get(vkey)
                if cached is not None and stamps is not None and cached[0] == stamps:
                    cached_ok = True
            if stamps is not None and (
                cached_ok
                or all(
                    s[4] <= slot_mtime_ns and abs(now_ns - s[4]) > 25_000_000
                    for s in stamps
                )
            ):
                ref = reference(owner.run_root, slot)
                selected = feed_provenance._verify_shared_receipt(owner.run_root, ref)
                verify_reference(owner.run_root, selected["object"])
                provenance = ref
                reused_without_rehash = True
                if val is not None and not cached_ok:
                    with val.lock:
                        val.records[vkey] = (stamps, deepcopy(dict(manifest)))

    if not reused_without_rehash:
        for logical, entry in files_map.items():
            fpath = safe_path(directory, logical)
            if not fpath.is_file() or fpath.is_symlink():
                raise ValueError(f"published file is missing: {logical}")
            if (
                fpath.stat().st_size != entry["size_bytes"]
                or _streaming_file_sha256(fpath, drop_cache=True) != entry["sha256"]
            ):
                raise ValueError(f"published file integrity mismatch: {logical}")
        if feed == "nvd":
            from appsec_review.jobs.job_third_party_data_sync.steps.nvd_sync.feed import NvdPublisher
            seen: set[str] = set()
            cur: Mapping[str, Any] = manifest
            while True:
                cur_id = cur["snapshot_id"]
                if cur_id in seen:
                    raise ValueError("public-feed NVD parent cycle")
                seen.add(cur_id)
                unsigned_cur = {k: v for k, v in cur.items() if k != "snapshot_id"}
                if cur.get("feed_id") != feed or NvdPublisher._snapshot_id(unsigned_cur) != cur_id:
                    raise ValueError("public-feed NVD parent identity mismatch")
                for layer in cur.get("layers", ()):
                    for record in layer.get("pages", [layer]):
                        for field_name in ("raw_blob", "metadata_blob"):
                            if field_name in record:
                                blob_ref = record[field_name]
                                try:
                                    bpath = safe_path(root, str(blob_ref["path"]))
                                    if not bpath.is_file() or bpath.is_symlink():
                                        raise ValueError("missing blob")
                                    if "size_bytes" in blob_ref and blob_ref["size_bytes"] is not None:
                                        if bpath.stat().st_size != int(blob_ref["size_bytes"]):
                                            raise ValueError("blob size mismatch")
                                    if _streaming_file_sha256(bpath, drop_cache=True) != str(blob_ref["sha256"]):
                                        raise ValueError("blob sha256 mismatch")
                                except (ValueError, OSError, KeyError, TypeError) as exc:
                                    raise ValueError(
                                        f"NVD blob integrity mismatch: {blob_ref.get('path') if isinstance(blob_ref, Mapping) else blob_ref}"
                                    ) from exc
                parent = cur.get("parent_snapshot_id")
                if parent is None:
                    break
                parent_doc = json.loads(safe_path(root, f"snapshots/{parent}/manifest.json").read_bytes())
                if parent_doc.get("snapshot_id") != parent:
                    raise ValueError("public-feed NVD parent path mismatch")
                cur = parent_doc

        if owner is None:
            feed_provenance._select(root, feed, manifest_ref, manifest)
        else:
            stamps = feed_provenance._snapshot_stamps(root, manifest_path, manifest, feed)
            if val is not None and stamps is not None:
                with val.lock:
                    val.records[vkey] = (stamps, deepcopy(dict(manifest)))
            if slot.exists():
                ref = reference(owner.run_root, slot)
                feed_provenance._verify_shared_receipt(owner.run_root, ref)
                provenance = ref
            else:
                producer = feed_provenance._select(root, feed, manifest_ref, manifest)
                if producer is not None:
                    feed_provenance._publication(root, producer, feed, manifest_ref)
                elif manifest.get("publication_provenance") == "required-v1":
                    raise ValueError("new public-feed publication cannot be treated as legacy")
                proof = {
                    "schema": feed_provenance.PROOF_SCHEMA,
                    "feed_id": feed,
                    "manifest": manifest_ref,
                    "configuration": config,
                    "producer": producer,
                    "origin": "verified-publication" if producer else "unknown-original-producer",
                }
                obj = put_bytes(owner.run_root, canonical_json(proof))
                comp_meta = {
                    "feed_id": feed,
                    "snapshot_id": snapshot_id,
                    "manifest_sha256": manifest_ref["sha256"],
                    "configuration_sha256": config["sha256"],
                }
                if hasattr(owner, "_record"):
                    provenance = owner._record(
                        "feed-snapshot",
                        fingerprint,
                        obj,
                        computation=comp_meta,
                        mode=mode,
                        layout="public-feed",
                        legacy="unknown-original-producer" if producer is None else None,
                    )[1]
                else:
                    provenance = owner.computed(
                        "feed-snapshot",
                        fingerprint,
                        obj,
                        computation=comp_meta,
                        layout="public-feed",
                    )

    feed_provenance.observe_snapshot(feed, snapshot_id, manifest_sha)
    verified: dict[str, Any] = {
        "snapshot_id": snapshot_id,
        "verified_files": len(files_map),
        "manifest_sha256": manifest_sha,
        "directory": str(directory),
        **({"provenance": provenance} if provenance is not None else {}),
    }
    return dict(pointer), dict(manifest), verified


def feed_pins(repository_root: Path, resolved: Mapping[str, Any], max_age_days: int,
              now: datetime | None = None,
              max_age_overrides: Mapping[str, int] | None = None) -> dict[str, dict[str, Any]]:
    """Pin each global reference feed's verified current snapshot into this run's inputs.

    A feed whose ``current.json``, manifest or any manifest-hashed file (including its
    ``index/*.sqlite``) fails verification is ``unavailable``; one older than its freshness bound
    (``max_age_overrides[feed]`` or ``max_age_days``) is pinned with ``stale: true``.
    """
    steps = ((resolved.get("jobs") or {}).get("job_third_party_data_sync") or {}).get("steps") or {}
    instant = now or datetime.now(timezone.utc)
    pins: dict[str, dict[str, Any]] = {}
    for feed, step in FEED_STEPS.items():
        configured = ((steps.get(step) or {}).get("settings") or {}).get("feed_root")
        if not configured:
            pins[feed] = {"feed_id": feed, "status": "unavailable", "reason": "feed root is not configured"}
            continue
        root = Path(str(configured))
        root = root if root.is_absolute() else (repository_root / root).resolve()
        try:
            pointer, manifest, verified = _verify_and_record_feed_current(root, feed)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            pins[feed] = {"feed_id": feed, "status": "unavailable",
                          "reason": f"no verified current snapshot ({type(exc).__name__})"}
            continue
        index = FEED_INDEXES.get(feed)
        if index is not None and index not in (manifest.get("files") or {}):
            pins[feed] = {"feed_id": feed, "status": "unavailable",
                          "reason": f"the verified snapshot publishes no {index}"}
            continue
        bound = int((max_age_overrides or {}).get(feed, max_age_days))
        published = str(pointer.get("published_at") or "")
        try:
            age = (instant - datetime.fromisoformat(published.replace("Z", "+00:00"))).days
        except ValueError:
            age = None
        pins[feed] = {"feed_id": feed, "status": "pinned", "snapshot_id": verified["snapshot_id"],
                      "manifest_sha256": verified["manifest_sha256"], "directory": verified["directory"],
                      "published_at": published, "stale": age is None or age > bound, "max_age_days": bound,
                      **({"provenance": verified["provenance"]} if "provenance" in verified else {}),
                      "files": {logical: (entry.get("sha256") if isinstance(entry, Mapping) else entry)
                                for logical, entry in (manifest.get("files") or {}).items()}}
    return pins


def _resolve_owasp_control_gaps_artifact(
    run_root: Path,
    accepted: AcceptedHandoff | None,
) -> dict[str, Any] | None:
    from appsec_review.runtime.artifacts import resolve_artifact_inputs
    from appsec_review.storage.shared import safe_path

    root_path = Path(run_root)
    resolved_root = root_path.resolve()
    candidates = resolve_artifact_inputs(root_path, OWASP_CONTROL_GAPS)
    preferred = sorted(
        candidates,
        key=lambda item: (0 if item.path.name == "owasp-control-gaps.json" else 1, item.relative_path),
    )
    for item in preferred:
        if not item.path.is_file() or item.path.is_symlink() or item.path.suffix != ".json":
            continue
        rel = item.path.relative_to(root_path).as_posix()
        checked = safe_path(root_path, rel)
        try:
            doc = json.loads(read_file_text(checked))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping) or doc.get("schema") != "appsec-review/owasp-control-gap/1":
            continue
        if doc.get("run_id") not in {None, resolved_root.name}:
            raise ValueError("accepted OWASP control-gap artifact belongs to another run")
        return {
            "path": rel,
            "sha256": file_sha256(checked),
            "size_bytes": checked.stat().st_size,
        }

    if accepted is not None and isinstance(accepted.handoff, Mapping):
        ref_candidates: list[Mapping[str, Any]] = []
        outputs = accepted.handoff.get("outputs")
        if isinstance(outputs, Mapping):
            for out_val in outputs.values():
                if not isinstance(out_val, Mapping):
                    continue
                for field_name in ("gap_summary_artifact", "artifact"):
                    cand = out_val.get(field_name)
                    if isinstance(cand, Mapping) and Path(str(cand.get("path", ""))).name == "owasp-control-gaps.json":
                        ref_candidates.append(cand)
        for art_ref in accepted.handoff.get("artifacts") or ():
            if isinstance(art_ref, Mapping) and Path(str(art_ref.get("path", ""))).name == "owasp-control-gaps.json":
                ref_candidates.append(art_ref)
        for ref in ref_candidates:
            rel_raw = ref.get("path")
            if not isinstance(rel_raw, str) or not rel_raw:
                continue
            checked = safe_path(root_path, rel_raw)
            if not checked.is_file() or checked.is_symlink():
                continue
            sha = file_sha256(checked)
            expected_sha = ref.get("sha256")
            if isinstance(expected_sha, str) and expected_sha and sha != expected_sha:
                raise ValueError(f"run-owned artifact changed after acceptance: {rel_raw}")
            doc = json.loads(checked.read_text(encoding="utf-8"))
            if not isinstance(doc, Mapping) or doc.get("schema") != "appsec-review/owasp-control-gap/1":
                continue
            if doc.get("run_id") not in {None, resolved_root.name}:
                raise ValueError("accepted OWASP control-gap artifact belongs to another run")
            return {
                "path": rel_raw,
                "sha256": sha,
                "size_bytes": checked.stat().st_size,
            }
    return None


# The load step reports on these handoffs after it has reconciled them, so it keeps them until then.
_REPORTED_HANDOFFS = ("job_owasp_control_assessment", "job_threat_model_generation", "job_sanitizer_build")


def owasp_status(run_root: Path, accepted: AcceptedHandoff | None = None) -> dict[str, Any]:
    accepted = accepted or accepted_handoff(run_root, "job_owasp_control_assessment")
    owasp_doc = dict(accepted_owasp_publication(run_root, accepted))
    gaps_artifact = _resolve_owasp_control_gaps_artifact(run_root, accepted)
    if gaps_artifact is not None:
        owasp_doc["control_gaps_artifact"] = gaps_artifact
    return owasp_doc


def _threat_model_shortfall(
    run_root: Path, handoff: Mapping[str, Any], reported: Sequence[Any]
) -> tuple[list[str], list[str]]:
    """The units that ended degraded, and the producer gaps that the generated model does not report itself."""
    documents: list[Mapping[str, Any]] = [handoff]
    gaps: list[Any] = []
    for _instance, attempt_dir, _status in completed_instances(run_root, "job_threat_model_generation"):
        try:
            result = json.loads(read_file_text(attempt_dir / "result.json"))
        except (OSError, ValueError):
            result = None
        if isinstance(result, Mapping):
            documents.append(result)
        gaps.extend(gap.as_dict() for gap in iter_instance_gaps(attempt_dir))
    units: list[str] = []
    for document in documents:
        units.extend(str(unit) for unit in document.get("degraded_units") or ())
        gaps.extend(document.get("gaps") or ())
        for unit_id, output in (document.get("outputs") or {}).items():
            if isinstance(output, Mapping) and (
                    output.get("degraded_after_retry_fault")
                    or output.get("terminal_status") in {ProducerStatus.DEGRADED, ProducerStatus.FAILED}):
                units.append(str(unit_id))
    known = {gap.get("gap_id") for gap in reported if isinstance(gap, Mapping)} - {None}
    known.update(gap_reason_text(gap) for gap in reported)
    missing = [gap_reason_text(gap) for gap in gaps
               if not (isinstance(gap, Mapping) and gap.get("gap_id") in known) and gap_reason_text(gap) not in known]
    return list(dict.fromkeys(units)), list(dict.fromkeys(missing))


def threat_model_status(run_root: Path, accepted: AcceptedHandoff | None = None) -> dict[str, Any]:
    """Load and hash-verify accepted job_threat_model_generation artifacts when present."""
    accepted = accepted or accepted_handoff(run_root, "job_threat_model_generation")
    if accepted is None:
        return {"status": "unavailable", "reason": "job_threat_model_generation has no accepted handoff in this run"}
    outputs = accepted.handoff.get("outputs") or {}
    pub_out = outputs.get("publication.publish_handoff") or {}
    named_artifacts = dict(pub_out.get("artifacts") or {})
    top_artifacts = {Path(str(ref.get("path", ""))).name: ref
                     for ref in (accepted.handoff.get("artifacts") or ())
                     if isinstance(ref, Mapping) and isinstance(ref.get("path"), str)
                     and "/pieces/" not in str(ref.get("path", ""))}
    loaded: dict[str, Any] = {}
    kind_map = {
        "dfd": "dfd.json",
        "threat_model": "threat-model.json",
        "result": "result.json",
    }
    for key, filename in kind_map.items():
        ref = named_artifacts.get(filename) or top_artifacts.get(filename)
        if not isinstance(ref, Mapping) or not isinstance(ref.get("path"), str) or not isinstance(ref.get("sha256"), str):
            continue
        loaded[key] = _read(run_root, ref)
    raw_gaps = (loaded.get("result") or {}).get("gaps") or ()
    degraded_units, producer_gaps = _threat_model_shortfall(run_root, accepted.handoff, raw_gaps)
    if not loaded.get("dfd") and not loaded.get("threat_model"):
        return {"status": "unavailable", "handoff_sha256": accepted.sha256,
                "reason": "job_threat_model_generation handoff carries no dfd.json or threat-model.json",
                "gaps": producer_gaps}
    gap_summaries = [
        str(g.get("summary") or g.get("detail") or g.get("reason") or g.get("code") or g)
        if isinstance(g, Mapping) else str(g)
        for g in raw_gaps
    ]
    degraded = bool(degraded_units or producer_gaps)
    if degraded:
        # First, because a consumer that shows only a few gaps must not lose it.
        gap_summaries = [
            "the generated threat model is incomplete: job_threat_model_generation ended degraded"
            + (f" in {', '.join(degraded_units)}" if degraded_units else ""),
            *producer_gaps, *gap_summaries]
    return {
        "status": "degraded" if degraded else "accepted",
        "handoff_sha256": accepted.sha256,
        "dfd": loaded.get("dfd") or {},
        "threat_model": loaded.get("threat_model") or {},
        "counts": dict((loaded.get("result") or {}).get("counts") or pub_out.get("counts") or {}),
        "gaps": gap_summaries,
    }


def _select_sanitizer_summary_reference(handoff: Mapping[str, Any]) -> Mapping[str, Any] | None:
    outputs = handoff.get("outputs")
    if isinstance(outputs, Mapping):
        direct = (outputs.get("acceptance.publish_handoff") or {}).get("artifact")
        if isinstance(direct, Mapping):
            return direct
    artifact_dir_marker = f"/out/{SANITIZER_BUILD_SUMMARY.name}/"
    ranked: list[tuple[int, str, Mapping[str, Any]]] = []
    for ref in handoff.get("artifacts") or ():
        if not isinstance(ref, Mapping):
            continue
        raw_path = str(ref.get("path") or "")
        if not raw_path:
            continue
        filename = Path(raw_path).name
        in_summary_dir = artifact_dir_marker in raw_path and raw_path.endswith(".json")
        if in_summary_dir and filename == "sanitizer-build-summary.json":
            ranked.append((0, raw_path, ref))
        elif in_summary_dir and filename == "sanitizer-build-handoff.json":
            ranked.append((1, raw_path, ref))
        elif in_summary_dir:
            ranked.append((2, raw_path, ref))
        elif filename == "sanitizer-build-summary.json":
            ranked.append((3, raw_path, ref))
        elif filename == "sanitizer-build-handoff.json":
            ranked.append((4, raw_path, ref))
    if not ranked:
        return None
    ranked.sort(key=lambda item: (item[0], item[1]))
    return ranked[0][2]


def sanitizer_status(run_root: Path, snapshot: str, *, disabled: bool = False,
                     accepted: AcceptedHandoff | None = None) -> dict[str, Any]:
    """Read only the admitted summary, never the protected build tree or a floating handoff."""
    from appsec_review.jobs.engineering_contracts import SANITIZER_BUILD_HANDOFF_SCHEMA
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.storage.shared import safe_path

    job_id = "job_sanitizer_build"
    if disabled:
        return {"status": "disabled", "reason": "sanitizer build is disabled in this run"}
    accepted = accepted or accepted_handoff(run_root, job_id)
    if accepted is None:
        return {"status": "unavailable", "reason": "no admitted sanitizer build handoff"}
    handoff = accepted.handoff
    if handoff["source_fingerprint"] != snapshot or handoff["target_snapshot"] != snapshot:
        raise ValueError("sanitizer summary target snapshot differs from indexing")
    reference = _select_sanitizer_summary_reference(handoff)
    if not isinstance(reference, Mapping):
        return {"status": "unavailable", "reason": "accepted sanitizer handoff has no summary artifact"}
    path = safe_path(run_root, reference["path"])
    accepted_attempt_dirs = {safe_path(run_root, accepted.path).parent.resolve()}
    if isinstance(handoff.get("instances"), list):
        for _inst, cur_dir, _st in completed_instances(Path(run_root).resolve(), job_id):
            accepted_attempt_dirs.add(Path(cur_dir).resolve())
    if (not (accepted_attempt_dirs & set(path.resolve().parents))
            or not any(ref["path"] == reference["path"] and ref["sha256"] == reference["sha256"]
                       for ref in handoff["artifacts"])):
        raise ValueError("sanitizer summary is not pinned to its accepted attempt")
    summary = _read(run_root, reference)
    if summary.get("schema") != SANITIZER_BUILD_HANDOFF_SCHEMA:
        raise ValueError("sanitizer summary schema mismatch")
    expected_attempt = (
        str(summary.get("attempt_id") or handoff["attempt_id"])
        if handoff.get("attempt_id") == "multi-instance"
        else handoff["attempt_id"]
    )
    identity = {"run_id": handoff["run_id"], "attempt_id": expected_attempt,
                "source_fingerprint": snapshot}
    for key, value in identity.items():
        if key in summary and summary[key] != value:
            raise ValueError(f"sanitizer summary {key} mismatch")
    language_hash = (summary.get("upstream") or {}).get("language_build_handoff_sha256")
    if "upstream_handoff_sha256" in handoff:
        if language_hash != handoff["upstream_handoff_sha256"].get("job_language_build"):
            raise ValueError("sanitizer summary language-build lineage mismatch")
    units = [item for key in ("units", "omitted_units", "not_applicable_units")
             for item in summary.get(key, ())]
    ids = [item.get("build_unit_id") for item in units]
    if any(not isinstance(value, str) or not value for value in ids) or len(ids) != len(set(ids)):
        raise ValueError("sanitizer summary has invalid or duplicate build units")
    return {"status": "accepted", **identity, "handoff_sha256": accepted.sha256,
            "summary_reference": dict(reference), "language_build_handoff_sha256": language_hash,
            "summary": summary}


_EXCLUDED_UNIT_DIRS = frozenset({"out", "inputs", "steps", "units"})


def _read_unit_status(status_path: Path, default_unit_id: str, *, prefer_unit_id: bool) -> tuple[str, str] | None:
    try:
        status_doc = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(status_doc, Mapping):
        return None
    unit_id = (
        str(status_doc.get("unit_id") or default_unit_id)
        if prefer_unit_id
        else default_unit_id
    )
    status = str(status_doc.get("status", "UNKNOWN"))
    result_path = status_path.with_name("result.json")
    if result_path.is_file():
        try:
            result_doc = json.loads(read_file_text(result_path))
        except (OSError, ValueError):
            result_doc = None
        terminal = result_doc.get("terminal_status") if isinstance(result_doc, Mapping) else None
        if isinstance(terminal, str) and terminal:
            status = terminal
    return unit_id, status


def _unit_statuses(run_root: Path, handoff: AcceptedHandoff) -> dict[str, str]:
    primary_attempt = (run_root / handoff.path).parent
    attempts: list[tuple[str | None, Path]] = [(None, primary_attempt)]
    payload = handoff.handoff if isinstance(handoff.handoff, Mapping) else {}
    instances = payload.get("instances")
    job_id = payload.get("job_id") or handoff.job_id
    if isinstance(instances, list) and isinstance(job_id, str) and job_id:
        for inst in instances:
            inst_dir = run_root / "jobs" / job_id / str(inst) / "current"
            if inst_dir.is_dir() and all(
                not p.exists() or p.resolve() != inst_dir.resolve() for _, p in attempts
            ):
                attempts.append((str(inst), inst_dir))

    statuses: dict[str, str] = {}

    def _record(unit_id: str, status: str, inst: str | None) -> None:
        if unit_id not in statuses or inst is None:
            statuses[unit_id] = status
        elif statuses[unit_id] != status:
            statuses[f"{unit_id}@{inst}"] = status

    for inst, attempt in attempts:
        if not attempt.is_dir():
            continue
        for status_path in sorted(attempt.glob("steps/*/tasks/*/status.json")):
            task, step = status_path.parent.name, status_path.parent.parent.parent.name
            parsed = _read_unit_status(status_path, f"{step}.{task}", prefer_unit_id=False)
            if parsed is not None:
                _record(parsed[0], parsed[1], inst)
        for status_path in sorted(attempt.glob("*/*/status.json")):
            task, step = status_path.parent.parent.name, status_path.parent.name
            if task in _EXCLUDED_UNIT_DIRS or task.startswith(".") or step.startswith("."):
                continue
            parsed = _read_unit_status(status_path, f"{step}.{task}", prefer_unit_id=True)
            if parsed is not None:
                _record(parsed[0], parsed[1], inst)

    raw_outputs = payload.get("outputs")
    if isinstance(raw_outputs, Mapping):
        for uid, out_doc in sorted(raw_outputs.items()):
            if isinstance(out_doc, Mapping):
                terminal = out_doc.get("terminal_status")
                if isinstance(terminal, str) and terminal:
                    statuses.setdefault(str(uid), terminal)
    return statuses


def _reconcile_job_handoff(
    run_root: Path,
    job_id: str,
    handoff: AcceptedHandoff,
    by_key: Mapping[tuple[str, str], Mapping[str, Any]],
    restored: dict[tuple[str, str], dict[str, Any]],
    conflicts: list[str],
) -> None:
    for manifest in handoff_manifests(run_root, handoff.handoff):
        for shard in manifest["document"].get("indexes", ()):
            if shard.get("producer", {}).get("job") != job_id:
                continue
            key = shard_key(shard)
            present = by_key.get(key) or restored.get(key)
            if present is None:
                restored[key] = dict(shard)
            elif present["sha256"] != shard["sha256"] and present.get("producer", {}).get("job") == job_id:
                conflicts.append(f"{key[0]}/{key[1]}: {job_id} handoff manifest and accepted set disagree")


def reconcile_shards(run_root: Path, accepted: Sequence[Mapping[str, Any]],
                     handoffs: Mapping[str, AcceptedHandoff | None]) -> tuple[list[dict], list[dict], list[str]]:
    """Restore shards a producer published but a later manifest rewrite dropped; report conflicts."""
    by_key = {shard_key(item): item for item in accepted}
    restored: dict[tuple[str, str], dict[str, Any]] = {}
    conflicts: list[str] = []
    for job_id, handoff in sorted(handoffs.items()):
        if handoff is None:
            continue
        _reconcile_job_handoff(run_root, job_id, handoff, by_key, restored, conflicts)
    return [dict(item) for item in accepted], [restored[key] for key in sorted(restored)], sorted(set(conflicts))


def _supplement_control_evidence(
    derived: Derived,
    *,
    run_root: Path,
    snapshot: str,
    version: str,
    max_facts: int,
    store: ShardSet,
    owasp_doc: Mapping[str, Any],
    gap_artifact: Mapping[str, Any] | None,
) -> Derived:
    if not isinstance(gap_artifact, Mapping) or not gap_artifact.get("path") or not gap_artifact.get("sha256"):
        return derived
    from appsec_review.owasp_workbench.engine import REACH_NOT_SHOWN

    gap_doc = _read(run_root, gap_artifact)
    if not isinstance(gap_doc, Mapping) or gap_doc.get("schema") != "appsec-review/owasp-control-gap/1":
        return derived
    if gap_doc.get("run_id") not in {None, Path(run_root).resolve().name}:
        raise ValueError("accepted OWASP control-gap artifact belongs to another run")

    had_entities_before = bool(derived.entities)
    was_unavailable = any(area == "control_evidence" and state == "unavailable" for area, state, _ in derived.coverage)
    entity_index_by_id: dict[str, int] = {
        ent.identity.value: idx for idx, ent in enumerate(derived.entities)
    }
    components_cache: dict[str, str] | None = None
    workbench_refs_cache: dict[str, dict[str, Any]] | None = None

    def _components() -> dict[str, str]:
        nonlocal components_cache
        if components_cache is None:
            components_cache = {
                row["native_id"]: row["identity"]
                for row in store.entities(store.select(index="components"), kinds=("component",))
            }
        return components_cache

    def _workbench_ref_for_row(row_id: Any) -> dict[str, Any] | None:
        nonlocal workbench_refs_cache
        if not isinstance(row_id, str) or not row_id or owasp_doc.get("status") != "accepted":
            return None
        if workbench_refs_cache is None:
            workbench_refs_cache = {}
            for shard in owasp_doc.get("shards") or ():
                if not isinstance(shard, Mapping) or shard.get("family") != "control-result":
                    continue
                s_path = (Path(run_root) / str(shard.get("path", ""))).resolve()
                if Path(run_root).resolve() not in s_path.parents or not s_path.is_file():
                    continue
                if file_sha256(s_path) != shard.get("sha256"):
                    raise ValueError("accepted OWASP control-result shard changed")
                for rec in json.loads(s_path.read_text(encoding="utf-8")).get("records", ()):
                    if isinstance(rec, Mapping) and isinstance(rec.get("row_id"), str):
                        workbench_refs_cache[rec["row_id"]] = {
                            "family": "control-result",
                            "shard_id": shard.get("shard_id"),
                            "manifest_path": owasp_doc.get("manifest_path"),
                            "manifest_sha256": owasp_doc.get("manifest_sha256"),
                            "path": shard["path"],
                            "sha256": shard["sha256"],
                            "row_id": rec["row_id"],
                            "query": "query_precomputed query_set=control_evidence",
                        }
        return workbench_refs_cache.get(row_id)

    omitted_supplemental = 0
    for gap_entry in gap_doc.get("control_gaps") or ():
        if not isinstance(gap_entry, Mapping):
            continue
        is_not_satisfied = (
            gap_entry.get("verdict") == "not_satisfied"
            or gap_entry.get("control_status") == "not_satisfied"
        )
        if not is_not_satisfied or gap_entry.get("verification_status") != "independently_assessed":
            continue
        row_id = gap_entry.get("row_id")
        control_identity = gap_entry.get("control_identity")
        component_id = str(gap_entry.get("component_id") or "unknown")
        fact_key = {"row": row_id, "control": control_identity, "component": component_id}
        target_identity = LogicalIdentity.derive(
            EntityKind.PRECOMPUTED_FACT,
            snapshot,
            {"query_set": "control_evidence", "key": fact_key},
        )
        reach = gap_entry.get("untrusted_input")
        confirmation = {**({"verified_gap": True} if reach != REACH_NOT_SHOWN else {}),
                        **({"untrusted_input": reach} if reach else {})}
        existing_idx = entity_index_by_id.get(target_identity.value)
        if existing_idx is not None:
            existing_ent = derived.entities[existing_idx]
            existing_result = dict(existing_ent.payload.get("result") or {})
            existing_result["lead_eligible"] = bool(
                existing_result.get("lead_eligible", gap_entry.get("lead_eligible", False))
            )
            existing_result.update(confirmation)
            existing_result["cwe_ids"] = list(gap_entry.get("cwe_ids") or ())
            existing_result["asvs_id"] = gap_entry.get("asvs_id")
            existing_result["gap_id"] = gap_entry.get("gap_id")
            derived.entities[existing_idx] = EntityRecord(
                existing_ent.identity,
                existing_ent.native_id,
                existing_ent.name,
                existing_ent.text,
                {**existing_ent.payload, "result": existing_result},
                existing_ent.location,
            )
            continue

        if len(derived.entities) >= max_facts:
            omitted_supplemental += 1
            continue

        evidence = [
            {"source_identity": str(sp["ref"]), "resolved": True, "resolution_gap": None}
            for sp in (gap_entry.get("subject_spans") or ())
            if isinstance(sp, Mapping) and sp.get("ref")
        ]
        lead_elig = bool(gap_entry.get("lead_eligible", False))
        mechanisms = list(gap_entry.get("mechanisms") or ())
        cwe_ids = list(gap_entry.get("cwe_ids") or ())
        result_payload: dict[str, Any] = {
            "assessment_mode": "assessment",
            "applicability": "applicable",
            "control_status": "not_satisfied",
            "verification_status": str(gap_entry.get("verification_status") or "independently_assessed"),
            "lead_eligible": lead_elig,
            "production_eligible": lead_elig,
            **confirmation,
            "unresolved_evidence": 0,
            "control_identity": control_identity,
            "component_id": component_id,
            "asvs_id": gap_entry.get("asvs_id"),
            "gap_id": gap_entry.get("gap_id"),
            "cwe_ids": cwe_ids,
            "mechanisms": mechanisms,
            "message": "; ".join(str(m) for m in mechanisms)[:1024],
            "evidence": evidence,
        }
        wb_ref = _workbench_ref_for_row(row_id)
        if wb_ref is not None:
            result_payload["metadata_storage"] = "authoritative_workbench_reference"
            result_payload["workbench_reference"] = wb_ref
        new_fact = fact(
            snapshot,
            "control_evidence",
            version,
            fact_key,
            name=f"{control_identity} {component_id}",
            text=f"control evidence {control_identity} {component_id} not_satisfied",
            subject_identity=_components().get(component_id),
            status="complete",
            gaps=(),
            basis="accepted OWASP verified control gap artifact",
            upstream=[
                {
                    "name": "owasp/control-gaps",
                    "path": str(gap_artifact["path"]),
                    "sha256": str(gap_artifact["sha256"]),
                }
            ],
            result=result_payload,
        )
        entity_index_by_id[new_fact.identity.value] = len(derived.entities)
        derived.entities.append(new_fact)
        for ev in evidence:
            src_id = ev["source_identity"]
            try:
                LogicalIdentity.parse(src_id)
            except ValueError:
                continue
            derived.relations.append(
                RelationRecord(
                    RelationKind.DERIVED_FROM,
                    new_fact.identity.value,
                    src_id,
                    True,
                    1.0,
                    None,
                    {"query_set": "control_evidence", "role": "control-evidence"},
                )
            )

    if omitted_supplemental:
        derived.gap(f"truncated: {omitted_supplemental} verified OWASP control gap(s) exceeded the fact bound")
    for cov_gap in gap_doc.get("coverage_gaps") or ():
        if isinstance(cov_gap, Mapping):
            derived.gap(
                f"{cov_gap.get('row_id')}: {cov_gap.get('code')}: {cov_gap.get('summary')}"
            )

    if derived.entities and (was_unavailable or not had_entities_before):
        derived.gaps = [
            g
            for g in derived.gaps
            if not g.startswith("control evidence is unavailable:")
            and not g.startswith("no control_evidence fact was derivable:")
            and g != "assessment_unavailable: the accepted workbench published no assessed subject-bound control results"
        ]
        new_state = "partial" if derived.gaps else "complete"
        new_gap = "; ".join(derived.gaps[:5])[:500] or None
        updated_cov = [
            ("control_evidence", new_state, new_gap) if area == "control_evidence" else (area, state, gap_text)
            for area, state, gap_text in derived.coverage
        ]
        if not any(area == "control_evidence" for area, _, _ in updated_cov):
            updated_cov.append(("control_evidence", new_state, new_gap))
        derived.coverage = updated_cov

    derived.counts["facts"] = len(derived.entities)
    derived.counts["entities"] = len(derived.entities)
    return derived


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("review-data-indexing topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"review-data-indexing task configuration mismatch: {step}")


def _fts_catalog(unit: UnitContext) -> Any:
    """Load the container catalog honoring runtime host-pins / expected_image_ids."""
    from dataclasses import replace as _replace
    from types import MappingProxyType as _MP
    from appsec_review.container_runtime import load_catalog

    run_root = getattr(unit.job, "run_root", None)
    resolved_doc: Mapping[str, Any] = {}
    if isinstance(run_root, Path):
        try:
            resolved_doc = _resolved_document(run_root, getattr(unit.job, "resolved_config_sha256", None))
        except (OSError, ValueError, KeyError):
            resolved_doc = {}
    job_cfg = getattr(unit.job, "config", None)
    if not resolved_doc and isinstance(job_cfg, Mapping):
        resolved_doc = job_cfg
    catalog = None
    if isinstance(resolved_doc.get("configuration_host_pins"), Mapping):
        try:
            catalog = load_catalog(unit.job.repository_root, resolved_config=resolved_doc)
            if fts_worker.TOOL_ID in catalog.tools and catalog.tool(fts_worker.TOOL_ID).expected_image_id:
                return catalog
        except (TypeError, ValueError):
            catalog = None
    if catalog is None:
        catalog = load_catalog(unit.job.repository_root)
    expected_ids: Any = (
        (resolved_doc.get("images") or {}).get("expected_image_ids")
        if isinstance(resolved_doc.get("images"), Mapping)
        else None
    )
    if not isinstance(expected_ids, Mapping) and isinstance(job_cfg, Mapping):
        raw_images = job_cfg.get("images")
        if isinstance(raw_images, Mapping):
            expected_ids = raw_images.get("expected_image_ids")
    if not isinstance(expected_ids, Mapping) and job_cfg is not None:
        expected_ids = getattr(job_cfg, "expected_image_ids", None)
        if not isinstance(expected_ids, Mapping):
            imgs_attr = getattr(job_cfg, "images", None)
            expected_ids = getattr(imgs_attr, "expected_image_ids", None)
    if isinstance(expected_ids, Mapping) and hasattr(catalog, "tools") and fts_worker.TOOL_ID in catalog.tools:
        tool = catalog.tool(fts_worker.TOOL_ID)
        pinned = expected_ids.get(tool.tag) or expected_ids.get(fts_worker.TOOL_ID)
        if isinstance(pinned, str) and pinned and tool.expected_image_id is None:
            tools = dict(catalog.tools)
            tools[fts_worker.TOOL_ID] = _replace(tool, expected_image_id=pinned)
            catalog = _replace(catalog, tools=_MP(tools))
    return catalog


def build_job(*, providers: Providers = registry_providers,
              executor_factory: Callable[[UnitContext], Any] | None = None) -> Job:
    def settings_of(unit: UnitContext) -> Mapping[str, Any]:
        return unit.job.config.settings

    def inputs_of(unit: UnitContext) -> dict[str, Any]:
        return _read(unit.job.run_root, unit.output("load.accepted_inputs")["artifact"])

    def shard_view(unit: UnitContext) -> tuple[dict[str, Any], AcceptedShards]:
        document = inputs_of(unit)
        return document, AcceptedShards(unit.job.run_root, [*document["shards"], *document["restored_shards"]],
                                        document["target_snapshot"])

    def load(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        manifest_path, manifest_sha = resolve_context_manifest(unit.job)
        manifest, _ = load_verified_manifest(run_root, manifest_path, manifest_sha)
        if manifest.get("target_snapshot") != unit.job.source_fingerprint:
            raise ValueError("accepted index snapshot differs from the graph target snapshot")
        job_ids, declarations, consumes = providers()
        # A reviewer can query what this step writes, so it does not differ when such a job exists.
        job_ids = tuple(job_id for job_id in job_ids if job_id not in PRIVATE_JOBS)
        registered_jobs = job_ids
        config_sha = getattr(unit.job, "resolved_config_sha256", None)
        resolved_doc = _resolved_document(run_root, config_sha)
        file_job_steps = {job_id: steps for job_id, steps in _resolved_steps(
            run_root, include_disabled=True, expected_sha256=config_sha).items() if job_id in job_ids}
        resolved_jobs = (resolved_doc.get("jobs") or {})
        disabled = {job_id for job_id, value in resolved_jobs.items()
                    if job_id not in PRIVATE_JOBS and not resolved_job_is_enabled(job_id, value)}
        from appsec_review.runtime.registry import builtin_jobs
        jobs_map = builtin_jobs()
        active_steps = _resolved_steps(run_root, expected_sha256=config_sha)
        active = (
            {name for name in active_steps
             if name not in jobs_map or jobs_map[name].dispatch is DispatchClass.REVIEW_GRAPH}
            - downstream_jobs()
            - input_matrix.ASYNC_NON_INDEXED_JOBS
            - PRIVATE_JOBS
        )
        job_ids = tuple(job_id for job_id in job_ids if job_id in active)
        declarations = {job_id: values for job_id, values in declarations.items() if job_id in active}
        consumes = {job_id: tuple(upstream for upstream in values if upstream in active)
                    for job_id, values in consumes.items() if job_id in active}
        upstream_job_ids = [job_id for job_id in job_ids if job_id != JOB_ID]
        handoff_summaries: dict[str, dict[str, Any] | None] = {jid: None for jid in upstream_job_ids}
        unit_statuses_map: dict[str, dict[str, str]] = {}
        reported: dict[str, AcceptedHandoff | None] = {}
        collection = {}
        try:
            if resolved_doc.get("collection_only") is True:
                handoffs = {job_id: accepted_handoff(run_root, job_id) for job_id in upstream_job_ids}
                from appsec_review.runtime.artifacts import completed_instances, iter_instance_gaps
                if set(handoffs) != set(resolved_doc["collection_graph"]) - {JOB_ID}:
                    raise ValueError("collection inventory does not cover the frozen producer set")
                for job_id in handoffs:
                    instances = completed_instances(run_root, job_id)
                    default = next((status for inst, _, status in instances if inst == "default"), None)
                    if default is None:
                        raise ValueError(f"collection has no accepted publication for {job_id}")
                    receipts = []
                    total_gaps = 0
                    expected_target = (unit.job.source_fingerprint if jobs_map[job_id].target_access is TargetAccess.CHECKOUT
                                       else "none")
                    for instance, attempt, status in instances:
                        if (status["run_id"], status["job_id"], status["instance"], status["attempt_id"],
                            status["resolved_config_sha256"], status["source_fingerprint"]) != (
                                unit.job.run_id, job_id, instance, default["attempt_id"], config_sha, expected_target
                            ) or attempt.name != default["attempt_id"]:
                            raise ValueError(f"collection input identity mismatch: {job_id}/{instance}")
                        gaps = attempt / "gaps.jsonl"
                        if gaps.is_symlink() or (attempt / "status.json").is_symlink():
                            raise ValueError(f"collection input is not an attempt-owned file: {job_id}/{instance}")
                        count = sum(1 for _ in iter_instance_gaps(attempt))
                        if instance != "default" and count != status["gap_count"]:
                            raise ValueError(f"collection gap stream disagrees with status: {job_id}/{instance}")
                        total_gaps += count
                        receipts.append({"instance": instance, "attempt_id": attempt.name,
                                         "status": _artifact(run_root, attempt / "status.json"),
                                         "gap_count": count,
                                         "gaps": _artifact(run_root, gaps) if gaps.is_file() else None})
                    if default["gap_count"] != total_gaps:
                        raise ValueError(f"collection gap streams disagree with job total: {job_id}")
                    collection[job_id] = receipts
                accepted, restored, conflicts = reconcile_shards(run_root, manifest["indexes"], handoffs)
                for job_id, value in handoffs.items():
                    if value is not None:
                        handoff_summaries[job_id] = {
                            "sha256": value.sha256,
                            "path": value.path,
                            "attempt_id": value.handoff.get("attempt_id"),
                            "completion_status": value.handoff.get("completion_status"),
                        }
                        unit_statuses_map[job_id] = _unit_statuses(run_root, value)
                reported = {job_id: handoffs.get(job_id) for job_id in _REPORTED_HANDOFFS}
                del handoffs
            else:
                by_key = {shard_key(item): item for item in manifest["indexes"]}
                restored_by_key: dict[tuple[str, str], dict[str, Any]] = {}
                raw_conflicts: list[str] = []
                for job_id in sorted(upstream_job_ids):
                    handoff = accepted_handoff(run_root, job_id)
                    if handoff is None:
                        continue
                    handoff_summaries[job_id] = {
                        "sha256": handoff.sha256,
                        "path": handoff.path,
                        "attempt_id": handoff.handoff.get("attempt_id"),
                        "completion_status": handoff.handoff.get("completion_status"),
                    }
                    unit_statuses_map[job_id] = _unit_statuses(run_root, handoff)
                    _reconcile_job_handoff(run_root, job_id, handoff, by_key, restored_by_key, raw_conflicts)
                    if job_id in _REPORTED_HANDOFFS:
                        reported[job_id] = handoff
                    del handoff
                accepted = [dict(item) for item in manifest["indexes"]]
                restored = [restored_by_key[key] for key in sorted(restored_by_key)]
                conflicts = sorted(set(raw_conflicts))
            for shard in restored:
                candidate = (run_root / str(shard["relative_path"])).resolve()
                if run_root.resolve() not in candidate.parents or file_sha256(candidate) != shard["sha256"]:
                    raise ValueError(f"restored shard failed verification: {'/'.join(shard_key(shard))}")
            job_steps = {job_id: steps for job_id, steps in active_steps.items()
                         if job_id in active}
            feeds = feed_pins(unit.job.repository_root, resolved_doc,
                              int(settings_of(unit)["feed_max_age_days"]),
                              max_age_overrides={str(key): int(value) for key, value in dict(
                                  settings_of(unit).get("feed_max_age_days_overrides") or {}).items()})
            from appsec_review.review.dispositions import SourceDispositions
            raw_dispositions = settings_of(unit).get("source_dispositions")
            if raw_dispositions is None:
                for owner in ("job_inference_security_review", "job_tree_sitter_ast", "job_code_graph_index"):
                    candidate_sd = ((resolved_jobs.get(owner) or {}).get("settings") or {}).get("source_dispositions")
                    if isinstance(candidate_sd, Mapping):
                        raw_dispositions = candidate_sd
                        break
            resolved_source_dispositions = SourceDispositions.from_mapping(raw_dispositions)
            mismatch = sorted(set(job_ids) ^ set(job_steps))
            owasp_doc = (
                owasp_status(run_root, reported.pop("job_owasp_control_assessment", None))
                if "job_owasp_control_assessment" in active
                else {
                    "status": "unavailable",
                    "reason": "job_owasp_control_assessment is disabled in this run",
                }
            )
            unit_statuses_ordered = {jid: unit_statuses_map[jid] for jid in upstream_job_ids if jid in unit_statuses_map}
            document = {
                "schema": "appsec-review/review-data-indexing-inputs/2", "target_snapshot": manifest["target_snapshot"],
                "accepted_manifest": {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": manifest_sha},
                "shards": accepted, "restored_shards": restored, "shard_conflicts": conflicts,
                "registry_jobs": list(job_ids), "registry_configuration_mismatch": mismatch, "job_steps": job_steps,
                "registered_jobs": list(registered_jobs),
                **({"collection": {"review_performed": False, "resolved_config_sha256": config_sha,
                                   "producers": collection, "source_shards": [
                                       {"name": shard["name"], "shard_id": shard_key(shard)[1],
                                        "producer": shard["producer"], "relative_path": shard["relative_path"],
                                        "sha256": shard["sha256"]}
                                       for shard in (*accepted, *restored)]}} if collection else {}),
                "dispatch_classes": {name: jobs_map[name].dispatch.value for name in registered_jobs
                                     if name in jobs_map},
                "file_job_steps": file_job_steps,
                "disabled_jobs": sorted(disabled),
                "declarations": {
                    job_id: [
                        item.name if isinstance(item, Artifact) else getattr(item, "output_kind", str(item))
                        for item in values
                    ]
                    for job_id, values in declarations.items()
                },
                "consumes": {job_id: list(values) for job_id, values in consumes.items()},
                "handoffs": handoff_summaries,
                "feeds": feeds, "owasp": owasp_doc, "threat_model": threat_model_status(
                    run_root, reported.pop("job_threat_model_generation", None)),
                "sanitizer": sanitizer_status(run_root, manifest["target_snapshot"],
                                              disabled="job_sanitizer_build" in disabled,
                                              accepted=reported.pop("job_sanitizer_build", None)),
                "unit_statuses": unit_statuses_ordered,
                "source_dispositions": (
                    resolved_source_dispositions.record() if resolved_source_dispositions.configured else None
                ),
            }
            path = unit.job.output_file(ACCEPTED_INPUT_SUMMARY, "accepted-inputs.json")
            atomic_json(path, document)
            unit.job.events.write("DATASET_INPUTS_LOADED", shard_count=len(accepted), restored_count=len(restored),
                                  conflict_count=len(conflicts), job_count=len(job_ids))
            gaps = [f"restored dropped shard {'/'.join(shard_key(item))}" for item in restored]
            return {"artifact": _artifact(run_root, path),
                    "handoff_outlines": save_handoff_outlines(run_root, unit.job.attempt_root),
                    "shard_count": len(accepted), "restored": len(restored),
                    "gaps": gaps, "terminal_status": "SUCCEEDED"}
        finally:
            clear_handoff_memo()
            gc.collect()

    def links(unit: UnitContext) -> Mapping[str, Any]:
        document, view = shard_view(unit)
        settings = settings_of(unit)
        versions = rule_versions(dict(settings.get("rule_versions", {})))
        context = LinkContext(document["target_snapshot"], view.store, int(settings["max_links_per_rule"]))
        published = []
        for rule in LINK_RULES:
            selected = rule.select(view.store)
            shard_id = "links-" + rule.family.replace("_", "-")
            raw = publish_derived(
                unit.job.run_root, index="links", shard_id=shard_id, job_id=JOB_ID,
                unit_id=unit.unit_id, rule=rule.family, rule_version=versions[rule.family],
                snapshot=document["target_snapshot"],
                inputs={"shards": ShardSet.identities(selected), "max_links": context.max_links,
                        "link_budget_rule": "emitted-relations/2"},
                build=lambda rule=rule, selected=selected: rule.build(context, selected),
                producer={"link_family": rule.family}, shared=SharedArtifacts.for_job(unit.job))
            published.append(_stage_derived_output(
                unit, raw, artifact=CROSS_DOMAIN_LINKS, index="links", shard_id=shard_id))
        gaps = [f"links/{item['rule']}: {gap}" for item in published for gap in item["gaps"]]
        return {"links": published, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def precompute(query_set: str) -> Callable[[UnitContext], Mapping[str, Any]]:
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            document, view = shard_view(unit)
            settings = settings_of(unit)
            run_root, snapshot = unit.job.run_root, document["target_snapshot"]
            rule = products.product_rule(query_set)
            version = str(dict(settings.get("rule_versions", {})).get(query_set, rule.version))
            max_facts = int(settings["max_facts_per_product"])
            link_identities = {item["rule"]: item["index_identity"] for item in unit.output("links.cross_domain")["links"]}
            store = ShardSet(run_root, [*view.shards, *link_identities.values()])
            osv_version_matching = osv_matching.parse_mode(
                settings.get("osv_version_matching", "disabled"), f"jobs.{JOB_ID}.settings.osv_version_matching")
            from appsec_review.review.dispositions import SourceDispositions
            raw_sd = settings.get("source_dispositions")
            if raw_sd is None and isinstance(document.get("source_dispositions"), Mapping):
                raw_sd = {k: v for k, v in document["source_dispositions"].items() if k != "rule"}
            source_dispositions = SourceDispositions.from_mapping(raw_sd)
            unit_statuses = document.get("unit_statuses") or {}
            tm_doc = document.get("threat_model") or {}
            context = products.ProductContext(
                run_root, snapshot, store, {family: link_identities[family] for family in rule.links
                                            if family in link_identities},
                {feed: document["feeds"].get(feed, {"status": "unavailable", "reason": "feed is not configured"})
                 for feed in rule.feeds}, document["owasp"] if rule.owasp else {}, max_facts, version,
                osv_version_matching, threat_model=tm_doc if rule.threat_model else {},
                source_dispositions=source_dispositions, unit_statuses=unit_statuses)
            boundary_owners = accepted_component_owners(view) if rule.threat_model else None
            if boundary_owners is not None:
                context = replace(context, component_owners=boundary_owners.lookup,
                                  component_owner_problem=boundary_owners.problem)
            selected = rule.select(store)
            inputs: dict[str, Any] = {
                "shards": ShardSet.identities(selected), "max_facts": max_facts,
                "gap_summary_rule": "counted-gaps/1",
                "links": {family: link_identities[family]["sha256"] for family in rule.links if family in link_identities},
                "feeds": {feed: {key: document["feeds"].get(feed, {}).get(key) for key in ("status", "manifest_sha256",
                                                                                           "stale")}
                          for feed in rule.feeds},
                "owasp": document["owasp"].get("manifest_sha256") if rule.owasp else None}
            if rule.threat_model:
                inputs["threat_model"] = tm_doc.get("handoff_sha256")
                if tm_doc.get("status") == "degraded":
                    inputs["threat_model_gaps"] = list(tm_doc.get("gaps") or ())
                inputs["projection_rule"] = "counted-boundary-detail/3"
                inputs["component_owners"] = boundary_owners.identity if boundary_owners is not None else None
                inputs["behavior_projection_rule"] = BEHAVIOR_PROJECTION_RULE
                inputs["projection_shard_jobs"] = [
                    (s["name"], s.get("shard_id", "default"), s.get("producer", {}).get("job")) for s in selected]
            if query_set == "dependency_advisories" and osv_version_matching != "disabled":
                # Only a non-default mode enters the reuse identity, so default checkpoints keep theirs.
                inputs["osv_version_matching"] = {"mode": osv_version_matching, "matcher": osv_matching.SCHEMA}
            if source_dispositions.configured and query_set in {
                "scanner_correlation", "symbol_links", "threat_boundaries"
            }:
                inputs["source_dispositions"] = source_dispositions.record()
            if query_set == "ci_trust":
                ci_units = dict(unit_statuses.get("job_ci_configuration_analysis") or {})
                ci_analysis_statuses = [
                    s for uid, s in ci_units.items() if str(uid).startswith("ci_analysis.")
                ]
                if ci_analysis_statuses and all(
                    s in {"NOT_APPLICABLE", "SKIPPED_NA", "SKIPPED"}
                    for s in ci_analysis_statuses
                ):
                    inputs["ci_not_applicable"] = True
            build: Callable[[], Derived]
            if query_set == "scanner_correlation":
                syntax, syntax_reference = None, None
                prioritization = accepted_handoff(run_root, "job_review_prioritization")
                if prioritization is not None:
                    syntax_reference = (prioritization.handoff.get("outputs", {}).get("extract.syntax_metrics")
                                        or {}).get("artifact")
                    if not isinstance(syntax_reference, Mapping):
                        syntax_reference = next(
                            (
                                ref for ref in (prioritization.handoff.get("artifacts") or ())
                                if isinstance(ref, Mapping)
                                and Path(str(ref.get("path", ""))).name == "syntax-facts.json"
                            ),
                            None,
                        )
                if isinstance(syntax_reference, Mapping):
                    syntax = _read(run_root, syntax_reference)
                evidence = accepted_handoff(run_root, "job_evidence_collection")
                from appsec_review.indexing.bytecode_origin import ORIGIN_RULE, NativeOrigins, project_sources
                from appsec_review.indexing.sast import scanner_handoff_payload
                scanner = scanner_handoff_payload(run_root, evidence.handoff) if evidence else None
                dispositions = list((scanner or {}).get("dispositions") or [])
                scanner_gaps = tuple(scanner.get("gaps") or ()) if scanner is not None else (
                    "accepted scanner domain handoff unavailable; scanner dispositions are unknown",)
                owners = accepted_component_owners(view)
                if owners.problem:
                    scanner_gaps += (f"component ownership: {owners.problem}; scanner leads keep the older "
                                     "folder-root component",)
                catalog = accepted_handoff(run_root, "job_target_catalog")
                archives_reference = next(
                    (ref for ref in ((catalog.handoff.get("artifacts") if catalog is not None else None) or ())
                     if isinstance(ref, Mapping) and Path(str(ref.get("path", ""))).name == "artifact-inputs.json"),
                    None)
                source_shards = view.select("source", job="job_target_catalog")
                inputs.update(origin_rule=ORIGIN_RULE, origin_sources=ShardSet.identities(source_shards),
                              origin_archives=(archives_reference or {}).get("sha256"),
                              sast_shards=ShardSet.identities([*view.select("observations"), *view.select("priority")]),
                              syntax_sha256=(syntax_reference or {}).get("sha256"), dispositions=digest(dispositions),
                              scanner_gaps=scanner_gaps, component_owners=owners.identity,
                              menu_partition_size=int(settings["menu_partition_size"]))

                def build() -> Derived:
                    published, feed_problem = products.published_maven_packages(context)
                    native_origins = NativeOrigins(
                        run_root, project_sources(view.entities(source_shards, ("source_file",)), syntax,
                                                  source_dispositions), source_dispositions,
                        _read(run_root, archives_reference) if archives_reference is not None else None, published)
                    correlation = build_scanner_correlation(
                        view, syntax, dispositions, settings, version, scanner_gaps=scanner_gaps,
                        source_dispositions=source_dispositions, component_owners=owners.lookup,
                        origins=native_origins.origins)
                    for gap in native_origins.gaps:
                        correlation.partial(gap)
                    if feed_problem and native_origins.gaps:
                        correlation.partial(f"bytecode origin: {feed_problem}")
                    return to_derived(correlation, snapshot, max_facts)
            elif query_set == "history_context":
                inputs["metric_shards"] = ShardSet.identities([*view.select("history"), *view.select("priority")])
                inputs["composition_rule"] = "final-fact-budget/1"
                # Only a target with missing history enters the reuse identity: its earlier products named
                # an unmatched record instead of the upstream reason.
                if (history := view.select("history", shard_prefix="git-history")) \
                        and history_coverage(view, history).names_gaps:
                    inputs["history_gap_rule"] = "history-unavailable-reason/1"

                def build() -> Derived:
                    return _bound_composed_product(merge_product(
                        rule.build(context, selected), build_metric_vectors(view), snapshot,
                        area="history_context:metric_vectors"), query_set, max_facts)
            elif query_set == "build_provenance":
                inputs["composition_rule"] = "final-fact-budget/1"
                handoffs = {job_id: accepted_handoff(run_root, job_id) for job_id in ("job_language_build", "job_project_build")}
                inputs.update(command_shards=ShardSet.identities([*view.select("build", job="job_language_build"),
                                                                  *view.select("artifacts")]),
                              captures=sorted(capture_events(run_root, handoffs)),
                              max_build_exec_events=int(settings["max_build_exec_events"]),
                              max_commands_per_action=int(settings["max_commands_per_action"]))
                build_records = accepted_build_receipts(run_root)
                inputs["compile_records"] = compile_record_identity(run_root, build_records)
                inputs["source_shards"] = ShardSet.identities(view.select("source", job="job_target_catalog"))

                def build() -> Derived:
                    derived = merge_product(rule.build(context, selected), build_command_facts(
                        view, run_root, handoffs, max_events=int(settings["max_build_exec_events"]),
                        max_commands=int(settings["max_commands_per_action"])), snapshot,
                        area="build_provenance:command_facts")
                    return _bound_composed_product(merge_product(
                        derived, build_compile_facts(view, run_root, build_records), snapshot,
                        area="build_provenance:compile_flags"), query_set, max_facts)
            elif query_set == "control_evidence":
                gap_artifact = (document.get("owasp") or {}).get("control_gaps_artifact")
                if isinstance(gap_artifact, Mapping) and gap_artifact.get("sha256"):
                    inputs["owasp_control_gaps"] = gap_artifact["sha256"]
                build = lambda gap_artifact=gap_artifact: _supplement_control_evidence(
                    rule.build(context, selected),
                    run_root=run_root,
                    snapshot=snapshot,
                    version=version,
                    max_facts=max_facts,
                    store=store,
                    owasp_doc=document.get("owasp") or {},
                    gap_artifact=gap_artifact,
                )
            elif query_set == "reference_intelligence":
                cw = load_owasp_mitre_crosswalk(unit.job.repository_root)
                if cw is not None:
                    inputs["owasp_mitre_crosswalk"] = cw.pin_identity()
                build = lambda cw=cw: build_reference_intelligence(context, selected, crosswalk=cw)
            else:
                build = lambda: rule.build(context, selected)
            shard_id = f"qs-{query_set}"
            raw = publish_derived(run_root, index="precomputed", shard_id=shard_id, job_id=JOB_ID,
                                  unit_id=unit.unit_id, rule=query_set, rule_version=version, snapshot=snapshot,
                                  inputs=inputs, build=build, producer={"query_set": query_set},
                                  shared=SharedArtifacts.for_job(unit.job))
            published = _stage_derived_output(
                unit, raw, artifact=PRECOMPUTED_PRODUCTS, index="precomputed", shard_id=shard_id)
            status = {"SUCCEEDED": "complete", "UNAVAILABLE": "unavailable"}.get(published["terminal_status"], "partial")
            unit.job.events.write("PRECOMPUTED_PRODUCT_PUBLISHED", query_set=query_set, status=status,
                                  fact_count=published["counts"].get("entities", 0), reused=published["reused"],
                                  gap_count=_gap_total(published),
                                  owasp_manifest_sha256=inputs["owasp"], unit_id=unit.unit_id)
            return {"query_set": query_set, "rule_version": version, "status": status,
                    "fact_count": published["counts"].get("entities", 0), "reused": published["reused"],
                    "counts": published["counts"], "gaps": published["gaps"], "gap_count": _gap_total(published),
                    "index_identity": published["index_identity"],
                    "terminal_status": "SUCCEEDED" if status == "complete" else "COMPLETED_WITH_GAPS"}
        return handler

    def image_validation(unit: UnitContext) -> Mapping[str, Any]:
        """Rebuild this job's published shard text with the pinned FTS5 image and cross-check it."""
        from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest
        settings = settings_of(unit)
        run_root = unit.job.run_root
        mode = str(settings["fts_image_validation"])
        shards = [item["index_identity"] for item in unit.output("links.cross_domain")["links"]]
        shards.extend(unit.output(f"precompute.{name}")["index_identity"] for name in PRODUCT_SETS)
        expected, catalog_gap = None, None
        if mode != "disabled":
            try:
                expected = _fts_catalog(unit).tool(fts_worker.TOOL_ID).expected_image_id
            except (KeyError, ValueError, OSError) as exc:
                catalog_gap = f"{fts_worker.TOOL_ID} is not an enabled catalog image: {exc}"
            if expected is None and catalog_gap is None:
                catalog_gap = f"{fts_worker.TOOL_ID} has no pinned image id in the container catalog"

        def factory() -> Any:
            if catalog_gap is not None:
                raise RuntimeError(catalog_gap)
            return executor_factory(unit) if executor_factory else ContainerExecutor(
                _fts_catalog(unit), run_root)

        receipt = fts_worker.validate_shards(
            run_root, unit.job.output_dir(FTS_IMAGE_VALIDATION), shards, mode=mode,
            expected_image_id=expected, executor_factory=factory, request_type=ExecutionRequest,
            max_records=int(settings["fts_max_records"]), max_input_bytes=int(settings["fts_max_input_bytes"]),
            max_text_bytes=int(settings["fts_max_text_bytes"]))
        receipt_path = run_root / str(receipt["receipt"]["path"])
        artifact_ref = _artifact(run_root, receipt_path) if receipt_path.is_file() else dict(receipt["receipt"])
        unit.job.events.write("FTS_IMAGE_VALIDATION_COMPLETED", status=receipt["status"],
                              record_count=receipt.get("record_count"), image_id=receipt.get("image_id"))
        return {"artifact": artifact_ref, "summary": fts_worker.receipt_summary(receipt),
                "gaps": list(receipt["gaps"]),
                "terminal_status": "SUCCEEDED" if receipt["status"] == "verified" and not receipt["gaps"]
                else "COMPLETED_WITH_GAPS"}

    def audit(unit: UnitContext) -> Mapping[str, Any]:
        document = inputs_of(unit)
        run_root = unit.job.run_root
        _job_ids, declarations, consumes = providers()
        file_job_steps = document["file_job_steps"]
        file_declarations = {job_id: values for job_id, values in declarations.items() if job_id in file_job_steps}
        active = set(document["registry_jobs"])
        declarations = {job_id: values for job_id, values in declarations.items() if job_id in active}
        consumes = {job_id: tuple(upstream for upstream in values if upstream in active)
                    for job_id, values in consumes.items() if job_id in active}
        try:
            admit_handoff_outlines(run_root, unit.output("load.accepted_inputs").get("handoff_outlines"))
            handoffs = {job_id: accepted_handoff_outline(run_root, job_id)
                        for job_id in document["registry_jobs"] if job_id != JOB_ID}
            artifacts_by_job = {
                job_id: tuple(item for item in values if isinstance(item, Artifact))
                for job_id, values in declarations.items()
                if job_id != JOB_ID
            }
            inventory = build_inventory(InventoryInputs(
                run_root=run_root, run_id=unit.job.run_id, target_snapshot=document["target_snapshot"],
                job_steps=document["job_steps"], declarations=declarations, consumes=consumes, handoffs=handoffs,
                unit_statuses=document["unit_statuses"], shards=[*document["shards"], *document["restored_shards"]],
                restored_shards=document["restored_shards"], shard_conflicts=document["shard_conflicts"],
                managed_publications=unit.job.review_policy.mode.value == "first_party_managed",
                file_job_steps=file_job_steps, file_declarations=file_declarations,
                artifacts=artifacts_by_job))
            del handoffs
        finally:
            clear_handoff_memo()
            gc.collect()
        violations = inventory["audit"]["violations"]
        for job_id in document["registry_configuration_mismatch"]:
            violations.append({"code": "registry_configuration_mismatch", "job_id": job_id, "subject": job_id,
                               "detail": "job is registered but not configured, or configured but not registered"})
        for job_id in document["registry_jobs"]:
            if not declarations.get(job_id):
                violations.append({"code": "undeclared_job", "job_id": job_id, "subject": job_id,
                                   "detail": "registered job declares no artifacts"})
        inventory["audit"]["status"] = "FAILED" if violations else "PASSED"
        if "collection" in document:
            inventory["collection"] = document["collection"]
        path = unit.job.output_file(DATASET_AUDIT_REPORT, "inventory.json")
        atomic_json(path, inventory)
        unit.job.events.write("DATASET_AUDIT_COMPLETED", status=inventory["audit"]["status"],
                              violation_count=len(violations), warning_count=len(inventory["audit"]["warnings"]),
                              unaccounted_file_count=inventory["run_tree"]["unaccounted_count"],
                              row_count=len(inventory["rows"]))
        if violations:
            codes = sorted({item["code"] for item in violations})
            raise ValueError(f"dataset publication audit failed ({len(violations)} reported violations: "
                             f"{', '.join(codes)}; {inventory['run_tree']['unaccounted_count']} unaccounted files); "
                             f"report retained at {path.relative_to(run_root).as_posix()}")
        warnings = [f"{item['code']}: {item['detail']}" for item in inventory["audit"]["warnings"]]
        return {"artifact": _artifact(run_root, path), "row_count": len(inventory["rows"]),
                "audit_status": inventory["audit"]["status"], "violation_count": len(violations),
                "gaps": warnings[:50], "terminal_status": "COMPLETED_WITH_GAPS" if violations or warnings else "SUCCEEDED"}

    def coverage(unit: UnitContext) -> Mapping[str, Any]:
        document, view = shard_view(unit)
        inventory = _read(unit.job.run_root, unit.output("audit.inventory")["artifact"])
        lead_counts = unit.output("precompute.scanner_correlation").get("counts", {})
        leads: dict[str, int] = {}
        for key, value in lead_counts.items():
            if key.startswith("lead_language:"):
                language = matrix.canonical_language(key.split(":", 1)[1])
                leads[language] = leads.get(language, 0) + int(value)
        product_outputs = [unit.output(f"precompute.{name}") for name in PRODUCT_SETS]
        link_outputs = unit.output("links.cross_domain")["links"]
        product_status = {name: {"status": unit.output(f"precompute.{name}")["status"],
                                 "gaps": unit.output(f"precompute.{name}")["gaps"][:10]} for name in PRODUCT_SETS}
        jobs = [{"job_id": job_id, "status": "self" if job_id == JOB_ID else
                 "accepted" if document["handoffs"].get(job_id) else "not_executed"}
                for job_id in document["registry_jobs"]]
        reconcile_rows = [
            *(row for row in inventory["rows"] if row["job_id"] != JOB_ID),
            *_self_rows(
                unit.job.run_id,
                document["target_snapshot"],
                product_outputs,
                link_outputs,
                {
                    "accepted_input_summary": unit.output("load.accepted_inputs")["artifact"],
                    "fts_image_validation": unit.output("fts.image_validation")["artifact"],
                    "dataset_audit_report": unit.output("audit.inventory")["artifact"],
                },
            ),
        ]
        reconciled, discrepancies = input_matrix.reconcile(
            document["registered_jobs"], jobs, reconcile_rows, product_status, JOB_ID,
            disabled_jobs=document.get("disabled_jobs", ()))
        try:
            admit_handoff_outlines(unit.job.run_root,
                                   unit.output("load.accepted_inputs").get("handoff_outlines"))
            consumer_handoffs = {job_id: accepted_handoff_outline(unit.job.run_root, job_id)
                                 for job_id in document["registry_jobs"] if job_id != JOB_ID}
            matrices = {"schema": "appsec-review/coverage-matrices/2", "target_snapshot": document["target_snapshot"],
                        "languages": matrix.language_matrix(
                            view.store, leads, enable_swift=unit.job.tools.enable_swift),
                        "build_units": matrix.build_unit_matrix(
                            view.store, codeql_handoff=consumer_handoffs.get("job_codeql_analysis"),
                            target_snapshot=document["target_snapshot"]),
                        "producer_consumer": matrix.producer_consumer_matrix(
                            jobs, document["consumes"], handoffs=consumer_handoffs,
                            observations={}),
                        "input_sources": reconciled, "input_source_discrepancies": discrepancies,
                        "query_sets": product_status}
            del consumer_handoffs
        finally:
            clear_handoff_memo()
            gc.collect()
        matrices["graph_follow_up"] = graph_follow_up(matrices["languages"])
        path = unit.job.output_file(COVERAGE_MATRICES, "coverage-matrices.json")
        atomic_json(path, matrices)
        return {"artifact": _artifact(unit.job.run_root, path), "language_count": len(matrices["languages"]),
                "build_unit_count": len(matrices["build_units"]), "gaps": discrepancies,
                "terminal_status": "COMPLETED_WITH_GAPS" if discrepancies else "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        document = inputs_of(unit)
        snapshot = document["target_snapshot"]
        inventory = _read(run_root, unit.output("audit.inventory")["artifact"])
        matrices = _read(run_root, unit.output("matrix.coverage")["artifact"])
        product_outputs = [unit.output(f"precompute.{name}") for name in PRODUCT_SETS]
        link_outputs = unit.output("links.cross_domain")["links"]
        fts_summary = unit.output("fts.image_validation")["summary"]
        readiness = products.sanitizer_readiness(
            snapshot, document.get("sanitizer") or {}, int(settings_of(unit)["max_facts_per_product"]))
        rows = [row for row in inventory["rows"] if row["job_id"] != JOB_ID]
        rows += _self_rows(
            unit.job.run_id,
            snapshot,
            product_outputs,
            link_outputs,
            {
                "accepted_input_summary": unit.output("load.accepted_inputs")["artifact"],
                "fts_image_validation": unit.output("fts.image_validation")["artifact"],
                "dataset_audit_report": unit.output("audit.inventory")["artifact"],
                "coverage_matrices": unit.output("matrix.coverage")["artifact"],
            },
        )

        def build() -> Derived:
            derived = Derived(entities=list(readiness.entities), coverage=list(readiness.coverage),
                              gaps=list(readiness.gaps))
            for row in rows:
                identity = LogicalIdentity.derive(EntityKind.DATASET, snapshot, {"dataset_id": row["dataset_id"]})
                coverage_state = (row.get("coverage") or {}).get("state")
                derived.entities.append(EntityRecord(
                    identity, row["dataset_id"], f"{row['job_id']}/{row['step']}/{row['output_kind']}",
                    f"dataset {row['job_id']} {row['step']} {row['output_kind']} {row['family']} "
                    f"{row['disposition']} {coverage_state}", {**row, "record_type": "dataset",
                                                                "coverage_state": coverage_state}))
            audit_entity = LogicalIdentity.derive(EntityKind.DATASET_AUDIT, snapshot, {"audit": "publication"})
            derived.entities.append(EntityRecord(
                audit_entity, "dataset-audit", "dataset publication audit",
                f"dataset audit {inventory['audit']['status']}",
                {"record_type": "audit", **{key: inventory["audit"][key] for key in ("schema", "status")},
                 "violations": inventory["audit"]["violations"][:200],
                 "warnings": inventory["audit"]["warnings"][:200], "repairs": inventory["audit"]["repairs"][:200],
                 "disposition_counts": inventory["disposition_counts"], "run_tree": inventory["run_tree"]}))
            cells = [*matrices["languages"], *matrices["build_units"], *matrices["producer_consumer"],
                     *({"cell_type": "input_source", **item} for item in matrices["input_sources"]),
                     *({"cell_type": "query_set", "query_set": name, **value}
                       for name, value in matrices["query_sets"].items()),
                     *({"cell_type": "graph_follow_up", **item} for item in matrices["graph_follow_up"]),
                     {**fts_summary, "cell_type": "fts_validation", "query_set": "fts_image_validation"}]
            for cell in cells:
                key = {name: cell.get(name) for name in ("cell_type", "language", "build_unit_id", "consumer",
                                                         "producer", "source", "query_set")}
                identity = LogicalIdentity.derive(EntityKind.COVERAGE_CELL, snapshot, key)
                label = " ".join(str(value) for value in key.values() if value)
                derived.entities.append(EntityRecord(identity, label[:256], label[:256], f"coverage {label}",
                                                     {"record_type": "coverage_cell", **cell}))
            unavailable = sum(1 for row in rows if row["disposition"] == "unavailable")
            derived.coverage.append(("dataset-inventory", "partial" if unavailable else "complete",
                                     f"{unavailable} declared dataset(s) unavailable" if unavailable else None))
            derived.coverage.append(("dataset-audit", "complete" if inventory["audit"]["status"] == "PASSED"
                                     else "partial", None if inventory["audit"]["status"] == "PASSED"
                                     else f"{len(inventory['audit']['violations'])} audit violation(s)"))
            derived.coverage.append(("fts-image-validation", "complete" if fts_summary["status"] == "verified"
                                     and not fts_summary["gaps"] else "partial", "; ".join(fts_summary["gaps"] or [])[:1000] or None))
            if matrices["input_source_discrepancies"]:
                derived.gap("input-source matrix discrepancies: " + "; ".join(matrices["input_source_discrepancies"][:5]))
            return derived

        raw_inventory = publish_derived(
            run_root, index="inventory", shard_id="dataset-inventory", job_id=JOB_ID, unit_id=unit.unit_id,
            rule="dataset_inventory", rule_version=INVENTORY_RULE, snapshot=snapshot,
            inputs={"inventory": digest(rows), "audit": digest(inventory["audit"]), "matrices": digest(matrices),
                    "fts": digest(fts_summary), "sanitizer": digest(document.get("sanitizer")),
                    "sanitizer_projection": "per-unit-readiness/2",
                    "max_readiness_facts": int(settings_of(unit)["max_facts_per_product"])},
            build=build, shared=SharedArtifacts.for_job(unit.job))
        published = _stage_derived_output(
            unit, raw_inventory, artifact=DATASET_INVENTORY, index="inventory", shard_id="dataset-inventory")
        manifest_reference = document["accepted_manifest"]
        upstream, _ = load_verified_manifest(run_root, run_root / manifest_reference["path"], manifest_reference["sha256"])
        indexes = [as_identity(item) for item in upstream["indexes"] if item.get("producer", {}).get("job") != JOB_ID]
        indexes.extend(as_identity(item) for item in document["restored_shards"])
        indexes.extend(as_identity(item["index_identity"]) for item in [*link_outputs, *product_outputs])
        indexes.append(as_identity(published["index_identity"]))
        manifest_path = unit.job.output_file(INDEX_MANIFEST, "index-manifest.json")
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=snapshot,
                       target_root=Path(upstream["target_root"]), indexes=indexes,
                       upstream_manifests=(manifest_reference,))
        manifest_file_sha = file_sha256(manifest_path)
        load_verified_manifest(run_root, manifest_path, manifest_file_sha)
        from appsec_review.storage.validation_snapshot import build_validation_snapshot

        snapshot_dest = unit.job.output_file(VALIDATION_SNAPSHOT, "validation-snapshot.json")
        _, _, snapshot_sha = build_validation_snapshot(
            run_root=run_root,
            attempt_root=unit.job.attempt_root,
            gather_job_id=JOB_ID,
            manifest_path=manifest_path,
            manifest_sha256=manifest_file_sha,
            upstream_job_ids=document["registry_jobs"],
            destination=snapshot_dest,
            resolved_config_sha256=str(getattr(unit.job, "resolved_config_sha256", None) or ""),
        )
        validation_snapshot_ref = {
            "path": snapshot_dest.relative_to(run_root).as_posix(),
            "sha256": snapshot_sha,
            "size_bytes": snapshot_dest.stat().st_size,
        }
        summary = {"schema": SCHEMA, "audit_status": inventory["audit"]["status"],
                   "sanitizer_readiness": dict(readiness.counts),
                   "fts_image_validation": fts_summary, "rows": len(rows), "restored_shards": len(document["restored_shards"]),
                   "products": {item["query_set"]: {key: item[key] for key in ("status", "fact_count", "reused")}
                                for item in product_outputs},
                   "links": {item["rule"]: {"terminal_status": item["terminal_status"], "reused": item["reused"]}
                             for item in link_outputs}}
        unit.job.events.write("DATASET_INVENTORY_PUBLISHED", row_count=len(rows),
                              product_count=len(product_outputs), audit_status=inventory["audit"]["status"])
        unit.job.events.write(
            "INDEXING_TELEMETRY_RECORDED",
            unit_id=unit.unit_id,
            metrics={
                "indexing.shards_built": len(link_outputs) + len(product_outputs) + 1,
                "indexing.entities_indexed": sum(int(item.get("fact_count", 0)) for item in product_outputs) + len(rows),
                "indexing.threat_boundaries_indexed": next(
                    (int(item.get("counts", {}).get("threat_boundaries", item.get("fact_count", 0)))
                     for item in product_outputs if item["query_set"] == "threat_boundaries"),
                    0,
                ),
                "build_security.sanitizer_readiness_indexed": len(readiness.entities),
            },
        )
        gaps = [*readiness.gaps, *(f"{item['query_set']}: {item['status']}"
                                 for item in product_outputs if item["status"] != "complete")]
        return {"schema": SCHEMA, "index_manifest": _artifact(run_root, manifest_path),
                "validation_snapshot": validation_snapshot_ref,
                "index_identity": published["index_identity"], "item_count": len(rows), "summary": summary,
                "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    units: list[Unit] = [Unit("load.accepted_inputs", load), Unit("links.cross_domain", links, ("load.accepted_inputs",))]
    product_units = tuple(f"precompute.{name}" for name in PRODUCT_SETS)
    units.extend(Unit(unit_id, precompute(name), ("load.accepted_inputs", "links.cross_domain"))
                 for unit_id, name in zip(product_units, PRODUCT_SETS))
    units.append(Unit("fts.image_validation", image_validation, ("links.cross_domain", *product_units)))
    units.append(Unit("audit.inventory", audit, ("load.accepted_inputs", "links.cross_domain", *product_units,
                                                 "fts.image_validation")))
    units.append(Unit("matrix.coverage", coverage, ("load.accepted_inputs", "audit.inventory", *product_units)))
    units.append(Unit("publish.inventory_index", publish,
                      ("load.accepted_inputs", "links.cross_domain", *product_units, "fts.image_validation",
                       "audit.inventory", "matrix.coverage")))
    return Job(
        JOB_ID,
        "review_data_indexing",
        UnitExecutor(tuple(units)).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(_validate,),
        schema_identity=SCHEMA,
        units=tuple(units),
        stop_on_fault=True,
    )


# Query sets this job does not produce: the stage-3 compositions over accepted graph families and
# the sets whose producer is planned. Graph facts themselves are not query sets (they are the
# ``graph`` index of job_code_graph_index), so the retired graph set names never appear here.
GRAPH_FOLLOW_UP = (
    ("hotspot_context", "stage-3 composition of priority items with accepted graph families"),
    ("review_package", "stage-3 package composition over accepted indices, including graph families"),
    ("redacted_secret_exposure", "secret-scanner sink joins"),
    ("contract_enforcement", "interface-contract producer (planned)"),
    ("deployment_exposure", "deployment-topology producer (planned)"),
    ("test_intent", "assertion semantics and negative-case links beyond document_context"),
)
GRAPH_DEPENDENT = frozenset({"hotspot_context", "review_package"})
FOLLOW_UP_STATUS = "pending_follow_up"


def graph_follow_up(languages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Follow-up rows; graph-dependent sets carry the accepted ``code_graph`` lane states."""
    by_state: dict[str, list[str]] = {"complete": [], "partial": [], "unavailable": []}
    for row in languages:
        state = str(row.get("lanes", {}).get("code_graph", {}).get("state", "unavailable"))
        by_state.setdefault(state, []).append(str(row.get("language")))
    accepted = sorted(by_state["complete"] + by_state["partial"])
    rows = []
    for name, reason in GRAPH_FOLLOW_UP:
        item: dict[str, Any] = {"query_set": name, "status": FOLLOW_UP_STATUS, "missing_prerequisite": reason}
        if name in GRAPH_DEPENDENT:
            item["graph_coverage"] = {state: sorted(values) for state, values in sorted(by_state.items())}
            if not accepted:
                item["missing_prerequisite"] = (f"{reason}; no language has accepted graph coverage "
                                                f"({matrix.GRAPH_JOB} not run, unregistered or unavailable)")
        rows.append(item)
    return rows


_SELF_OUTPUT_META: dict[str, dict[str, Any]] = {
    "accepted_input_summary": {
        "step": "load",
        "family": "inventory",
        "description": ACCEPTED_INPUT_SUMMARY.description or "Verified upstream index, handoff, configuration, and feed input summary",
        "schema": "appsec-review/review-data-indexing-inputs/2",
        "sensitivity": "internal",
        "disposition": "artifact_only",
        "store": "artifact",
        "query_route": None,
        "reason": "sanitized summary is indexed as dataset inventory rows",
    },
    "cross_domain_links": {
        "step": "links",
        "family": "links",
        "description": CROSS_DOMAIN_LINKS.description or "Cross-domain link index shards",
        "schema": CROSS_DOMAIN_LINKS.schema or "appsec-review/retrieval-index/2",
        "sensitivity": "internal",
        "disposition": "indexed",
        "store": "retrieval",
        "query_route": "trace/find index=links",
        "reason": None,
    },
    "precomputed_products": {
        "step": "precompute",
        "family": "precomputed",
        "description": PRECOMPUTED_PRODUCTS.description or "Stage-1 precomputed product shards",
        "schema": PRECOMPUTED_PRODUCTS.schema or "appsec-review/retrieval-index/2",
        "sensitivity": "internal",
        "disposition": "indexed",
        "store": "retrieval",
        "query_route": "query_precomputed; query_observations",
        "reason": None,
    },
    "derived_checkpoints": {
        "step": "precompute",
        "family": "precomputed",
        "description": DERIVED_CHECKPOINTS.description or "Content-addressed derived shard checkpoints",
        "schema": "appsec-review/derived-shard/1",
        "sensitivity": "internal",
        "disposition": "artifact_only",
        "store": "artifact",
        "query_route": None,
        "reason": "reuse bookkeeping; the shards themselves are indexed",
    },
    "fts_image_validation": {
        "step": "fts",
        "family": "inventory",
        "description": FTS_IMAGE_VALIDATION.description or "Pinned SQLite FTS5 container validation receipt",
        "schema": "appsec-review/sqlite-fts-validation/1",
        "sensitivity": "internal",
        "disposition": "artifact_only",
        "store": "artifact",
        "query_route": None,
        "reason": "validation-only rebuild of already-indexed shard text",
    },
    "dataset_audit_report": {
        "step": "audit",
        "family": "inventory",
        "description": DATASET_AUDIT_REPORT.description or "Dataset publication audit and inventory report",
        "schema": "appsec-review/dataset-inventory/1",
        "sensitivity": "internal",
        "disposition": "artifact_only",
        "store": "artifact",
        "query_route": None,
        "reason": "every row is indexed in the dataset inventory shard",
    },
    "coverage_matrices": {
        "step": "matrix",
        "family": "inventory",
        "description": COVERAGE_MATRICES.description or "Language, build-unit, producer-consumer, and input-source coverage matrices",
        "schema": "appsec-review/coverage-matrices/2",
        "sensitivity": "internal",
        "disposition": "artifact_only",
        "store": "artifact",
        "query_route": None,
        "reason": "every cell is indexed in the dataset inventory shard",
    },
    "dataset_inventory": {
        "step": "publish",
        "family": "inventory",
        "description": DATASET_INVENTORY.description or "Indexed dataset inventory, audit, and coverage cells",
        "schema": DATASET_INVENTORY.schema or "appsec-review/retrieval-index/2",
        "sensitivity": "internal",
        "disposition": "indexed",
        "store": "retrieval",
        "query_route": "query_dataset_inventory",
        "reason": "self hash resolves through accepted manifest",
    },
}


def _gap_total(output: Mapping[str, Any]) -> int:
    """Every gap found, including those left out of the bounded list."""
    return int(output.get("gap_count", len(output["gaps"])))


def _self_rows(run_id: str, snapshot: str, product_outputs: Sequence[Mapping[str, Any]],
               link_outputs: Sequence[Mapping[str, Any]],
               completed_artifacts: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Inventory rows for this job's own indexed outputs, which exist only after its units ran."""
    rows: list[dict[str, Any]] = []

    def row(kind: str, scope: str, identity: Mapping[str, Any], state: str, item: Mapping[str, Any],
            query_set: str | None = None) -> dict[str, Any]:
        gaps = item["gaps"]
        meta = _SELF_OUTPUT_META[kind]
        return {"schema": "appsec-review/dataset-inventory-row/1",
                "dataset_id": dataset_id(run_id, JOB_ID, meta["step"], scope, kind), "run_id": run_id,
                "job_id": JOB_ID, "step": meta["step"], "output_kind": kind, "scope": scope,
                "family": meta["family"], "description": meta["description"],
                "dataset_schema": meta["schema"], "target_snapshot": snapshot,
                "sensitivity": meta["sensitivity"], "declared_disposition": meta["disposition"],
                "disposition": "unavailable" if state == "unavailable" else meta["disposition"],
                "query_route": meta["query_route"], "exception_reason": meta["reason"],
                "store": meta["store"], "producer": {"job": JOB_ID},
                "index": {"name": identity["name"], "shard_id": identity["shard_id"], "sha256": identity["sha256"],
                          "fingerprint": identity["fingerprint"], "schema": identity["schema"]},
                "artifacts": None, "record_count": None, "relation_count": None, "query_set": query_set,
                "coverage": {"state": state, "reason": gaps[0] if gaps else None, "gaps": list(gaps)[:10],
                             "gap_count": _gap_total(item), "truncation_count": truncation_count(gaps)}}

    for item in product_outputs:
        rows.append(row("precomputed_products", item["query_set"], item["index_identity"], item["status"],
                        item, item["query_set"]))
    for item in link_outputs:
        state = {"SUCCEEDED": "complete", "UNAVAILABLE": "unavailable"}.get(item["terminal_status"], "partial")
        rows.append(row("cross_domain_links", item["rule"], item["index_identity"], state, item))

    for kind, reference in sorted(completed_artifacts.items()):
        meta = _SELF_OUTPUT_META[kind]
        rows.append({"schema": "appsec-review/dataset-inventory-row/1",
                     "dataset_id": dataset_id(run_id, JOB_ID, meta["step"], "run", kind),
                     "run_id": run_id, "job_id": JOB_ID, "step": meta["step"],
                     "output_kind": kind, "scope": "run", "family": meta["family"],
                     "description": meta["description"], "dataset_schema": meta["schema"],
                     "target_snapshot": snapshot, "sensitivity": meta["sensitivity"],
                     "declared_disposition": meta["disposition"], "disposition": meta["disposition"],
                     "query_route": meta["query_route"], "exception_reason": meta["reason"],
                     "store": meta["store"], "producer": {"job": JOB_ID}, "index": None,
                     "artifacts": {"file_count": 1, "size_bytes": reference.get("size_bytes"),
                                   "references": [{"reference": reference["path"],
                                                   "sha256": reference["sha256"]}]},
                     "record_count": None, "relation_count": None,
                     "coverage": {"state": "complete", "reason": None, "gaps": [],
                                  "gap_count": 0, "truncation_count": 0}})

    # A shard cannot contain its own SHA-256 without a recursive hash. Its accepted manifest
    # supplies the content hash, and the row names the exact shard identity to resolve there.
    meta = _SELF_OUTPUT_META["dataset_inventory"]
    rows.append({"schema": "appsec-review/dataset-inventory-row/1",
                 "dataset_id": dataset_id(run_id, JOB_ID, meta["step"], "self", "dataset_inventory"),
                 "run_id": run_id, "job_id": JOB_ID, "step": meta["step"],
                 "output_kind": "dataset_inventory", "scope": "self", "family": meta["family"],
                 "description": meta["description"], "dataset_schema": meta["schema"],
                 "target_snapshot": snapshot, "sensitivity": meta["sensitivity"],
                 "declared_disposition": meta["disposition"], "disposition": "indexed",
                 "query_route": meta["query_route"], "exception_reason": "self hash resolves through accepted manifest",
                 "store": meta["store"], "producer": {"job": JOB_ID},
                 "index": {"name": "inventory", "shard_id": "dataset-inventory",
                           "hash_resolution": "accepted_manifest"},
                 "artifacts": None, "record_count": None, "relation_count": None,
                 "coverage": {"state": "complete", "reason": None, "gaps": [],
                              "gap_count": 0, "truncation_count": 0}})
    return rows
