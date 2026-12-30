from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import asdict, dataclass, field, replace
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
import time
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    LANGUAGE_BUILD_RECEIPTS,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
)
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.jobs.job_language_build import load_accepted_language_build, windows
from appsec_review.jobs.windows_script_receipts import is_windows_script_receipt
from appsec_review.observability.spans import count_work, expect_work, operation_phase
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import canonical_json, normalize_relative_path, sanitize_producer_data
from appsec_review.runtime import Artifact, Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import FileLock, LockUnavailable, file_sha256
from appsec_review.storage.odd_names import storable_path
from appsec_review.storage.shared import OBJECTS, safe_path, verify_reference


PRODUCES = (
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
)
CONSUMES = (
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    BUILD_ACTIONS,
    CATALOG_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    COMPONENTS,
)


def _target_snapshot(job: Any, fallback: str | None = None) -> str:
    if job.source_fingerprint and job.source_fingerprint != "none":
        return str(job.source_fingerprint)
    evidence_fp = getattr(job, "evidence_target_snapshot", None)
    if evidence_fp and evidence_fp != "none":
        return str(evidence_fp)
    if fallback and fallback != "none":
        return str(fallback)
    return str(job.source_fingerprint)


SCHEMA = "appsec-review/artifact-indexing/1"
CATALOG_PARSER = "appsec-review/produced-artifact-catalog/1"
MEMBER_EXTRACTOR = "appsec-review/accepted-archive-member-manifest/1"
RELATION_NORMALIZER = "appsec-review/produced-artifact-relations/2"
MAPPING_IDENTITY = "appsec-review/receipt-workspace-mapping/1"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_LINK_OBSERVATIONS = 500  # Retrieval payload sanitization keeps at most 500 list items.
MAX_ARTIFACTS = 10_000
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_STRINGS_PER_ARTIFACT = 8000
MAX_SYMBOLS_PER_ARTIFACT = 20_000
# Relations and member shards are persisted per build unit in deterministic bounded batches:
# artifacts sorted by (workspace_path, sha256, kind) are packed greedily until either limit would be
# exceeded. A single artifact over the row limit gets its own shard. Both limits are bound into
# the shard fingerprint.
SHARD_LAYOUT = "build-unit-batch/1"
MAX_ARTIFACTS_PER_SHARD = 5_000
MAX_ROWS_PER_SHARD = 100_000  # Relations plus entities.

_ARTIFACT_INDEXING_BOUND_RANGES: dict[str, tuple[int, int]] = {
    "max_artifacts": (1, 1_000_000),
    "max_artifact_bytes": (1024, 4_294_967_296),
    "max_strings_per_artifact": (1, 100_000),
    "max_symbols_per_artifact": (1, 500_000),
}


@dataclass(frozen=True, slots=True)
class ArtifactIndexingBounds:
    max_artifacts: int = MAX_ARTIFACTS
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES
    max_strings_per_artifact: int = MAX_STRINGS_PER_ARTIFACT
    max_symbols_per_artifact: int = MAX_SYMBOLS_PER_ARTIFACT

    def __post_init__(self) -> None:
        for name, (minimum, maximum) in _ARTIFACT_INDEXING_BOUND_RANGES.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"artifact-indexing {name} must be an integer in {minimum}..{maximum}")


def parse_artifact_indexing_bounds(settings: Mapping[str, Any] | None) -> ArtifactIndexingBounds:
    if settings is None:
        return ArtifactIndexingBounds()
    if not isinstance(settings, Mapping):
        raise ValueError("artifact-indexing settings must be a mapping")
    known_identities = {
        "catalog_parser_identity",
        "member_extractor_identity",
        "member_parser_identity",
        "relationship_parser_identity",
        "normalizer_identity",
        "mapping_identity",
    }
    unknown = sorted(set(settings) - known_identities - set(_ARTIFACT_INDEXING_BOUND_RANGES))
    if unknown:
        raise ValueError(f"unknown artifact-indexing settings: {unknown}")
    extracted = {
        key: settings[key]
        for key in _ARTIFACT_INDEXING_BOUND_RANGES
        if key in settings
    }
    return ArtifactIndexingBounds(**extracted)
_SHARD_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_LINKER_KINDS = frozenset({"linker", "linker-driver", "archiver", "compiler-driver-link"})
# The product kinds checked by captured_enforcement; generated sources/packages are not native products.
_NATIVE_PRODUCT_ROLES = {
    "executable": "executable", "shared-library": "runtime_shared",
    "static-library": "static_archive", "object": "native_object",
}
_RECEIPT_SCHEMAS = {
    "appsec-review/language-build-receipt/1",
    "appsec-review/wasm-build-receipt/1",
}
_TOPOLOGY = {
    "load": ("accepted_builds",),
    "index": ("catalogs", "members", "relationships"),
    "acceptance": ("publish_handoff",),
}


class ArtifactIndexIntegrityError(ValueError):
    """An accepted input or immutable shard failed verification."""


def artifact_family(kind: str) -> EntityKind:
    value = str(kind).lower()
    if value == "object":
        return EntityKind.OBJECT_FILE
    if value in {"static-library", "shared-library", "library"}:
        return EntityKind.LIBRARY
    if value in {"executable", "native-output"}:
        return EntityKind.EXECUTABLE
    if value in {"wheel", "source-distribution", "jar", "war", "ear", "package-archive", "package"}:
        return EntityKind.PACKAGE
    if value in {"bytecode", "python-bytecode", "jvm-class", "dex", "llvm-bitcode"}:
        return EntityKind.BYTECODE_MODULE
    if value == "managed-assembly":
        return EntityKind.MANAGED_ASSEMBLY
    if value in {"wasm-module", "wasm-component"}:
        return EntityKind.WASM_MODULE
    return EntityKind.BUILD_ARTIFACT


def _artifact_fields(artifact: Mapping[str, Any]) -> tuple[str, str, str]:
    path = normalize_relative_path(str(artifact.get("workspace_path", "")))
    digest = str(artifact.get("sha256", ""))
    kind = str(artifact.get("kind", ""))
    if not _SHA256.fullmatch(digest) or not kind:
        raise ArtifactIndexIntegrityError("produced artifact requires a canonical path, hash, and format")
    size = artifact.get("size_bytes")
    if type(size) is not int or size < 0:
        raise ArtifactIndexIntegrityError("produced artifact size is invalid")
    return path, digest, kind


def canonical_artifact_identity(
    target_snapshot: str, build_unit_id: str, artifact: Mapping[str, Any]
) -> LogicalIdentity:
    path, digest, kind = _artifact_fields(artifact)
    entity_kind = artifact_family(kind)
    return LogicalIdentity.derive(entity_kind, target_snapshot, {
        "build_unit_id": str(build_unit_id),
        "workspace_path": path,
        "sha256": digest,
        "format": kind,
    })


def canonical_target_artifact_identity(target_snapshot: str, artifact: Mapping[str, Any]) -> LogicalIdentity:
    path, digest, kind = _artifact_fields(artifact)
    return LogicalIdentity.derive(artifact_family(kind), target_snapshot, {
        "origin": "target-intake", "target_path": path, "sha256": digest, "format": kind,
    })


def _target_artifacts(
    unit: UnitContext,
    *,
    target_snapshot: str | None = None,
    max_artifacts: int = MAX_ARTIFACTS,
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES,
    existing_count: int = 0,
) -> tuple[list[dict[str, Any]], list[str], str | None]:
    from appsec_review.config.assurance import SCOPE_VERSION, ScopeRole
    from appsec_review.jobs.job_evidence_collection.job import load_target_catalog
    expected_snapshot = target_snapshot or _target_snapshot(unit.job)
    try:
        # ScanCatalog.target_root is unused here, so the intake handoff (an undeclared input) is not read.
        catalog = load_target_catalog(unit.job.run_root, intake_target_root=False)
    except ValueError as exc:
        if accepted_handoff(unit.job.run_root, "job_target_catalog") is None:
            return [], ["accepted target artifact intake is unavailable"], None
        raise ArtifactIndexIntegrityError(str(exc)) from exc
    if catalog.source_fingerprint != expected_snapshot:
        raise ArtifactIndexIntegrityError("target artifact intake belongs to a different target")
    if not catalog.target_artifact_inventory_available:
        return [], ["legacy target catalog has no target artifact inventory"], catalog.handoff_sha256
    artifacts = []
    paths = set()
    gaps = list(catalog.target_artifact_gaps)
    for raw in catalog.target_artifacts:
        if not isinstance(raw, Mapping):
            raise ArtifactIndexIntegrityError("target artifact intake entry is invalid")
        artifact = dict(raw)
        path, _, _ = _artifact_fields(artifact)
        raw_path = str(artifact.get("path", ""))
        valid_origin_path = (
            raw_path.startswith("jobs/job_target_catalog/")
            or raw_path.startswith(f"{OBJECTS}/")
        )
        if (artifact.get("schema") != "appsec-review/target-artifact-intake/1"
                or artifact.get("artifact_origin") != "target-intake"
                or artifact.get("scope_version") != SCOPE_VERSION
                or artifact.get("scope_role") != ScopeRole.UNKNOWN.value
                or artifact.get("source_fingerprint") != catalog.source_fingerprint
                or artifact.get("target_relative_path") != path
                or artifact.get("delivery_status") != "unknown"
                or artifact.get("mapping") != "exact-target-path"
                or artifact.get("mapping_confidence") != 1.0
                or not valid_origin_path):
            raise ArtifactIndexIntegrityError("target artifact intake provenance is invalid")
        if path in paths:
            raise ArtifactIndexIntegrityError("target artifact intake repeats a target path")
        paths.add(path)
        if raw_path.startswith(f"{OBJECTS}/"):
            verify_reference(unit.job.run_root, artifact)
        else:
            _safe_file(unit.job.run_root, artifact, "target artifact")
        if artifact["size_bytes"] > max_artifact_bytes:
            gaps.append(f"{path}: target artifact exceeds max_artifact_bytes ({max_artifact_bytes})")
            continue
        if existing_count + len(artifacts) >= max_artifacts:
            gaps.append(f"{path}: target artifact count exceeds max_artifacts ({max_artifacts})")
            continue
        artifact["canonical_identity"] = canonical_target_artifact_identity(
            catalog.source_fingerprint, artifact).value
        artifact["producer"] = {"job_id": "job_target_catalog", "handoff_sha256": catalog.handoff_sha256,
                                "source_fingerprint": catalog.source_fingerprint}
        artifacts.append(artifact)
        gaps.append(f"{path}: target artifact delivery status is unknown")
    return artifacts, list(dict.fromkeys(gaps)), catalog.handoff_sha256


def _member_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ArtifactIndexIntegrityError("archive member path is invalid")
    raw = value.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ArtifactIndexIntegrityError("archive member path must be relative")
    pieces = raw.split("/")
    if any(piece in {"", ".", ".."} for piece in pieces):
        raise ArtifactIndexIntegrityError("archive member path is non-canonical")
    return PurePosixPath(*pieces).as_posix()


def _usable_members(rows: Iterable[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """The member rows with their paths normalized, and what had to be left out.

    An archive may name its members freely. Nothing is ever opened under these names; they only identify a row.
    """
    usable, outside, repeated = [], [], []
    seen: set[tuple[str, Any, Any]] = set()
    for row in rows:
        name = str(row.get("member", ""))
        raw = name.replace("\\", "/")
        pieces = [piece for piece in raw.split("/") if piece not in {"", "."}]
        if not pieces or ".." in pieces or "\x00" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
            outside.append(name)
            continue
        path = "/".join(pieces)
        key = (path, row.get("size_bytes"), row.get("sha256"))
        if key in seen:
            repeated.append(name)
            continue
        seen.add(key)
        usable.append({**row, "member": path})
    gaps = [f"{len(names)} archive member(s) {reason}, first {names[0][:256]!a}" for names, reason in (
        (outside, "not indexed: the path is empty or leads outside the archive"),
        (repeated, "listed more than once were indexed once")) if names]
    return usable, gaps


def canonical_archive_member_identity(
    target_snapshot: str,
    parent_identity: LogicalIdentity | str,
    member: Mapping[str, Any],
) -> LogicalIdentity:
    parent = (parent_identity if isinstance(parent_identity, LogicalIdentity)
              else LogicalIdentity.parse(parent_identity))
    path = _member_path(str(member.get("member", "")))
    size = member.get("size_bytes")
    if type(size) is not int or size < 0:
        raise ArtifactIndexIntegrityError("archive member size is invalid")
    digest = member.get("sha256")
    if digest is not None and not _SHA256.fullmatch(str(digest)):
        raise ArtifactIndexIntegrityError("archive member hash is invalid")
    return LogicalIdentity.derive(EntityKind.ARCHIVE_MEMBER, target_snapshot, {
        "parent": parent.value,
        "path": path,
        "size_bytes": size,
        "sha256": digest,
    })


def _fingerprint_parts(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Receipt-wide fingerprint inputs, identical for every shard of one receipt."""
    actions = [{key: command.get(key) for key in
                ("command_id", "argv_sha256", "image_id", "role", "tool_kind")}
               for command in receipt.get("commands", ()) if isinstance(command, Mapping)]
    invocations = [{
        "parent_command_id": invocation.get("parent_command_id"),
        "argv_sha256": invocation.get("argv_sha256"),
        "tool_kind": invocation.get("tool_kind"),
        "mapping_confidence": invocation.get("mapping_confidence"),
        "outputs": [{"workspace_path": output.get("workspace_path"),
                     "sha256": output.get("sha256")}
                    for output in invocation.get("outputs", ()) if isinstance(output, Mapping)],
        "package_integrity": invocation.get("package_integrity"),
    } for invocation in receipt.get("tool_invocations", ()) if isinstance(invocation, Mapping)]
    return {
        "producing_actions": sorted(actions, key=lambda item: (str(item.get("command_id")),
                                                                str(item.get("argv_sha256")))),
        "producing_invocations": invocations,
        "dependency_identities": {
            "receipt": receipt.get("fingerprint"),
            "recipe": receipt.get("recipe_identity"),
            "probe": receipt.get("probe_identity"),
            "upstream_handoff": receipt.get("upstream_handoff_sha256"),
            "upstream_builds": receipt.get("upstream_build_fingerprints", {}),
        },
        "image_toolchain": {
            "image": receipt.get("image"),
            "executor": receipt.get("executor_identity"),
            "capture": receipt.get("capture_identity"),
            "family": receipt.get("family", receipt.get("source_family")),
            "producer": receipt.get("producer"),
        },
    }


@dataclass
class _ReceiptContext:
    """Lookups built once per receipt so per-artifact work is O(own invocations + own rows).

    Scoped to one receipt inside one unit; never shared across receipts, units or attempts.
    """

    receipt: Mapping[str, Any]
    target_snapshot: str
    actions: dict[str, Mapping[str, Any]]
    actions_by_argv: dict[str, list[str]]
    invocations_by_output: dict[tuple[str, str], list[tuple[int, Mapping[str, Any]]]]
    relationship_rows_by_sha: dict[str, list[Mapping[str, Any]]]
    artifacts_by_path: dict[str, list[Mapping[str, Any]]]
    artifacts_by_hash: dict[str, list[Mapping[str, Any]]]
    fingerprint_parts: Mapping[str, Any]
    _action_identities: dict[str, LogicalIdentity] = field(default_factory=dict)

    @classmethod
    def build(cls, receipt: Mapping[str, Any], target_snapshot: str) -> _ReceiptContext:
        validated = receipt.get("validated_artifacts", ())
        actions = {str(item.get("command_id")): item for item in receipt.get("commands", ())
                   if isinstance(item, Mapping) and item.get("command_id")}
        actions_by_argv: dict[str, list[str]] = defaultdict(list)
        for command_id, action_row in actions.items():
            if action_row.get("argv_sha256"):
                actions_by_argv[str(action_row["argv_sha256"])].append(command_id)
        invocations_by_output: dict[tuple[str, str], list[tuple[int, Mapping[str, Any]]]] = defaultdict(list)
        for index, invocation in enumerate(receipt.get("tool_invocations", ())):
            if not isinstance(invocation, Mapping) or not isinstance(invocation.get("outputs", ()), list):
                continue
            keys = dict.fromkeys(
                (output.get("workspace_path"), output.get("sha256"))
                for output in invocation.get("outputs", ())
                if isinstance(output, Mapping) and isinstance(output.get("workspace_path"), str)
                and isinstance(output.get("sha256"), str))
            for key in keys:
                invocations_by_output[key].append((index, invocation))
        rows_by_sha: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for row in receipt.get("relationships", ()):
            if isinstance(row, Mapping) and isinstance(row.get("artifact_sha256"), str):
                rows_by_sha[row["artifact_sha256"]].append(row)
        artifacts_by_path: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        artifacts_by_hash: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for artifact in validated:
            artifacts_by_path[str(artifact["workspace_path"])].append(artifact)
            artifacts_by_hash[str(artifact["sha256"])].append(artifact)
        return cls(
            receipt, target_snapshot, actions, dict(actions_by_argv), dict(invocations_by_output),
            dict(rows_by_sha), dict(artifacts_by_path), dict(artifacts_by_hash),
            _fingerprint_parts(receipt),
        )

    def link_input(self, value: Mapping[str, Any]) -> tuple[Mapping[str, Any] | None, str | None]:
        candidates = self.artifacts_by_path.get(str(value.get("workspace_path", "")), [])
        digest = value.get("sha256")
        if candidates and digest is not None:
            candidates = [item for item in candidates if item["sha256"] == digest]
            if not candidates:
                return None, "identity conflicts with retained artifact"
        elif not candidates and digest is not None:
            candidates = self.artifacts_by_hash.get(str(digest), [])
        if len(candidates) > 1:
            return None, "mapping is ambiguous"
        return (candidates[0], None) if candidates else (None, None)

    def action_identity(self, command_id: str) -> LogicalIdentity:
        identity = self._action_identities.get(command_id)
        if identity is None:
            identity = LogicalIdentity.derive(EntityKind.BUILD_ACTION, self.target_snapshot, {
                "build_unit_id": self.receipt["build_unit_id"], "command_id": command_id})
            self._action_identities[command_id] = identity
        return identity


def _shard_layout() -> dict[str, Any]:
    return {"layout": SHARD_LAYOUT, "max_artifacts_per_shard": MAX_ARTIFACTS_PER_SHARD,
            "max_rows_per_shard": MAX_ROWS_PER_SHARD}


def artifact_index_fingerprint(
    *,
    name: str,
    target_snapshot: str,
    receipt: Mapping[str, Any],
    artifacts: Iterable[Mapping[str, Any]],
    upstream_manifests: Iterable[str],
    extractor_identity: str,
    parser_identity: str,
    normalizer_identity: str,
    mapping_identity: str,
    receipt_context: _ReceiptContext | None = None,
    shard_layout: Mapping[str, Any] | None = None,
) -> str:
    """Fingerprint the dependencies of one artifact shard.

    ``receipt_context`` only reuses receipt-wide inputs already derived from ``receipt``; the
    result is identical with or without it. ``shard_layout`` is bound for batched shards only.
    Publication additionally binds the complete emitted records and physical shard identity.
    """
    if receipt_context is not None and receipt_context.receipt is not receipt:
        raise ArtifactIndexIntegrityError("receipt context belongs to another receipt")
    parts = receipt_context.fingerprint_parts if receipt_context is not None else _fingerprint_parts(receipt)
    artifact_values = []
    for artifact in artifacts:
        path, digest, kind = _artifact_fields(artifact)
        artifact_values.append({"workspace_path": path, "sha256": digest,
                                "size_bytes": artifact["size_bytes"], "format": kind})
    bound = {
        "build_unit_id": receipt.get("build_unit_id"),
        "artifact_family": sorted({artifact_family(str(item["format"])).value
                                    for item in artifact_values}),
        "artifacts": sorted(artifact_values, key=lambda item: (
            item["workspace_path"], item["sha256"], item["format"])),
        "producing_actions": parts["producing_actions"],
        "producing_invocations": parts["producing_invocations"],
        "dependency_identities": parts["dependency_identities"],
        "image_toolchain": parts["image_toolchain"],
        "extractor": extractor_identity,
        "schema": INDEX_SCHEMA,
    }
    if shard_layout is not None:
        bound["shard_layout"] = dict(shard_layout)
    return index_fingerprint(
        name=name,
        target_snapshot=target_snapshot,
        producer_artifacts=[bound],
        tool_identity=bound["image_toolchain"],
        parser_identity=parser_identity,
        normalizer_identity=normalizer_identity,
        mapping_identity=mapping_identity,
        upstream_manifests=upstream_manifests,
    )


def _manifest_entries(receipt: Mapping[str, Any], artifacts: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    return tuple(sorted(hashlib.sha256(canonical_json({
        "schema": "appsec-review/build-workspace-manifest/1",
        "build_unit_id": receipt.get("build_unit_id"),
        "workspace_path": artifact.get("workspace_path"),
        "sha256": artifact.get("sha256"),
    })).hexdigest() for artifact in artifacts))


def _safe_file(run_root: Path, identity: Mapping[str, Any], label: str) -> Path:
    try:
        candidate = safe_path(run_root, str(identity.get("path", "")))
    except ValueError as exc:
        raise ArtifactIndexIntegrityError(f"{label} path is invalid") from exc
    if run_root.resolve() not in candidate.parents or not candidate.is_file() or candidate.is_symlink():
        raise ArtifactIndexIntegrityError(f"{label} path is invalid")
    digest = str(identity.get("sha256", ""))
    if not _SHA256.fullmatch(digest) or file_sha256(candidate) != digest:
        raise ArtifactIndexIntegrityError(f"{label} hash mismatch")
    size = identity.get("size_bytes")
    if size is not None and (type(size) is not int or candidate.stat().st_size != size):
        raise ArtifactIndexIntegrityError(f"{label} size mismatch")
    return candidate


def _accepted_language_manifest(unit_or_run_root: UnitContext | Path) -> dict[str, str]:
    if isinstance(unit_or_run_root, Path):
        run_root = unit_or_run_root
        job_ctx = None
    else:
        run_root = unit_or_run_root.job.run_root
        job_ctx = unit_or_run_root.job
    accepted = accepted_handoff(run_root, "job_language_build")
    if accepted is None:
        raise ArtifactIndexIntegrityError("accepted language-build handoff is required")
    handoff = accepted.handoff
    raw = handoff.get("outputs", {}).get("acceptance.publish_handoff", {}).get("index_manifest")
    if isinstance(raw, Mapping) and raw.get("path"):
        path = _safe_file(run_root, raw, "language-build index manifest")
        relative = path.relative_to(run_root.resolve()).as_posix() if path.is_relative_to(run_root.resolve()) else str(raw["path"])
        artifacts = handoff.get("artifacts", ())
        if artifacts and not any(
            item.get("path") in {relative, raw.get("path")} and item.get("sha256") == raw.get("sha256")
            for item in artifacts
        ):
            raise ArtifactIndexIntegrityError("language-build index manifest is not bound to its accepted handoff")
        load_verified_manifest(run_root, path, str(raw["sha256"]))
        return {"path": str(raw["path"]), "sha256": str(raw["sha256"])}
    if job_ctx is None:
        raise ArtifactIndexIntegrityError("accepted language-build index manifest is required")
    manifest_path, manifest_sha = resolve_context_manifest(job_ctx)
    load_verified_manifest(run_root, manifest_path, manifest_sha)
    return {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": manifest_sha,
    }


def _load_workspace_manifest(run_root: Path, receipt: Mapping[str, Any]) -> Mapping[str, str]:
    identity = receipt.get("workspace_manifest")
    if not isinstance(identity, Mapping):
        raise ArtifactIndexIntegrityError("successful build receipt has no workspace manifest")
    path = _safe_file(run_root, identity, "workspace manifest")
    document = json.loads(path.read_text(encoding="utf-8"))
    if (document.get("schema") != "appsec-review/build-workspace-manifest/1" or
            document.get("build_unit_id") != receipt.get("build_unit_id") or
            not isinstance(document.get("files"), Mapping)):
        raise ArtifactIndexIntegrityError("workspace manifest schema or build-unit identity is invalid")
    files: dict[str, str] = {}
    for raw_path, raw_digest in document["files"].items():
        canonical = normalize_relative_path(str(raw_path))
        digest = str(raw_digest)
        if canonical in files or not _SHA256.fullmatch(digest):
            raise ArtifactIndexIntegrityError("workspace manifest contains a duplicate or invalid identity")
        files[canonical] = digest
    return files


def _validate_receipts(
    run_root: Path,
    source_fingerprint: str,
    receipts: Iterable[Any],
    *,
    max_artifacts: int = MAX_ARTIFACTS,
    max_artifact_bytes: int = MAX_ARTIFACT_BYTES,
) -> tuple[list[dict[str, Any]], list[str]]:
    ArtifactIndexingBounds(max_artifacts=max_artifacts, max_artifact_bytes=max_artifact_bytes)
    from appsec_review.jobs.job_project_build.enforcement import gap_text
    validated: list[dict[str, Any]] = []
    gaps: list[str] = []
    seen_units: set[str] = set()
    seen_artifacts: set[str] = set()
    for raw_receipt in receipts:
        if not isinstance(raw_receipt, Mapping) or raw_receipt.get("schema") not in _RECEIPT_SCHEMAS:
            raise ArtifactIndexIntegrityError("language-build receipt schema is invalid")
        receipt = dict(raw_receipt)
        unit_id = str(receipt.get("build_unit_id", ""))
        if not unit_id or unit_id in seen_units:
            raise ArtifactIndexIntegrityError("language-build receipts contain a duplicate build-unit identity")
        seen_units.add(unit_id)
        if receipt.get("source_fingerprint") not in {None, source_fingerprint}:
            raise ArtifactIndexIntegrityError("language-build receipt target snapshot changed")
        status = str(receipt.get("terminal_status", ""))
        artifacts = receipt.get("artifacts", ())
        if not isinstance(artifacts, list):
            raise ArtifactIndexIntegrityError("language-build artifact list is invalid")
        # Products-exist question, not receipt cleanliness. A typed outcome does not override
        # a failed receipt, native enforcement, or the workspace/byte checks below.
        built = build_succeeded(receipt) and status in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
        if not built or (not artifacts and status != "SUCCEEDED"):
            gaps.extend(f"{unit_id}: {gap_text(gap)}" for gap in receipt.get("gaps", ()))
            if artifacts:
                raise ArtifactIndexIntegrityError("non-successful build receipt publishes artifacts")
            receipt["validated_artifacts"] = []
            validated.append(receipt)
            continue
        if artifacts and receipt.get("rejected_artifacts"):
            raise ArtifactIndexIntegrityError("build receipt publishes enforcement-rejected artifacts")
        native_proof = None
        native_bindings: dict[tuple[str, str], list[Mapping[str, Any]]] | None = None
        try:
            windows_script = is_windows_script_receipt(receipt)
        except ValueError as exc:
            raise ArtifactIndexIntegrityError(str(exc)) from exc
        if windows_script:
            if status != "SUCCEEDED":
                raise ArtifactIndexIntegrityError("unsuccessful Windows script build publishes artifacts")
        elif artifacts and windows.is_windows(receipt):
            # A product-only attestation admits a specific PE/PDB pair, not native TU execution.
            try:
                windows.validate_products(run_root, receipt, source_fingerprint)
            except (KeyError, TypeError, ValueError, OSError) as exc:
                raise ArtifactIndexIntegrityError("Windows build products lack a verified x64 PE/PDB pair") from exc
        elif artifacts and status != "SUCCEEDED" and receipt.get("family", receipt.get("source_family")) == "native":
            from jsonschema.exceptions import ValidationError
            from appsec_review.jobs.job_project_build.enforcement import validate_enforcement
            proofs = receipt.get("enforcement")
            if not isinstance(proofs, list) or len(proofs) != 1 or any(
                    not isinstance(proof, Mapping) or proof.get("status") != "proven" for proof in proofs):
                raise ArtifactIndexIntegrityError("native build artifacts lack proven target enforcement")
            try:
                validate_enforcement(proofs[0], dispatch=receipt)
            except (ValidationError, KeyError, TypeError, ValueError) as exc:
                raise ArtifactIndexIntegrityError("native build artifact enforcement identity is invalid") from exc
            native_proof = proofs[0]
        workspace = normalize_relative_path(str(receipt.get("workspace", "")))
        manifest_files = _load_workspace_manifest(run_root, receipt)
        package_integrity: dict[str, Mapping[str, Any]] = {}
        if str(receipt.get("family", receipt.get("source_family", ""))) == "node":
            for invocation in receipt.get("tool_invocations", ()):
                if not isinstance(invocation, Mapping):
                    continue
                for row in invocation.get("package_integrity", ()):
                    if not isinstance(row, Mapping):
                        raise ArtifactIndexIntegrityError("Node package integrity metadata is invalid")
                    integrity_path = normalize_relative_path(str(row.get("workspace_path", "")))
                    integrity_digest = str(row.get("sha256", ""))
                    if (not _SHA256.fullmatch(integrity_digest) or integrity_path in package_integrity
                            or manifest_files.get(integrity_path) != integrity_digest):
                        raise ArtifactIndexIntegrityError("Node package integrity identity changed")
                    normalized_integrity: dict[str, Any] = {
                        "workspace_path": integrity_path, "sha256": integrity_digest,
                    }
                    sri = row.get("integrity")
                    shasum = row.get("shasum")
                    if sri is not None:
                        if (not isinstance(sri, str) or not sri or len(sri) > 1024
                                or any(character.isspace() for character in sri)):
                            raise ArtifactIndexIntegrityError("Node package integrity value is invalid")
                        normalized_integrity["integrity"] = sri
                    if shasum is not None:
                        if not isinstance(shasum, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", shasum):
                            raise ArtifactIndexIntegrityError("Node package shasum is invalid")
                        normalized_integrity["shasum"] = shasum.lower()
                    if "integrity" not in normalized_integrity and "shasum" not in normalized_integrity:
                        raise ArtifactIndexIntegrityError("Node package integrity value is unavailable")
                    for key in ("size", "unpackedSize", "totalFiles"):
                        if key in row:
                            if type(row[key]) is not int or not 0 <= row[key] <= 2**63 - 1:
                                raise ArtifactIndexIntegrityError("Node package integrity size is invalid")
                            normalized_integrity[key] = row[key]
                    package_integrity[integrity_path] = normalized_integrity
        verified: list[dict[str, Any]] = []
        if not artifacts:
            gaps.append(f"{unit_id}: accepted successful build produced no artifact entries")
        for raw_artifact in artifacts:
            if not isinstance(raw_artifact, Mapping):
                raise ArtifactIndexIntegrityError("produced artifact identity is invalid")
            artifact = dict(raw_artifact)
            workspace_path, digest, artifact_kind = _artifact_fields(artifact)
            if (shown := storable_path(workspace_path)) != workspace_path:
                gaps.append(f"{unit_id}: {shown}: produced artifact is not indexed: its path is not UTF-8")
                continue
            if str(receipt.get("family", receipt.get("source_family", ""))) == "node":
                if artifact.get("build_unit_id") != unit_id:
                    raise ArtifactIndexIntegrityError("Node artifact build-unit identity changed")
                if (artifact.get("mapping") != "exact-workspace-path" or
                        artifact.get("mapping_confidence") != 1.0):
                    raise ArtifactIndexIntegrityError("Node artifact workspace mapping is not exact")
                if artifact.get("artifact_origin") not in {"accepted-input", "build-output"}:
                    raise ArtifactIndexIntegrityError("Node artifact origin is invalid")
            path = _safe_file(run_root, artifact, "produced artifact")
            expected = (run_root / workspace / Path(*PurePosixPath(workspace_path).parts)).resolve()
            if manifest_files.get(workspace_path) != digest:
                raise ArtifactIndexIntegrityError("produced artifact is not bound to its workspace manifest")
            if artifact.get("path") == f"{OBJECTS}/{digest}":
                try:
                    verify_reference(run_root, artifact)
                except (KeyError, OSError, TypeError, ValueError) as exc:
                    raise ArtifactIndexIntegrityError("retained produced artifact integrity is invalid") from exc
            elif path != expected:
                raise ArtifactIndexIntegrityError("produced artifact is not bound to its workspace manifest")
            native_role = _NATIVE_PRODUCT_ROLES.get(artifact_kind)
            if native_proof is not None and native_role is not None:
                if native_bindings is None:
                    rows = native_proof["closure_manifest"].get("native_artifacts", [])
                    if not isinstance(rows, list) or any(
                            not isinstance(row, Mapping) or not isinstance(row.get("path"), str)
                            or not isinstance(row.get("sha256"), str) for row in rows):
                        raise ArtifactIndexIntegrityError("native artifact closure inventory is invalid")
                    native_bindings = defaultdict(list)
                    for row in rows:
                        native_bindings[(row["path"], row["sha256"])].append(row)
                bindings = native_bindings.get((artifact["path"], digest), ())
                if not bindings or any(row.get("role") != native_role or "rejection" in row for row in bindings):
                    raise ArtifactIndexIntegrityError("native artifact is not admitted by its target closure")
            if artifact.get("kind") == "package" and workspace_path in package_integrity:
                artifact["package_integrity"] = dict(package_integrity[workspace_path])
            identity = canonical_artifact_identity(source_fingerprint, unit_id, artifact)
            if identity.value in seen_artifacts:
                raise ArtifactIndexIntegrityError("duplicate canonical produced-artifact identity")
            if artifact["size_bytes"] > max_artifact_bytes:
                gaps.append(f"{unit_id}: {workspace_path}: produced artifact exceeds max_artifact_bytes ({max_artifact_bytes})")
                continue
            if len(seen_artifacts) >= max_artifacts:
                gaps.append(f"{unit_id}: {workspace_path}: produced artifact count exceeds max_artifacts ({max_artifacts})")
                continue
            seen_artifacts.add(identity.value)
            artifact["canonical_identity"] = identity.value
            verified.append(artifact)
        receipt["validated_artifacts"] = verified
        validated.append(receipt)
        gaps.extend(f"{unit_id}: {gap_text(gap)}" for gap in receipt.get("gaps", ()))
    return validated, list(dict.fromkeys(gaps))


def _verify_shard(path: Path, *, name: str, fingerprint: str, shard_id: str,
                  target_snapshot: str) -> str:
    try:
        uri = f"file:{path.resolve().as_posix()}?mode=ro&immutable=1"
        with sqlite3.connect(uri, uri=True) as database:
            metadata = dict(database.execute("SELECT key, value FROM metadata"))
            if (metadata.get("schema"), metadata.get("name"), metadata.get("fingerprint"),
                    metadata.get("shard_id"), metadata.get("target_snapshot")) != (
                    INDEX_SCHEMA, name, fingerprint, shard_id, target_snapshot):
                raise ArtifactIndexIntegrityError("completed artifact shard metadata changed")
            if database.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ArtifactIndexIntegrityError("completed artifact shard is corrupt")
    except sqlite3.DatabaseError as exc:
        raise ArtifactIndexIntegrityError("completed artifact shard is corrupt") from exc
    return file_sha256(path)


def _acquire_shard_lock(lock: Path, deadline: float) -> FileLock:
    with operation_phase("index.lock_wait"):
        while True:
            held = FileLock(lock)
            try:
                return held.__enter__()
            except LockUnavailable:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def _finish_shard(
    builder: IndexBuilder,
    path: Path,
    *,
    unit: UnitContext | None = None,
) -> tuple[str, bool]:
    unit_root = getattr(unit, "unit_root", None) if unit is not None else None
    lock_dir = (
        unit_root / "locks"
        if isinstance(unit_root, Path)
        else path.parent.parent.parent / "_locks"
    )
    lock = lock_dir / f"{path.name}.lock"
    deadline = time.monotonic() + 30
    while True:
        held = _acquire_shard_lock(lock, deadline)
        try:
            try:
                if path.exists():
                    with operation_phase("index.reuse_verify"):
                        digest = _verify_shard(path, name=builder.name, fingerprint=builder.fingerprint,
                                               shard_id=builder.shard_id,
                                               target_snapshot=builder.target_snapshot)
                    builder.attest_existing(digest)
                    count_work("shards_reused")
                    result = digest, True
                else:
                    result = builder.build(), False
                lock.unlink(missing_ok=True)
                return result
            finally:
                held.__exit__(None, None, None)
        except LockUnavailable:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def _record_content(record: EntityRecord | RelationRecord) -> dict[str, Any]:
    # Match the writer's payload sanitization before canonicalizing: key order can affect bounded
    # payloads, so hashing only the unsanitized mapping would miss a change in retained fields.
    record = replace(record, payload=sanitize_producer_data(record.payload or {}))
    if isinstance(record, EntityRecord) and record.location is not None:
        record = replace(record, location=replace(
            record.location, producer_location=sanitize_producer_data(record.location.producer_location)))
    return asdict(record)


def _index_identity(
    unit: UnitContext,
    builder: IndexBuilder,
    gaps: Iterable[str],
    family: str,
    producer_extra: Mapping[str, Any] | None = None,
    *,
    artifact_spec: Artifact = ARTIFACT_CATALOG,
) -> tuple[dict[str, Any], bool]:
    gaps = tuple(dict.fromkeys(str(gap) for gap in gaps))
    # Bind complete records before coalescing, including duplicate observations and coverage.
    # The ordinal is part of shard_id: moving a batch must never open the old path with new metadata.
    builder.fingerprint = hashlib.sha256(canonical_json({
        "schema": "appsec-review/artifact-shard-content/1",
        "dependencies": builder.fingerprint, "shard_id": builder.shard_id,
        "entities": sorted((_record_content(row) for row in builder.entities), key=canonical_json),
        "relations": sorted((_record_content(row) for row in builder.relations), key=canonical_json),
        "coverage": sorted(builder.coverage, key=canonical_json),
        "gaps": sorted(gaps),
    })).hexdigest()
    path = builder.path = _shard_path(unit, builder.fingerprint, builder.shard_id, artifact_spec=artifact_spec)
    sha, reused = _finish_shard(builder, path, unit=unit)
    identity = IndexIdentity(
        "artifacts", INDEX_SCHEMA, sha, builder.fingerprint,
        path.relative_to(unit.job.run_root).as_posix(),
        {"job": "job_artifact_indexing", "unit": unit.unit_id, "family": family,
         **(producer_extra or {})},
        gaps, builder.shard_id,
    )
    return asdict(identity), reused



def _job_run_id(job_ctx: Any) -> str:
    return str(getattr(job_ctx, "run_id", None) or Path(job_ctx.run_root).name)


def _job_output_dir(job_ctx: Any, artifact_spec: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact_spec, instance=instance)
    inst = instance or "default"
    attempt_root = getattr(job_ctx, "attempt_root", None)
    if inst == "default" and isinstance(attempt_root, Path):
        base = attempt_root
    else:
        attempt_id = str(getattr(job_ctx, "attempt_id", None) or "attempt_0001")
        base = Path(job_ctx.run_root) / "jobs" / artifact_spec.job / inst / attempt_id
    out = base / "out" / artifact_spec.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def _job_output_file(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact_spec, filename, instance=instance)
    target = _job_output_dir(job_ctx, artifact_spec, instance=instance) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _job_open_sqlite(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "open_sqlite_output"):
        return job_ctx.open_sqlite_output(artifact_spec, filename, instance=instance)
    return _job_output_file(job_ctx, artifact_spec, filename, instance=instance)


def _job_write_json(job_ctx: Any, artifact_spec: Any, filename: str, payload: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_json"):
        return job_ctx.write_json(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_json

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_json(target, payload)
    return target


def _job_write_bytes(job_ctx: Any, artifact_spec: Any, filename: str, payload: bytes, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_bytes"):
        return job_ctx.write_bytes(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_bytes

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_bytes(target, payload)
    return target


def _job_record_gap(job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


def _shard_path(
    unit: UnitContext,
    fingerprint: str,
    shard_id: str,
    *,
    artifact_spec: Artifact = ARTIFACT_CATALOG,
) -> Path:
    # The fingerprint already binds the shard identity. Keeping the filename compact also keeps
    # restart-safe test and run paths below the Windows legacy path-length boundary.
    _ = shard_id
    return _job_open_sqlite(unit.job, artifact_spec, f"{fingerprint}.sqlite")


def _catalogs(
    unit: UnitContext,
    *,
    max_strings_per_artifact: int = MAX_STRINGS_PER_ARTIFACT,
    max_symbols_per_artifact: int = MAX_SYMBOLS_PER_ARTIFACT,
) -> Mapping[str, Any]:
    loaded = unit.output("load.accepted_builds")
    snapshot = str(loaded.get("source_fingerprint") or _target_snapshot(unit.job))
    bounds = parse_artifact_indexing_bounds(getattr(unit.job.config, "settings", None))
    eff_strings = (
        max_strings_per_artifact
        if max_strings_per_artifact != MAX_STRINGS_PER_ARTIFACT
        else bounds.max_strings_per_artifact
    )
    eff_symbols = (
        max_symbols_per_artifact
        if max_symbols_per_artifact != MAX_SYMBOLS_PER_ARTIFACT
        else bounds.max_symbols_per_artifact
    )
    identities: list[dict[str, Any]] = []
    catalog_gaps: list[str] = []
    reused = 0
    expect_work("artifacts_processed", sum(len(receipt["validated_artifacts"]) for receipt in loaded["receipts"])
                + len(loaded.get("target_artifacts", [])))
    for receipt in loaded["receipts"]:
        count_work("receipts_processed")
        context = _ReceiptContext.build(receipt, snapshot)
        groups: dict[EntityKind, list[Mapping[str, Any]]] = defaultdict(list)
        for artifact in receipt["validated_artifacts"]:
            groups[artifact_family(str(artifact["kind"]))].append(artifact)
        for family in sorted(groups, key=lambda item: item.value):
            artifacts = groups[family]
            fingerprint = artifact_index_fingerprint(
                name="artifacts", target_snapshot=snapshot, receipt=receipt,
                artifacts=artifacts, upstream_manifests=_manifest_entries(receipt, artifacts),
                extractor_identity="none", parser_identity=unit.job.config.settings["catalog_parser_identity"],
                normalizer_identity=unit.job.config.settings["normalizer_identity"],
                mapping_identity=unit.job.config.settings["mapping_identity"],
                receipt_context=context,
            )
            shard_id = f"catalog-{receipt['build_unit_id']}-{family.value}"
            path = _shard_path(unit, fingerprint, shard_id, artifact_spec=ARTIFACT_CATALOG)
            builder = IndexBuilder(path, name="artifacts", fingerprint=fingerprint,
                                   target_snapshot=snapshot, shard_id=shard_id)
            shard_gaps: list[str] = []
            for artifact in artifacts:
                logical = LogicalIdentity.parse(str(artifact["canonical_identity"]))
                payload = {key: artifact.get(key) for key in
                           ("workspace_path", "sha256", "size_bytes", "kind", "build_unit_id",
                            "mapping", "mapping_confidence", "loader_dependencies",
                            "loader_dependency_status", "build_id_sha256", "artifact_origin",
                            "scope_version", "scope_role", "delivery_status",
                            "analysis_reason", "analysis_lane", "delivery_evidence",
                            "source_map", "package_metadata", "dependency_metadata",
                            "package_archive", "native_addon", "package_integrity")}
                if isinstance(payload.get("loader_dependencies"), list) and len(payload["loader_dependencies"]) > eff_strings:
                    payload["loader_dependencies"] = payload["loader_dependencies"][:eff_strings]
                    shard_gaps.append(f"{artifact['workspace_path']}: loader dependencies truncated to {eff_strings}")
                if isinstance(artifact.get("strings"), list):
                    if len(artifact["strings"]) > eff_strings:
                        shard_gaps.append(f"{artifact['workspace_path']}: extracted strings truncated to {eff_strings}")
                    payload["strings"] = artifact["strings"][:eff_strings]
                if isinstance(artifact.get("symbols"), list):
                    if len(artifact["symbols"]) > eff_symbols:
                        shard_gaps.append(f"{artifact['workspace_path']}: extracted symbols truncated to {eff_symbols}")
                    payload["symbols"] = artifact["symbols"][:eff_symbols]
                payload.update({"artifact_family": family.value,
                                "producer_family": receipt.get("family", receipt.get("source_family"))})
                builder.add_entity(EntityRecord(logical, str(artifact["sha256"]),
                    PurePosixPath(str(artifact["workspace_path"])).name,
                    f"{artifact['kind']} {artifact['workspace_path']}", payload))
                count_work("artifacts_processed")
            builder.add_coverage(
                f"{receipt['build_unit_id']}:{family.value}",
                "partial" if shard_gaps else "complete",
                shard_gaps[0] if shard_gaps else None,
            )
            identity, was_reused = _index_identity(unit, builder, shard_gaps, family.value, artifact_spec=ARTIFACT_CATALOG)
            identities.append(identity)
            catalog_gaps.extend(shard_gaps)
            reused += int(was_reused)
    target_artifacts = loaded.get("target_artifacts", [])
    if target_artifacts:
        fingerprint = index_fingerprint(
            name="artifacts", target_snapshot=snapshot,
            producer_artifacts=target_artifacts, tool_identity={"producer": "target-intake"},
            parser_identity=unit.job.config.settings["catalog_parser_identity"],
            normalizer_identity=unit.job.config.settings["normalizer_identity"],
            mapping_identity="exact-target-path/1")
        shard_id = "catalog-target-intake"
        path = _shard_path(unit, fingerprint, shard_id, artifact_spec=ARTIFACT_CATALOG)
        builder = IndexBuilder(path, name="artifacts", fingerprint=fingerprint,
                               target_snapshot=snapshot, shard_id=shard_id)
        for artifact in target_artifacts:
            builder.add_entity(EntityRecord(
                LogicalIdentity.parse(artifact["canonical_identity"]), artifact["target_relative_path"],
                PurePosixPath(artifact["target_relative_path"]).name,
                f"target artifact {artifact['target_relative_path']}",
                {**artifact, "artifact_family": artifact_family(artifact["kind"]).value,
                 "producer_family": "target-intake"}))
            count_work("artifacts_processed")
        gaps = [f"{item['target_relative_path']}: target artifact delivery status is unknown"
                for item in target_artifacts]
        builder.add_coverage("target-artifact-intake", "partial", gaps[0])
        identity, was_reused = _index_identity(unit, builder, gaps, "target-intake", artifact_spec=ARTIFACT_CATALOG)
        identities.append(identity)
        reused += int(was_reused)
    all_gaps = [*loaded["producer_gaps"], *catalog_gaps]
    return {"indexes": identities, "shard_count": len(identities), "reused_count": reused,
            "gaps": all_gaps,
            "terminal_status": "COMPLETED_WITH_GAPS" if all_gaps else
                               "SUCCEEDED" if identities else "NOT_APPLICABLE"}


@dataclass
class _ArtifactRows:
    """One artifact's rows for a batched shard; per-artifact detail stays as rows."""

    artifact: Mapping[str, Any]
    entities: list[EntityRecord]
    relations: list[RelationRecord]
    gaps: list[str]

    @property
    def size(self) -> int:
        return len(self.entities) + len(self.relations)


def _sorted_artifacts(artifacts: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(artifacts, key=lambda item: (
        str(item["workspace_path"]), str(item["sha256"]), str(item["kind"])))


def _pack(rows: Iterable[_ArtifactRows]) -> Iterator[list[_ArtifactRows]]:
    """Greedy deterministic packing; a lone artifact over the row limit gets its own batch."""
    batch: list[_ArtifactRows] = []
    size = 0
    for row in rows:
        if batch and (len(batch) + 1 > MAX_ARTIFACTS_PER_SHARD or size + row.size > MAX_ROWS_PER_SHARD):
            yield batch
            batch, size = [], 0
        batch.append(row)
        size += row.size
    if batch:
        yield batch


def _batch_shard_id(prefix: str, build_unit_id: str, batch: int) -> str:
    shard_id = f"{prefix}-{build_unit_id}-{batch:04d}"
    if not _SHARD_ID.fullmatch(shard_id):
        raise ArtifactIndexIntegrityError(f"artifact index shard id is invalid: {shard_id!r}")
    return shard_id


def _write_batches(
    unit: UnitContext,
    context: _ReceiptContext,
    *,
    prefix: str,
    family: str,
    rows: Iterable[_ArtifactRows],
    extractor_identity: str,
    parser_identity: str,
    artifact_spec: Artifact = ARTIFACT_CATALOG,
) -> tuple[list[dict[str, Any]], int]:
    """Persist one build unit's rows as sequential, deterministic, bounded batch shards."""
    receipt = context.receipt
    snapshot = context.target_snapshot
    build_unit_id = str(receipt["build_unit_id"])
    settings = unit.job.config.settings
    identities: list[dict[str, Any]] = []
    reused = 0
    for batch_index, batch in enumerate(_pack(rows)):
        artifacts = [item.artifact for item in batch]
        fingerprint = artifact_index_fingerprint(
            name="artifacts", target_snapshot=snapshot, receipt=receipt,
            artifacts=artifacts, upstream_manifests=_manifest_entries(receipt, artifacts),
            extractor_identity=extractor_identity, parser_identity=parser_identity,
            normalizer_identity=settings["normalizer_identity"],
            mapping_identity=settings["mapping_identity"],
            receipt_context=context, shard_layout=_shard_layout(),
        )
        shard_id = _batch_shard_id(prefix, build_unit_id, batch_index)
        path = _shard_path(unit, fingerprint, shard_id, artifact_spec=artifact_spec)
        builder = IndexBuilder(path, name="artifacts", fingerprint=fingerprint,
                               target_snapshot=snapshot, shard_id=shard_id)
        shard_gaps: list[str] = []
        for item in batch:
            for entity in item.entities:
                builder.add_entity(entity)
            for relation in item.relations:
                builder.add_relation(relation)
            builder.add_coverage(str(item.artifact["workspace_path"]),
                                 "partial" if item.gaps else "complete",
                                 item.gaps[0] if item.gaps else None)
            shard_gaps.extend(item.gaps)
        identity, was_reused = _index_identity(
            unit, builder, shard_gaps, family,
            {"build_unit_id": build_unit_id, "batch": batch_index},
            artifact_spec=artifact_spec)
        identities.append(identity)
        reused += int(was_reused)
    for identity in identities:
        identity["producer"]["batch_count"] = len(identities)
    return identities, reused


def _member_rows(
    unit: UnitContext,
    artifact: Mapping[str, Any],
    rows: list[Mapping[str, Any]],
    *,
    target_snapshot: str | None = None,
    max_symbols_per_artifact: int = MAX_SYMBOLS_PER_ARTIFACT,
) -> _ArtifactRows:
    resolved_snapshot = target_snapshot or _target_snapshot(unit.job)
    bounds = parse_artifact_indexing_bounds(getattr(unit.job.config, "settings", None))
    member_limit = (
        max_symbols_per_artifact
        if max_symbols_per_artifact != MAX_SYMBOLS_PER_ARTIFACT
        else bounds.max_symbols_per_artifact
    )
    gaps = [] if rows else [f"{artifact['workspace_path']}: archive member manifest unavailable"]
    parent = LogicalIdentity.parse(str(artifact["canonical_identity"]))
    extractor = unit.job.config.settings["member_extractor_identity"]
    entities: list[EntityRecord] = []
    relations: list[RelationRecord] = []
    seen: set[str] = set()
    ordered_rows, unusable = _usable_members(sorted(rows, key=lambda item: str(item.get("member", ""))))
    gaps.extend(f"{artifact['workspace_path']}: {gap}" for gap in unusable)
    for row in ordered_rows:
        member = canonical_archive_member_identity(resolved_snapshot, parent, row)
        if member.value in seen:
            raise ArtifactIndexIntegrityError("archive member manifest contains a duplicate identity")
        seen.add(member.value)
        if len(entities) >= member_limit:
            continue
        member_path = _member_path(str(row["member"]))
        entities.append(EntityRecord(member, member_path, PurePosixPath(member_path).name,
            member_path, {"member_path": member_path, "size_bytes": row["size_bytes"],
                          "sha256": row.get("sha256"), "parent_artifact": parent.value,
                          "extractor_identity": extractor}))
        relations.append(RelationRecord(RelationKind.CONTAINS, parent.value, member.value, True, 1.0))
    if len(ordered_rows) > member_limit:
        gaps.append(
            f"{artifact['workspace_path']}: archive member manifest exceeds {member_limit} entries"
        )
    return _ArtifactRows(artifact, entities, relations, gaps)


def _members(unit: UnitContext) -> Mapping[str, Any]:
    loaded = unit.output("load.accepted_builds")
    snapshot = str(loaded.get("source_fingerprint") or _target_snapshot(unit.job))
    settings = unit.job.config.settings
    identities: list[dict[str, Any]] = []
    gaps: list[str] = []
    reused = 0
    expect_work("artifacts_processed", sum(len(receipt["validated_artifacts"]) for receipt in loaded["receipts"]))
    for receipt in loaded["receipts"]:
        count_work("receipts_processed")
        rows_by_path: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        for row in receipt.get("package_members", ()):
            if not isinstance(row, Mapping):
                raise ArtifactIndexIntegrityError("package member manifest row is invalid")
            rows_by_path[normalize_relative_path(str(row.get("package_path", "")))].append(row)
        packages = _sorted_artifacts(
            artifact for artifact in receipt["validated_artifacts"]
            if artifact_family(str(artifact["kind"])) == EntityKind.PACKAGE)
        count_work("artifacts_processed", len(receipt["validated_artifacts"]) - len(packages))
        if not packages:
            continue
        context = _ReceiptContext.build(receipt, snapshot)

        def rows(packages=packages, rows_by_path=rows_by_path) -> Iterator[_ArtifactRows]:
            for artifact in packages:
                count_work("artifacts_processed")
                item = _member_rows(unit, artifact, rows_by_path.get(str(artifact["workspace_path"]), []), target_snapshot=snapshot)
                gaps.extend(item.gaps)
                yield item

        built, was_reused = _write_batches(
            unit, context, prefix="members", family="members", rows=rows(),
            extractor_identity=settings["member_extractor_identity"],
            parser_identity=settings["member_parser_identity"],
            artifact_spec=ARCHIVE_MEMBERS)
        identities.extend(built)
        reused += was_reused
    return {"indexes": identities, "shard_count": len(identities), "reused_count": reused,
            "gaps": list(dict.fromkeys(gaps)),
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                               "SUCCEEDED" if identities else "NOT_APPLICABLE"}


def _artifact_relations(
    context: _ReceiptContext,
    artifact: Mapping[str, Any],
    *,
    max_strings_per_artifact: int = MAX_STRINGS_PER_ARTIFACT,
    max_symbols_per_artifact: int = MAX_SYMBOLS_PER_ARTIFACT,
) -> _ArtifactRows:
    """One artifact's producer and link relations; O(own invocations + own relationship rows)."""
    receipt = context.receipt
    actions = context.actions
    artifact_gaps: list[str] = []
    relations: list[RelationRecord] = []
    target = str(artifact["canonical_identity"])
    mapped_actions: set[str] = set()
    link_relations: dict[str, RelationRecord] = {}
    link_observations: dict[str, list[dict[str, Any]]] = defaultdict(list)
    obs_limit = min(_MAX_LINK_OBSERVATIONS, max_strings_per_artifact)
    for row in context.relationship_rows_by_sha.get(str(artifact["sha256"]), ()):
        if str(row.get("command_id", "")) not in actions:
            continue
        command_id = str(row["command_id"])
        confidence = float(row.get("confidence", 0.5))
        relations.append(RelationRecord(RelationKind.GENERATED_FROM, target,
            context.action_identity(command_id).value, False, confidence,
            "producer supplied bounded build attribution", {"mapping": row.get("mapping")}))
        mapped_actions.add(command_id)
    key = (str(artifact["workspace_path"]), str(artifact["sha256"]))
    for invocation_index, invocation in context.invocations_by_output.get(key, ()):
        parent = str(invocation.get("parent_command_id", ""))
        if parent not in actions:
            matches = context.actions_by_argv.get(str(invocation.get("argv_sha256", "")), ())
            parent = matches[0] if len(matches) == 1 else ""
        if parent in actions:
            exact = invocation.get("mapping_confidence") == 1.0
            relations.append(RelationRecord(RelationKind.GENERATED_FROM, target,
                context.action_identity(parent).value, exact,
                1.0 if exact else float(invocation.get("mapping_confidence", 0.5)),
                None if exact else "tool invocation output mapping was heuristic"))
            mapped_actions.add(parent)
        if str(invocation.get("tool_kind", "")) in _LINKER_KINDS:
            for input_index, raw_input in enumerate(invocation.get("inputs", ())):
                if not isinstance(raw_input, Mapping):
                    continue
                source, gap = context.link_input(raw_input)
                if gap is not None:
                    label = str(raw_input.get("workspace_path") or raw_input.get("sha256", ""))
                    artifact_gaps.append(f"{artifact['workspace_path']}: link input {label!r} {gap}")
                if source is not None:
                    exact = raw_input.get("mapping_confidence") == 1.0
                    relation = RelationRecord(RelationKind.LINKS_INTO,
                        str(source["canonical_identity"]), target, exact,
                        1.0 if exact else float(raw_input.get("mapping_confidence", 0.5)),
                        None if exact else "link input mapping was heuristic")
                    previous = link_relations.get(relation.relation_id)
                    if previous is None or relation.confidence > previous.confidence:
                        link_relations[relation.relation_id] = relation
                    link_observations[relation.relation_id].append({
                        "invocation_index": invocation_index, "input_index": input_index,
                        "origin": str(invocation.get("origin", "")),
                        "tool": str(invocation.get("tool", "")),
                        "confidence": relation.confidence,
                    })
    for relation_id in sorted(link_relations):
        relation = link_relations[relation_id]
        observations = link_observations[relation_id]
        if len(observations) > obs_limit:
            artifact_gaps.append(
                f"{artifact['workspace_path']}: link provenance exceeds "
                f"{obs_limit} observations for {relation_id}")
        relations.append(RelationRecord(
            relation.kind, relation.source_id, relation.target_id, relation.exact,
            relation.confidence, relation.ambiguity,
            {"build_unit_id": receipt["build_unit_id"],
             "observation_count": len(observations),
             "observations": observations[:obs_limit]},
        ))
    if not mapped_actions and actions:
        # Unattributed outputs fan out to every command of the unit (O(outputs x commands));
        # batching bounds the shard size, and the semantics are deliberately unchanged.
        ambiguity = "receipt did not attribute the artifact to a unique producing action"
        for command_id in sorted(actions):
            relations.append(RelationRecord(RelationKind.GENERATED_FROM, target,
                                            context.action_identity(command_id).value, False, 0.25,
                                            ambiguity))
        artifact_gaps.append(f"{artifact['workspace_path']}: producing action mapping is ambiguous")
    elif not actions:
        artifact_gaps.append(f"{artifact['workspace_path']}: producing action receipt unavailable")
    if len(relations) > max_symbols_per_artifact:
        artifact_gaps.append(
            f"{artifact['workspace_path']}: artifact relations truncated to {max_symbols_per_artifact}"
        )
        relations = relations[:max_symbols_per_artifact]
    return _ArtifactRows(artifact, [], relations, artifact_gaps)


def _relationships(unit: UnitContext) -> Mapping[str, Any]:
    loaded = unit.output("load.accepted_builds")
    snapshot = str(loaded.get("source_fingerprint") or _target_snapshot(unit.job))
    settings = unit.job.config.settings
    bounds = parse_artifact_indexing_bounds(settings)
    identities: list[dict[str, Any]] = []
    gaps: list[str] = []
    reused = 0
    expect_work("artifacts_processed", sum(len(receipt["validated_artifacts"]) for receipt in loaded["receipts"]))
    for receipt in loaded["receipts"]:
        count_work("receipts_processed")
        if not receipt["validated_artifacts"]:
            continue
        context = _ReceiptContext.build(receipt, snapshot)
        # The context indexes every invocation once per receipt; no per-artifact rescan remains.
        count_work("invocations_scanned", len(receipt.get("tool_invocations", ())))

        def rows(context=context) -> Iterator[_ArtifactRows]:
            for artifact in _sorted_artifacts(context.receipt["validated_artifacts"]):
                count_work("artifacts_processed")
                if (bounds.max_strings_per_artifact, bounds.max_symbols_per_artifact) == (
                    MAX_STRINGS_PER_ARTIFACT,
                    MAX_SYMBOLS_PER_ARTIFACT,
                ):
                    item = _artifact_relations(context, artifact)
                else:
                    item = _artifact_relations(
                        context,
                        artifact,
                        max_strings_per_artifact=bounds.max_strings_per_artifact,
                        max_symbols_per_artifact=bounds.max_symbols_per_artifact,
                    )
                gaps.extend(item.gaps)
                yield item

        built, was_reused = _write_batches(
            unit, context, prefix="relations", family="relationships", rows=rows(),
            extractor_identity="none", parser_identity=settings["relationship_parser_identity"],
            artifact_spec=ARTIFACT_RELATIONSHIPS)
        identities.extend(built)
        reused += was_reused
    return {"indexes": identities, "shard_count": len(identities), "reused_count": reused,
            "gaps": list(dict.fromkeys(gaps)),
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                               "SUCCEEDED" if identities else "NOT_APPLICABLE"}


def _artifact(unit: UnitContext, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(_TOPOLOGY):
        raise ValueError("artifact-indexing topology does not match central configuration")
    for step, tasks in _TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"artifact-indexing task order mismatch: {step}")
    required = {"catalog_parser_identity", "member_extractor_identity", "member_parser_identity",
                "relationship_parser_identity", "normalizer_identity", "mapping_identity"}
    optional = set(_ARTIFACT_INDEXING_BOUND_RANGES)
    if (not required <= set(context.config.settings)
            or set(context.config.settings) - (required | optional)
            or any(not isinstance(context.config.settings[key], str) or not context.config.settings[key]
                   for key in required)):
        raise ValueError("artifact-indexing identities are invalid")
    parse_artifact_indexing_bounds(context.config.settings)


def load_accepted_artifact_index(run_root: Path) -> Mapping[str, Any]:
    run_root = Path(run_root)
    accepted = accepted_handoff(run_root, "job_artifact_indexing")
    handoff = accepted.handoff if accepted is not None else None
    handoff_sha = accepted.sha256 if accepted is not None else ""
    for candidate in resolve_artifact_inputs(run_root, replace(ARTIFACT_INDEX_SUMMARY, optional=True)):
        if candidate.path.name == "index-manifest.json":
            continue
        document = candidate.read_json()
        if isinstance(document, Mapping) and document.get("schema") == SCHEMA:
            manifest = document.get("index_manifest")
            if not isinstance(manifest, Mapping):
                raise ValueError("artifact-indexing publication is unavailable")
            manifest_path = _safe_file(run_root, manifest, "artifact-indexing manifest")
            load_verified_manifest(run_root, manifest_path, str(manifest["sha256"]))
            return {**document, "handoff_sha256": handoff_sha or file_sha256(candidate.path)}
    if handoff is None:
        raise ValueError("artifact-indexing publication is unavailable")
    published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
    identity = published.get("artifact") if isinstance(published, Mapping) else None
    manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
    if not isinstance(identity, Mapping) or not isinstance(manifest, Mapping):
        raise ValueError("artifact-indexing publication is unavailable")
    artifacts = handoff.get("artifacts", ())
    if artifacts and not any(
        item.get("path") == identity.get("path") and item.get("sha256") == identity.get("sha256")
        for item in artifacts
    ):
        raise ArtifactIndexIntegrityError("artifact-indexing summary is not bound to its accepted handoff")
    document = json.loads(_safe_file(run_root, identity, "artifact-indexing summary").read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        raise ValueError("artifact-indexing publication schema is unsupported")
    manifest_path = _safe_file(run_root, manifest, "artifact-indexing manifest")
    load_verified_manifest(run_root, manifest_path, str(manifest["sha256"]))
    return {**document, "handoff_sha256": handoff_sha or file_sha256(manifest_path)}


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        accepted = load_accepted_language_build(unit.job.run_root)
        snapshot = _target_snapshot(unit.job, accepted.get("source_fingerprint"))
        if accepted.get("source_fingerprint") != snapshot:
            raise ArtifactIndexIntegrityError("artifact-indexing target snapshot differs from language-build")
        try:
            upstream = _accepted_language_manifest(unit.job.run_root)
        except ArtifactIndexIntegrityError as exc:
            if "index manifest is required" not in str(exc):
                raise
            manifest_path, manifest_sha = resolve_context_manifest(unit.job)
            load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
            upstream = {
                "path": manifest_path.relative_to(unit.job.run_root).as_posix(),
                "sha256": manifest_sha,
            }
        upstream_path = safe_path(unit.job.run_root, upstream["path"])
        upstream_sha = upstream["sha256"]
        bounds = parse_artifact_indexing_bounds(unit.job.config.settings)
        if (bounds.max_artifacts, bounds.max_artifact_bytes) == (MAX_ARTIFACTS, MAX_ARTIFACT_BYTES):
            receipts, producer_gaps = _validate_receipts(
                unit.job.run_root, snapshot, accepted.get("receipts", ()))
            target_artifacts, intake_gaps, catalog_handoff = (
                _target_artifacts(unit)
                if getattr(unit.job, "source_fingerprint", None) == snapshot
                else _target_artifacts(unit, target_snapshot=snapshot)
            )
        else:
            receipts, producer_gaps = _validate_receipts(
                unit.job.run_root,
                snapshot,
                accepted.get("receipts", ()),
                max_artifacts=bounds.max_artifacts,
                max_artifact_bytes=bounds.max_artifact_bytes,
            )
            produced_count = sum(len(receipt["validated_artifacts"]) for receipt in receipts)
            extra_snapshot = (
                {}
                if getattr(unit.job, "source_fingerprint", None) == snapshot
                else {"target_snapshot": snapshot}
            )
            target_artifacts, intake_gaps, catalog_handoff = _target_artifacts(
                unit,
                max_artifacts=bounds.max_artifacts,
                max_artifact_bytes=bounds.max_artifact_bytes,
                existing_count=produced_count,
                **extra_snapshot,
            )
        if not receipts:
            producer_gaps.append("accepted language-build handoff contained no receipts")
        from appsec_review.jobs.job_project_build.enforcement import gap_text
        all_gaps = list(dict.fromkeys(gap_text(gap) for gap in
                                      [*accepted.get("gaps", ()), *producer_gaps, *intake_gaps]))
        extra_fp = {"source_fingerprint": snapshot} if _target_snapshot(unit.job) != snapshot else {}
        return {**extra_fp,
                "receipts": receipts, "receipt_count": len(receipts),
                "target_artifacts": target_artifacts, "target_catalog_handoff_sha256": catalog_handoff,
                "producer_gaps": all_gaps,
                "language_build_handoff_sha256": accepted["language_build_handoff_sha256"],
                "upstream_manifest": {"path": upstream_path.relative_to(unit.job.run_root.resolve()).as_posix()
                                      if upstream_path.is_relative_to(unit.job.run_root.resolve())
                                      else upstream["path"],
                                      "sha256": upstream_sha},
                "terminal_status": "COMPLETED_WITH_GAPS" if all_gaps else
                                   "SUCCEEDED" if receipts else "NOT_APPLICABLE"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_builds")
        snapshot = str(loaded.get("source_fingerprint") or _target_snapshot(unit.job))
        branches = [unit.output("index.catalogs"), unit.output("index.members"),
                    unit.output("index.relationships")]
        current = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
                   for branch in branches for raw in branch["indexes"]]
        prior_path = safe_path(unit.job.run_root, loaded["upstream_manifest"]["path"])
        prior, _ = load_verified_manifest(unit.job.run_root, prior_path,
                                          loaded["upstream_manifest"]["sha256"])
        prior_values = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
                        for raw in prior["indexes"]]
        identities = [item for item in prior_values if item.name != "artifacts"] + current
        manifest_path = _job_output_file(unit.job, ARTIFACT_INDEX_SUMMARY, "index-manifest.json")
        write_manifest(manifest_path, run_id=_job_run_id(unit.job),
                       target_snapshot=snapshot,
                       target_root=getattr(unit.job, "target_root", None) or getattr(unit.job, "repository_root", None) or Path(),
                       indexes=identities, upstream_manifests=(loaded["upstream_manifest"],))
        load_verified_manifest(unit.job.run_root, manifest_path, file_sha256(manifest_path))
        gaps = list(dict.fromkeys([*loaded["producer_gaps"],
                                  *(gap for branch in branches for gap in branch["gaps"])]))
        summary = {"schema": SCHEMA, "source_fingerprint": snapshot,
                   "language_build_handoff_sha256": loaded["language_build_handoff_sha256"],
                   "target_catalog_handoff_sha256": loaded["target_catalog_handoff_sha256"],
                   "target_artifacts": loaded["target_artifacts"],
                   "artifact_shard_count": len(current),
                   "reused_shard_count": sum(int(branch["reused_count"]) for branch in branches),
                   "artifact_count": sum(len(receipt["validated_artifacts"])
                                         for receipt in loaded["receipts"]) + len(loaded["target_artifacts"]),
                   "gaps": gaps, "index_manifest": _artifact(unit, manifest_path)}
        summary_path = _job_write_json(unit.job, ARTIFACT_INDEX_SUMMARY, "accepted-index.json", summary)
        return {"schema": SCHEMA, "artifact": _artifact(unit, summary_path),
                "index_manifest": _artifact(unit, manifest_path), "item_count": len(current),
                "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    units = (
        Unit("load.accepted_builds", load),
        Unit("index.catalogs", _catalogs, ("load.accepted_builds",)),
        Unit("index.members", _members, ("load.accepted_builds",)),
        Unit("index.relationships", _relationships, ("load.accepted_builds",)),
        Unit("acceptance.publish_handoff", publish,
             ("index.catalogs", "index.members", "index.relationships")),
    )
    implementation = None
    return Job(
        "job_artifact_indexing",
        "artifact_indexing",
        UnitExecutor(units).execute,
        input_validators=(_validate_config,),
        schema_identity=SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=units,
        produces=PRODUCES,
        strict_gaps=False,
        stop_on_fault=True,
        consumes=CONSUMES,
        target_access=TargetAccess.NONE,
    )
