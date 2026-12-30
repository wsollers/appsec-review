from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import copy
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import time
import uuid
from typing import Any
import xml.etree.ElementTree as ET

from appsec_review import blint_report
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_SCANNER_IO,
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    BUILD_ACTIONS,
    BUILD_WORKSPACES,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    TARGET_ARTIFACT_INPUTS,
)
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity, load_accepted_artifact_index
from appsec_review.jobs.job_artifact_indexing.job import canonical_target_artifact_identity
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval import (EntityKind, EntityRecord, IndexBuilder, IndexIdentity,
    LogicalIdentity, RelationKind, RelationRecord, index_fingerprint, write_manifest)
from appsec_review.retrieval.index import INDEX_SCHEMA, load_verified_manifest
from appsec_review.runtime import Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.provenance import (
    consume_native_references, retain_native_output, validate_observation_provenance,
)
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.storage.validation import (
    _alias_key,
    observed_digest,
    remember_digest,
    validation_scope,
)
from appsec_review.tool_inputs import (
    InputDecision, bounded_diagnostic, not_applicable_summary, osv_missing_ecosystem_gap,
    osv_missing_ecosystems, osv_reported_no_package_sources, partition_artifacts,
)
from appsec_review.applicability import ProcessingDisposition, ReasonCode
from appsec_review.jobs.delivery_scope import (
    POLICY_IDENTITY, analysis_scope, delivery_gap, scope_fields,
)

from .findings import (FINDING_NORMALIZER, RECORD_KIND_FINDING, RECORD_SCHEMA, Record, scan_outcome,
                       scan_records)
from .formats import ArchiveLimits, builtin_observation, classify
from .scanners import (ADAPTERS, INSTALLER_RECORD_PRESENTATION, ContainerScannerRunner, native_result_count,
                       read_bounded, scanner_input)
from appsec_review.config.evidence_collection import memory_limit

PRODUCES = (
    ARTIFACT_SECURITY_OBSERVATIONS,
    ARTIFACT_SECURITY_RESULTS,
    ARTIFACT_SECURITY_ACCEPTANCE,
    ARTIFACT_SCANNER_IO,
)

CONSUMES = (
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    TARGET_ARTIFACT_INPUTS,
)


SCHEMA = "appsec-review/artifact-security-analysis/1"
OBSERVATION_SCHEMA = "appsec-review/artifact-security-observation/1"
PARSER_IDENTITY = "appsec-review/artifact-security-parsers/7+" + POLICY_IDENTITY
NORMALIZER_IDENTITY = "appsec-review/artifact-security-normalizer/3"
# The observations shard is a function of the scan results (parser and normalizer identities, which also key the
# scan checkpoints) and of the splitting of a scan into one summary and per-finding records (``findings.py``).
# Changing only the splitting re-indexes without re-running a scanner.
INDEX_NORMALIZER_IDENTITY = f"{NORMALIZER_IDENTITY}+{FINDING_NORMALIZER}"
CAPABILITIES = ("inventory", "native", "jvm", "packages", "wasm", "spotbugs", "blint", "syft", "grype", "osv",
                "cve_bin_tool")
TOPOLOGY = {
    "load": ("accepted_artifacts",),
    "analyze": CAPABILITIES,
    "index": ("observations",),
    "acceptance": ("publish_handoff",),
}

ScannerRunner = Callable[[str, Path, Mapping[str, Any], int, int], Mapping[str, Any]]


class FrameworkIntegrityError(ValueError):
    """An accepted identity or immutable run-owned artifact changed."""


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class _JobExecutionMemo:
    classifications: dict[tuple[Any, ...], Mapping[str, Any]]
    builtin_observations: dict[tuple[Any, ...], tuple[dict[str, Any], list[str]]]
    parsed_payloads: dict[tuple[Any, ...], Mapping[str, Any]]


_EXECUTION_MEMO: ContextVar[_JobExecutionMemo | None] = ContextVar("artifact_security_memo", default=None)


@contextmanager
def _execution_memo_scope(run_root: Path):
    val_cm = validation_scope(run_root, use_run_snapshot=False) if run_root.exists() else nullcontext()
    existing = _EXECUTION_MEMO.get()
    token = _EXECUTION_MEMO.set(_JobExecutionMemo({}, {}, {})) if existing is None else None
    try:
        with val_cm:
            yield
    finally:
        if token is not None:
            _EXECUTION_MEMO.reset(token)


def _classified_artifact(path: Path, artifact: Mapping[str, Any]) -> Mapping[str, Any]:
    name = _artifact_name(artifact)
    memo = _EXECUTION_MEMO.get()
    if memo is None:
        return classify(path, artifact, name=name)
    try:
        key = (
            id(classify),
            _alias_key(path),
            str(artifact.get("artifact_id") or ""),
            name,
            str(artifact.get("kind") or ""),
        )
    except OSError:
        return classify(path, artifact, name=name)
    cached = memo.classifications.get(key)
    if cached is not None:
        return dict(cached)
    computed = classify(path, artifact, name=name)
    memo.classifications[key] = dict(computed)
    return computed


def _identity(run_root: Path, path: Path) -> dict[str, Any]:
    return {"path": path.relative_to(run_root).as_posix(), "sha256": observed_digest(run_root, path),
            "size_bytes": path.stat().st_size}


def _safe_file(run_root: Path, identity: Mapping[str, Any]) -> Path:
    from appsec_review.storage.shared import safe_path
    try:
        path = safe_path(run_root, str(identity.get("path", "")))
    except ValueError as exc:
        raise FrameworkIntegrityError("accepted produced artifact path is invalid") from exc
    resolved_root = run_root.resolve()
    resolved_path = path.resolve()
    if resolved_root not in resolved_path.parents or not path.is_file() or path.is_symlink():
        raise FrameworkIntegrityError("accepted produced artifact path is invalid")
    expected_size = identity.get("size_bytes")
    if expected_size is not None and path.stat().st_size != expected_size:
        raise FrameworkIntegrityError("accepted produced artifact identity changed")
    if observed_digest(run_root, path) != identity.get("sha256"):
        raise FrameworkIntegrityError("accepted produced artifact identity changed")
    return path


def _accepted_artifacts(run_root: Path) -> dict[str, Any]:
    accepted = load_accepted_language_build(run_root)
    indexed = load_accepted_artifact_index(run_root)
    if indexed.get("language_build_handoff_sha256") != accepted.get("language_build_handoff_sha256"):
        raise FrameworkIntegrityError("artifact-indexing handoff does not bind the accepted language-build handoff")
    if indexed.get("source_fingerprint") != accepted.get("source_fingerprint"):
        raise FrameworkIntegrityError("artifact-indexing target snapshot differs from language-build")
    raw_manifest = indexed.get("index_manifest")
    if not isinstance(raw_manifest, Mapping):
        raise FrameworkIntegrityError("accepted artifact-indexing manifest is unavailable")
    manifest_path = _safe_file(run_root, raw_manifest)
    manifest, _ = load_verified_manifest(run_root, manifest_path, str(raw_manifest["sha256"]))
    has_artifact_shard = any(item.get("name") == "artifacts" for item in manifest.get("indexes", ()))
    artifact_index = {"path": manifest_path.relative_to(run_root).as_posix(),
                      "sha256": str(raw_manifest["sha256"]),
                      "handoff_sha256": indexed["handoff_sha256"]}
    artifacts: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for receipt in accepted.get("receipts", ()):
        if not isinstance(receipt, Mapping):
            raise FrameworkIntegrityError("language-build receipt is invalid")
        producer = {key: receipt.get(key) for key in ("build_unit_id", "family", "fingerprint",
                    "executor_identity", "capture_identity", "image")}
        for raw in receipt.get("artifacts", ()):
            if not isinstance(raw, Mapping):
                raise FrameworkIntegrityError("language-build artifact identity is invalid")
            from appsec_review.config.assurance import ScopeRole
            role = ScopeRole(raw.get("scope_role", ScopeRole.UNKNOWN.value))
            if role is ScopeRole.PLATFORM:
                raise FrameworkIntegrityError("supplied platform content entered the customer artifact contract")
            path = _safe_file(run_root, raw)
            key = (str(raw.get("sha256", "")), str(raw.get("path", "")))
            if key in seen:
                continue
            seen.add(key)
            canonical = canonical_artifact_identity(str(accepted["source_fingerprint"]),
                                                    str(receipt.get("build_unit_id", "")), raw)
            artifacts.append({**dict(raw), **scope_fields(raw),
                              "producer": producer, "canonical_identity": canonical.value,
                              "artifact_id": "artifact-" + hashlib.sha256(canonical_json(key)).hexdigest()[:24],
                              "verified_path": path.relative_to(run_root).as_posix()})
    for raw in indexed.get("target_artifacts", ()):
        raw_path = str(raw.get("path", ""))
        if (not isinstance(raw, Mapping) or raw.get("artifact_origin") != "target-intake"
                or raw.get("scope_role") != "unknown"
                or raw.get("source_fingerprint") != accepted["source_fingerprint"]
                or raw.get("producer", {}).get("handoff_sha256") != indexed.get("target_catalog_handoff_sha256")
                or not raw_path.startswith("jobs/job_target_catalog/")):
            raise FrameworkIntegrityError("target artifact intake provenance is invalid")
        canonical = canonical_target_artifact_identity(str(accepted["source_fingerprint"]), raw)
        if raw.get("canonical_identity") != canonical.value:
            raise FrameworkIntegrityError("target artifact index identity changed")
        from appsec_review.storage.shared import verify_reference
        path = verify_reference(run_root, raw)
        key = (str(raw["sha256"]), str(raw["path"]), str(raw["target_relative_path"]))
        artifacts.append({**dict(raw), **scope_fields(raw), "artifact_id": "artifact-" + hashlib.sha256(
            canonical_json(key)).hexdigest()[:24], "verified_path": path.relative_to(run_root).as_posix()})
    artifacts.sort(key=lambda item: item["artifact_id"])
    if not has_artifact_shard and (artifacts or indexed.get("artifact_count") != 0 or
                                   indexed.get("artifact_shard_count") != 0):
        raise FrameworkIntegrityError("accepted artifact-indexing manifest has no artifacts shard")
    # Upstream handoffs carry producer-gap/1 records or free text; this job reports gap text.
    from appsec_review.jobs.job_project_build.enforcement import gap_text
    producer_gaps = [gap_text(gap) for gap in (*accepted.get("gaps", ()), *indexed.get("gaps", ()))]
    producer_gaps.extend(gap for artifact in artifacts if (gap := delivery_gap(artifact)))
    if not artifacts:
        producer_gaps.append("no target or produced artifacts were available for artifact security analysis")
    return {"source_fingerprint": accepted.get("source_fingerprint"),
            "language_build_handoff_sha256": accepted["language_build_handoff_sha256"],
            "artifact_index": artifact_index, "artifacts": artifacts,
            "producer_gaps": list(dict.fromkeys(producer_gaps)) }


def _support_key(capability: str) -> str | None:
    return f"artifact:{ADAPTERS[capability].tool_id}" if capability in ADAPTERS else None


def _artifact_name(artifact: Mapping[str, Any]) -> str:
    """The run-owned file name the scanner is handed (path-declared tools decide by it)."""
    presented = scanner_input(artifact)
    if presented is not None:
        return str(presented["name"])
    if artifact.get("artifact_origin") == "target-intake":
        return PurePosixPath(str(artifact["target_relative_path"])).name
    return PurePosixPath(str(artifact.get("path") or "")).name


# Capabilities that scan a staged installer record once instead of each package it records.
INSTALLER_RECORD_SKIP_CAPABILITIES = frozenset({"syft", "grype"})
INSTALLER_RECORD_CAPABILITIES = INSTALLER_RECORD_SKIP_CAPABILITIES | {"osv"}
INSTALLED_PACKAGES_BOUND = 64


def _record_key(record: Mapping[str, Any]) -> tuple[Any, Any, Any]:
    return (record.get("build_unit_id"), record.get("workspace_path"), record.get("sha256"))


def _anchor_key(artifact: Mapping[str, Any]) -> tuple[Any, Any, Any] | None:
    """The installer-record key of a verified installed-package anchor, else None."""
    metadata, evidence = artifact.get("package_metadata"), artifact.get("delivery_evidence")
    if (not isinstance(metadata, Mapping) or not isinstance(evidence, Mapping)
            or metadata.get("role") != "installed-dependency-package"
            or evidence.get("kind") != "npm-installed-record"):
        return None
    return (artifact.get("build_unit_id"), evidence.get("workspace_path"), evidence.get("sha256"))


def _record_anchors(artifacts: Sequence[Mapping[str, Any]]) -> dict[tuple[Any, Any, Any], list[Mapping[str, Any]]]:
    anchors: dict[tuple[Any, Any, Any], list[Mapping[str, Any]]] = {}
    for artifact in artifacts:
        if (key := _anchor_key(artifact)) is not None:
            anchors.setdefault(key, []).append(artifact)
    return anchors


def _evidence_ref(record: Mapping[str, Any], anchor: Mapping[str, Any]) -> str:
    return f"{record.get('workspace_path')}#{anchor['delivery_evidence'].get('entry')}"


def _installed_package(record: Mapping[str, Any], anchor: Mapping[str, Any]) -> dict[str, Any]:
    metadata = anchor["package_metadata"]
    return {"canonical_identity": anchor.get("canonical_identity"), "artifact_id": anchor.get("artifact_id"),
            "workspace_path": anchor.get("workspace_path"), "install_path": metadata.get("install_path"),
            "evidence_ref": _evidence_ref(record, anchor), "dev": bool(metadata.get("dev")),
            "dev_optional": bool(metadata.get("dev_optional")), "scope_role": anchor.get("scope_role")}


def _installer_record_gaps(capability: str, record: Mapping[str, Any], anchors: Sequence[Mapping[str, Any]],
                           result: Mapping[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """The named coverage gaps of one installer-record scan and its ``installer_records`` facts."""
    where = record.get("workspace_path")
    outcome = scan_outcome(result)
    gaps: list[str] = []
    facts: dict[str, Any] = {"scan_outcome": outcome}
    dev = sum(1 for anchor in anchors if anchor["package_metadata"].get("dev") is True)
    if capability == "grype" and dev:
        gaps.append(f"grype: {dev} dev-only packages recorded by {where} are not vulnerability-matched by the "
                    "pinned grype (npm dev entries excluded); osv-scanner scans the same record")
    if outcome == "not_completed":
        gaps.append(f"{capability}: installer record scan of {where} did not complete; {len(anchors)} verified "
                    f"packages recorded there have no {capability} coverage")
    if capability == "syft":
        reported = set()
        if outcome != "not_completed":
            observation = result.get("observation")
            for item in (observation.get("artifacts") if isinstance(observation, Mapping) else None) or ():
                if isinstance(item, Mapping):
                    reported.add((item.get("name"), item.get("version")))
        found = sum(1 for anchor in anchors if (anchor["package_metadata"].get("name"),
                                                anchor["package_metadata"].get("version")) in reported)
        facts["anchors_reported"] = found
        if outcome != "not_completed" and found < len(anchors):
            gaps.append(f"syft: {len(anchors) - found} of {len(anchors)} verified packages recorded by {where} "
                        "were not reported by the installer record scan")
    return gaps, facts


RecordPackages = dict[str, tuple[Mapping[str, Any], dict[tuple[Any, Any], list[Mapping[str, Any]]]]]


def _record_packages(artifacts: Sequence[Mapping[str, Any]]) -> RecordPackages:
    """Each installer record's canonical identity to its row and its verified anchors by (name, version)."""
    anchors = _record_anchors(artifacts)
    packages: RecordPackages = {}
    for row in artifacts:
        if (scanner_input(row) is None or str(row.get("canonical_identity") or "") in packages
                or not any(analysis_scope(row, capability)[0] for capability in INSTALLER_RECORD_CAPABILITIES)):
            continue
        by_package: dict[tuple[Any, Any], list[Mapping[str, Any]]] = {}
        for anchor in anchors.get(_record_key(row), ()):
            metadata = anchor["package_metadata"]
            by_package.setdefault((metadata.get("name"), metadata.get("version")), []).append(anchor)
        for matched in by_package.values():
            matched.sort(key=lambda anchor: str(anchor.get("canonical_identity")))
        packages[str(row.get("canonical_identity"))] = (row, by_package)
    return packages


def _record_matches(record: Record, record_packages: RecordPackages) -> tuple[Mapping[str, Any], list[Mapping[str, Any]]] | None:
    """The installer record row and matched anchors of a grype/osv finding at a record, else None."""
    payload = record.payload
    artifact = payload.get("artifact")
    if (record.kind != RECORD_KIND_FINDING or payload.get("capability") not in {"grype", "osv"}
            or not isinstance(artifact, Mapping)):
        return None
    entry = record_packages.get(str(artifact.get("canonical_identity") or ""))
    if entry is None:
        return None
    row, by_package = entry
    return row, by_package.get((payload.get("package_name"), payload.get("package_version")), [])


def _matched_anchors(record: Record, record_packages: RecordPackages) -> list[Mapping[str, Any]]:
    matches = _record_matches(record, record_packages)
    return matches[1] if matches is not None else []


def _attribute(record: Record, record_packages: RecordPackages) -> Record:
    """Label a finding at an installer record with the verified installed packages it names (D5)."""
    matches = _record_matches(record, record_packages)
    if matches is None:
        return record
    row, anchors = matches
    if not anchors:
        return replace(record, payload={**record.payload, "installed_package_attribution": "unverified-record-entry"})
    payload = {**record.payload, "installed_package_attribution": "verified-anchor",
               "installed_packages": [_installed_package(row, anchor) for anchor in anchors[:INSTALLED_PACKAGES_BOUND]]}
    if len(anchors) > INSTALLED_PACKAGES_BOUND:
        payload["installed_packages_truncated"] = len(anchors)
    return replace(record, payload=payload)


def _applicable(capability: str, classification: Mapping[str, Any], name: str = "") -> bool:
    """Built-in inspectors by family; pinned scanners by their declared supported inputs."""
    family, fmt = classification.get("family"), classification.get("format")
    key = _support_key(capability)
    if key is not None:
        return not partition_artifacts(key, (("artifact", name, fmt),)).not_applicable
    if capability == "inventory": return True
    if capability == "native": return family in {"native", "dotnet"}
    if capability == "jvm": return family == "jvm"
    if capability == "spotbugs": return family == "jvm"
    if capability == "wasm": return family == "wasm"
    if capability == "packages": return bool(classification.get("container")) or family in {"node", "python", "php"}
    return False


def _stream(unit: UnitContext, root: Path, name: str, data: bytes, limit: int, tail: int) -> dict[str, Any]:
    truncated = len(data) > limit
    captured = data[:limit]
    captured_sha = hashlib.sha256(captured).hexdigest()
    path = root / name
    atomic_bytes(path, captured)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    remember_digest(unit.job.run_root, path, captured_sha)
    tail_data = data[-tail:] if tail and len(data) > len(captured) else b""
    tail_identity = None
    if tail_data:
        tail_sha = hashlib.sha256(tail_data).hexdigest()
        tail_path = root / (name + ".tail")
        atomic_bytes(tail_path, tail_data)
        try:
            tail_path.chmod(0o600)
        except OSError:
            pass
        remember_digest(unit.job.run_root, tail_path, tail_sha)
        tail_identity = {
            "path": tail_path.relative_to(unit.job.run_root).as_posix(),
            "sha256": tail_sha,
            "size_bytes": len(tail_data),
        }
    return {
        "path": path.relative_to(unit.job.run_root).as_posix(),
        "sha256": captured_sha,
        "size_bytes": len(captured),
        "byte_count": len(data),
        "captured_bytes": len(captured),
        "limit_bytes": limit,
        "truncated": truncated,
        "tail": tail_identity,
    }


def _scan_one(unit: UnitContext, artifact: Mapping[str, Any], capability: str,
              runner: ScannerRunner | None) -> dict[str, Any]:
    allowed, reason = analysis_scope(artifact, capability)
    if not allowed:
        raise FrameworkIntegrityError(f"artifact analysis scope excludes {capability}: {reason}")
    artifact = {**artifact, **scope_fields(artifact)}
    from appsec_review.config.assurance import ReviewPolicy
    policy = getattr(unit.job, "review_policy", ReviewPolicy())
    components = ("platform", "validation", ADAPTERS[capability].tool_id) if capability in ADAPTERS else (
        "platform", "validation")
    settings = unit.job.config.settings
    limits = ArchiveLimits(int(settings["archive_member_limit"]), int(settings["archive_expanded_bytes"]),
                           int(settings["archive_member_bytes"]), int(settings["archive_ratio_limit"]),
                           int(settings["archive_depth_limit"]))
    path = _safe_file(unit.job.run_root, artifact)
    classification = _classified_artifact(path, artifact)
    scanner_identity = (str(settings.get("scanner_identities", {}).get(capability, "unavailable")) +
                        (":" + ADAPTERS[capability].identity if capability in ADAPTERS else "")
                        if capability not in {"inventory", "native", "jvm", "packages", "wasm"}
                        else f"builtin-{capability}/1")
    identity_provider = getattr(runner, "identity", None)
    resolved_tool_identity = (identity_provider(capability, artifact)
                              if capability in ADAPTERS and callable(identity_provider) else {})
    if not isinstance(resolved_tool_identity, Mapping):
        raise FrameworkIntegrityError("scanner identity provider returned an invalid identity")
    # Only the record-scanning adapters stage a presented input; every other fingerprint is unchanged.
    presented = scanner_input(artifact, capability) if capability in INSTALLER_RECORD_CAPABILITIES else None
    fingerprint = hashlib.sha256(canonical_json({"schema": OBSERVATION_SCHEMA,
        "artifact_sha256": artifact["sha256"],
        "delivery_scope": scope_fields(artifact),
        "artifact_identity": artifact["canonical_identity"], "format": classification,
        "producer": artifact["producer"], "language_build_handoff": unit.output("load.accepted_artifacts")["language_build_handoff_sha256"],
        "artifact_index": unit.output("load.accepted_artifacts")["artifact_index"]["sha256"],
        "scanner": scanner_identity, "resolved_tool_identity": resolved_tool_identity,
        "component_releases": {key: policy.releases.values.get(key) for key in components},
        "parser": PARSER_IDENTITY, "normalizer": NORMALIZER_IDENTITY,
        **({"scanner_input": presented} if presented is not None else {}),
        "configuration": {key: settings[key] for key in sorted(settings) if key != "scanner_identities"}})).hexdigest()
    root = _job_output_dir(unit.job, ARTIFACT_SCANNER_IO) / artifact["artifact_id"][-12:] / capability / uuid.uuid4().hex
    root.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    from appsec_review.runtime import execution_safety as safety
    safety.check_running()
    observation: Mapping[str, Any] = {}
    gaps: list[str] = list(classification.get("gaps", ()))
    stdout = b""
    stderr = b""
    exit_code: int | None = 0
    timed_out = False
    parser_payload: bytes | None = None
    not_applicable: Mapping[str, Any] | None = None
    precondition_gap = None
    execution_receipt: Mapping[str, Any] | None = None
    parser_complete = True
    native_report_paths: Mapping[str, str] = {}
    parser_limit = int(settings["parser_input_limit_bytes"])
    tool_identity: Mapping[str, Any] = (dict(resolved_tool_identity) if resolved_tool_identity else
        {"scanner": scanner_identity, "rules": scanner_identity, "image": None})
    def stop(reason: str, *, action: str, expected: bool = False) -> None:
        if safety.active():
            limit, tail = int(settings["stream_limit_bytes"]), int(settings["diagnostic_tail_bytes"])
            retained = [_stream(unit, root, "stdout.bin", stdout, limit, tail),
                        _stream(unit, root, "stderr.bin", stderr, limit, tail)]
            if parser_payload is not None:
                retained.append(_stream(unit, root, "parser-input.bin", parser_payload, limit, tail))
            atomic_json(root / "stopped.json", {
                "reason": reason, "raw_artifacts": retained, "execution_receipt": execution_receipt,
                "duration_ms": max(0, int((time.monotonic() - started) * 1000))})
        safety.latch(reason, action=action, expected=expected)
    try:
        if capability in {"inventory", "native", "jvm", "packages", "wasm"}:
            memo = _EXECUTION_MEMO.get()
            raw_sha = artifact.get("sha256")
            builtin_key = (
                (id(builtin_observation), capability, raw_sha, path.name, canonical_json(classification), limits)
                if memo is not None and isinstance(raw_sha, str) and _SHA256_HEX_RE.fullmatch(raw_sha)
                else None
            )
            cached_builtin = memo.builtin_observations.get(builtin_key) if (memo is not None and builtin_key is not None) else None
            if cached_builtin is not None:
                observation = copy.deepcopy(cached_builtin[0])
                gaps = list(cached_builtin[1])
            else:
                observation, gaps = builtin_observation(path, classification, capability, limits)
                if memo is not None and builtin_key is not None:
                    memo.builtin_observations[builtin_key] = (copy.deepcopy(dict(observation)), list(gaps))
            stdout = canonical_json(observation)
            parser_payload = stdout
        elif runner is None:
            stop("artifact scanner executor is unavailable", action="artifact.scan")
            exit_code = None
            gaps.append(f"{capability} scanner unavailable: no pinned executor configured")
            stderr = gaps[-1].encode()
        else:
            adapter = ADAPTERS[capability]
            raw = runner(capability, path, artifact, int(settings["timeout_seconds"]), int(settings["stream_limit_bytes"]))
            stdout, stderr = bytes(raw.get("stdout", b"")), bytes(raw.get("stderr", b""))
            exit_code, timed_out = raw.get("exit_code"), bool(raw.get("timed_out", False))
            precondition_gap = raw.get("precondition_gap")
            supplied = raw.get("observation")
            if raw.get("output_file_missing"):
                supplied = None
            elif raw.get("payload") is not None:
                parser_payload = bytes(raw["payload"])
            elif not adapter.output_file and not isinstance(supplied, Mapping):
                parser_payload = stdout
            native_report_paths = raw.get("native_reports", {})
            receipt_value = raw.get("execution_receipt")
            execution_receipt = receipt_value if isinstance(receipt_value, Mapping) else None
            parser_complete = not bool(raw.get("payload_truncated", raw.get("truncated", False)))
            if parser_payload is not None and not parser_complete:
                gaps.append(f"{capability} native parser input was truncated at its byte bound")
            if raw.get("file_size_limit_reached"):
                gaps.append(f"{capability} scanner report file size limit was reached")
            if parser_payload is not None and len(parser_payload) > parser_limit:
                parser_complete = False
                gaps.append(f"{capability} parser input exceeded its configured byte bound")
            if isinstance(supplied, Mapping):
                observation = supplied
            elif (parser_payload is not None and not timed_out
                    and exit_code in adapter.accepted_exit_codes and parser_complete):
                try:
                    memo = _EXECUTION_MEMO.get()
                    parse_key = (
                        (id(adapter.parse), capability, hashlib.sha256(parser_payload).hexdigest())
                        if memo is not None
                        else None
                    )
                    cached_obs = memo.parsed_payloads.get(parse_key) if (memo is not None and parse_key is not None) else None
                    if cached_obs is not None:
                        observation = copy.deepcopy(cached_obs)
                    else:
                        observation = adapter.parse(parser_payload)
                        if memo is not None and parse_key is not None:
                            memo.parsed_payloads[parse_key] = copy.deepcopy(dict(observation))
                except (ValueError, UnicodeError, ET.ParseError) as exc:
                    stop(f"artifact output parse failed: {type(exc).__name__}", action="artifact.parse")
                    gaps.append(f"{capability} scanner output could not be parsed: {type(exc).__name__}: {exc}")
            if observation.get("_parser_truncated") or observation.get("truncated"):
                parser_complete = False
                gaps.append(f"{capability} parser or report assembly was truncated")
            tool_identity = raw.get("tool_identity", tool_identity)
            receipt_value = raw.get("execution_receipt")
            execution_receipt = receipt_value if isinstance(receipt_value, Mapping) else None
            if resolved_tool_identity and dict(tool_identity) != dict(resolved_tool_identity):
                raise FrameworkIntegrityError("executed scanner identity differs from fingerprinted identity")
            if (capability == "osv" and not timed_out and not raw.get("truncated") and
                    osv_reported_no_package_sources(exit_code, stdout + b"\n" + stderr)):
                # osv-scanner's documented exit-128 report for an artifact none of its pinned
                # extractors read: SKIPPED_NA for this artifact, not a scanner failure.
                not_applicable = InputDecision(
                    str(artifact["artifact_id"]), "artifact:tool-osv-scanner",
                    ReasonCode.TOOL_REPORTED_UNSUPPORTED_INPUT,
                    "osv-scanner reported no package sources in this artifact").as_dict()
            elif precondition_gap:
                # The scanner was not launched for a named, data-coverage reason (for example the
                # offline OSV snapshot lacks this lockfile's ecosystem): a gap, never "clean".
                gaps.append(str(precondition_gap))
            elif timed_out:
                stop(f"{capability} scanner timed out", action="artifact.scan")
                gaps.append(f"{capability} scanner timed out")
            elif exit_code not in adapter.accepted_exit_codes:
                stop(f"{capability} scanner exited {exit_code}", action="artifact.scan")
                missing = osv_missing_ecosystems(stderr) if capability == "osv" else ()
                if missing:
                    gaps.append(osv_missing_ecosystem_gap(missing, "this produced lockfile"))
                else:
                    detail = bounded_diagnostic(stderr)
                    gaps.append(f"{capability} scanner exited {exit_code}" + (f": {detail}" if detail else ""))
            elif adapter.output_file and parser_payload is None and not isinstance(supplied, Mapping):
                output_file = adapter.output_file
                stop(
                    f"{capability} scanner exited {exit_code} without producing {output_file}",
                    action="artifact.scan",
                )
                missing = osv_missing_ecosystems(stderr) if capability == "osv" else ()
                if missing:
                    gaps.append(osv_missing_ecosystem_gap(missing, "this produced lockfile"))
                else:
                    detail = bounded_diagnostic(stderr) or bounded_diagnostic(stdout)
                    gaps.append(
                        f"{capability} scanner exited {exit_code} without producing {output_file}"
                        + (f": {detail}" if detail else "")
                    )
            elif (capability == "blint" and observation and not observation.get("analyzed")
                    and not observation.get("skipped_metadata")):
                stop("blint omitted its required analysis output", action="artifact.parse")
                # blint writes a per-binary metadata report for every binary it analyzes; none
                # means this supported artifact was not analyzed, which is not a clean result.
                gaps.append("blint produced no per-binary analysis report for this artifact")
            if capability == "blint" and observation:
                gaps.extend(
                    f"blint hardening properties were not read for "
                    f"{item['report'].removesuffix(blint_report.METADATA_SUFFIX)}: its "
                    f"{item['size_bytes']}-byte report exceeds the {blint_report.MAX_METADATA_BYTES}-byte limit"
                    for item in observation.get("skipped_metadata") or ())
            if raw.get("truncated"):
                stop(f"{capability} scanner output bound exceeded", action="artifact.scan", expected=True)
                gaps.append(f"{capability} scanner output was truncated")
    except FrameworkIntegrityError:
        raise
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        raise_machine_fault(exc)
        stop(f"{capability} scanner failed: {type(exc).__name__}", action="artifact.scan")
        exit_code = None
        gaps.append(f"{capability} scanner parse or execution failure: {type(exc).__name__}: {exc}")
        stderr = str(exc).encode("utf-8", errors="replace")
    stream_limit, tail = int(settings["stream_limit_bytes"]), int(settings["diagnostic_tail_bytes"])
    stdout_identity = _stream(unit, root, "stdout.bin", stdout, stream_limit, tail)
    stderr_identity = _stream(unit, root, "stderr.bin", stderr, stream_limit, tail)
    if stdout_identity["truncated"] or stderr_identity["truncated"]:
        gaps.append(f"{capability} diagnostic streams were truncated at their configured byte bound")
    raw_artifacts = [stdout_identity, stderr_identity]
    native_output = None
    native_reports = {}
    if parser_payload is not None:
        parser_identity = _stream(unit, root, "parser-input.bin", parser_payload, parser_limit, 0)
        raw_artifacts.append(parser_identity)
        native_output = retain_native_output(
            unit.job.run_root, root / "parser-input.bin", parser_identity=PARSER_IDENTITY,
            expected=parser_identity, complete=parser_complete and not parser_identity["truncated"],
            native_result_count=int(observation.get("_native_result_count",
                native_result_count(observation.get("security_risks", observation)))),
            execution_reference=execution_receipt,
            events=unit.job.events, unit_id=unit.unit_id).as_dict()
        if parser_identity["truncated"]:
            observation = {}
    elif not_applicable is None and not precondition_gap:
        gaps.append("provenance_unavailable: scanner supplied no exact parser input")
    if capability in ADAPTERS and observation and execution_receipt is None:
        gaps.append("provenance_unavailable: scanner supplied no verified execution receipt")
    for report, relative in native_report_paths.items():
        if report != "findings.json" or capability != "blint":
            raise FrameworkIntegrityError("unexpected native scanner report source")
        from appsec_review.storage.shared import safe_path
        native_path = safe_path(unit.job.run_root, relative)
        native_payload, native_truncated = read_bounded(native_path, parser_limit)
        if native_truncated:
            gaps.append("blint native findings report exceeded its configured byte bound")
            observation = {}
            continue
        native_reports[report] = retain_native_output(
            unit.job.run_root, native_path, parser_identity=PARSER_IDENTITY, complete=True,
            native_result_count=len(json.loads(native_payload).get("findings", [])),
            execution_reference=execution_receipt, events=unit.job.events, unit_id=unit.unit_id).as_dict()
    safety.check_running()
    result = {"schema": OBSERVATION_SCHEMA, "fingerprint": fingerprint,
        "artifact_id": artifact["artifact_id"], "artifact": {key: artifact.get(key) for key in
            ("path", "workspace_path", "sha256", "size_bytes", "kind", "build_unit_id", "canonical_identity")},
        "classification": classification, "capability": capability, "scanner_identity": scanner_identity,
        "tool_identity": tool_identity, "parser_identity": PARSER_IDENTITY,
        "normalizer_identity": NORMALIZER_IDENTITY, "attempt_identity": hashlib.sha256(canonical_json({
            "run": unit.job.run_id, "attempt": unit.job.attempt_id, "artifact": artifact["artifact_id"],
            "capability": capability})).hexdigest(),
        "observation": observation, "gaps": gaps, "exit_code": exit_code, "timed_out": timed_out,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "raw_artifacts": raw_artifacts, "execution_receipt": execution_receipt,
        "native_output": native_output, "native_reports": native_reports,
        "reused": False, "not_applicable": not_applicable,
        "terminal_status": ("SKIPPED_NA" if not_applicable is not None else
                            "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED")}
    payload = canonical_json(result)
    digest = hashlib.sha256(payload).hexdigest()
    result_path = _job_write_bytes(unit.job, ARTIFACT_SECURITY_RESULTS, f"{capability}/{digest}/result.json", payload)
    remember_digest(unit.job.run_root, result_path, digest)
    result_artifact = {
        "path": result_path.relative_to(unit.job.run_root).as_posix(),
        "sha256": digest,
        "size_bytes": len(payload),
    }
    return {**result, "result_artifact": result_artifact}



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


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("artifact-security topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"artifact-security task order mismatch: {step}")
    required = {"timeout_seconds", "stream_limit_bytes", "parser_input_limit_bytes", "diagnostic_tail_bytes", "archive_member_limit",
                "archive_expanded_bytes", "archive_member_bytes", "archive_ratio_limit", "archive_depth_limit",
                "scanner_identities"}
    if not required <= set(context.config.settings):
        raise ValueError("artifact-security settings are incomplete")
    if any(type(context.config.settings[key]) is not int or context.config.settings[key] < 1
           for key in required - {"scanner_identities"}):
        raise ValueError("artifact-security bounds must be positive integers")
    if not isinstance(context.config.settings["scanner_identities"], Mapping):
        raise ValueError("artifact-security scanner identities must be a table")
    memory_limit(context.config.settings.get("osv_memory"),
                 "jobs.job_artifact_security_analysis.settings.osv_memory")
    memory_limit(context.config.settings.get("blint_memory", "4g"),
                 "jobs.job_artifact_security_analysis.settings.blint_memory")


def load_accepted_artifact_security_analysis(run_root: Path) -> Mapping[str, Any]:
    root = Path(run_root)
    summary_inputs = [
        item for item in resolve_artifact_inputs(root, replace(ARTIFACT_SECURITY_ACCEPTANCE, optional=True))
        if item.path.name != "index-manifest.json"
    ]
    if summary_inputs:
        summary_path = summary_inputs[-1].path
        handoff_sha = file_sha256(summary_path)
        document = json.loads(summary_path.read_text(encoding="utf-8"))
    else:
        pointer = accepted_handoff(root, "job_artifact_security_analysis")
        if pointer is None:
            raise ValueError("accepted job_artifact_security_analysis handoff is required")
        handoff, handoff_sha = pointer.handoff, pointer.sha256
        identity = handoff.get("outputs", {}).get("acceptance.publish_handoff", {}).get("artifact")
        if not isinstance(identity, Mapping):
            raise ValueError("artifact-security publication is unavailable")
        if not any(item.get("path") == identity.get("path") and item.get("sha256") == identity.get("sha256")
                   for item in handoff.get("artifacts", ())):
            raise FrameworkIntegrityError("artifact-security publication is not bound to its handoff")
        document = json.loads(_safe_file(root, identity).read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        raise ValueError("artifact-security publication schema is unsupported")
    return {**document, "handoff_sha256": handoff_sha}


def _target_snapshot(job_ctx: Any, fallback: Any = None) -> str:
    raw = getattr(job_ctx, "source_fingerprint", None)
    if raw not in {None, "", "none"}:
        return str(raw)
    evidence_snap = getattr(job_ctx, "evidence_target_snapshot", "none")
    if evidence_snap not in {None, "", "none"}:
        return str(evidence_snap)
    if fallback not in {None, "", "none"}:
        return str(fallback)
    return str(raw if raw is not None else (fallback or "none"))


def build_job(*, scanner_runner: ScannerRunner | None = None) -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        accepted = _accepted_artifacts(unit.job.run_root)
        evidence_snap = getattr(unit.job, "evidence_target_snapshot", "none")
        if (
            (unit.job.source_fingerprint != "none" and accepted["source_fingerprint"] != unit.job.source_fingerprint)
            or (evidence_snap not in {None, "", "none"} and accepted["source_fingerprint"] != evidence_snap)
        ):
            raise FrameworkIntegrityError("artifact-security target snapshot differs from language-build")
        target_snapshot = _target_snapshot(unit.job, accepted["source_fingerprint"])
        load_gaps = list(dict.fromkeys([
            *accepted["producer_gaps"],
            *(gap for artifact in accepted["artifacts"] if (gap := delivery_gap(artifact))),
        ]))
        return {**accepted, "source_fingerprint": target_snapshot,
                "artifact_count": len(accepted["artifacts"]), "gaps": load_gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if load_gaps else "SUCCEEDED"}

    def analyze(capability: str):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            with _execution_memo_scope(unit.job.run_root):
                return _analyze_scoped(unit)

        def _analyze_scoped(unit: UnitContext) -> Mapping[str, Any]:
            loaded = unit.output("load.accepted_artifacts")
            gap = None
            if capability == "grype" and unit.job.tools.disable_grype:
                gap = "Grype artifact coverage was configured disabled by tools.disable_grype"
            elif capability == "cve_bin_tool" and not unit.job.tools.enable_cve_bin_tool:
                gap = "cve-bin-tool artifact coverage was configured disabled by tools.enable_cve_bin_tool"
            if gap is not None:
                unit.job.events.write("TOOL_CONFIGURED_DISABLED", unit_id=unit.unit_id,
                                      tool_id=ADAPTERS[capability].tool_id, disposition="CONFIGURED_DISABLED",
                                      gap_count=1, gaps=[gap], checkpoint_reused=False)
                return {"capability": capability, "observations": [], "observation_count": 0,
                        "gaps": [gap], "coverage_disposition": "CONFIGURED_DISABLED",
                        "terminal_status": "NOT_APPLICABLE"}
            effective_runner = scanner_runner
            observations, gaps = [], []
            skipped: list[Mapping[str, Any]] = []
            skipped_scan_artifacts: list[Mapping[str, Any]] = []
            scope_dispositions: list[Mapping[str, Any]] = []
            installer_records: list[dict[str, Any]] = []
            key = _support_key(capability)
            classifications: dict[str, Mapping[str, Any]] = {}

            def classified(artifact: Mapping[str, Any]) -> Mapping[str, Any]:
                artifact_id = str(artifact["artifact_id"])
                if artifact_id not in classifications:
                    classifications[artifact_id] = _classified_artifact(
                        _safe_file(unit.job.run_root, artifact), artifact
                    )
                return classifications[artifact_id]

            # Installer records this capability scans once in place of the packages they record (D2).
            covering: dict[tuple[Any, Any, Any], Mapping[str, Any]] = {}
            anchors_by_record: dict[tuple[Any, Any, Any], list[Mapping[str, Any]]] = {}
            covered_count: dict[str, int] = {}
            if capability in INSTALLER_RECORD_CAPABILITIES and key is not None:
                for row in loaded["artifacts"]:
                    if scanner_input(row) is None or not analysis_scope(row, capability)[0]:
                        continue
                    if partition_artifacts(key, ((str(row["artifact_id"]), _artifact_name(row),
                                                  classified(row).get("format")),)).not_applicable:
                        continue
                    covering.setdefault(_record_key(row), row)
                anchors_by_record = _record_anchors(loaded["artifacts"]) if covering else {}
            for artifact in loaded["artifacts"]:
                allowed, reason = analysis_scope(artifact, capability)
                scope_dispositions.append({"artifact_id": artifact["artifact_id"],
                                           **scope_fields(artifact), "selected": allowed,
                                           "reason": reason})
                if not allowed:
                    continue
                if gap := delivery_gap(artifact):
                    gaps.append(gap)
                classification = classified(artifact)
                if key is not None:
                    # Declared format support decides before launch; unsupported is SKIPPED_NA.
                    decision = partition_artifacts(key, ((str(artifact["artifact_id"]), _artifact_name(artifact),
                                                          classification.get("format")),))
                    if decision.not_applicable:
                        skipped.extend(item.as_dict() for item in decision.not_applicable)
                        scope_dispositions[-1] = {
                            **scope_dispositions[-1], "format": classification.get("format"),
                            "input_disposition": ProcessingDisposition.SKIPPED_NA.value,
                            "input_reason_code": decision.not_applicable[0].reason_code.value,
                            "input_reason": decision.not_applicable[0].reason}
                        continue
                elif not _applicable(capability, classification):
                    continue
                anchor_key = _anchor_key(artifact)
                if (capability in INSTALLER_RECORD_SKIP_CAPABILITIES and anchor_key is not None
                        and anchor_key in covering):
                    record = covering[anchor_key]
                    covered_reason = (f"{capability} covers this package through one scan of installer record "
                                      f"{record.get('workspace_path')} (sha256 {str(record.get('sha256'))[:12]})")
                    skipped.append(InputDecision(str(artifact["artifact_id"]), str(key),
                                                 ReasonCode.INSTALLER_RECORD_COVERED, covered_reason).as_dict())
                    scope_dispositions[-1] = {
                        **scope_dispositions[-1], "format": classification.get("format"),
                        "input_disposition": ProcessingDisposition.SKIPPED_NA.value,
                        "input_reason_code": ReasonCode.INSTALLER_RECORD_COVERED.value,
                        "input_reason": covered_reason, "input_covered_by": record["artifact_id"],
                        "input_evidence_ref": _evidence_ref(record, artifact)}
                    covered_count[str(record["artifact_id"])] = covered_count.get(str(record["artifact_id"]), 0) + 1
                    continue
                if effective_runner is None and capability in ADAPTERS:
                    effective_runner = ContainerScannerRunner(
                        unit.job.repository_root, unit.job.run_root, unit.unit_root,
                        osv_memory=str(unit.job.config.settings["osv_memory"]),
                        blint_memory=str(unit.job.config.settings.get("blint_memory", "4g")),
                        parser_input_limit_bytes=int(unit.job.config.settings["parser_input_limit_bytes"]))
                result = _scan_one(unit, artifact, capability, effective_runner)
                record_gaps: list[str] = []
                if scanner_input(artifact) is not None and covering.get(_record_key(artifact)) is artifact:
                    anchors = anchors_by_record.get(_record_key(artifact), [])
                    record_gaps, facts = _installer_record_gaps(capability, artifact, anchors, result)
                    installer_records.append({
                        "artifact_id": artifact["artifact_id"], "workspace_path": artifact.get("workspace_path"),
                        "sha256": artifact.get("sha256"), "presentation": INSTALLER_RECORD_PRESENTATION,
                        "anchors_covered": 0,
                        "dev_anchors": sum(1 for anchor in anchors if anchor["package_metadata"].get("dev") is True),
                        **facts})
                if result.get("terminal_status") == "SKIPPED_NA" and result.get("not_applicable"):
                    skipped.append(result["not_applicable"])
                    skipped_scan_artifacts.append({key: result[key] for key in (
                        "result_artifact", "native_output", "native_reports", "execution_receipt")})
                    gaps.extend(f"{artifact['artifact_id']}: {gap}" for gap in record_gaps)
                    continue
                observations.append(result)
                gaps.extend(f"{artifact['artifact_id']}: {gap}" for gap in (*result["gaps"], *record_gaps))
            # Anchors may follow their record in row order, so coverage is counted after every skip.
            for entry in installer_records:
                entry["anchors_covered"] = covered_count.get(str(entry["artifact_id"]), 0)
            return {"capability": capability, "observations": observations,
                    "observation_count": len(observations), "gaps": gaps,
                    "scope_dispositions": scope_dispositions,
                    "installer_records": sorted(installer_records, key=lambda item: str(item["artifact_id"])),
                    "not_applicable_scan_artifacts": skipped_scan_artifacts,
                    "not_applicable_inputs": not_applicable_summary(skipped),
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED" if observations else "NOT_APPLICABLE"}
        return handler

    def index(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_artifacts")
        observations = [row for capability in CAPABILITIES
                        for row in unit.output(f"analyze.{capability}")["observations"]]
        for row in observations:
            bound = json.loads(_safe_file(unit.job.run_root, row["result_artifact"]).read_text(encoding="utf-8"))
            if {k: v for k, v in row.items() if k not in {"result_artifact", "reused"}} != {
                    k: v for k, v in bound.items() if k != "reused"}:
                raise FrameworkIntegrityError("artifact-security result content differs from its bound bytes")
            for raw in row["raw_artifacts"]:
                _safe_file(unit.job.run_root, raw)
        gaps = [*loaded["producer_gaps"], *[gap for capability in CAPABILITIES
                 for gap in unit.output(f"analyze.{capability}")["gaps"]]]
        records = [scan_records(row) for row in observations]
        record_packages = _record_packages(loaded["artifacts"])
        records = [(summary, tuple(_attribute(finding, record_packages) for finding in findings))
                   for summary, findings in records]
        gaps = list(dict.fromkeys((*gaps, *(gap for summary, _ in records
                                           for gap in summary.payload["gaps"]))))
        for summary, findings in records:
            validate_observation_provenance(
                unit.job.run_root, (record.payload for record in (summary, *findings)),
                parser_identity=PARSER_IDENTITY, events=unit.job.events, unit_id=unit.unit_id)
        target_snapshot = _target_snapshot(unit.job, loaded.get("source_fingerprint"))
        producer = [row["result_artifact"] for row in observations]
        producer.append({"sha256": hashlib.sha256(canonical_json({
            "records": [[asdict(summary), [asdict(finding) for finding in findings]]
                        for summary, findings in records], "gaps": gaps})).hexdigest()})
        fingerprint = index_fingerprint(name="observations", target_snapshot=target_snapshot,
            producer_artifacts=producer, tool_identity={"job": "job_artifact_security_analysis"},
            parser_identity=PARSER_IDENTITY, normalizer_identity=INDEX_NORMALIZER_IDENTITY,
            mapping_identity="exact-run-artifact/1", upstream_manifests=[loaded["artifact_index"]["sha256"]])
        path = _job_open_sqlite(unit.job, ARTIFACT_SECURITY_OBSERVATIONS, f"artifact-security-{fingerprint}.sqlite")
        if not path.is_file():
            builder = IndexBuilder(path, name="observations", fingerprint=fingerprint,
                                   target_snapshot=target_snapshot, shard_id="artifact-security")
            artifact_entities: dict[str, str] = {}
            for row, (summary, findings) in zip(observations, records):
                artifact = row["artifact"]
                artifact_id = LogicalIdentity.parse(str(artifact["canonical_identity"]))
                if artifact_id.value not in artifact_entities:
                    artifact_entities[artifact_id.value] = artifact_id.value
                    builder.add_entity(EntityRecord(artifact_id, artifact["sha256"],
                        PurePosixPath(str(artifact.get("workspace_path") or artifact["path"])).name,
                        f"produced artifact {row['classification']['format']}", artifact))
                evidence = {"evidence_identities": [{"relative_path": raw["path"], "sha256": raw["sha256"],
                    "byte_count": raw["byte_count"], "captured_bytes": raw["captured_bytes"],
                    "truncated": raw["truncated"]} for raw in row["raw_artifacts"]],
                    "execution_receipt_identity": row.get("execution_receipt")}
                # One summary per scan (accounts that it ran) and one observation per finding; each is observed
                # at the artifact. A finding has no source location: it is about the produced artifact.
                for record in (summary, *findings):
                    observation_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, target_snapshot,
                                                            record.identity_key)
                    builder.add_entity(EntityRecord(observation_id, record.native_id, record.name, record.text,
                                                    {**record.payload, **evidence}))
                    builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, observation_id.value,
                                                         artifact_id.value, True, 1.0))
                    # A finding at an installer record is also observed at each verified package it names (D5).
                    for anchor in _matched_anchors(record, record_packages):
                        anchor_id = LogicalIdentity.parse(str(anchor["canonical_identity"]))
                        if anchor_id.value not in artifact_entities:
                            artifact_entities[anchor_id.value] = anchor_id.value
                            builder.add_entity(EntityRecord(anchor_id, anchor["sha256"],
                                PurePosixPath(str(anchor.get("workspace_path") or anchor["path"])).name,
                                "produced artifact package-metadata", {**anchor, **scope_fields(anchor)}))
                        builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, observation_id.value,
                                                             anchor_id.value, True, 1.0))
            builder.add_coverage("produced-artifact-security", "partial" if gaps else "complete",
                                 gaps[0] if gaps else None)
            sha = builder.build()
        else:
            sha = IndexBuilder(path, name="observations", fingerprint=fingerprint,
                               target_snapshot=target_snapshot,
                               shard_id="artifact-security").attest_existing()
        identity = IndexIdentity("observations", INDEX_SCHEMA, sha, fingerprint,
            path.relative_to(unit.job.run_root).as_posix(), {"job": "job_artifact_security_analysis"},
            tuple(gaps[:1000]), "artifact-security")
        upstream, _ = load_verified_manifest(
            unit.job.run_root, unit.job.run_root / loaded["artifact_index"]["path"],
            loaded["artifact_index"]["sha256"])
        inherited = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                     for item in upstream["indexes"]
                     if (item["name"], item.get("shard_id", "default")) !=
                        (identity.name, identity.shard_id)]
        manifest_path = _job_output_file(unit.job, ARTIFACT_SECURITY_ACCEPTANCE, "index-manifest.json")
        if not manifest_path.is_file():
            write_manifest(manifest_path, run_id=_job_run_id(unit.job), target_snapshot=target_snapshot,
                target_root=getattr(unit.job, "target_root", None) or getattr(unit.job, "repository_root", None) or Path(), indexes=[*inherited, identity],
                upstream_manifests=[loaded["artifact_index"]])
        manifest = _identity(unit.job.run_root, manifest_path)
        load_verified_manifest(unit.job.run_root, manifest_path, manifest["sha256"])
        finding_count = sum(len(findings) for _, findings in records)
        return {"index_identity": asdict(identity), "index_manifest": manifest,
                "observation_count": len(observations), "finding_count": finding_count,
                "record_schema": RECORD_SCHEMA, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded, indexed = unit.output("load.accepted_artifacts"), unit.output("index.observations")
        target_snapshot = _target_snapshot(unit.job, loaded.get("source_fingerprint"))
        capabilities = {capability: {key: unit.output(f"analyze.{capability}").get(key)
                        for key in ("observation_count", "gaps", "terminal_status", "not_applicable_inputs",
                                    "installer_records", "scope_dispositions")}
                        for capability in CAPABILITIES}
        document = {"schema": SCHEMA, "source_fingerprint": target_snapshot,
            "language_build_handoff_sha256": loaded["language_build_handoff_sha256"],
            "artifact_index": loaded["artifact_index"], "artifact_count": loaded["artifact_count"],
            "observation_count": indexed["observation_count"], "finding_count": indexed["finding_count"],
            "record_schema": indexed["record_schema"], "capabilities": capabilities,
            "producer_gaps": loaded["producer_gaps"], "gaps": indexed["gaps"],
            "index_manifest": indexed["index_manifest"]}
        path = _job_write_json(unit.job, ARTIFACT_SECURITY_ACCEPTANCE, "accepted-analysis.json", document)
        for gap in indexed["gaps"]:
            _job_record_gap(unit.job, {"code": "artifact_security_gap", "message": str(gap)}, unit_id=unit.unit_id)
        return {"artifact": _identity(unit.job.run_root, path), "index_manifest": indexed["index_manifest"],
                "artifact_count": loaded["artifact_count"], "observation_count": indexed["observation_count"],
                "finding_count": indexed["finding_count"],
                "gaps": indexed["gaps"], "terminal_status": "COMPLETED_WITH_GAPS" if indexed["gaps"] else "SUCCEEDED"}

    analyze_units = tuple(Unit(f"analyze.{capability}", analyze(capability), ("load.accepted_artifacts",))
                          for capability in CAPABILITIES)
    index_dependencies = tuple(f"analyze.{capability}" for capability in CAPABILITIES)
    units = (Unit("load.accepted_artifacts", load), *analyze_units,
             Unit("index.observations", index, index_dependencies),
             Unit("acceptance.publish_handoff", publish, ("index.observations",)))
    unit_executor = UnitExecutor(units)

    def execute_job(context):
        with _execution_memo_scope(context.run_root):
            return unit_executor.execute(context)

    implementation = None
    return Job("job_artifact_security_analysis", "artifact_security_analysis", execute_job,
               input_validators=(_validate_config,), schema_identity=SCHEMA,
               implementation_identity=implementation, validation_identity=implementation, units=units,
               produces=PRODUCES,
        strict_gaps=False, stop_on_fault=True, consumes=CONSUMES, target_access=TargetAccess.NONE,
               schedule_after=("job_artifact_indexing", "job_language_build"))
