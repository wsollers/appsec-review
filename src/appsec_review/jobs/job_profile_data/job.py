"""Generic ingestion of hash-bound, textual execution profiles from accepted builds.

Profile hotness is context only.  It is neither a security finding nor an estimate of defect
probability, and this producer never executes the target or invokes a profile converter.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import codecs
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARCHIVE_MEMBERS,
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    ARTIFACT_RELATIONSHIPS,
    BUILD_ACTIONS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    PROFILE_DATA,
    PROFILE_DATA_HANDOFF,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.engineering_contracts import PROFILE_DATA_HANDOFF_SCHEMA
from appsec_review.jobs.job_artifact_indexing import load_accepted_artifact_index
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import canonical_json
from appsec_review.runtime import Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import safe_path

from .parsers import ProfileDocument, parse_profile

PRODUCES = (PROFILE_DATA, PROFILE_DATA_HANDOFF)

CONSUMES = (
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    ARTIFACT_CATALOG,
    ARCHIVE_MEMBERS,
    ARTIFACT_RELATIONSHIPS,
    ARTIFACT_INDEX_SUMMARY,
)


TOPOLOGY = {
    "load": ("accepted_inputs",),
    "normalize": ("profile_data",),
    "index": ("profile_data",),
    "acceptance": ("publish_handoff",),
}
PARSER_IDENTITY = "appsec-review/profile-data-parsers/1"
NORMALIZER_IDENTITY = "appsec-review/profile-data-normalizer/1"
MAPPING_IDENTITY = "appsec-review/profile-data-report-binding/1"
SEMANTICS = "context_only"
_SUPPORTED = frozenset({"folded-stacks", "perf-script", "callgrind", "llvm-sample"})
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ProfileIntegrityError(ValueError):
    """An accepted identity changed, escaped the run, or contradicted its handoff."""


@dataclass(frozen=True, slots=True)
class ProfileBounds:
    max_artifacts: int = 256
    max_artifact_bytes: int = 32 * 1024 * 1024
    max_rows_per_artifact: int = 250_000
    max_line_bytes: int = 64 * 1024
    max_frames_per_sample: int = 256

    def __post_init__(self) -> None:
        if any(value < 1 for value in asdict(self).values()):
            raise ValueError("profile-data bounds must be positive")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ProfileBounds":
        return cls(**{field: int(value[field]) for field in asdict(cls()) if field in value})


def _verified_run_path(run_root: Path, identity: Mapping[str, Any], label: str) -> tuple[Path, str]:
    try:
        candidate = safe_path(run_root, str(identity.get("path", "")))
    except ValueError as exc:
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run") from exc
    if candidate.is_symlink():
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
    path = candidate.resolve()
    if run_root.resolve() not in path.parents or path.is_symlink() or not path.is_file():
        raise ProfileIntegrityError(f"{label} is unavailable, a symlink, or outside the run")
    expected = identity.get("sha256")
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        raise ProfileIntegrityError(f"{label} identity changed")
    return path, expected


def _safe_file(run_root: Path, identity: Mapping[str, Any], label: str) -> Path:
    path, expected = _verified_run_path(run_root, identity, label)
    if file_sha256(path) != expected:
        raise ProfileIntegrityError(f"{label} identity changed")
    return path


def _has_language_build(run_root: Path) -> bool:
    return (
        accepted_handoff(run_root, "job_language_build") is not None
        or bool(resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)))
    )


def _has_artifact_indexing(run_root: Path) -> bool:
    return (
        accepted_handoff(run_root, "job_artifact_indexing") is not None
        or bool(resolve_artifact_inputs(run_root, replace(ARTIFACT_INDEX_SUMMARY, optional=True)))
    )


def _load_catalog_identity(run_root: Path) -> tuple[str, str | None, Mapping[str, Any] | None]:
    try:
        catalog_data = load_accepted_catalog(run_root)
    except (ValueError, KeyError, TypeError) as exc:
        raise ProfileIntegrityError(f"accepted job_target_catalog output is invalid: {exc}") from exc
    catalog_manifest: Mapping[str, Any] | None = None
    pointer = accepted_handoff(run_root, "job_target_catalog")
    if pointer is not None:
        published = pointer.handoff.get("outputs", {}).get("publish_catalog.publish_handoff", {})
        raw_manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
        if isinstance(raw_manifest, Mapping) and (
            not pointer.handoff.get("artifacts")
            or any(
                item.get("path") == raw_manifest.get("path") and item.get("sha256") == raw_manifest.get("sha256")
                for item in pointer.handoff.get("artifacts", ()) if isinstance(item, Mapping)
            )
        ):
            catalog_manifest = raw_manifest
    if catalog_manifest is None:
        manifest_entry = next(
            (item for item in resolve_artifact_inputs(run_root, replace(CATALOG_DOCUMENTS, optional=True))
             if item.path.name == "index-manifest.json"),
            None,
        )
        if manifest_entry is not None:
            catalog_manifest = {
                "path": manifest_entry.path.relative_to(run_root).as_posix(),
                "sha256": file_sha256(manifest_entry.path),
                "size_bytes": manifest_entry.path.stat().st_size,
            }
    fingerprint = catalog_data.get("source_fingerprint")
    return (
        str(catalog_data["catalog_handoff_sha256"]),
        (str(fingerprint) if fingerprint is not None else None),
        catalog_manifest,
    )


def _fallback_upstream_manifest(unit: UnitContext, catalog_manifest: Mapping[str, Any] | None) -> dict[str, Any]:
    if unit.job.input_manifest_path is not None and unit.job.input_manifest_sha256 is not None:
        identity = {"path": unit.job.input_manifest_path.relative_to(unit.job.run_root).as_posix(),
                    "sha256": str(unit.job.input_manifest_sha256)}
        path = _safe_file(unit.job.run_root, identity, "attempt input manifest")
        load_verified_manifest(unit.job.run_root, path, str(identity["sha256"]))
        return {**identity, "size_bytes": path.stat().st_size}
    if not isinstance(catalog_manifest, Mapping):
        raise ProfileIntegrityError("upstream index manifest is unavailable")
    path = _safe_file(unit.job.run_root, catalog_manifest, "target catalog manifest")
    load_verified_manifest(unit.job.run_root, path, str(catalog_manifest["sha256"]))
    return dict(catalog_manifest)


def detect_profile_format(path: str, data: bytes, declared_format: str | None = None) -> tuple[str | None, str | None]:
    """Return ``(format, gap)`` without interpreting opaque serialized profile bytes."""
    declared = (declared_format or "").strip().lower()
    if declared:
        if declared in _SUPPORTED:
            return declared, None
        if declared in {"gmon", "pprof", "llvm-raw", "llvm-indexed"}:
            return None, f"unsupported_profile_format: {path}: {declared} requires a pinned converter"
        return None, f"unsupported_profile_format: {path}: {declared}"
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if name == "gmon.out" or name.endswith(".gmon"):
        return None, f"unsupported_profile_format: {path}: opaque gmon"
    if name.endswith((".pprof", ".pb", ".pb.gz")):
        return None, f"unsupported_profile_format: {path}: opaque pprof"
    if name.endswith(".profraw"):
        return None, f"unsupported_profile_format: {path}: opaque LLVM raw profile"
    if name.endswith(".profdata"):
        return None, f"unsupported_profile_format: {path}: opaque LLVM indexed profile"
    try:
        prefix = codecs.getincrementaldecoder("utf-8-sig")(errors="strict").decode(
            data[:65536], final=len(data) <= 65536)
    except UnicodeError:
        return None, f"unsupported_profile_format: {path}: unrecognized opaque profile"
    matches: list[str] = []
    meaningful = [line for line in prefix.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if name.startswith("callgrind") or any(line.startswith("events:") for line in meaningful):
        matches.append("callgrind")
    if name.endswith((".folded", ".stacks")) or (meaningful and all(
            re.search(r"\S(?:;\S)*\s+[0-9]+\s*$", line) for line in meaningful[:20])):
        matches.append("folded-stacks")
    if name.endswith((".perf-script", ".perf.txt")) or any(
            re.match(r"^\s*.+?\s+\d+(?:/\d+)?\s+(?:\[\d+\]\s+)?[0-9.]+:\s+[^:]+:", line)
            for line in meaningful[:100]):
        matches.append("perf-script")
    if name.endswith((".llvm-sample", ".sample.prof", ".prof")) or any(
            re.match(r"^[^\s:#].*:[0-9]+:[0-9]+(?:\s+.*)?$", line) for line in meaningful[:20]):
        matches.append("llvm-sample")
    matches = list(dict.fromkeys(matches))
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, f"ambiguous_profile_format: {path}: matched {', '.join(sorted(matches))}"
    return None, f"unsupported_profile_format: {path}: unrecognized text profile"


def _candidate(artifact: Mapping[str, Any]) -> bool:
    return artifact.get("kind") == "execution-profile"


def ingest_profile_artifacts(run_root: Path, receipts: Sequence[Mapping[str, Any]], *,
                             bounds: ProfileBounds = ProfileBounds()) -> dict[str, Any]:
    """Normalize profile artifacts listed by accepted build receipts and assign stable hotness ranks."""
    units: list[dict[str, Any]] = []
    global_gaps: list[str] = []
    for receipt in sorted(receipts, key=lambda item: str(item.get("build_unit_id", ""))):
        build_unit_id = str(receipt.get("build_unit_id", ""))
        candidates = sorted((item for item in receipt.get("artifacts", ())
                             if isinstance(item, Mapping) and _candidate(item)),
                            key=lambda item: (str(item.get("path", "")), str(item.get("sha256", ""))))
        gaps: list[str] = []
        if len(candidates) > bounds.max_artifacts:
            gaps.append(f"artifact_count_truncation: retained {bounds.max_artifacts} of {len(candidates)} profiles")
            candidates = candidates[:bounds.max_artifacts]
        if not candidates:
            gaps.append("missing_profile_data: accepted build receipt has no execution-profile artifact")
        reports: list[dict[str, Any]] = []
        rows: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for candidate in candidates:
            label = str(candidate.get("workspace_path") or candidate.get("path") or "profile artifact")
            origin = candidate.get("artifact_origin", "build-output")
            if origin not in {"accepted-input", "build-output"}:
                raise ProfileIntegrityError(f"profile artifact {label} has invalid artifact origin")
            identity = (str(candidate.get("path", "")), str(candidate.get("sha256", "")))
            if identity in seen:
                gaps.append(f"ambiguous_profile_identity: duplicate accepted artifact {label}")
                continue
            seen.add(identity)
            file_label = f"profile artifact {label}"
            path, expected_sha = _verified_run_path(run_root, candidate, file_label)
            try:
                st_before = path.lstat()
            except OSError as exc:
                raise ProfileIntegrityError(
                    f"{file_label} is unavailable, a symlink, or outside the run"
                ) from exc
            if not stat.S_ISREG(st_before.st_mode):
                raise ProfileIntegrityError(f"{file_label} is unavailable, a symlink, or outside the run")
            if st_before.st_size > bounds.max_artifact_bytes:
                gaps.append(f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes")
                continue
            with path.open("rb") as stream:
                st_open = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(st_open.st_mode)
                    or st_open.st_ino != st_before.st_ino
                    or st_open.st_dev != st_before.st_dev
                ):
                    raise ProfileIntegrityError(f"{file_label} is unavailable, a symlink, or outside the run")
                if st_open.st_size > bounds.max_artifact_bytes:
                    gaps.append(f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes")
                    continue
                data = stream.read(bounds.max_artifact_bytes + 1)
            if len(data) > bounds.max_artifact_bytes:
                gaps.append(f"artifact_byte_bound: {label} exceeds {bounds.max_artifact_bytes} bytes")
                continue
            if hashlib.sha256(data).hexdigest() != expected_sha:
                raise ProfileIntegrityError(f"{file_label} identity changed")
            format_name, format_gap = detect_profile_format(
                label, data, str(candidate.get("profile_format", "")) or None)
            if format_gap:
                gaps.append(format_gap)
            if format_name is None:
                reports.append({"path": candidate.get("path"), "workspace_path": candidate.get("workspace_path"),
                                "sha256": candidate.get("sha256"), "format": None,
                                "artifact_origin": origin, "row_count": 0})
                continue
            try:
                document = parse_profile(data, format_name, max_rows=bounds.max_rows_per_artifact,
                                         max_line_bytes=bounds.max_line_bytes,
                                         max_frames_per_sample=bounds.max_frames_per_sample)
            except ValueError as exc:
                gaps.append(f"malformed_profile: {label}: {exc}")
                continue
            parsed_rows = list(document.rows)
            if len(parsed_rows) > bounds.max_rows_per_artifact:
                gaps.append(f"profile_row_truncation: {label} retained {bounds.max_rows_per_artifact} "
                            f"of {len(parsed_rows)} normalized rows")
                parsed_rows = parsed_rows[:bounds.max_rows_per_artifact]
            gaps.extend(f"{label}: {gap}" for gap in document.gaps)
            report = {"path": candidate.get("path"), "workspace_path": candidate.get("workspace_path"),
                      "sha256": candidate.get("sha256"), "format": document.format,
                      "artifact_origin": origin, "row_count": len(parsed_rows)}
            reports.append(report)
            for item in parsed_rows:
                rows.append({**asdict(item), "build_unit_id": build_unit_id,
                             "report_path": candidate.get("path"), "report_sha256": candidate.get("sha256"),
                             "report_format": document.format, "artifact_origin": origin,
                             "semantics": SEMANTICS, "is_finding": False,
                             "defect_probability": None})
        ordered = sorted(range(len(rows)), key=lambda i: (
            -int(rows[i]["count"]), str(rows[i]["event"]), str(rows[i]["symbol"]),
            str(rows[i].get("module") or ""), str(rows[i].get("source") or ""),
            int(rows[i].get("line") or 0), str(rows[i].get("cost_kind") or ""),
            str(rows[i].get("callsite_symbol") or ""), str(rows[i].get("callsite_source") or ""),
            int(rows[i].get("callsite_line") or 0),
            str(rows[i]["report_sha256"]), str(rows[i]["report_path"])))
        for rank, index in enumerate(ordered, 1):
            rows[index]["hotness_rank"] = rank
            rows[index]["hotness_population"] = len(rows)
        state = "unavailable" if not rows else "partial" if gaps else "complete"
        unit_value = {"build_unit_id": build_unit_id, "family": receipt.get("family"),
                      "root": receipt.get("root", "."), "reports": reports, "rows": rows,
                      "coverage_state": state, "gaps": list(dict.fromkeys(gaps)),
                      "semantics": SEMANTICS}
        units.append(unit_value)
        global_gaps.extend(f"{build_unit_id}: {gap}" for gap in unit_value["gaps"])
    return {"units": units, "gaps": list(dict.fromkeys(global_gaps)), "semantics": SEMANTICS,
            "interpretation": "hotness is context only, not a finding or defect probability"}


def _artifact(unit: UnitContext, path: Path, value: Any | None = None) -> dict[str, Any]:
    if value is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, value)
    return {"path": path.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}


def _settings(unit: UnitContext) -> ProfileBounds:
    value = unit.job.config.settings.get("bounds", {})
    if not isinstance(value, Mapping):
        raise ValueError("profile-data bounds are invalid")
    return ProfileBounds.from_mapping(value)


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("profile-data topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"profile-data task order mismatch: {step}")
    bounds = context.config.settings.get("bounds")
    if not isinstance(bounds, Mapping):
        raise ValueError("profile-data bounds are required")
    ProfileBounds.from_mapping(bounds)
    for key, expected in (("parser_identity", PARSER_IDENTITY),
                          ("normalizer_identity", NORMALIZER_IDENTITY),
                          ("mapping_identity", MAPPING_IDENTITY)):
        if context.config.settings.get(key) != expected:
            raise ValueError(f"profile-data {key} is invalid")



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


def build_job() -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        catalog_handoff_sha, catalog_fingerprint, catalog_manifest = _load_catalog_identity(unit.job.run_root)
        if catalog_fingerprint is not None and catalog_fingerprint != unit.job.source_fingerprint:
            raise ProfileIntegrityError("target catalog differs from the accepted target snapshot")
        language = (load_accepted_language_build(unit.job.run_root)
                    if _has_language_build(unit.job.run_root) else None)
        artifacts = (load_accepted_artifact_index(unit.job.run_root)
                     if _has_artifact_indexing(unit.job.run_root) else None)
        for value, label in ((language, "language-build"), (artifacts, "artifact-indexing")):
            if value is not None and value.get("source_fingerprint") != unit.job.source_fingerprint:
                raise ProfileIntegrityError(f"{label} differs from the accepted target snapshot")
        load_gaps: list[str] = []
        upstream_handoffs: dict[str, str] = {"job_target_catalog": catalog_handoff_sha}
        if language is not None:
            upstream_handoffs["job_language_build"] = language["language_build_handoff_sha256"]
        else:
            load_gaps.append("language_build_unavailable: job_language_build producer disabled")
        if artifacts is not None:
            upstream_handoffs["job_artifact_indexing"] = artifacts["handoff_sha256"]
            upstream_manifest = artifacts["index_manifest"]
        else:
            load_gaps.append("artifact_indexing_unavailable: job_artifact_indexing producer disabled")
            upstream_manifest = _fallback_upstream_manifest(unit, catalog_manifest)
        return {"receipts": language.get("receipts", ()) if language is not None else (),
                "upstream_handoffs": upstream_handoffs,
                "upstream_manifest": upstream_manifest, "gaps": load_gaps}

    def normalize(unit: UnitContext) -> Mapping[str, Any]:
        return ingest_profile_artifacts(unit.job.run_root, unit.output("load.accepted_inputs")["receipts"],
                                        bounds=_settings(unit))

    def index(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        normalized = unit.output("normalize.profile_data")
        upstream_identity = loaded["upstream_manifest"]
        prior, _ = load_verified_manifest(
            unit.job.run_root, _safe_file(unit.job.run_root, upstream_identity, "artifact-index manifest"),
            str(upstream_identity["sha256"]))
        existing = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
                    for raw in prior["indexes"] if not (
                        raw["name"] == "analysis" and str(raw.get("shard_id", "")).startswith("profile-data-"))]
        current: list[IndexIdentity] = []
        for value in normalized["units"]:
            producer_artifacts = [{"build_unit_id": value["build_unit_id"],
                                   "normalized_sha256": hashlib.sha256(canonical_json(value)).hexdigest()}, *(
                {"path": item.get("path"), "sha256": item.get("sha256")} for item in value["reports"])]
            fingerprint = index_fingerprint(
                name="analysis", target_snapshot=unit.job.source_fingerprint,
                producer_artifacts=producer_artifacts, tool_identity={"producer": "accepted-profile-data"},
                parser_identity=PARSER_IDENTITY, normalizer_identity=NORMALIZER_IDENTITY,
                mapping_identity=MAPPING_IDENTITY, upstream_manifests=(str(upstream_identity["sha256"]),))
            shard_id = f"profile-data-{value['build_unit_id']}"
            path = _job_open_sqlite(unit.job, PROFILE_DATA, f"{fingerprint}.sqlite")
            if path.exists():
                sha = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                                   target_snapshot=unit.job.source_fingerprint, shard_id=shard_id).attest_existing()
            else:
                builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                                       target_snapshot=unit.job.source_fingerprint, shard_id=shard_id)
                for row in value["rows"]:
                    native = {key: row.get(key) for key in (
                        "build_unit_id", "report_path", "report_sha256", "symbol", "event",
                        "module", "source", "line", "cost_kind",
                        "callsite_symbol", "callsite_source", "callsite_line")}
                    identity = LogicalIdentity.derive(EntityKind.HOTSPOT, unit.job.source_fingerprint, native)
                    builder.add_entity(EntityRecord(
                        identity, json.dumps(native, sort_keys=True), str(row["symbol"]),
                        f"profile hotspot {row['symbol']} rank {row['hotness_rank']}", row))
                builder.add_coverage(f"profile-data:{value['build_unit_id']}", value["coverage_state"],
                                     "; ".join(value["gaps"][:10])[:1000] or None)
                sha = builder.build()
            current.append(IndexIdentity(
                "analysis", "appsec-review/retrieval-index/2", sha, fingerprint,
                path.relative_to(unit.job.run_root).as_posix(),
                {"job": "job_profile_data", "unit": unit.unit_id, "parser_identity": PARSER_IDENTITY,
                 "normalizer_identity": NORMALIZER_IDENTITY, "mapping_identity": MAPPING_IDENTITY,
                 "semantics": SEMANTICS}, tuple(value["gaps"]), shard_id))
        manifest_path = _job_output_file(unit.job, PROFILE_DATA_HANDOFF, "index-manifest.json")
        write_manifest(manifest_path, run_id=_job_run_id(unit.job), target_snapshot=unit.job.source_fingerprint,
                       target_root=getattr(unit.job, "target_root", None) or getattr(unit.job, "repository_root", None) or Path(),
                       indexes=(*existing, *current), upstream_manifests=(upstream_identity,))
        load_verified_manifest(unit.job.run_root, manifest_path, file_sha256(manifest_path))
        gaps = list(dict.fromkeys([*loaded.get("gaps", ()), *normalized["gaps"]]))
        return {"indexes": [asdict(item) for item in current], "index_manifest": _artifact(unit, manifest_path),
                "gaps": gaps}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        normalized = unit.output("normalize.profile_data")
        indexed = unit.output("index.profile_data")
        gaps = list(dict.fromkeys([*loaded.get("gaps", ()), *normalized["gaps"]]))
        document = {"schema": PROFILE_DATA_HANDOFF_SCHEMA,
                    "source_fingerprint": unit.job.source_fingerprint,
                    "upstream_handoff_sha256": loaded["upstream_handoffs"],
                    "parser_identity": PARSER_IDENTITY, "normalizer_identity": NORMALIZER_IDENTITY,
                    "mapping_identity": MAPPING_IDENTITY, "semantics": SEMANTICS,
                    "interpretation": normalized["interpretation"], "build_units": normalized["units"],
                    "gaps": gaps, "index_manifest": indexed["index_manifest"]}
        path = _job_write_json(unit.job, PROFILE_DATA_HANDOFF, "accepted-profile-data.json", document)
        artifact = _artifact(unit, path)
        for gap in gaps:
            _job_record_gap(unit.job, {"code": "profile_data_gap", "message": str(gap)}, unit_id=unit.unit_id)
        return {"schema": PROFILE_DATA_HANDOFF_SCHEMA, "artifact": artifact,
                "index_manifest": indexed["index_manifest"], "item_count": sum(
                    len(value["rows"]) for value in normalized["units"]), "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else
                                   "SUCCEEDED" if normalized["units"] else "NOT_APPLICABLE"}

    units = (
        Unit("load.accepted_inputs", load),
        Unit("normalize.profile_data", normalize, ("load.accepted_inputs",)),
        Unit("index.profile_data", index, ("load.accepted_inputs", "normalize.profile_data")),
        Unit("acceptance.publish_handoff", publish,
             ("load.accepted_inputs", "normalize.profile_data", "index.profile_data")),
    )
    implementation = None
    return Job("job_profile_data", "profile_data", UnitExecutor(units).execute,
               input_validators=(_validate_config,), schema_identity=PROFILE_DATA_HANDOFF_SCHEMA,
               implementation_identity=implementation, validation_identity=implementation,
               units=units, produces=PRODUCES,
        strict_gaps=False, consumes=CONSUMES,
               target_access=TargetAccess.CHECKOUT,
               schedule_after=("job_artifact_indexing",))


def load_accepted_profile_data(run_root: Path) -> Mapping[str, Any]:
    """Load and integrity-check the accepted profile document and its immutable index manifest."""
    root = Path(run_root)
    summary_inputs = [
        item for item in resolve_artifact_inputs(root, replace(PROFILE_DATA_HANDOFF, optional=True))
        if item.path.name != "index-manifest.json"
    ]
    if summary_inputs:
        summary_path = summary_inputs[-1].path
        handoff_sha = file_sha256(summary_path)
        document = json.loads(summary_path.read_text(encoding="utf-8"))
        manifest = document.get("index_manifest")
        if not isinstance(manifest, Mapping):
            raise ProfileIntegrityError("profile-data publication is unavailable")
    else:
        pointer = accepted_handoff(root, "job_profile_data")
        if pointer is None:
            raise ProfileIntegrityError("accepted job_profile_data handoff is required")
        handoff, handoff_sha = pointer.handoff, pointer.sha256
        published = handoff.get("outputs", {}).get("acceptance.publish_handoff", {})
        identity = published.get("artifact") if isinstance(published, Mapping) else None
        manifest = published.get("index_manifest") if isinstance(published, Mapping) else None
        if not isinstance(identity, Mapping) or not isinstance(manifest, Mapping):
            raise ProfileIntegrityError("profile-data publication is unavailable")
        artifacts = handoff.get("artifacts", ())
        for expected in (identity, manifest):
            if not any(item.get("path") == expected.get("path") and item.get("sha256") == expected.get("sha256")
                       for item in artifacts if isinstance(item, Mapping)):
                raise ProfileIntegrityError("profile-data publication is not bound to its handoff")
        document = json.loads(_safe_file(root, identity, "profile-data handoff").read_text(encoding="utf-8"))
    if document.get("schema") != PROFILE_DATA_HANDOFF_SCHEMA or document.get("semantics") != SEMANTICS:
        raise ProfileIntegrityError("profile-data handoff schema or semantics is unsupported")
    load_verified_manifest(root, _safe_file(root, manifest, "profile-data manifest"),
                           str(manifest["sha256"]))
    return {**document, "handoff_sha256": handoff_sha}
