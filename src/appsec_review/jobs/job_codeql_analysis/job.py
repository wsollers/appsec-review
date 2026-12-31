from __future__ import annotations

from appsec_review.interchange import bounded_gap_messages

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from dataclasses import asdict, replace
import functools
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
from urllib.parse import unquote, urlparse
import threading
from typing import Any, NoReturn

import appsec_review.applicability as applicability_contract
from appsec_review.applicability import (
    ApplicabilityAction, ProcessingDisposition, decision_from_mapping, finalize_processing,
    resolved_configuration_identity,
)
from appsec_review.container_runtime.identity import application_runtime_user, grant_runtime_user
from appsec_review.container_runtime.project_images import derived_base_image_id
import inspect
import os
import stat
import time
from appsec_review.codeql import (
    CodeQLExecutor, CodeQLImageResolver, SarifBoundsError, SarifFormatError, load_sarif, reduce_sarif, reduction_gap)
from appsec_review.application_paths import application_asset
from appsec_review.codeql import execution_metrics, query_policy, query_runner, source_only_runner
from appsec_review.codeql.windows_runtime import windows_image
from appsec_review.codeql.runtime import (
    CodeQLExecutor as _RuntimeCodeQLExecutor,
    CodeQLImage, EXPORT_MANIFEST_NAME, EXPORT_MANIFEST_SCHEMA, GraphExportFormatError,
    GraphExportIntegrityError,
    RUNNER_CONTAINER_PATH,
    action_resources, action_timeout, batch_export_timeout_seconds, compile_cache_volume,
    graph_compile_arguments, graph_export_arguments, load_asset_lock,
    load_graph_exports,
)
from appsec_review.container_runtime.build_executor import Runner, _run as _default_container_runner
from appsec_review.config import CodeQLAnalysisSettings, CodeQLExportSettings
from appsec_review.config.assurance import ReviewPolicy
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB, CODEQL_CACHE_INITIALIZATION, CODEQL_DATABASE,
    CODEQL_GRAPH_EXPORT, CODEQL_OBSERVATIONS, CODEQL_PLAN_AND_SUMMARY, CODEQL_PREDECESSOR_IMPORT,
)
from appsec_review.runtime.artifacts import Artifact, sanitize_instance_slug
from appsec_review.provenance import (
    artifact_reference, common_metadata, retain_native_output, select_native,
    validate_observation_provenance,
)
from appsec_review.jobs.cataloging import SCM_DIRECTORIES, is_perforce_client_path, source_fingerprint
from appsec_review.jobs.job_evidence_collection.job import load_target_catalog
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.atomic import copy_file
from appsec_review.codeql.scheduler import ready_scopes
from appsec_review.observability.spans import operation_span
from appsec_review.runtime.resources import ImagePreparationUnavailable, Reservation, ResourceAdmission
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.configuration import configuration_snapshot

from . import batch_export, source_coverage
from .planning import (
    SOURCE_ONLY_LIMITATION, CodeQLPlan, CodeQLScope, build_codeql_plan, codeql_language_for_path,
    export_lock_mismatches, plan_graph_exports, replay_commands, source_only_csharp_scope,
)
from appsec_review import seeding
from .sarif import (
    NORMALIZER_IDENTITY, AcceptedSources, is_outside_target, map_location, normalize_sarif, outside_target_gap,
    scope_first_party)
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
PRODUCES: tuple[Artifact, ...] = (
    CODEQL_DATABASE, CODEQL_PREDECESSOR_IMPORT, CODEQL_GRAPH_EXPORT,
    CODEQL_OBSERVATIONS, CODEQL_PLAN_AND_SUMMARY, CODEQL_CACHE_INITIALIZATION,
)
_UPSTREAM_JOBS = (
    "job_review_intake", "job_target_catalog", "job_target_analysis_plan",
    "job_project_build", "job_language_build",
    "job_artifact_indexing", "job_evidence_collection", "job_tree_sitter_ast",
    "job_cpp_compiled_analysis", "job_cpp_symbol_index",
)
CONSUMES: tuple[Artifact, ...] = tuple(a for j in _UPSTREAM_JOBS for a in ARTIFACTS_BY_JOB[j])
SCHEDULE_AFTER = (
    "job_language_build", "job_artifact_indexing",
    "job_cpp_compiled_analysis", "job_cpp_symbol_index",
    "job_evidence_collection", "job_tree_sitter_ast",
)


SCHEMA = "appsec-review/codeql-analysis-handoff/1"
DATABASE_CHECKPOINT_SCHEMA = "appsec-review/codeql-database-checkpoint/4"
QUERY_CHECKPOINT_SCHEMA = "appsec-review/codeql-query-checkpoint/3"
UNBOUNDED_SARIF_NAME = "results.unbounded.sarif"
EXPORT_CHECKPOINT_SCHEMA = "appsec-review/codeql-export-checkpoint/2"
GRAPH_EXPORTS_SCHEMA = "appsec-review/codeql-graph-exports/1"
_RUNNER = ("containers", "tools", "codeql", "codeql_runner.py")
_ASSET_LOCK = ("containers", "tools", "codeql", "assets.lock.json")
SCOPE_FILE, SEEDS_FILE = "scope.csv", "seeds.csv"
DEFAULT_CODEQL_SEED_LIMIT = 400
_SEED_CANDIDATE_SCAN_CEILING = 100_000
THIRD_PARTY_CODEQL_DIR_SEGMENTS: frozenset[str] = frozenset({
    "third_party",
    "third-party",
    "thirdparty",
    "3rdparty",
    "3rd_party",
    "3rd-party",
    "vendor",
    "vendors",
    "vendored",
    "external",
    "externals",
    "extern",
    "deps",
    "_deps",
    "node_modules",
    "bower_components",
    "vcpkg_installed",
    "subprojects",
    "submodules",
})
_TEST_CODEQL_DIR_SEGMENTS: frozenset[str] = frozenset({
    "test",
    "tests",
    "__tests__",
    "testing",
    "unittests",
    "unit_tests",
    "integration_tests",
    "spec",
    "specs",
    "testdata",
})
_CAMEL_CASE_TEST_FILE_RE = re.compile(r"(?:^|[A-Za-z0-9_])Tests?\.[^.]+$")


def _normalize_codeql_candidate_path(raw_path: str | None) -> tuple[tuple[str, ...], bool]:
    if not raw_path:
        return (), False
    raw = str(raw_path).strip()
    if not raw:
        return (), False
    if "://" in raw or raw.startswith("file:"):
        try:
            parsed = urlparse(raw)
        except ValueError:
            return (), False
        if parsed.scheme not in {"", "file"} or parsed.netloc:
            return (), False
        raw = unquote(parsed.path)
    raw = raw.replace("\\", "/")
    trailing_slash = raw.endswith("/")
    for prefix in (
        "/C:/scratch/workspace/",
        "C:/scratch/workspace/",
        "/scratch/workspace/",
        "scratch/workspace/",
        "/workspace/",
        "workspace/",
        "/target/source/",
        "/scratch/source/",
        "/target/",
        "/scratch/",
    ):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.lstrip("/")
    if raw.lower().startswith("@generated/"):
        gen_parts = [seg for seg in raw.split("/") if seg and seg != "."]
        raw = "/".join(gen_parts[2:] if len(gen_parts) >= 3 else gen_parts[1:])
    parts = tuple(seg for seg in raw.split("/") if seg and seg != ".")
    if ".." in parts:
        return (), False
    return parts, trailing_slash


def is_third_party_codeql_path(raw_path: str | None) -> bool:
    """Return True when ``raw_path`` lies under a third-party, vendor, external, or node_modules tree."""
    parts, trailing_slash = _normalize_codeql_candidate_path(raw_path)
    if not parts:
        return False
    dir_parts = parts if trailing_slash else parts[:-1]
    return any(seg.lower() in THIRD_PARTY_CODEQL_DIR_SEGMENTS for seg in dir_parts)


def is_test_codeql_path(raw_path: str | None) -> bool:
    """Return True when ``raw_path`` is a test directory or test file (``*_test.*``, ``*Test.*``, ``test_*``)."""
    parts, trailing_slash = _normalize_codeql_candidate_path(raw_path)
    if not parts:
        return False
    dir_parts = parts if trailing_slash else parts[:-1]
    if any(seg.lower() in _TEST_CODEQL_DIR_SEGMENTS for seg in dir_parts):
        return True
    if trailing_slash:
        return False
    name = parts[-1]
    lower_name = name.lower()
    stem = PurePosixPath(lower_name).stem
    base_stem = lower_name.split(".", 1)[0]
    if stem.startswith("test_") or base_stem.startswith("test_"):
        return True
    if stem.endswith(("_test", "_tests", "-test", "-tests")) or base_stem.endswith(("_test", "_tests", "-test", "-tests")):
        return True
    if any(tok in lower_name for tok in (".test.", ".spec.", "_test.", "_tests.", "-test.", "-tests.")):
        return True
    if _CAMEL_CASE_TEST_FILE_RE.search(name):
        return True
    return False


def codeql_seed_path_tier(raw_path: str | None) -> int:
    """Priority tier for CodeQL seed selection: 0 = 1P non-test production, 1 = test, 2 = third-party/vendor."""
    if is_third_party_codeql_path(raw_path):
        return seeding.PATH_TIER_VENDORED
    if is_test_codeql_path(raw_path):
        return seeding.PATH_TIER_TEST
    return seeding.PATH_TIER_FIRST_PARTY


def _effective_seed_limit(export: Any) -> int:
    raw = getattr(export, "seed_limit", None)
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1:
        return raw
    return DEFAULT_CODEQL_SEED_LIMIT


def select_codeql_seeds(
    seeds: Iterable[seeding.Seed],
    *,
    seed_limit: int = DEFAULT_CODEQL_SEED_LIMIT,
) -> tuple[tuple[seeding.Seed, ...], int]:
    """Select up to ``seed_limit`` seeds: non-test 1P production first, then severity, shared across folders."""
    if seed_limit < 1:
        raise ValueError("seed_limit must be a positive integer")
    deduped: dict[tuple[str, int, int], seeding.Seed] = {}
    for seed in seeds:
        existing = deduped.get(seed.key)
        if existing is None or (seed.rank, seed.sources) < (existing.rank, existing.sources):
            deduped[seed.key] = seed
    ranked = seeding.selection_order(
        deduped.values(),
        span=lambda item: item.key,
        priority=lambda item: (codeql_seed_path_tier(item.path), item.rank),
    )
    kept = ranked[:seed_limit]
    chosen = tuple(sorted(kept, key=lambda item: item.key))
    return chosen, len(ranked) - len(kept)


def _primary_codeql_observation_paths(record: Mapping[str, Any]) -> tuple[str, ...]:
    candidates: list[str] = []

    def _add_loc_mapping(loc: Mapping[str, Any]) -> None:
        loc_path = loc.get("path")
        if isinstance(loc_path, str) and loc_path.strip():
            candidates.append(loc_path)
            return
        for container_key in ("producer_location", "physicalLocation"):
            phys = loc.get(container_key)
            if isinstance(phys, Mapping):
                art = phys.get("artifactLocation")
                uri = art.get("uri") if isinstance(art, Mapping) else None
                if isinstance(uri, str) and uri.strip():
                    candidates.append(uri)

    loc = record.get("location")
    if isinstance(loc, Mapping):
        _add_loc_mapping(loc)
    for key in ("target_path", "path", "file"):
        val = record.get(key)
        if isinstance(val, str) and val.strip():
            candidates.append(val)
    if not candidates:
        locs = record.get("locations")
        if not isinstance(locs, Sequence) or isinstance(locs, (str, bytes)):
            payload = record.get("payload")
            locs = payload.get("locations") if isinstance(payload, Mapping) else None
        if isinstance(locs, Sequence) and not isinstance(locs, (str, bytes)) and locs:
            first_loc = locs[0]
            if isinstance(first_loc, Mapping):
                _add_loc_mapping(first_loc)
    return tuple(candidates)


def filter_first_party_codeql_observations(
    records: Sequence[Mapping[str, Any]],
) -> tuple[list[Mapping[str, Any]], int]:
    """Filter out CodeQL SARIF/observation findings whose primary path is under third_party/vendor/external/node_modules."""
    kept: list[Mapping[str, Any]] = []
    dropped = 0
    for rec in records:
        if not isinstance(rec, Mapping):
            continue
        primary_paths = _primary_codeql_observation_paths(rec)
        if any(is_third_party_codeql_path(path) for path in primary_paths):
            dropped += 1
            continue
        kept.append(rec)
    return kept, dropped


class FrameworkIntegrityError(ValueError):
    """A changed accepted identity or run-owned CodeQL artifact; publication must stop."""


def _settings(unit: UnitContext) -> CodeQLAnalysisSettings:
    value = unit.job.config.typed_settings
    if not isinstance(value, CodeQLAnalysisSettings):
        raise ValueError("typed CodeQL analysis settings are required")
    return value


def _policy(unit: UnitContext) -> ReviewPolicy:
    return getattr(unit.job, "review_policy", ReviewPolicy())


def _release_projection(unit: UnitContext, *components: str) -> dict[str, str | None]:
    releases = _policy(unit).releases.values
    return {component: releases.get(component) for component in components}


def _query_material(profile: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in profile.items()
            if not key.endswith("_sha256") and key not in {"file_count"}}


def _eligible_checkpoint(unit: UnitContext, path: Path, identity: str, schema: str,
                         *components: str) -> Mapping[str, Any] | None:
    with operation_span(unit.job.events, "codeql.cache_lookup", unit_id=unit.unit_id):
        allowed, reason = _policy(unit).releases.require(*components)
        result = _checkpoint(path, identity, schema) if allowed else None
        if allowed and result is None:
            reason = "missing" if not path.exists() else "identity_changed_or_incomplete"
        unit.job.events.write("CACHE_LOOKUP_COMPLETED", action_schema=schema,
                              outcome="candidate" if result is not None else "miss", reason=reason)
        return result


def _artifact(run_root: Path, path: Path) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if run_root.resolve() not in resolved.parents or resolved.is_symlink():
        raise FrameworkIntegrityError("CodeQL artifact escaped the run")
    return {"path": resolved.relative_to(run_root.resolve()).as_posix(),
            "sha256": file_sha256(resolved), "size_bytes": resolved.stat().st_size}


def _json_artifact(run_root: Path, path: Path, value: Mapping[str, Any]) -> dict[str, Any]:
    atomic_json(path, dict(value))
    return _artifact(run_root, path)


def _safe_json(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    path = (run_root / str(identity.get("path", ""))).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
        raise FrameworkIntegrityError("CodeQL input artifact is unavailable or escaped the run")
    if file_sha256(path) != identity.get("sha256"):
        raise FrameworkIntegrityError("CodeQL input artifact identity changed")
    return json.loads(path.read_text(encoding="utf-8"))


def _job_output_dir(job_ctx: Any, artifact: Artifact, *, instance: str | None = None) -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact, instance=instance)
    base = Path(getattr(job_ctx, "attempt_root", Path(job_ctx.run_root) / "jobs" / "job_codeql_analysis" / (instance or "default") / "attempt_0001"))
    if instance and instance != "default":
        base = Path(job_ctx.run_root) / "jobs" / "job_codeql_analysis" / instance / base.name
    out = base / "out" / artifact.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def _job_output_file(job_ctx: Any, artifact: Artifact, filename: str, *, instance: str | None = None) -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact, filename, instance=instance)
    return _job_output_dir(job_ctx, artifact, instance=instance) / filename


def _scope_scratch_root(unit: UnitContext, scope_id: str) -> Path:
    slug = sanitize_instance_slug(scope_id)
    unit_root = getattr(unit, "unit_root", None)
    if isinstance(unit_root, Path):
        return unit_root / "scopes" / slug
    return Path(unit.job.attempt_root) / "scopes" / slug


def _copy_directory_files(source_dir: Path, dest_dir: Path, *, hardlink: bool = False) -> None:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for item in sorted(source_dir.rglob("*")):
        if item.is_symlink():
            raise FrameworkIntegrityError(f"CodeQL directory contains an unsupported symlink: {item}")
        target = dest_dir / item.relative_to(source_dir)
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            if hardlink:
                try:
                    os.link(item, target)
                    continue
                except OSError:
                    pass
            copy_file(item, target)


def _resolve_scope_database_dir(unit: UnitContext, scope: CodeQLScope, database: Mapping[str, Any] | None = None) -> Path:
    run_root = unit.job.run_root
    if isinstance(database, Mapping) and isinstance(database.get("database_dir"), str) and database["database_dir"]:
        candidate = (run_root / str(database["database_dir"])).resolve()
        if run_root.resolve() in candidate.parents and candidate.is_dir() and not candidate.is_symlink():
            return candidate
    published = _job_output_dir(unit.job, CODEQL_DATABASE, instance=sanitize_instance_slug(scope.scope_id)) / "database"
    if published.is_dir() and not published.is_symlink():
        return published
    for fb in (
        run_root / "data" / "codeql" / "attempts" / str(getattr(unit.job, "attempt_id", "attempt_0001")) / "scopes" / scope.scope_id / "database",
        run_root / "data" / "codeql" / "scopes" / scope.scope_id / "database",
    ):
        if fb.is_dir() and not fb.is_symlink():
            return fb
    raise FrameworkIntegrityError(f"CodeQL database directory is unavailable for scope {scope.scope_id!r}")


def _accepted_handoff_identity(run_root: Path, job_id: str) -> Mapping[str, str]:
    accepted = accepted_handoff(run_root, job_id)
    if accepted is None:
        raise FrameworkIntegrityError(f"accepted {job_id} handoff is required")
    p = (run_root / accepted.path).resolve()
    return {"path": accepted.path, "sha256": file_sha256(p) if p.is_file() else accepted.sha256}


def _optional_accepted_handoff_identity(run_root: Path, job_id: str) -> Mapping[str, str] | None:
    accepted = accepted_handoff(run_root, job_id)
    if accepted is None:
        return None
    p = (run_root / accepted.path).resolve()
    return {"path": accepted.path, "sha256": file_sha256(p) if p.is_file() else accepted.sha256}


def _accepted_index_manifests(run_root: Path, identity: Mapping[str, str], *, job_id: str | None = None) -> tuple[Mapping[str, str], ...]:
    acc = accepted_handoff(run_root, job_id) if job_id is not None else None
    handoff: Mapping[str, Any] = acc.handoff if acc is not None else _safe_json(run_root, identity)
    values: list[Mapping[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for output in handoff.get("outputs", {}).values():
        manifest = output.get("index_manifest") if isinstance(output, Mapping) else None
        if not isinstance(manifest, Mapping):
            continue
        normalized = {"path": str(manifest.get("path", "")), "sha256": str(manifest.get("sha256", ""))}
        key = (normalized["path"], normalized["sha256"])
        if key in seen:
            continue
        seen.add(key)
        path = (run_root / normalized["path"]).resolve()
        if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
            raise FrameworkIntegrityError("accepted upstream index manifest escaped the run")
        load_verified_manifest(run_root, path, normalized["sha256"])
        values.append(normalized)
    return tuple(values)


_EXTERNAL_SCOPE_KEYS = frozenset({
    "external_database_id",
    "external_database_path",
    "external_source_prefix",
    "external_min_compiled_files",
})
_EXTERNAL_YML_MAX_BYTES = 64 * 1024


def _scope_from(value: Mapping[str, Any]) -> CodeQLScope:
    allowed = set(CodeQLScope.__dataclass_fields__)
    filtered = {key: val for key, val in value.items() if key in allowed}
    return CodeQLScope(**{**filtered, "source_languages": tuple(value["source_languages"]),
                          "files": tuple(value["files"])})


def _yaml_top_scalar(text: str, key: str) -> str | None:
    pattern = re.compile(rf"^{re.escape(key)}\s*:\s*(.+?)\s*$")
    for line in text.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        raw_val = match.group(1).strip()
        if len(raw_val) >= 2 and raw_val[0] == "'" and raw_val[-1] == "'":
            return raw_val[1:-1].replace("''", "'")
        if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
            return raw_val[1:-1].replace("\\\\", "\\").replace('\\"', '"')
        return re.sub(r"\s+#.*$", "", raw_val).strip()
    return None


def _inspect_external_database(
    repository_root: Path,
    external_path: str | None,
    *,
    run_root: Path | None = None,
    language: str | None = None,
    file_limit: int = 0,
    bytes_limit: int = 0,
) -> tuple[Path, dict[str, Any]]:
    if (
        not isinstance(external_path, str)
        or not external_path.strip()
        or "\\" in external_path
        or "\0" in external_path
    ):
        raise FrameworkIntegrityError("CodeQL external database path is invalid")
    if external_path.startswith("run:"):
        if run_root is None:
            raise FrameworkIntegrityError("CodeQL run-captured database requires an active run_root")
        rel = PurePosixPath(external_path.removeprefix("run:"))
        if rel.is_absolute() or ".." in rel.parts or len(rel.parts) < 3 or rel.parts[0] != "jobs":
            raise FrameworkIntegrityError(
                f"CodeQL run-captured database path must stay under jobs/: {external_path!r}"
            )
        base_root = Path(run_root)
        jobs_dir = base_root / "jobs"
        if jobs_dir.is_symlink() or not jobs_dir.is_dir():
            raise FrameworkIntegrityError("CodeQL run jobs/ directory is unavailable or symbolic")
        resolved_bound = jobs_dir.resolve()
        cursor = base_root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink() and part != "current":
                raise FrameworkIntegrityError(
                    f"CodeQL run-captured database path traverses an unexpected symlink: {external_path!r}"
                )
        if not cursor.exists() or not cursor.is_dir():
            raise FrameworkIntegrityError(
                f"CodeQL run-captured database directory is unavailable: {external_path!r}"
            )
        resolved_db = cursor.resolve()
        if resolved_bound not in resolved_db.parents or not resolved_db.is_dir() or resolved_db.is_symlink():
            raise FrameworkIntegrityError(
                f"CodeQL run-captured database escaped jobs/: {external_path!r}"
            )
    else:
        rel = PurePosixPath(external_path)
        if rel.is_absolute() or ".." in rel.parts or len(rel.parts) < 2 or rel.parts[0] != "data":
            raise FrameworkIntegrityError(
                f"CodeQL external database path must stay under data/: {external_path!r}"
            )
        repo_root = Path(repository_root)
        data_dir = repo_root / "data"
        if data_dir.is_symlink() or not data_dir.is_dir():
            raise FrameworkIntegrityError("CodeQL repository data/ directory is unavailable or symbolic")
        resolved_data = data_dir.resolve()
        cursor = repo_root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise FrameworkIntegrityError(
                    f"CodeQL external database path traverses a symlink: {external_path!r}"
                )
        if not cursor.exists() or not cursor.is_dir():
            raise FrameworkIntegrityError(
                f"CodeQL external database directory is unavailable: {external_path!r}"
            )
        resolved_db = cursor.resolve()
        if resolved_data not in resolved_db.parents or not resolved_db.is_dir() or resolved_db.is_symlink():
            raise FrameworkIntegrityError(
                f"CodeQL external database escaped data/: {external_path!r}"
            )

    file_count = 0
    total_bytes = 0
    hashed_files: dict[str, str] = {}

    def _visit(directory: Path, depth: int = 0) -> None:
        nonlocal file_count, total_bytes
        if depth > 128:
            raise FrameworkIntegrityError("CodeQL external database directory nesting exceeds bound")
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                entry_path = Path(entry.path)
                rel_posix = entry_path.relative_to(resolved_db).as_posix()
                if entry.is_symlink():
                    raise FrameworkIntegrityError(
                        f"CodeQL external database contains an unsupported symlink: {rel_posix!r}"
                    )
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    _visit(entry_path, depth + 1)
                elif stat.S_ISREG(st.st_mode):
                    file_count += 1
                    if file_limit > 0 and file_count > file_limit:
                        raise FrameworkIntegrityError(
                            "CodeQL external database exceeds configured database_file_limit"
                        )
                    total_bytes += st.st_size
                    if bytes_limit > 0 and total_bytes > bytes_limit:
                        raise FrameworkIntegrityError(
                            "CodeQL external database exceeds configured database_bytes_limit"
                        )
                    top_part = PurePosixPath(rel_posix).parts[0]
                    if (
                        rel_posix in {"codeql-database.yml", "src.zip", "external-codeql-manifest.json"}
                        or top_part.startswith("db-")
                    ):
                        with entry_path.open("rb") as stream:
                            hashed_files[rel_posix] = hashlib.file_digest(stream, "sha256").hexdigest()
                else:
                    raise FrameworkIntegrityError(
                        f"CodeQL external database contains a non-regular file: {rel_posix!r}"
                    )

    _visit(resolved_db)
    yml_path = resolved_db / "codeql-database.yml"
    if "codeql-database.yml" not in hashed_files or yml_path.stat().st_size >= _EXTERNAL_YML_MAX_BYTES:
        raise FrameworkIntegrityError("CodeQL external database is missing a valid codeql-database.yml")
    try:
        yml_text = yml_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise FrameworkIntegrityError("CodeQL external database metadata is unreadable") from exc
    in_progress = _yaml_top_scalar(yml_text, "inProgress")
    if in_progress is not None and in_progress.lower() == "true":
        raise FrameworkIntegrityError("CodeQL external database is incomplete (inProgress: true)")
    finalised_val = _yaml_top_scalar(yml_text, "finalised")
    finalized_val = _yaml_top_scalar(yml_text, "finalized")
    if (
        finalised_val is not None
        and finalized_val is not None
        and finalised_val.lower() != finalized_val.lower()
    ):
        raise FrameworkIntegrityError(
            "CodeQL external database has conflicting finalised/finalized metadata"
        )
    effective_final = finalised_val if finalised_val is not None else finalized_val
    if effective_final is None or effective_final.lower() != "true":
        raise FrameworkIntegrityError(
            f"CodeQL external database is not finalized (finalised/finalized={effective_final!r})"
        )
    primary_language = _yaml_top_scalar(yml_text, "primaryLanguage")
    if language is not None and primary_language is not None and primary_language != language:
        raise FrameworkIntegrityError(
            f"CodeQL external database primaryLanguage {primary_language!r} does not match {language!r}"
        )
    if "src.zip" not in hashed_files:
        raise FrameworkIntegrityError("CodeQL external database is missing src.zip")
    manifest = {
        "schema": "appsec-review/external-codeql-database-tree/1",
        "file_count": file_count,
        "size_bytes": total_bytes,
        "hashed_file_count": len(hashed_files),
        "tree_sha256": hashlib.sha256(canonical_json(hashed_files)).hexdigest(),
        "source_location_prefix": source_coverage.database_source_location_prefix(resolved_db),
    }
    return resolved_db, manifest


def external_input_identity(_target: Path | None, run_root: Path, repository_root: Path) -> str:
    resolved_cfg = Path(run_root) / "data" / "configuration" / "resolved.json"
    raw_entries: Sequence[Any] = ()
    if resolved_cfg.is_file() and not resolved_cfg.is_symlink():
        try:
            doc = json.loads(resolved_cfg.read_text(encoding="utf-8"))
            job_settings = ((doc.get("jobs") or {}).get("job_codeql_analysis") or {}).get("settings") or {}
            ext_list = job_settings.get("external_databases")
            if isinstance(ext_list, list):
                raw_entries = ext_list
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raw_entries = ()
    records: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, Mapping):
            continue
        lang = str(item.get("language") or "")
        path = str(item.get("path") or "")
        db_id = str(item.get("id") or f"{lang}-{idx + 1}")
        try:
            _, manifest = _inspect_external_database(repository_root, path, language=lang or None)
            records.append({
                "id": db_id,
                "language": lang,
                "path": path,
                "status": "available",
                "tree_sha256": manifest["tree_sha256"],
            })
        except FrameworkIntegrityError as exc:
            records.append({
                "id": db_id,
                "language": lang,
                "path": path,
                "status": "unavailable",
                "reason": str(exc),
            })
    return hashlib.sha256(canonical_json({
        "schema": "appsec-review/codeql-external-inputs/1",
        "external_databases": records,
    })).hexdigest()


def _plan_from(unit: UnitContext) -> CodeQLPlan:
    value = _safe_json(unit.job.run_root, unit.output("plan.inventory")["plan"])
    return CodeQLPlan(value["schema"], value["source_fingerprint"],
                      tuple(value["extractor_inventory"]),
                      tuple(_scope_from(item) for item in value["scopes"]),
                      tuple(value.get("gaps", ())), tuple(value.get("non_applicable", ())),
                      tuple(value.get("decisions", ())),
                      tuple(value.get("subsumed_scopes", ())),
                      tuple(value.get("source_fallbacks", ())))


def _source_only_csharp(scope: CodeQLScope) -> bool:
    return scope.language == "csharp" and scope.mode == "none"


# What a source-only C# step may report as a gap besides a non-zero exit or a timeout: results that are
# malformed or over the configured limits. Any other error, known or not, stops the review.
_MALFORMED_RESULTS = (json.JSONDecodeError, UnicodeDecodeError, SarifBoundsError, SarifFormatError)
_MALFORMED_EXPORT = (json.JSONDecodeError, UnicodeDecodeError, GraphExportFormatError)


def _stop_for_custody(message: str, action: str) -> NoReturn:
    safety.fail(message, action=action)
    raise FrameworkIntegrityError(message)


def _refuse_linked(action: str, *paths: Path) -> None:
    """Stop when a tool left a link where its result belongs; reading on would report it as nothing found."""
    linked = next((path.name for path in paths if path.is_symlink()), None)
    if linked is not None:
        _stop_for_custody(f"CodeQL output {linked} is a link", action)


def _refuse_replaced_database(database: Path, action: str) -> None:
    archive = database / source_coverage.ARCHIVE_NAME
    _refuse_linked(action, database, archive)
    if archive.exists() and not archive.is_file():
        _stop_for_custody(f"CodeQL output {archive.name} is not a regular file", action)


def _replay_has_fallback(scope: CodeQLScope, settings: CodeQLAnalysisSettings) -> bool:
    """Whether a failed build replay of this scope is followed by source-only extraction of its files."""
    return (scope.language == "csharp" and scope.mode == "manual"
            and bool(getattr(settings, "csharp_source_fallback", False)))


def _captured_nothing(scope: CodeQLScope, settings: CodeQLAnalysisSettings, coverage: Mapping[str, Any]) -> bool:
    """Whether the database holds none of the files it should.

    A C# receipt may name no compiled file. Its replay is then judged by the scope's own files, because
    they still have source-only extraction to go to.
    """
    return (coverage["status"] == source_coverage.MISSING
            or _replay_has_fallback(scope, settings) and coverage.get("scope_files_in_database") == 0)


def _gap_on_failure(allowed: bool) -> dict[str, bool]:
    return {"failure_is_gap": True} if allowed else {}


def _csharp_source_runtime(unit: UnitContext, settings: CodeQLAnalysisSettings,
                           files: Iterable[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """Name the image for source-only C# extraction, or why there is none; ``None`` when it is off.

    The C# extractor needs the ``dotnet`` command. The Windows analysis image has it; the Linux CodeQL
    source image does not, so a host without the Windows image uses the run's .NET build image.
    """
    if (not getattr(settings, "csharp_source_fallback", False)
            or not any(PurePosixPath(str(item["path"])).suffix.lower() == ".cs" for item in files)):
        return None
    if _windows_enabled(settings):
        windows = settings.windows_analysis
        return {"image": {"image_tag": windows.docker_image, "image_id": windows.docker_image_id,
                          "user": settings.runtime_user}}
    # A frozen configuration that changed or cannot be read is an error of the run, not a missing image.
    document = configuration_snapshot(unit.job.run_root, unit.job.resolved_config_sha256).document
    try:
        profile = document["jobs"]["job_project_build"]["settings"]["profiles"]["dotnet"]
        image = {"image_tag": str(profile["tag"]), "image_id": str(profile["image_id"]),
                 "user": str(profile.get("user") or settings.runtime_user)}
    except (KeyError, TypeError):
        return {"unavailable": "this run has no pinned .NET build image"}
    try:
        CodeQLImageResolver(
            repository_root=unit.job.repository_root, metadata_root=unit.job.metadata_root,
            settings=settings, timeout_seconds=settings.database_timeout_seconds,
            output_bytes=settings.output_bytes, releases=_policy(unit).releases,
        ).declared_identity(build_image_id=image["image_id"], runtime_user=image["user"])
    except ValueError as exc:
        return {"unavailable": f"the .NET build image has no usable CodeQL runtime ({exc})"}
    return {"image": image}


def _receipt_map(unit: UnitContext) -> Mapping[str, Mapping[str, Any]]:
    accepted = load_accepted_language_build(unit.job.run_root)
    if accepted.get("source_fingerprint") != unit.job.source_fingerprint:
        raise FrameworkIntegrityError("CodeQL language-build snapshot identity changed")
    values = {str(item.get("build_unit_id")): item for item in accepted.get("receipts", ())}
    if len(values) != len(accepted.get("receipts", ())):
        raise FrameworkIntegrityError("CodeQL language-build handoff contains duplicate units")
    return values


def _accepted_replay(unit: UnitContext, receipt: Mapping[str, Any]) -> Mapping[str, Any]:
    recipe, image = receipt.get("recipe"), receipt.get("image")
    if not isinstance(recipe, Mapping) or not isinstance(image, Mapping):
        raise FrameworkIntegrityError("accepted CodeQL build recipe or image is unavailable")
    accepted = replay_commands(receipt)
    if accepted is None:
        raise FrameworkIntegrityError("accepted CodeQL build command set is incomplete")
    commands, protected = [], []
    for ordinal, (command, role) in enumerate(accepted, 1):
        identity = command.get("protected_argv")
        if not isinstance(identity, Mapping):
            raise FrameworkIntegrityError("accepted CodeQL build command lacks protected argv")
        document = _safe_json(unit.job.run_root, identity)
        argv, environment = document.get("argv"), document.get("environment")
        if (document.get("schema") != "appsec-review/protected-build-command/2" or
                not isinstance(argv, list) or not argv or not isinstance(environment, Mapping)):
            raise FrameworkIntegrityError("accepted CodeQL protected build command is invalid")
        argv_sha = hashlib.sha256(canonical_json(argv)).hexdigest()
        if (argv_sha != command.get("argv_sha256") or
                document.get("working_directory") != command.get("working_directory") or
                command.get("image_id") != image.get("image_id")):
            raise FrameworkIntegrityError("accepted CodeQL build command identity mismatch")
        commands.append({"ordinal": ordinal, "argv": argv, "argv_sha256": argv_sha,
                         "working_directory": document["working_directory"],
                         "environment": dict(environment), "role": role})
        protected.append({"path": identity["path"], "sha256": identity["sha256"],
                          "argv_sha256": argv_sha})
    return {"schema": "appsec-review/codeql-build-replay/1", "commands": commands,
            "recipe_identity": receipt["recipe_identity"], "build_image_id": image["image_id"],
            "dependency_hashes": dict(image.get("dependency_hashes", {})),
            "protected_commands": protected}


def _verify_scope_sources(unit: UnitContext, scope: CodeQLScope) -> None:
    target = (unit.job.target_root or Path()).resolve(strict=True)
    for record in scope.files:
        logical = PurePosixPath(str(record["path"]))
        if logical.is_absolute() or ".." in logical.parts:
            raise FrameworkIntegrityError("CodeQL source mapping is invalid")
        source = (target / Path(*logical.parts)).resolve(strict=True)
        if target not in source.parents or not source.is_file() or source.is_symlink():
            raise FrameworkIntegrityError("CodeQL accepted source escaped the target")
        if file_sha256(source) != record["sha256"]:
            raise FrameworkIntegrityError("CodeQL accepted source identity changed")


def _copy_clean_target(unit: UnitContext, workspace: Path) -> None:
    target = (unit.job.target_root or Path()).resolve(strict=True)
    if workspace.exists():
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True)
    for path in sorted(target.rglob("*")):
        relative = path.relative_to(target)
        if any(part in SCM_DIRECTORIES for part in relative.parts) or is_perforce_client_path(target, relative):
            continue
        if path.is_symlink():
            raise FrameworkIntegrityError("CodeQL target contains an unsupported symlink")
        if path.is_file():
            destination = workspace / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            copy_file(path, destination)


def _make_workspace_accessible(workspace: Path, runtime_user: str, *, writable_files: bool = False) -> None:
    # Hand the tree to the analysis container's identity, owner-only. Source inputs stay immutable;
    # directories let that identity create traced build outputs.
    grant_runtime_user(workspace, runtime_user, recursive=True, writable_files=writable_files)


def _runtime_user(unit: UnitContext) -> str:
    return application_runtime_user(_settings(unit).runtime_user)


def _verify_workspace_scope(workspace: Path, scope: CodeQLScope) -> None:
    for record in scope.files:
        candidate = (workspace / Path(*PurePosixPath(str(record["path"])).parts)).resolve()
        if workspace.resolve() not in candidate.parents or not candidate.is_file() or candidate.is_symlink():
            raise FrameworkIntegrityError("CodeQL materialized scope is missing accepted source")
        if file_sha256(candidate) != record["sha256"]:
            raise FrameworkIntegrityError("CodeQL materialized scope source identity changed")


def _workspace_manifest_files(workspace: Path, manifest: Mapping[str, Any], *, file_limit: int | None = None,
                              allow_manifest_backed_symlinks: bool = False) -> dict[str, str]:
    expected = manifest.get("files")
    if (manifest.get("schema") != "appsec-review/build-workspace-manifest/1" or
            not isinstance(expected, Mapping) or (file_limit is not None and file_limit > 0 and len(expected) > file_limit)):
        raise FrameworkIntegrityError("CodeQL materialized environment manifest is invalid")
    expected_files = {str(path): str(digest) for path, digest in expected.items()}
    workspace_root = workspace.resolve(strict=True)
    actual: dict[str, str] = {}
    for path in sorted(workspace.rglob("*")):
        if path.is_symlink():
            relative = path.relative_to(workspace).as_posix()
            if not allow_manifest_backed_symlinks:
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains a symlink: {relative!r}")
            try:
                link_target = path.readlink()
            except (OSError, RuntimeError) as exc:
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains an invalid symlink: {relative!r}") from exc
            link_identity = f"{relative!r} -> {link_target.as_posix()!r}"
            container_dependency = (
                path.name == "node_modules" and
                relative not in expected_files and
                PurePosixPath(link_target.as_posix()) == PurePosixPath("/opt/project") / relative
            )
            if container_dependency:
                continue
            if link_target.is_absolute():
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains an unsafe symlink: {link_identity}")
            try:
                resolved = path.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains an invalid symlink: {link_identity}") from exc
            if (workspace_root not in resolved.parents or
                    resolved in path.absolute().parents or
                    not (resolved.is_file() or resolved.is_dir()) or resolved.is_symlink()):
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains an unsafe symlink: {link_identity}")
            resolved_relative = resolved.relative_to(workspace_root).as_posix()
            if resolved.is_dir():
                # npm workspace aliases are omitted, not traversed or copied. The full manifest
                # comparison below verifies their real files at the canonical workspace paths.
                if not any(name.startswith(resolved_relative + "/") for name in expected_files):
                    raise FrameworkIntegrityError(
                        f"CodeQL materialized environment contains an unpinned symlink: {link_identity}")
                continue
            if expected_files.get(resolved_relative) != file_sha256(resolved):
                raise FrameworkIntegrityError(
                    f"CodeQL materialized environment contains an unpinned symlink: {link_identity}")
            continue
        if not path.is_file():
            continue
        if file_limit is not None and file_limit > 0 and len(actual) >= file_limit:
            raise FrameworkIntegrityError("CodeQL materialized environment exceeds its file bound")
        actual[path.relative_to(workspace).as_posix()] = file_sha256(path)
    if actual != expected_files:
        raise FrameworkIntegrityError("CodeQL materialized environment identity changed")
    return expected_files


def _verify_workspace_manifest(workspace: Path, manifest: Mapping[str, Any], *, file_limit: int | None = None) -> None:
    _workspace_manifest_files(workspace, manifest, file_limit=file_limit)


def _stage_manifest_workspace(source: Path, workspace: Path, manifest: Mapping[str, Any],
                              *, file_limit: int | None = None) -> None:
    expected = _workspace_manifest_files(
        source, manifest, file_limit=file_limit, allow_manifest_backed_symlinks=True)
    if workspace.exists():
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True)
    source_root = source.resolve(strict=True)
    for relative, digest in sorted(expected.items()):
        logical = PurePosixPath(relative)
        if (logical.is_absolute() or logical.as_posix() != relative or ".." in logical.parts or
                any("\\" in part for part in logical.parts)):
            raise FrameworkIntegrityError("CodeQL materialized environment manifest is invalid")
        source_path = source / Path(*logical.parts)
        current = source
        for part in logical.parts:
            current /= part
            if current.is_symlink():
                raise FrameworkIntegrityError(
                    "CodeQL materialized environment manifest traverses a symlink")
        resolved = source_path.resolve(strict=True)
        if (source_root not in resolved.parents or not source_path.is_file() or
                file_sha256(source_path) != digest):
            raise FrameworkIntegrityError("CodeQL materialized environment identity changed")
        destination = workspace / Path(*logical.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        copy_file(source_path, destination)
    _verify_workspace_manifest(workspace, manifest, file_limit=file_limit)


def _stage_workspace(unit: UnitContext, scope: CodeQLScope,
                     receipt: Mapping[str, Any] | None, workspace: Path) -> None:
    _verify_scope_sources(unit, scope)
    if scope.language == "actions" or scope.mode == "manual" or receipt is None:
        _copy_clean_target(unit, workspace)
    else:
        if receipt is None:
            raise FrameworkIntegrityError("CodeQL source scope lacks an accepted environment")
        identity = receipt.get("workspace_manifest")
        workspace_value = receipt.get("workspace")
        if not isinstance(identity, Mapping) or not isinstance(workspace_value, str):
            raise FrameworkIntegrityError("CodeQL materialized environment identity is unavailable")
        manifest = _safe_json(unit.job.run_root, identity)
        source = (unit.job.run_root / workspace_value).resolve(strict=True)
        if unit.job.run_root.resolve() not in source.parents or not source.is_dir() or source.is_symlink():
            raise FrameworkIntegrityError("CodeQL materialized environment escaped the run")
        try:
            _stage_manifest_workspace(source, workspace, manifest)
        except FrameworkIntegrityError as exc:
            raise FrameworkIntegrityError(
                f"CodeQL scope {scope.scope_id!r} ({scope.root!r}): {exc}") from exc
    if _source_only_csharp(scope):
        # The extractor takes every C# file it finds; the others belong to a build scope or were skipped.
        selected = {item["path"] for item in scope.files}
        for path in sorted(workspace.rglob("*")):
            if (path.suffix.lower() == ".cs" and not path.is_dir()
                    and path.relative_to(workspace).as_posix() not in selected):
                path.unlink()
    _verify_workspace_scope(workspace, scope)
    _make_workspace_accessible(workspace, _runtime_user(unit))


def _checkpoint(path: Path, identity: str, schema: str) -> Mapping[str, Any] | None:
    if not path.is_file():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    if value.get("schema") != schema or value.get("identity") != identity:
        return None
    if value.get("terminal_status") != "SUCCEEDED":
        return None
    return value


def _database_identity(unit: UnitContext, scope: CodeQLScope, *, image_identity: str,
                       replay: Mapping[str, Any] | None, settings: CodeQLAnalysisSettings,
                       asset_lock: Mapping[str, Any],
                       external_database_tree_sha256: str | None = None) -> str:
    language = settings.languages[scope.language]
    material_scope = {
        key: value for key, value in asdict(scope).items()
        if key != "build_receipt_fingerprint"
        and (scope.mode == "imported" or key not in _EXTERNAL_SCOPE_KEYS)
    }
    material_replay = ({key: value for key, value in replay.items() if key != "protected_commands"}
                       if replay is not None else None)
    payload: dict[str, Any] = {
        "schema": DATABASE_CHECKPOINT_SCHEMA,
        "scope": material_scope, "mode": scope.mode,
        "configured_execution_mode": language.mode.value,
        "environment_identity": scope.environment_identity,
        "replay": material_replay, "codeql_image_identity": image_identity,
        "component_releases": _release_projection(
            unit, "platform", "build_toolchain", "codeql", "codeql_runner", f"extractor_{scope.language}"),
        "assurance": _policy(unit).mode.value,
        "runner_schema": "codeql-runner/2", "database_producer": "codeql-database/3",
        "limits": {"threads": settings.threads, "ram_mb": settings.ram_mb},
    }
    if scope.mode == "imported":
        tree_sha = external_database_tree_sha256
        if tree_sha is None and scope.external_database_path:
            _, ext_manifest = _inspect_external_database(
                unit.job.repository_root,
                scope.external_database_path,
                run_root=unit.job.run_root,
                language=scope.language,
                file_limit=settings.database_file_limit,
                bytes_limit=settings.database_bytes_limit,
            )
            tree_sha = ext_manifest["tree_sha256"]
        payload["external_database_tree_sha256"] = tree_sha
    if _source_only_csharp(scope):
        payload["source_only_runner"] = source_only_runner.SCHEMA
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def _query_profiles(language: Any) -> tuple[Mapping[str, Any], ...]:
    default = {
        "query_id": "default", "kind": "default", "root": None,
        "query_pack": language.query_pack, "query_pack_version": language.query_pack_version,
        "query_suite": language.query_suite, "query_suite_sha256": language.query_suite_sha256,
        "query_pack_sha256": language.query_pack_sha256,
        "query_lock_sha256": language.query_lock_sha256,
        "tree_sha256": None, "file_count": None,
    }
    additional = tuple({**default, **asdict(value), "kind": "pack"}
                       for value in language.additional_queries)
    custom = tuple({**asdict(value), "kind": "custom"} for value in language.custom_queries)
    return (default, *additional, *custom)


def _scope_query_policy(settings: Any, language: str) -> dict[str, Any]:
    return query_policy.build_policy(
        settings.minimum_codeql_query_level, language,
        query_policy.load_rule_list(application_asset(query_policy.RULE_LIST_PATH)),
        settings.csharp_threat_models if language == "csharp" else ())


def _query_identity(database: Mapping[str, Any], query_profile: Mapping[str, Any],
                    settings: CodeQLAnalysisSettings, *, query_release: str | None = None,
                    policy: Mapping[str, Any] | None = None) -> str:
    return hashlib.sha256(canonical_json({
        "schema": QUERY_CHECKPOINT_SCHEMA,
        "database_identity": database["database_identity"],
        "database_tree_sha256": database.get("database_tree_sha256"),
        "query_profile": _query_material(query_profile), "query_release": query_release,
        "query_policy": policy,
        "limits": {"result_limit": settings.result_limit,
                   "sarif_bytes_limit": settings.sarif_bytes_limit,
                   "max_paths": settings.max_paths, "threads": settings.threads,
                   "ram_mb": settings.ram_mb},
    })).hexdigest()


def _execution_artifact(unit: UnitContext, root: Path, action: str) -> Mapping[str, Any]:
    return _artifact(unit.job.run_root, root / "executions" / action / "receipt.json")


def _metrics_scope(scope: CodeQLScope) -> dict[str, Any]:
    return {"scope_id": scope.scope_id, "project_root": scope.root,
            "language": scope.language, "build_unit_id": scope.build_unit_id,
            "source_languages": list(scope.source_languages), "build_mode": scope.mode}


def _metrics_pack(profile: Mapping[str, Any] | None) -> dict[str, Any]:
    profile = profile or {}
    return {"query_profile": profile.get("query_id"), "query_pack": profile.get("query_pack"),
            "query_pack_version": profile.get("query_pack_version"),
            "query_suite": profile.get("query_suite")}


def _query_metrics(run_root: Path, directory: Path, document: Mapping[str, Any]) -> dict[str, Any]:
    """Identity of the per-query metrics written beside an execution receipt, or a named gap."""
    try:
        path = execution_metrics.write_query_metrics(directory, document)
        return {"query_metrics": _artifact(run_root, path)}
    except (OSError, ValueError) as exc:
        return {"query_metrics_gap": f"per-query metrics could not be recorded ({type(exc).__name__})"}


_REUSED_QUERY_METRICS = {"query_metrics_gap": "checkpoint reused; no query was evaluated in this run"}


def _emit_unexecuted(unit: UnitContext, event_type: str, scope: CodeQLScope, *, tool_id: str,
                     action: str, reason: str, profile: Mapping[str, Any] | None = None) -> None:
    """Record a CodeQL action that never produced an execution receipt (skipped or failed)."""
    unit.job.events.write(event_type, unit_id=unit.unit_id, tool_id=tool_id, action=action,
                          reason=reason, **_metrics_scope(scope), **_metrics_pack(profile))


def _windows_enabled(settings: Any) -> bool:
    windows = getattr(settings, "windows_analysis", None)
    return windows is not None and windows.enabled


def _uses_windows(settings: Any, scope: CodeQLScope) -> bool:
    """A manual scope replays Linux build commands, so it always stays on the Linux image."""
    return _windows_enabled(settings) and scope.mode != "manual"


def _windows_image(unit: UnitContext) -> CodeQLImage:
    return windows_image(_settings(unit), releases=_policy(unit).releases.values,
                         repository_root=unit.job.repository_root)


def _resolve_image(unit: UnitContext, *, build_image_tag: str, build_image_id: str,
                   runtime_user: str, scope_id: str | None = None,
                   build_image_derived_from: str | None = None,
                   build_image_metadata: Mapping[str, Any] | None = None,
                   windows: bool = False) -> tuple[CodeQLImage, bytes, bytes]:
    settings = _settings(unit)
    with operation_span(unit.job.events, "codeql.runtime_resolution",
                        unit_id=unit.unit_id, scope_id=scope_id) as span:
        if windows:
            result = (_windows_image(unit), b"", b"")
        else:
            resolver = CodeQLImageResolver(
                repository_root=unit.job.repository_root, metadata_root=unit.job.metadata_root,
                settings=settings, timeout_seconds=settings.database_timeout_seconds,
                output_bytes=settings.output_bytes, releases=_policy(unit).releases,
                run_root=getattr(unit.job, "run_root", None))
            result = resolver.resolve(build_image_tag=build_image_tag, build_image_id=build_image_id,
                                      runtime_user=runtime_user,
                                      build_image_derived_from=build_image_derived_from,
                                      build_image_metadata=build_image_metadata)
        image = result[0]
        if image.preinstalled:
            span.count("preinstalled_runtimes")
            span.count("builder_launches", 0)
        unit.job.events.write(
            "CODEQL_RUNTIME_RESOLVED", unit_id=unit.unit_id, scope_id=scope_id, span_id=span.span_id,
            image_id=image.image_id, image_identity=image.identity, build_image_id=image.build_image_id,
            runtime_user=image.runtime_user, requested_runtime_user=runtime_user,
            runner_source=image.runner_source, runner_release_id=image.runner_release_id,
            preparation_kind=("windows" if image.platform == "windows" else
                              "preinstalled" if image.preinstalled else "derived"),
            image_build_performed=image.image_build_performed, checkpoint_reused=image.reused)
        return result


def _import_predecessor_databases(unit: UnitContext, scopes: Sequence[CodeQLScope],
                                 receipts: Mapping[str, Mapping[str, Any]],
                                 settings: CodeQLAnalysisSettings) -> Mapping[str, Any] | None:
    from appsec_review.codeql.predecessor import import_databases
    policy = _policy(unit)
    selection = policy.predecessor_databases
    if selection is None:
        return None
    resolver = CodeQLImageResolver(
        repository_root=unit.job.repository_root, metadata_root=unit.job.metadata_root,
        settings=settings, timeout_seconds=settings.database_timeout_seconds,
        output_bytes=settings.output_bytes, releases=policy.releases)
    expected = {}
    for scope in scopes:
        if scope.scope_id not in selection.scope_ids:
            continue
        allowed, _ = policy.releases.require(
            "platform", "build_toolchain", "codeql", "codeql_runner", f"extractor_{scope.language}")
        if not allowed:
            raise FrameworkIntegrityError("selected predecessor database lacks required release declarations")
        receipt = receipts.get(scope.build_unit_id or scope.scope_id)
        if scope.build_unit_id and receipt is None:
            raise FrameworkIntegrityError("selected predecessor database lacks its accepted build unit")
        image = receipt.get("image") if receipt is not None else {
            "image_id": settings.source_image_id, "user": settings.runtime_user}
        if not isinstance(image, Mapping):
            raise FrameworkIntegrityError("selected predecessor database lacks its environment image")
        identity = (_windows_image(unit).identity if _uses_windows(settings, scope) else
                    resolver.declared_identity(
                        build_image_id=str(image["image_id"]),
                        runtime_user=str(image.get("user") or settings.runtime_user)))
        replay = _accepted_replay(unit, receipt) if scope.mode == "manual" and receipt is not None else None
        expected[scope.scope_id] = _database_identity(
            unit, scope, image_identity=identity, replay=replay, settings=settings, asset_lock={})
    return import_databases(unit.job, expected, checkpoint_schema=DATABASE_CHECKPOINT_SCHEMA,
                            file_limit=selection.max_files, bytes_limit=selection.max_bytes)


def _scope_image_value(scope: CodeQLScope, receipts: Mapping[str, Mapping[str, Any]],
                       settings: CodeQLAnalysisSettings) -> Mapping[str, Any]:
    """Return the recorded environment image a scope's database runs in."""
    if scope.mode == "imported":
        return {
            "image_tag": settings.source_image_tag,
            "image_id": settings.source_image_id,
            "user": settings.runtime_user,
        }
    receipt = receipts.get(scope.build_unit_id or scope.scope_id)
    if scope.build_unit_id and receipt is None:
        raise FrameworkIntegrityError("CodeQL planned build unit disappeared")
    image_value = (receipt.get("image") if receipt is not None else {
        "image_tag": settings.source_image_tag, "image_id": settings.source_image_id,
        "user": settings.runtime_user,
    })
    if not isinstance(image_value, Mapping):
        raise FrameworkIntegrityError("CodeQL environment image identity is unavailable")
    return image_value


def _scope_runtime_environment(scope: CodeQLScope, receipts: Mapping[str, Mapping[str, Any]],
                               settings: CodeQLAnalysisSettings) -> tuple[str, str, str]:
    """Return the (build image tag, build image id, runtime user) a scope's database runs in."""
    image_value = _scope_image_value(scope, receipts, settings)
    return (str(image_value["image_tag"]), str(image_value["image_id"]),
            str(image_value.get("user") or settings.runtime_user))


_PREFLIGHT_ENVIRONMENT_LIMIT = 32
_PREFLIGHT_SCOPE_LIMIT = 16


def _preflight_runtime_environments(unit: UnitContext, scopes: Sequence[CodeQLScope],
                                    receipts: Mapping[str, Mapping[str, Any]],
                                    settings: CodeQLAnalysisSettings) -> None:
    """Reject every unresolvable runtime declaration before any scope is admitted."""
    if not settings.preinstalled_runtimes:
        # Without declarations every environment takes the derived path; nothing can conflict.
        return
    environments: dict[tuple[str, str], list[str]] = {}
    for scope in scopes:
        if _uses_windows(settings, scope):
            continue
        _tag, build_image_id, runtime_user = _scope_runtime_environment(scope, receipts, settings)
        environments.setdefault((build_image_id, runtime_user), []).append(scope.scope_id)
    resolver = CodeQLImageResolver(
        repository_root=unit.job.repository_root, metadata_root=unit.job.metadata_root,
        settings=settings, timeout_seconds=settings.database_timeout_seconds,
        output_bytes=settings.output_bytes, releases=_policy(unit).releases)
    failures = []
    for (build_image_id, runtime_user), scope_ids in environments.items():
        try:
            resolver.declared_identity(build_image_id=build_image_id, runtime_user=runtime_user)
        except ValueError as exc:
            try:
                effective_user = application_runtime_user(runtime_user)
            except ValueError:
                effective_user = runtime_user
            failures.append((build_image_id, runtime_user, effective_user, scope_ids, str(exc)))
    if not failures:
        return
    entries = []
    for image_id, runtime_user, effective_user, scope_ids, reason in failures[:_PREFLIGHT_ENVIRONMENT_LIMIT]:
        shown = ", ".join(scope_ids[:_PREFLIGHT_SCOPE_LIMIT])
        if len(scope_ids) > _PREFLIGHT_SCOPE_LIMIT:
            shown += f", ... {len(scope_ids) - _PREFLIGHT_SCOPE_LIMIT} more"
        entries.append(f"image_id={image_id} runtime_user={runtime_user} "
                       f"effective_user={effective_user} scopes=[{shown}]: {reason}")
    if len(failures) > _PREFLIGHT_ENVIRONMENT_LIMIT:
        entries.append(f"... {len(failures) - _PREFLIGHT_ENVIRONMENT_LIMIT} more environments")
    raise ValueError(
        f"CodeQL runtime preflight rejected {len(failures)} of {len(environments)} environment(s) "
        f"(preinstalled_undeclared={settings.preinstalled_undeclared}): " + "; ".join(entries))


# Every step of a scope works in one scratch folder, and the database container, which runs the
# target's build, can write there. Later steps accept only what our own steps wrote, so nothing may
# be at the names below when the database container ends. "executions" then holds only "database".
_LATER_STEP_NAMES = (".codeql-home", "database-checkpoint.json", "export", "export-checkpoint.json",
                     "exports", "queries")
# What a new database step keeps, and what stays once it succeeded. CodeQL reads settings from the
# folders above a query pack, so anything else the build wrote beside its workspace is removed. No
# later step reads "workspace", which is removed as far as its permissions allow.
_KEPT_BEFORE_DATABASE = frozenset({".codeql-cache", "image.json"})
_KEPT_AFTER_DATABASE = _KEPT_BEFORE_DATABASE | {
    "database", "database-summary.json", "executions", "protected-replay.json", "workspace"}


def _discard(path: Path) -> None:
    """Remove a file, a link itself, or a folder, including folders a build made read-only."""
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    pending = [os.fspath(path)]
    while pending:
        folder = pending.pop()
        os.chmod(folder, 0o700)
        with os.scandir(folder) as entries:
            pending += [entry.path for entry in entries if entry.is_dir(follow_symlinks=False)]
    shutil.rmtree(path)


def _keep_only(scope_root: Path, names: frozenset[str]) -> None:
    try:
        for path in list(scope_root.iterdir()):
            if path.name not in names:
                _discard(path)
    except OSError as exc:
        raise RuntimeError("CodeQL scope folder could not be cleared") from exc


def _later_step_entries(scope_root: Path) -> list[str]:
    """Names reserved for later steps where the database container left anything at all."""
    executions = scope_root / "executions"
    try:
        present = {path.name for path in scope_root.iterdir()}
        others = executions.is_symlink() or executions.is_dir() and any(
            path.name != "database" for path in executions.iterdir())
    except OSError as exc:
        raise RuntimeError("CodeQL scope folder could not be listed") from exc
    return [name for name in _LATER_STEP_NAMES if name in present] + (["executions"] if others else [])


def _source_coverage(unit: UnitContext, scope: CodeQLScope, receipt: Mapping[str, Any] | None,
                     database: Path, *, extraction_reported: bool = False) -> tuple[dict[str, Any], list[str]]:
    """Record which of the scope's expected source files its database holds, and name what is missing.

    ``extraction_reported`` means the accepted build already scanned this database's extractor logs.
    """
    dispositions = _settings(unit).source_dispositions

    def first_party(path: str) -> bool:
        return (not is_third_party_codeql_path(path) and not is_test_codeql_path(path)
                and dispositions.classify(path) == FIRST_PARTY)

    expected = source_coverage.expected_files(
        scope, receipt, lambda identity: _safe_json(unit.job.run_root, identity))
    archived = source_coverage.archived_files(database, source_prefix=scope.external_source_prefix)
    record = source_coverage.database_record(scope, expected, archived, first_party)
    gaps = source_coverage.database_gaps(scope, record)
    if scope.language == "cpp" and not extraction_reported:
        record["extraction"] = source_coverage.extraction_record(scope, database)
        gaps += source_coverage.extraction_gaps(scope, record["extraction"])
    return record, gaps


def _build_reported_extraction(scope: CodeQLScope, receipts: Mapping[str, Mapping[str, Any]]) -> bool:
    return any(
        isinstance(captured := receipt.get("captured_codeql_database"), Mapping)
        and bool(receipt.get("codeql_extraction"))
        and str(captured.get("id") or receipt.get("build_unit_id") or "") == scope.external_database_id
        for receipt in receipts.values())


def _scope_source_prefixes(
    unit: UnitContext,
    scope: CodeQLScope,
    database: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    prefixes: list[str] = []
    if scope.external_source_prefix:
        prefixes.append(scope.external_source_prefix)
    if scope.mode == "imported":
        try:
            db_dir = _resolve_scope_database_dir(unit, scope, database)
        except FrameworkIntegrityError:
            db_dir = None
        if db_dir is not None:
            detected = source_coverage.database_source_location_prefix(db_dir)
            if detected and detected not in prefixes:
                prefixes.append(detected)
    elif _uses_windows(_settings(unit), scope):
        prefixes.append("C:/scratch/workspace/")
    return tuple(prefixes)


def _database_imported_one(
    unit: UnitContext,
    scope: CodeQLScope,
    receipts: Mapping[str, Mapping[str, Any]],
    *,
    invocation: str,
    settings: CodeQLAnalysisSettings,
) -> Mapping[str, Any]:
    ext_source, ext_manifest = _inspect_external_database(
        unit.job.repository_root,
        scope.external_database_path,
        run_root=unit.job.run_root,
        language=scope.language,
        file_limit=settings.database_file_limit,
        bytes_limit=settings.database_bytes_limit,
    )
    _verify_scope_sources(unit, scope)
    extraction_reported = _build_reported_extraction(scope, receipts)
    build_image_tag, build_image_id, runtime_user = _scope_runtime_environment(scope, receipts, settings)
    scope_image = _scope_image_value(scope, receipts, settings)
    image, _stdout, _stderr = _resolve_image(
        unit,
        build_image_tag=build_image_tag,
        build_image_id=build_image_id,
        runtime_user=runtime_user,
        scope_id=scope.scope_id,
        build_image_derived_from=derived_base_image_id(scope_image),
        build_image_metadata=scope_image,
        windows=_uses_windows(settings, scope),
    )
    scope_instance = sanitize_instance_slug(scope.scope_id)
    root = _scope_scratch_root(unit, scope.scope_id)
    root.mkdir(parents=True, exist_ok=True)
    db_artifact_root = _job_output_dir(unit.job, CODEQL_DATABASE, instance=scope_instance)
    db_dir = db_artifact_root / "database"
    image_artifact = _json_artifact(unit.job.run_root, root / "image.json", asdict(image))
    asset_lock = load_asset_lock(unit.job.repository_root)
    identity = _database_identity(
        unit,
        scope,
        image_identity=image.identity,
        replay=None,
        settings=settings,
        asset_lock=asset_lock,
        external_database_tree_sha256=ext_manifest["tree_sha256"],
    )
    checkpoint_path = root / "database-checkpoint.json"
    if not db_dir.is_dir():
        _keep_only(root, _KEPT_BEFORE_DATABASE)
    pred_root = (
        unit.job.run_root / "data" / "codeql" / "attempts" / unit.job.attempt_id / "scopes" / scope.scope_id
    )
    active_cp = (
        checkpoint_path
        if checkpoint_path.is_file() or not (pred_root / "database-checkpoint.json").is_file()
        else (pred_root / "database-checkpoint.json")
    )
    existing = _eligible_checkpoint(
        unit, active_cp, identity, DATABASE_CHECKPOINT_SCHEMA,
        "platform", "build_toolchain", "codeql", "codeql_runner", f"extractor_{scope.language}",
    )
    if existing is not None:
        source_db = db_dir if db_dir.is_dir() else (pred_root / "database")
        if not source_db.is_dir() or source_db.is_symlink():
            raise FrameworkIntegrityError("accepted CodeQL database checkpoint lost its artifacts")
        coverage, gaps = _source_coverage(
            unit, scope, None, source_db, extraction_reported=extraction_reported)
        if coverage["status"] == source_coverage.MISSING:
            raise FrameworkIntegrityError(
                f"CodeQL imported database {scope.external_database_id!r} holds none of its expected source files"
            )
        unit.job.events.write(
            "TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql",
            tool_invocation_id=invocation, **_metrics_scope(scope), action="database",
            database_identity=identity, image_id=image.image_id, checkpoint_reused=True,
        )
        if source_db != db_dir:
            _copy_directory_files(source_db, db_dir, hardlink=True)
        unit.job.events.write(
            "TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql",
            tool_invocation_id=invocation, **_metrics_scope(scope), action="database",
            database_identity=identity, image_id=image.image_id, disposition="SUCCEEDED",
            duration_ms=0, result_count=0, gap_count=len(gaps), gaps=gaps,
            checkpoint_reused=True, truncated=False,
            metrics_receipt=_artifact(unit.job.run_root, active_cp),
        )
        return {
            "scope": asdict(scope), "scope_instance": scope_instance,
            "database_dir": db_dir.relative_to(unit.job.run_root).as_posix(),
            "terminal_status": "SUCCEEDED", "database_identity": identity,
            "database_tree_sha256": ext_manifest["tree_sha256"], "database_reused": True,
            "image": image_artifact, "source_coverage": coverage, "gaps": gaps,
        }

    _keep_only(root, _KEPT_BEFORE_DATABASE)
    if db_dir.exists() or db_dir.is_symlink():
        _discard(db_dir)
    started_ns = time.monotonic_ns()
    unit.job.events.write(
        "TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql",
        tool_invocation_id=invocation, **_metrics_scope(scope), action="database",
        database_identity=identity, image_id=image.image_id,
    )
    db_artifact_root.mkdir(parents=True, exist_ok=True)
    _copy_directory_files(ext_source, db_dir)
    coverage, coverage_gaps = _source_coverage(
        unit, scope, None, db_dir, extraction_reported=extraction_reported)
    manifest_min = 0
    ext_meta_path = db_dir / "external-codeql-manifest.json"
    if ext_meta_path.is_file() and not ext_meta_path.is_symlink():
        try:
            ext_meta = json.loads(ext_meta_path.read_text(encoding="utf-8"))
            cand_min = ext_meta.get("expected_compiled_files") if isinstance(ext_meta, Mapping) else None
            if type(cand_min) is int and cand_min > 0:
                manifest_min = cand_min
        except (OSError, ValueError):
            pass
    required_min = max(int(scope.external_min_compiled_files or 0), manifest_min)
    compiled_in_db = int(coverage.get("scope_files_in_database") or 0)
    below_min = required_min > 0 and compiled_in_db < required_min
    if below_min:
        coverage_gaps = [
            *coverage_gaps,
            f"CodeQL imported database {scope.external_database_id!r} holds {compiled_in_db} compiled scope files "
            f"(< min_compiled_files={required_min}); run a clean full build before importing",
        ]
    missing = coverage["status"] == source_coverage.MISSING or below_min
    status = "FAILED" if missing else "SUCCEEDED"
    duration_ms = max(0, (time.monotonic_ns() - started_ns) // 1_000_000)
    exec_dir = root / "executions" / "database"
    exec_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(exec_dir / "receipt.json", {
        "schema": "appsec-review/codeql-external-database-import/1",
        "external_database_id": scope.external_database_id,
        "external_database_path": scope.external_database_path,
        "tree_sha256": ext_manifest["tree_sha256"],
        "file_count": ext_manifest["file_count"],
        "size_bytes": ext_manifest["size_bytes"],
        "source_location_prefix": ext_manifest["source_location_prefix"],
        "duration_ms": duration_ms, "timed_out": False, "status": status,
    })
    execution = _execution_artifact(unit, root, "database")
    unit.job.events.write(
        "TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql",
        tool_invocation_id=invocation, **_metrics_scope(scope), action="database",
        database_identity=identity, image_id=image.image_id, disposition=status,
        duration_ms=duration_ms, result_count=0, gap_count=len(coverage_gaps),
        gaps=coverage_gaps, timed_out=False, checkpoint_reused=False,
        truncated=False, metrics_receipt=execution,
    )
    if missing:
        _discard(db_dir)
        reason = (
            f"CodeQL imported database {scope.external_database_id!r} holds {compiled_in_db} compiled scope files "
            f"(< min_compiled_files={required_min}); run a clean full build before importing"
            if below_min
            else f"CodeQL imported database {scope.external_database_id!r} holds none of the scope's expected source files"
        )
        safety.failed_result(True, reason, action="codeql.database")
        raise FrameworkIntegrityError(reason)
    atomic_json(checkpoint_path, {"schema": DATABASE_CHECKPOINT_SCHEMA, "identity": identity,
                                  "terminal_status": "SUCCEEDED"})
    return {
        "scope": asdict(scope), "scope_instance": scope_instance,
        "database_dir": db_dir.relative_to(unit.job.run_root).as_posix(),
        "terminal_status": "SUCCEEDED", "database_identity": identity,
        "database_tree_sha256": ext_manifest["tree_sha256"], "database_reused": False,
        "database_execution": execution, "image": image_artifact,
        "source_coverage": coverage, "gaps": coverage_gaps,
    }


def _source_only_gap(scope: CodeQLScope, *, failed: bool = False, detail: str | None = None) -> str:
    if failed:
        return (f"csharp: {len(scope.files)} C# file(s) without a usable build were not assessed by CodeQL: "
                "source-only extraction failed" + (f" ({detail})" if detail else ""))
    return f"csharp: {len(scope.files)} C# file(s): {SOURCE_ONLY_LIMITATION}"


def _source_only_step_gap(scope: CodeQLScope, step: str, outcome: str, effect: str) -> str:
    return (f"csharp: {step} {outcome} on source-only scope {scope.scope_id}; its {len(scope.files)} C# file(s) "
            f"{effect}")


def _source_only_failure(root: Path) -> str | None:
    """The one failure cause an operator can fix, when the staged runner named it."""
    try:
        logged = (root / "executions" / "database" / "stderr.bin").read_bytes()
    except OSError:
        return None
    return source_only_runner.NO_DOTNET if source_only_runner.NO_DOTNET.encode() in logged else None


def _database_one(unit: UnitContext, scope: CodeQLScope,
                  receipts: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any]:
    from uuid import uuid4
    invocation = uuid4().hex
    settings = _settings(unit)
    if scope.mode == "imported":
        return _database_imported_one(unit, scope, receipts, invocation=invocation, settings=settings)
    language = settings.languages[scope.language]
    receipt = receipts.get(scope.build_unit_id or "")
    build_image_tag, build_image_id, runtime_user = _scope_runtime_environment(scope, receipts, settings)
    scope_image = _scope_image_value(scope, receipts, settings)
    image, _stdout, _stderr = _resolve_image(unit,
        build_image_tag=build_image_tag, build_image_id=build_image_id,
        runtime_user=runtime_user, scope_id=scope.scope_id,
        build_image_derived_from=derived_base_image_id(scope_image),
        build_image_metadata=scope_image, windows=_uses_windows(settings, scope))
    del language
    scope_instance = sanitize_instance_slug(scope.scope_id)
    root = _scope_scratch_root(unit, scope.scope_id)
    root.mkdir(parents=True, exist_ok=True)
    db_artifact_root = _job_output_dir(unit.job, CODEQL_DATABASE, instance=scope_instance)
    db_dir = db_artifact_root / "database"
    image_artifact = _json_artifact(unit.job.run_root, root / "image.json", asdict(image))
    asset_lock = load_asset_lock(unit.job.repository_root)
    replay = _accepted_replay(unit, receipt) if scope.mode == "manual" and receipt is not None else None
    identity = _database_identity(unit, scope, image_identity=image.identity, replay=replay,
                                  settings=settings, asset_lock=asset_lock)
    checkpoint_path = root / "database-checkpoint.json"
    if not db_dir.is_dir():
        # Our own step publishes the database, where no build can write, before its checkpoint, so
        # without one no result in the scratch folder is ours.
        _keep_only(root, _KEPT_BEFORE_DATABASE)
    pred_root = unit.job.run_root / "data" / "codeql" / "attempts" / unit.job.attempt_id / "scopes" / scope.scope_id
    active_cp = checkpoint_path if checkpoint_path.is_file() or not (pred_root / "database-checkpoint.json").is_file() else (pred_root / "database-checkpoint.json")
    existing = _eligible_checkpoint(unit, active_cp, identity, DATABASE_CHECKPOINT_SCHEMA,
                                   "platform", "build_toolchain", "codeql", "codeql_runner",
                                   f"extractor_{scope.language}")
    selection = _policy(unit).predecessor_databases
    if (selection is not None and scope.scope_id in selection.scope_ids
            and (existing is None or not isinstance(existing.get("predecessor_import"), Mapping))):
        raise FrameworkIntegrityError("selected predecessor database has no completed import checkpoint")
    coverage: dict[str, Any] | None = None
    failure_is_gap = _source_only_csharp(scope) or _replay_has_fallback(scope, settings)
    if existing is not None:
        source_db = db_dir if db_dir.is_dir() else (pred_root / "database")
        if not source_db.is_dir() or source_db.is_symlink():
            raise FrameworkIntegrityError("accepted CodeQL database checkpoint lost its artifacts")
        if failure_is_gap:
            _refuse_replaced_database(source_db, "codeql.database")
        coverage, gaps = _source_coverage(unit, scope, receipt, source_db)
        if _captured_nothing(scope, settings, coverage):
            if existing.get("predecessor_import") is not None:
                raise FrameworkIntegrityError("selected predecessor database holds none of its expected source files")
            existing = None
        elif _source_only_csharp(scope):
            gaps = [*gaps, _source_only_gap(scope)]
    if existing is not None:
        unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                              **_metrics_scope(scope), action="database",
                              database_identity=identity, image_id=image.image_id, checkpoint_reused=True)
        if source_db != db_dir:
            _copy_directory_files(source_db, db_dir, hardlink=True)
        imported = existing.get("predecessor_import")
        if imported is not None:
            _safe_json(unit.job.run_root, imported)
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                              **_metrics_scope(scope), action="database",
                              database_identity=identity, image_id=image.image_id,
                              disposition="SUCCEEDED", duration_ms=0, result_count=0, gap_count=len(gaps),
                              gaps=gaps, checkpoint_reused=True, truncated=False,
                              metrics_receipt=_artifact(unit.job.run_root, active_cp))
        return {"scope": asdict(scope), "scope_instance": scope_instance,
                "database_dir": db_dir.relative_to(unit.job.run_root).as_posix(),
                "terminal_status": "SUCCEEDED", "database_identity": identity,
                "database_tree_sha256": None, "database_reused": True,
                "image": image_artifact, "source_coverage": coverage, "gaps": gaps,
                **({"predecessor_import": imported} if imported is not None else {})}
    # A new database makes every earlier result of this scope stale.
    _keep_only(root, _KEPT_BEFORE_DATABASE)
    if db_dir.is_dir():
        shutil.rmtree(db_dir)
    with operation_span(unit.job.events, "codeql.prepare.target", unit_id=unit.unit_id,
                        scope_id=scope.scope_id, tool_invocation_id=invocation):
        _stage_workspace(unit, scope, receipt, root / "workspace")
    argv = ["--mode", scope.mode, "--language", scope.language, "--workspace", "workspace",
            "--source-subroot", scope.root,
            "--database", "database", "--threads", str(settings.threads), "--ram", str(settings.ram_mb)]
    if replay is not None:
        atomic_json(root / "protected-replay.json", replay)
        (root / "protected-replay.json").chmod(0o444)
        argv[4:4] = ["--replay", "protected-replay.json"]
    if _source_only_csharp(scope):
        _stage_source_only_runner(root, image.runtime_user)
    executor = CodeQLExecutor(image=image, run_root=unit.job.run_root, settings=settings)
    unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                          **_metrics_scope(scope), action="database",
                          database_identity=identity, image_id=image.image_id)
    result = executor.execute("database", tuple(argv), scratch_root=root, **_gap_on_failure(failure_is_gap))
    shutil.rmtree(root / "workspace", ignore_errors=True)
    failed = result.timed_out or result.exit_code != 0
    # Without this check on a failed step, the gap that replaces the stop would hide the entry.
    left = _later_step_entries(root) if not failed or failure_is_gap else []
    if left and failure_is_gap:
        _stop_for_custody(f"CodeQL database creation left an entry at {left[0]}, which only later steps may write",
                          "codeql.database")
    if failure_is_gap:
        _refuse_replaced_database(root / "database", "codeql.database")
    if not failed and not left:
        _keep_only(root, _KEPT_AFTER_DATABASE)
    coverage, coverage_gaps = (None, []) if failed or left else _source_coverage(
        unit, scope, receipt, root / "database")
    unusable = failed or bool(left) or coverage is not None and _captured_nothing(scope, settings, coverage)
    safety.failed_result(unusable and not failure_is_gap, "CodeQL database creation failed",
                         action="codeql.database")
    status = "FAILED" if unusable else "SUCCEEDED"
    gaps = (["CodeQL database creation timed out"] if result.timed_out else
            [f"CodeQL database creation exited {result.exit_code}"] if result.exit_code != 0 else
            [f"CodeQL database creation left an entry at {name}, which only later steps may write"
             for name in left] or coverage_gaps)
    if _source_only_csharp(scope):
        gaps = [*gaps, _source_only_gap(scope, failed=unusable,
                                        detail=_source_only_failure(root) if failed else None)]
    execution = _execution_artifact(unit, root, "database")
    unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                          **_metrics_scope(scope), action="database",
                          database_identity=identity, image_id=image.image_id, disposition=status,
                          duration_ms=result.duration_ms, result_count=0, gap_count=len(gaps), gaps=gaps,
                          timed_out=result.timed_out,
                          checkpoint_reused=False, truncated=result.stdout_truncated or result.stderr_truncated,
                          metrics_receipt=execution)
    if status != "SUCCEEDED":
        shutil.rmtree(root / "database", ignore_errors=True)
        replay_failure = ("build replay timed out" if result.timed_out else
                          f"build replay exited {result.exit_code}" if result.exit_code != 0 else
                          "build replay captured no source file")
        return {"scope": asdict(scope), "scope_instance": scope_instance,
                **({"replay_failure": replay_failure} if _replay_has_fallback(scope, settings) else {}),
                "terminal_status": status, "database_identity": identity,
                "database_reused": False, "database_execution": execution,
                "image": image_artifact, "source_coverage": coverage, "gaps": gaps}
    db_artifact_root.mkdir(parents=True, exist_ok=True)
    if db_dir.exists():
        shutil.rmtree(db_dir)
    os.replace(root / "database", db_dir)
    atomic_json(checkpoint_path, {"schema": DATABASE_CHECKPOINT_SCHEMA, "identity": identity,
                "terminal_status": "SUCCEEDED"})
    return {"scope": asdict(scope), "scope_instance": scope_instance,
            "database_dir": db_dir.relative_to(unit.job.run_root).as_posix(),
            "terminal_status": "SUCCEEDED", "database_identity": identity,
            "database_tree_sha256": None, "database_reused": False,
            "database_execution": execution, "image": image_artifact,
            "source_coverage": coverage, "gaps": gaps}


def _replay_fallback(unit: UnitContext, settings: CodeQLAnalysisSettings,
                     databases: Sequence[Mapping[str, Any]]
                     ) -> tuple[CodeQLScope | None, Mapping[str, Any] | None, list[str]]:
    """Plan source-only extraction for the C# files whose build replay gave no database.

    Files that another C# scope holds in a finished database are left out, so no file ends up in two
    successful scopes. A scope without a named replay failure did not fail in an ordinary way; its files
    are only counted. Returns the scope, its record and the gaps to report.
    """
    failed, unexplained, held = [], [], set()
    for database in databases:
        scope = _scope_from(database["scope"])
        if scope.language != "csharp":
            continue
        if database.get("terminal_status") == "SUCCEEDED":
            held.update(item["path"] for item in scope.files)
        elif _replay_has_fallback(scope, settings):
            if database.get("replay_failure"):
                failed.append((scope, str(database["replay_failure"])))
            else:
                unexplained.append(scope)
    files: dict[str, Mapping[str, Any]] = {}
    causes: dict[str, str] = {}
    for scope, cause in failed:
        for item in scope.files:
            if item["path"] not in held:
                files.setdefault(item["path"], item)
                causes.setdefault(item["path"], cause)
    lost = {item["path"] for scope in unexplained for item in scope.files} - held - set(files)
    lost_gaps = [f"csharp: {len(lost)} C# file(s) were not assessed by CodeQL; their build replay did not end in "
                 "a way that allows source-only extraction"] if lost else []
    if not files:
        return None, None, lost_gaps
    reasons = [{"reason": reason, "files": count} for reason, count in sorted(Counter(causes.values()).items())]
    summary = "; ".join(f"{item['reason']}: {item['files']}" for item in reasons)
    runtime = _csharp_source_runtime(unit, settings, files.values()) or {"unavailable": "no C# source file"}
    if runtime.get("unavailable"):
        return None, None, [
            f"csharp: {len(files)} C# file(s) without a usable build ({summary}) were not assessed by CodeQL; "
            f"source-only extraction is unavailable: {runtime['unavailable']}", *lost_gaps]
    image = runtime["image"]
    scope = source_only_csharp_scope(files.values(), image)
    record = {"language": "csharp", "scope_id": scope.scope_id, "mode": scope.mode, "file_count": len(files),
              "reasons": reasons, "image": dict(image), "limitation": SOURCE_ONLY_LIMITATION,
              "replaced_scope_ids": sorted(item.scope_id for item, _cause in failed)}
    return scope, record, [f"csharp: {len(files)} C# file(s) without a usable build ({summary}) were given to one "
                           f"source-only scope; {SOURCE_ONLY_LIMITATION}", *lost_gaps]


def _drop_other_replay_fallback(unit: UnitContext, scope: CodeQLScope | None) -> None:
    """Remove what an interrupted run of this attempt published for a replay fallback it no longer needs."""
    marker = unit.unit_root / "replay-fallback.json"
    current = None if scope is None else sanitize_instance_slug(scope.scope_id)
    previous = json.loads(marker.read_bytes()).get("instance") if marker.is_file() else None
    if previous and previous != current:
        for stale in (_job_output_dir(unit.job, CODEQL_DATABASE, instance=previous) / "database",
                      _job_output_dir(unit.job, CODEQL_GRAPH_EXPORT) / previous):
            if stale.is_dir():
                shutil.rmtree(stale)
    if previous or current:
        atomic_json(marker, {"instance": current})


def _database_isolated(unit: UnitContext, scope: CodeQLScope,
                       receipts: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any]:
    try:
        return _database_one(unit, scope, receipts)
    except (RuntimeError, TimeoutError) as exc:
        safety.fail(f"CodeQL database producer failed: {type(exc).__name__}", action="codeql.database")
        gap = f"CodeQL {scope.language} database producer failed ({type(exc).__name__})"
        _emit_unexecuted(unit, "CODEQL_ACTION_FAILED", scope, tool_id="codeql", action="database",
                         reason=gap)
        return {"scope": asdict(scope), "terminal_status": "FAILED", "database_reused": False,
                "database_identity": None, "gaps": [gap]}


def _sarif_excluder(unit: UnitContext, scope: CodeQLScope, database: Mapping[str, Any]):
    """Classify a result's file exactly as normalization would, or return ``None`` to keep the result."""
    sources = AcceptedSources.of(scope.files)
    prefixes = _scope_source_prefixes(unit, scope, database)
    dispositions = getattr(_settings(unit), "source_dispositions", None) or SourceDispositions()

    def catalog() -> AcceptedSources:
        try:
            return _accepted_sources(unit.job.run_root, unit.job.source_fingerprint)
        except FrameworkIntegrityError:
            raise
        except (OSError, ValueError) as exc:
            # Our own record, so an error in it says nothing about the results.
            raise FrameworkIntegrityError("accepted target catalog is unreadable") from exc

    def exclude(artifact: Mapping[str, Any], uri_bases: Any) -> str | None:
        location = asdict(map_location(
            {"artifactLocation": artifact}, files=sources, root=scope.root, uri_bases=uri_bases,
            source_prefixes=prefixes, catalog=catalog))
        if is_third_party_codeql_path(location["path"] or artifact.get("uri")):
            return "vendored"
        path = (location["producer_location"].get("outside_target_path") if is_outside_target(location)
                else location["path"])
        kind = dispositions.classify(path or None)
        return None if kind == FIRST_PARTY else kind

    return exclude


def _load_query_sarif(unit: UnitContext, scope: CodeQLScope, database: Mapping[str, Any],
                      path: Path) -> tuple[Mapping[str, Any], Mapping[str, Any] | None]:
    """Load the query results, first reducing a file over the limits instead of losing every finding.

    The file CodeQL wrote stays next to the reduced one. The returned reduction record is ``None`` when
    the file was within its limits.
    """
    settings = _settings(unit)
    limits = {"bytes_limit": settings.sarif_bytes_limit, "result_limit": settings.result_limit}
    try:
        return load_sarif(path, **limits), None
    except SarifBoundsError:
        native = path.with_name(UNBOUNDED_SARIF_NAME)
        os.replace(path, native)
        try:
            reduction = reduce_sarif(native, path, exclude=_sarif_excluder(unit, scope, database), **limits)
            sarif = load_sarif(path, **limits)
        except BaseException:
            os.replace(native, path)
            raise
    reduction["native"]["path"] = native.relative_to(unit.job.run_root).as_posix()
    return sarif, reduction


def _query_gap(scope: CodeQLScope, profile: Mapping[str, Any], outcome: str) -> str:
    return _source_only_step_gap(scope, f"query set {profile['query_id']} ({profile['query_suite']})", outcome,
                                 "were not assessed for that query set")


def _query_one(unit: UnitContext, database: Mapping[str, Any],
               query_profile: Mapping[str, Any]) -> Mapping[str, Any]:
    from uuid import uuid4
    invocation = uuid4().hex
    if database.get("terminal_status") != "SUCCEEDED":
        reason = "CodeQL query skipped because database creation failed"
        _emit_unexecuted(unit, "CODEQL_ACTION_SKIPPED", _scope_from(database["scope"]), tool_id="codeql",
                         action="analyze", reason=reason, profile=query_profile)
        return {**database, "query_profile": dict(query_profile),
                "query_reused": False, "query_identity": None,
                "gaps": list(database.get("gaps", ())) + [reason]}
    settings = _settings(unit)
    scope = _scope_from(database["scope"])
    query_component = f"query_{scope.language}_{query_profile['query_id']}"
    policy = _scope_query_policy(settings, scope.language)
    identity = _query_identity(database, query_profile, settings, policy=policy,
                              query_release=_policy(unit).releases.values.get(query_component))
    scope_root = _scope_scratch_root(unit, scope.scope_id)
    root = scope_root / "queries" / str(query_profile["query_id"])
    root.mkdir(parents=True, exist_ok=True)
    db_dir = _resolve_scope_database_dir(unit, scope, database)
    failure_is_gap = _source_only_csharp(scope)
    if failure_is_gap:
        # The folder is resolved, so a link in its recorded place only shows in the record.
        _refuse_linked("codeql.query", unit.job.run_root / str(database.get("database_dir") or "."))
        _refuse_replaced_database(db_dir, "codeql.query")
    checkpoint_path, sarif_path = root / "query-checkpoint.json", root / "sarif" / "results.sarif"
    database_gaps = list(database.get("gaps", ()))
    existing = _eligible_checkpoint(unit, checkpoint_path, identity, QUERY_CHECKPOINT_SCHEMA,
                                   "codeql_runner", query_component)
    if existing is not None:
        unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                              **_metrics_scope(scope), action="analyze",
                              database_identity=database["database_identity"], query_identity=identity,
                              query_profile=query_profile["query_id"], query_suite=query_profile["query_suite"],
                              query_pack=query_profile["query_pack"],
                              query_pack_version=query_profile["query_pack_version"],
                              checkpoint_reused=True)
        if not sarif_path.is_file() or sarif_path.is_symlink() or file_sha256(sarif_path) != existing.get("sarif_sha256"):
            raise FrameworkIntegrityError("accepted CodeQL query checkpoint or SARIF changed")
        sarif = load_sarif(sarif_path, bytes_limit=settings.sarif_bytes_limit,
                           result_limit=settings.result_limit)
        original_execution = existing.get("query_execution")
        if original_execution is None:
            previous = accepted_handoff(unit.job.run_root, "job_codeql_analysis")
            if previous is not None:
                execution_path = (root / "executions" / "query" / "receipt.json").relative_to(
                    unit.job.run_root).as_posix()
                original_execution = next((item for item in previous.handoff.get("artifacts", ())
                                           if item.get("path") == execution_path), None)
        if original_execution is not None:
            original_execution = artifact_reference(unit.job.run_root, original_execution).as_dict()
        provenance_gaps = ([] if original_execution is not None else
                           ["provenance_unavailable: reused CodeQL query has no verified execution receipt"])
        coverage = source_coverage.results_record(
            scope, source_coverage.archived_files(db_dir, source_prefix=scope.external_source_prefix),
            sarif, source_prefixes=_scope_source_prefixes(unit, scope, database))
        coverage_gaps = source_coverage.results_gaps(scope, coverage)
        reduction, unfinished = existing.get("sarif_reduction"), existing.get("unfinished_queries")
        selection = existing.get("query_selection")
        if unfinished is not None and (missing := query_runner.unfinished_gap(unfinished)):
            coverage_gaps.append(missing)
        if reduction is not None and (reduced := reduction_gap(reduction)):
            coverage_gaps.append(reduced)
        status = "FAILED" if coverage["status"] == source_coverage.MISSING else "SUCCEEDED"
        if status == "FAILED" and _source_only_csharp(scope):
            coverage_gaps.append(_query_gap(scope, query_profile, "covered no source file"))
        else:
            safety.failed_result(status == "FAILED", "CodeQL results cover no source file", action="codeql.query")
        result_count = sum(len(run.get("results", ())) for run in sarif["runs"])
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                              **_metrics_scope(scope), action="analyze",
                              database_identity=database["database_identity"], query_identity=identity,
                              query_profile=query_profile["query_id"], query_suite=query_profile["query_suite"],
                              query_pack=query_profile["query_pack"],
                              query_pack_version=query_profile["query_pack_version"],
                              disposition=status, duration_ms=0, result_count=result_count,
                              gap_count=len(coverage_gaps), gaps=coverage_gaps, checkpoint_reused=True, truncated=False, **_REUSED_QUERY_METRICS,
                              metrics_receipt=_artifact(unit.job.run_root, checkpoint_path))
        return {**database, "terminal_status": status, "query_profile": dict(query_profile),
                "query_identity": identity, "query_reused": True, "results_coverage": coverage,
                "sarif": _artifact(unit.job.run_root, sarif_path),
                "query_execution": original_execution,
                "sarif_result_count": result_count,
                **({"sarif_reduction": reduction} if reduction is not None else {}),
                **({"unfinished_queries": unfinished} if unfinished is not None else {}),
                **({"query_selection": selection} if selection is not None else {}),
                "gaps": [*database_gaps, *provenance_gaps, *coverage_gaps]}
    query_database = root / "query-database"
    if query_database.exists():
        shutil.rmtree(query_database)

    if sarif_path.parent.exists():
        shutil.rmtree(sarif_path.parent)
    image_value = _safe_json(unit.job.run_root, database["image"])
    from appsec_review.codeql import CodeQLImage
    image = CodeQLImage(**image_value)
    executor = CodeQLExecutor(image=image, run_root=unit.job.run_root, settings=settings)
    unit.job.events.write("TOOL_INVOCATION_STARTED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                          **_metrics_scope(scope), action="analyze",
                          database_identity=database["database_identity"], query_identity=identity,
                          image_id=image.image_id, query_profile=query_profile["query_id"],
                          query_suite=query_profile["query_suite"],
                          query_pack=query_profile["query_pack"],
                          query_pack_version=query_profile["query_pack_version"])
    query_set = (["--pack", str(query_profile["query_pack"]),
                  "--pack-version", str(query_profile["query_pack_version"]),
                  "--suite", str(query_profile["query_suite"])]
                 if query_profile["kind"] in {"default", "pack"} else
                 ["--suite-path", f"{str(query_profile['root']).rstrip('/')}/{query_profile['query_suite']}"])
    timings_path = root / execution_metrics.QUERY_TIMINGS_NAME
    timings_path.unlink(missing_ok=True)
    staged_runner = _stage_query_runner(root, _runtime_user(unit), policy)
    result = executor.execute("query", (
        "--database", "query-database", "--output", "sarif/results.sarif",
        *query_set, "--threads", str(settings.threads), "--ram", str(settings.ram_mb),
        "--max-paths", str(settings.max_paths),
    ), scratch_root=root, database_source=db_dir, **_gap_on_failure(failure_is_gap))
    safety.failed_result((result.timed_out or result.exit_code != 0) and not failure_is_gap,
                         "CodeQL query execution failed", action="codeql.query")
    shutil.rmtree(query_database, ignore_errors=True)
    shutil.rmtree(staged_runner, ignore_errors=True)
    status = "FAILED" if result.timed_out or result.exit_code != 0 else "SUCCEEDED"
    gaps = (["CodeQL query execution timed out"] if result.timed_out else
            [f"CodeQL query execution exited {result.exit_code}"] if result.exit_code != 0 else [])
    result_count = 0
    sarif = coverage = reduction = unfinished = selection = None
    if failure_is_gap:
        _refuse_linked("codeql.query", sarif_path.parent, sarif_path, timings_path,
                       sarif_path.parent / query_policy.SELECTION_NAME,
                       sarif_path.parent / query_runner.UNFINISHED_NAME)
    if status == "SUCCEEDED":
        try:
            selection = query_policy.load_selection(sarif_path.parent / query_policy.SELECTION_NAME, policy)
            unfinished = query_runner.load_unfinished(sarif_path.parent / query_runner.UNFINISHED_NAME)
            sarif, reduction = _load_query_sarif(unit, scope, database, sarif_path)
            result_count = sum(len(run.get("results", ())) for run in sarif["runs"])
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            sarif = None
            ordinary = failure_is_gap and isinstance(exc, _MALFORMED_RESULTS)
            safety.failed_result(not ordinary, f"CodeQL returned invalid SARIF: {type(exc).__name__}",
                                 action="codeql.query")
            if failure_is_gap and not ordinary:
                raise
            detail = str(exc)[:200] if isinstance(exc, ValueError) else type(exc).__name__
            status, gaps = "FAILED", [f"CodeQL query results were not accepted: {detail}"]
    if sarif is not None:
        coverage = source_coverage.results_record(
            scope, source_coverage.archived_files(db_dir, source_prefix=scope.external_source_prefix),
            sarif, source_prefixes=_scope_source_prefixes(unit, scope, database))
        gaps = source_coverage.results_gaps(scope, coverage)
        if unfinished is not None and (missing := query_runner.unfinished_gap(unfinished)):
            gaps.append(missing)
        if reduction is not None and (reduced := reduction_gap(reduction)):
            gaps.append(reduced)
        if coverage["status"] == source_coverage.MISSING:
            safety.failed_result(not failure_is_gap, "CodeQL results cover no source file", action="codeql.query")
            status = "FAILED"
    if status == "FAILED" and failure_is_gap:
        gaps = [*gaps, _query_gap(scope, query_profile, "timed out" if result.timed_out else "failed")]
    execution = _execution_artifact(unit, root, "query")
    per_query = _query_metrics(unit.job.run_root, root / "executions" / "query",
                               execution_metrics.analyze_query_metrics(timings_path, sarif, reduction))
    unit.job.events.write("TOOL_INVOCATION_COMPLETED", unit_id=unit.unit_id, tool_id="codeql", tool_invocation_id=invocation,
                          **_metrics_scope(scope), action="analyze",
                          database_identity=database["database_identity"], query_identity=identity,
                          image_id=image.image_id, query_profile=query_profile["query_id"],
                          query_suite=query_profile["query_suite"],
                          query_pack=query_profile["query_pack"],
                          query_pack_version=query_profile["query_pack_version"], disposition=status,
                          duration_ms=result.duration_ms, result_count=result_count,
                          gap_count=len(gaps), gaps=gaps, timed_out=result.timed_out, **per_query,
                          checkpoint_reused=False, truncated=result.stdout_truncated or result.stderr_truncated,
                          metrics_receipt=execution)
    value = {**database, "terminal_status": status, "query_profile": dict(query_profile),
             "query_identity": identity,
             "query_reused": False, "query_execution": execution, "results_coverage": coverage,
             "sarif_result_count": result_count,
             **({"sarif_reduction": reduction} if reduction is not None else {}),
             **({"unfinished_queries": unfinished} if unfinished is not None else {}),
             **({"query_selection": selection} if selection is not None else {}),
             "gaps": [*database_gaps, *gaps]}
    if status == "SUCCEEDED":
        atomic_json(checkpoint_path, {"schema": QUERY_CHECKPOINT_SCHEMA, "identity": identity,
                    "terminal_status": "SUCCEEDED", "sarif_sha256": file_sha256(sarif_path),
                    "query_execution": execution, "query_selection": selection,
                    **({"sarif_reduction": reduction} if reduction is not None else {}),
                    **({"unfinished_queries": unfinished} if unfinished is not None else {})})
        value["sarif"] = _artifact(unit.job.run_root, sarif_path)
    elif sarif_path.is_file():
        if sarif_path.stat().st_size <= settings.sarif_bytes_limit:
            value["sarif"] = _artifact(unit.job.run_root, sarif_path)
        else:
            value["gaps"] = [*value["gaps"], "native_output_unavailable: failed CodeQL SARIF exceeded its byte bound"]
    return value


def _export_profile(settings: CodeQLAnalysisSettings, language: str) -> Mapping[str, Any] | None:
    """The configured, lock-equal graph export pack of one language, or ``None``."""
    configured = settings.languages.get(language)
    if not settings.export_queries.enabled or configured is None or not configured.export_queries:
        return None
    return asdict(configured.export_queries[0])


def _verify_export_sources(repository_root: Path, profile: Mapping[str, Any],
                           settings: CodeQLAnalysisSettings) -> None:
    """Check supplied execution assets are available without measuring their payloads."""
    lock = repository_root.joinpath(*_ASSET_LOCK)
    if not lock.is_file() or lock.is_symlink():
        raise FrameworkIntegrityError("CodeQL asset configuration is unavailable")
    pack = repository_root / str(profile["source_path"])
    if not pack.is_dir() or pack.is_symlink():
        raise FrameworkIntegrityError("CodeQL graph export pack is unavailable")
    for path, digest in ((pack / "qlpack.yml", profile["query_pack_sha256"]),
                         (pack / str(profile["query_suite"]), profile["query_suite_sha256"]),
                         (repository_root / str(profile["columns_path"]), profile["columns_sha256"]),
                         (repository_root / str(profile["catalog_path"]), profile["catalog_sha256"])):
        if not path.is_file() or path.is_symlink():
            raise FrameworkIntegrityError(f"CodeQL graph export input {path.name} is unavailable")


def _export_identity(database: Mapping[str, Any], profile: Mapping[str, Any],
                     settings: CodeQLAnalysisSettings, *, runner_sha256: str,
                     seeds: Iterable[tuple[str, int, int]] | None = None) -> str:
    """Export checkpoint identity (plan section 7.2).

    It binds the database identity and tree, the export pack (not the catalog, which only the
    downstream normalizer reads), the export bounds and the runner. Query suites, SARIF limits and
    normalizers are deliberately absent, so a SARIF change never invalidates an export. The export
    scope (mode, and in seeded mode the depth, seed limit and sorted seed set) is bound too, so any
    change of what seeds the neighborhood re-runs the export.
    """
    export = settings.export_queries
    return hashlib.sha256(canonical_json({
        "schema": EXPORT_CHECKPOINT_SCHEMA,
        "database_identity": database["database_identity"],
        "database_tree_sha256": database.get("database_tree_sha256"),
        "export_pack": {key: value for key, value in _query_material(profile).items()
                        if key not in {"catalog_path", "catalog_sha256"}},
        "export_manifest_schema": EXPORT_MANIFEST_SCHEMA,
        "bounds": {"row_limit": settings.export_queries.row_limit,
                   "max_bytes": settings.export_queries.max_bytes,
                   "timeout_seconds": settings.export_queries.timeout_seconds},
        "export_scope": seeding.identity_fragment(export.mode, export.seed_depth, _effective_seed_limit(export), seeds),
        "runner_sha256": runner_sha256,
    })).hexdigest()


EXPORT_MAX_THREADS = 6
EXPORT_MAX_RAM_MB = 6144
# A seeded neighborhood above this many functions is exported at a smaller depth. On a large C++
# program three call steps reach most of the code, which defeats seeding and outlasts any deadline.
EXPORT_MAX_FUNCTIONS = 25_000


class _ExportRuntimeSettings:
    """Right-sized runtime resource view clamped safely to configured container/slice ceilings.

    The export runs the same program-wide analyses as the query sets, so it may use as much as the
    configured query ``threads`` and ``ram_mb``; the ceilings only apply below that.
    """

    __slots__ = ("_base", "threads", "ram_mb", "compile_threads", "compile_ram_mb")

    def __init__(self, base: Any, *, budget: Any = None) -> None:
        raw_threads, raw_ram = action_resources(base, "export")
        self._base = base
        threads_ceiling = max(EXPORT_MAX_THREADS, int(base.threads))
        ram_ceiling = max(EXPORT_MAX_RAM_MB, int(base.ram_mb))
        for attr in ("max_threads", "container_cpus", "slice_cpus"):
            val = getattr(base, attr, None)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 1:
                threads_ceiling = min(threads_ceiling, val)
        for attr in ("max_ram_mb", "container_memory_mb", "slice_memory_mb"):
            val = getattr(base, attr, None)
            if isinstance(val, int) and not isinstance(val, bool) and val >= 512:
                ram_ceiling = min(ram_ceiling, val)
        if budget is not None:
            b_cpu = getattr(budget, "cpu", None)
            if isinstance(b_cpu, int) and not isinstance(b_cpu, bool) and b_cpu >= 1:
                threads_ceiling = min(threads_ceiling, b_cpu)
            b_mem = getattr(budget, "memory_mb", None)
            if isinstance(b_mem, int) and not isinstance(b_mem, bool) and b_mem >= 512:
                staging = getattr(budget, "staging_memory_mb", 0)
                staging_mb = (
                    staging
                    if isinstance(staging, int) and not isinstance(staging, bool) and staging > 0
                    else 0
                )
                ram_ceiling = min(ram_ceiling, max(512, b_mem - 1024 - staging_mb))
        self.threads = max(1, min(raw_threads, threads_ceiling))
        self.ram_mb = max(512, min(raw_ram, ram_ceiling))
        self.compile_threads = self.threads
        self.compile_ram_mb = self.ram_mb

    def __getattr__(self, name: str) -> Any:
        return getattr(self._base, name)


def _export_execution_settings(settings: Any, *, budget: Any = None) -> _ExportRuntimeSettings:
    if isinstance(settings, _ExportRuntimeSettings) and budget is None:
        return settings
    base = settings._base if isinstance(settings, _ExportRuntimeSettings) else settings
    return _ExportRuntimeSettings(base, budget=budget)


_BATCH_EXPORT_SCRIPT_NAME = "_batch_export_runner.py"
_CONTAINER_BATCH_EXPORT_PATH = f"/scratch/export/{_BATCH_EXPORT_SCRIPT_NAME}"


def _rewrite_export_docker_command(
    command: Sequence[str],
    *,
    precompiled: bool = True,
    timeout_seconds: int | None = None,
) -> tuple[str, ...]:
    """Rewrite a ``CodeQLExecutor`` ``export`` container invocation to run the staged batch runner."""
    tokens = [str(token) for token in command]
    if len(tokens) < 4 or tokens[0] != "docker" or tokens[1] != "run":
        return tuple(tokens)
    for idx in range(len(tokens) - 1):
        if tokens[idx] == RUNNER_CONTAINER_PATH and tokens[idx + 1] == "export":
            tail = tokens[idx + 2:]
            timeout_flags: list[str] = []
            if (
                timeout_seconds is not None
                and not isinstance(timeout_seconds, bool)
                and isinstance(timeout_seconds, int)
                and timeout_seconds >= 1
            ):
                if "--batch-timeout-seconds" not in tail:
                    timeout_flags.extend(
                        ("--batch-timeout-seconds", str(batch_export_timeout_seconds(timeout_seconds)))
                    )
                if "--export-timeout-seconds" not in tail:
                    timeout_flags.extend(("--export-timeout-seconds", str(timeout_seconds)))
            replacement = [
                _CONTAINER_BATCH_EXPORT_PATH,
                "export",
                *(("--precompiled",) if precompiled else ()),
                *timeout_flags,
            ]
            return tuple([*tokens[:idx], *replacement, *tail])
    return tuple(tokens)


def _batch_export_docker_runner(
    base_runner: Runner | None = None, *, precompiled: bool = True
) -> Runner:
    underlying = base_runner or _default_container_runner

    def _runner(command: Sequence[str], timeout_seconds: int) -> tuple[int, bytes, bytes, bool]:
        rewritten = _rewrite_export_docker_command(
            command, precompiled=precompiled, timeout_seconds=timeout_seconds
        )
        return underlying(rewritten, timeout_seconds)

    return _runner


def _stage_batch_export_runner(staging: Path, runtime_user: str) -> Path:
    """Stage the stdlib-only batch export runner into disposable ``export/`` scratch."""
    staging.mkdir(parents=True, exist_ok=True)
    destination = staging / _BATCH_EXPORT_SCRIPT_NAME
    shutil.copyfile(Path(batch_export.__file__), destination)
    destination.chmod(0o444)
    grant_runtime_user(destination, runtime_user)
    return destination


def _stage_source_only_runner(root: Path, runtime_user: str) -> None:
    directory = root / source_only_runner.STAGED_DIRECTORY
    directory.mkdir()
    destination = directory / source_only_runner.STAGED_NAME
    shutil.copyfile(Path(source_only_runner.__file__), destination)
    destination.chmod(0o444)
    grant_runtime_user(directory, runtime_user, recursive=True)


def _stage_query_runner(root: Path, runtime_user: str, policy: Mapping[str, Any]) -> Path:
    """Stage the stdlib-only query runner with the rules it may run, and the process control it
    shares with graph export."""
    directory = root / query_runner.STAGED_DIRECTORY
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir()
    for module, name in ((query_runner, query_runner.STAGED_NAME), (query_policy, query_policy.STAGED_NAME),
                         (batch_export, "batch_export.py")):
        shutil.copyfile(Path(module.__file__), directory / name)
        (directory / name).chmod(0o444)
    atomic_json(directory / query_policy.POLICY_NAME, policy)
    (directory / query_policy.POLICY_NAME).chmod(0o444)
    grant_runtime_user(directory, runtime_user, recursive=True)
    return directory


def _default_export_executor(
    image: Any, run_root: Path, settings: Any, *, runner: Runner | None = None
) -> Any:
    if CodeQLExecutor is _RuntimeCodeQLExecutor:
        return CodeQLExecutor(
            image=image,
            run_root=run_root,
            settings=settings,
            runner=_batch_export_docker_runner(runner),
        )
    if runner is not None:
        return CodeQLExecutor(image=image, run_root=run_root, settings=settings, runner=runner)
    return CodeQLExecutor(image=image, run_root=run_root, settings=settings)


def _stage_export(unit: UnitContext, scope_root: Path, staging: Path, profile: Mapping[str, Any],
                  *, mode: str = "whole_program", depth: int = 0,
                  seed_rows: Iterable[tuple[str, int, int]] = ()) -> None:
    """Disposable database copy plus the repository-owned pack, columns, lock and export scope in scratch.

    ``scope.csv`` and ``seeds.csv`` are the header-less external predicate inputs of the QL pack
    (seeded-codeql-neighborhoods.md section 5); ``seeds.csv`` is empty in whole-program mode.
    """
    del scope_root
    repository = unit.job.repository_root
    staging.mkdir(parents=True, exist_ok=True)
    _copy_directory_files(repository / str(profile["source_path"]), staging / "pack")
    _make_workspace_accessible(staging / "pack", _runtime_user(unit))
    shutil.copyfile(repository / str(profile["columns_path"]), staging / "columns.json")
    shutil.copyfile(repository.joinpath(*_ASSET_LOCK), staging / "assets.lock.json")
    (staging / SCOPE_FILE).write_text(seeding.scope_csv(mode, depth), encoding="utf-8")
    (staging / SEEDS_FILE).write_text(
        seeding.seeds_csv(seed_rows if mode == "seeded" else ()), encoding="utf-8")
    for path in (staging / "columns.json", staging / "assets.lock.json", staging / SCOPE_FILE,
                 staging / SEEDS_FILE):
        path.chmod(0o444)
    grant_runtime_user(staging, _runtime_user(unit))


def _verify_export_manifest(root: Path, scope: CodeQLScope, profile: Mapping[str, Any],
                            settings: CodeQLAnalysisSettings, *, seed_count: int = 0) -> Mapping[str, Any]:
    manifest = json.loads((root / EXPORT_MANIFEST_NAME).read_text(encoding="utf-8"))
    pack = manifest.get("pack")
    if (manifest.get("language") != scope.language or not isinstance(pack, Mapping) or
            pack.get("tree_sha256") != profile["tree_sha256"] or
            pack.get("query_pack") != profile["query_pack"] or
            pack.get("query_pack_version") != profile["query_pack_version"] or
            pack.get("columns_sha256") != profile["columns_sha256"] or
            manifest.get("row_limit") != settings.export_queries.row_limit or
            manifest.get("max_bytes") != settings.export_queries.max_bytes):
        raise GraphExportIntegrityError("graph export manifest differs from the configured pack or bounds")
    recorded = manifest.get("scope")
    if recorded is not None:
        export = settings.export_queries
        seeded = export.mode == "seeded"
        if (not isinstance(recorded, Mapping) or recorded.get("mode") != export.mode or
                (seeded and recorded.get("depth") != export.seed_depth) or
                recorded.get("seed_count") != (seed_count if seeded else 0)):
            raise GraphExportIntegrityError("graph export manifest scope differs from the configured export scope")
    reduced = manifest.get("reduced_depth")
    if reduced is not None:
        used = reduced.get("used") if isinstance(reduced, Mapping) else None
        if (not isinstance(used, int) or isinstance(used, bool) or settings.export_queries.mode != "seeded" or
                not 0 <= used < settings.export_queries.seed_depth or
                reduced.get("requested") != settings.export_queries.seed_depth or
                not isinstance(reduced.get("gap"), str) or not reduced["gap"]):
            raise GraphExportIntegrityError("graph export manifest records an invalid reduced depth")
    return manifest


def _export_base(scope: CodeQLScope, database: Mapping[str, Any]) -> dict[str, Any]:
    return {"scope_id": scope.scope_id, "language": scope.language, "root": scope.root,
            "build_unit_id": scope.build_unit_id, "database_identity": database.get("database_identity"),
            "export_identity": None, "export_reused": False}


def _require_seed_reports(documents: Mapping[str, Mapping[str, Any]], settings: CodeQLAnalysisSettings) -> None:
    """A seeded export must carry both report queries; their absence is an invalid export."""
    if settings.export_queries.mode == "seeded" and not {"seed_functions", "neighborhood"} <= set(documents):
        raise GraphExportIntegrityError("seeded graph export lacks its seed_functions or neighborhood report")


def _seeded_record(settings: CodeQLAnalysisSettings, scope_seeds: seeding.ScopeSeeds,
                   plan: seeding.SeedPlan | None, documents: Mapping[str, Mapping[str, Any]],
                   manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Spec section 6 ``seeded`` object of one exported scope; ``depth`` is the depth really used."""
    export = settings.export_queries
    if export.mode != "seeded":
        return seeding.whole_program_section()
    reduced = manifest.get("reduced_depth")
    section = seeding.seeded_section(
        depth=reduced["used"] if reduced else export.seed_depth,
        seed_limit=_effective_seed_limit(export), scope_seeds=scope_seeds,
        plan=plan or seeding.SeedPlan(), seed_functions=documents.get("seed_functions"),
        neighborhood=documents.get("neighborhood"))
    if reduced:
        section["requested_depth"] = export.seed_depth
        section["gaps"] = [reduced["gap"], *section["gaps"]]
    return section


def _export_gaps(manifest: Mapping[str, Any], documents: Mapping[str, Mapping[str, Any]],
                 seeded: Mapping[str, Any]) -> list[str]:
    """Every known gap of an accepted export: truncated, failed or unfinished queries and seeds."""
    gaps = [f"CodeQL graph export {query_id} truncated at {manifest['row_limit']} rows"
            for query_id in sorted(documents) if documents[query_id]["truncated"]]
    gaps.extend(str(gap) for gap in (*manifest.get("gaps", ()), *seeded["gaps"]) if gap)
    return list(dict.fromkeys(gaps))


def _export_success(unit: UnitContext, base: Mapping[str, Any], identity: str, root: Path,
                    manifest: Mapping[str, Any], documents: Mapping[str, Mapping[str, Any]],
                    *, reused: bool, execution: Mapping[str, Any] | None,
                    seeded: Mapping[str, Any] | None = None) -> dict[str, Any]:
    truncated = sorted(query_id for query_id, document in documents.items() if document["truncated"])
    seeded = seeding.whole_program_section() if seeded is None else seeded
    gaps = _export_gaps(manifest, documents, seeded)
    value = {**base, "export_status": "SUCCEEDED", "export_identity": identity, "export_reused": reused,
             "export_pack": dict(manifest["pack"]),
             "export_manifest": _artifact(unit.job.run_root, root / EXPORT_MANIFEST_NAME),
             "export_files": [{"query_id": item["query_id"],
                               **_artifact(unit.job.run_root, root / str(item["path"]))}
                              for item in manifest["exports"]],
             "export_count": len(documents),
             "row_count": sum(int(document["row_count"]) for document in documents.values()),
             "exported_rows": sum(len(document["rows"]) for document in documents.values()),
             "truncated_queries": truncated, "seeded": dict(seeded), "gaps": gaps}
    if execution is not None:
        value["export_execution"] = execution
    return value


def _filter_prepared_outside_seeds(
    prepared: seeding.PreparedSeeds,
    plan_value: CodeQLPlan,
    *,
    language: str | None = None,
    export_languages: Iterable[str] | None = None,
) -> seeding.PreparedSeeds:
    """Drop outside seed locations on files outside the applicable CodeQL export language(s)."""
    if not prepared.outside_locations:
        return prepared
    active_languages = {scope.language for scope in plan_value.scopes} | {
        str(raw.get("language"))
        for raw in plan_value.decisions
        if isinstance(raw, Mapping) and str(raw.get("action") or "").upper() in {"RUN", "GAP"}
    }
    na_languages = {
        str(item.get("language"))
        for item in plan_value.non_applicable
        if isinstance(item, Mapping) and item.get("language")
    } | {
        str(raw.get("language"))
        for raw in plan_value.decisions
        if isinstance(raw, Mapping)
        and str(raw.get("action") or "").upper() == "SKIP"
        and str(raw.get("language") or "") not in active_languages
    }
    eligible_inventory = set(plan_value.extractor_inventory)
    allowed_exports = set(export_languages) if export_languages is not None else None

    def _eligible(path: str) -> bool:
        file_language = codeql_language_for_path(path)
        if file_language is None:
            return False
        if language is not None and file_language != language:
            return False
        if allowed_exports is not None and file_language not in allowed_exports:
            return False
        if file_language in active_languages:
            return True
        if file_language in na_languages:
            return False
        return file_language in eligible_inventory

    filtered = tuple(item for item in prepared.outside_locations if _eligible(item[0]))
    if filtered == prepared.outside_locations:
        return prepared
    identity = hashlib.sha256(
        canonical_json({
            "base_identity": prepared.identity,
            **({"language": language} if language is not None else {}),
            "outside_locations": filtered,
        })
    ).hexdigest()
    return replace(prepared, identity=identity, outside_locations=filtered)


def _export_completeness_gaps(item: Mapping[str, Any]) -> list[str]:
    """Return graph-export gaps that represent incomplete CodeQL database, budget, or query coverage."""
    raw = [str(gap) for gap in item.get("gaps", ()) if str(gap)]
    if item.get("export_status") not in {"SUCCEEDED", "NOT_APPLICABLE"}:
        return raw
    return seeding.completeness_gaps(raw)


def _control_dispositions(
    decisions: Sequence[Mapping[str, Any]],
    scope_statuses: Mapping[tuple[Any, Any], str] | None = None,
) -> list[dict[str, Any]]:
    """Map applicability decisions to schema-valid control-layer ``ProducerStatus`` dispositions."""
    partial_reasons = {
        "EVIDENCE_INCOMPLETE",
        "ARTIFACT_VALIDATION_FAILED",
        "INVENTORY_UNAVAILABLE",
        "CAPABILITY_UNSUPPORTED",
    }
    failure_statuses = {
        "FAILED", "BLOCKED", "TIMED_OUT", "TIMEOUT", "OOM_KILLED", "UNAVAILABLE",
        "COMPLETED_WITH_GAPS", "PARTIAL", "DEGRADED",
    }
    status_by_key = scope_statuses or {}
    mapped: list[dict[str, Any]] = []
    for decision in decisions:
        if not isinstance(decision, Mapping):
            continue
        raw = decision.get("disposition")
        scope_id = decision.get("project_id") or decision.get("scope_id")
        language = decision.get("language")
        reason_code = decision.get("reason_code")
        feature = decision.get("feature")
        if raw in {"SUCCEEDED", "SKIPPED_NA", "SKIPPED_POLICY", "NOT_APPLICABLE"}:
            status = str(raw)
        elif raw == "GAP":
            scope_status = status_by_key.get((language, scope_id))
            if reason_code in partial_reasons:
                status = "COMPLETED_WITH_GAPS"
            elif isinstance(scope_status, str) and scope_status in failure_statuses:
                status = scope_status
            else:
                status = "COMPLETED_WITH_GAPS" if reason_code is not None else "FAILED"
        elif isinstance(raw, str) and raw:
            status = raw
        else:
            continue
        entry: dict[str, Any] = {"terminal_status": status}
        if isinstance(scope_id, str) and scope_id.strip():
            entry["scope_id"] = scope_id
        if isinstance(feature, str) and feature and isinstance(reason_code, str) and reason_code:
            entry["reason"] = f"{feature}: {reason_code}"
        mapped.append(entry)
    return mapped


def _seed_plan(unit: UnitContext, scopes: Sequence[CodeQLScope], *,
               extra_observation_shards: Sequence[Mapping[str, Any]] = (),
               prepared: seeding.PreparedSeeds | None = None) -> seeding.SeedPlan:
    """Seeds of every scope: accepted upstream shards, CodeQL's own findings and flows, structural fallbacks."""
    manifests = unit.output("plan.inventory").get("upstream_manifests", ())
    seed_limit = _effective_seed_limit(_settings(unit).export_queries)
    scan_limit = max(seed_limit, _SEED_CANDIDATE_SCAN_CEILING)
    try:
        raw_plan = seeding.extract_seeds(
            unit.job.run_root, manifests, scopes,
            seed_limit=scan_limit,
            extra_observation_shards=extra_observation_shards,
            include_structural_fallbacks=True,
            prepared=prepared,
        )
        flows = seeding.reported_flows(unit.job.run_root, extra_observation_shards, scopes)
    except seeding.SeedIntegrityError as exc:
        raise FrameworkIntegrityError(str(exc)) from exc

    prepared_structural = dict(prepared.structural) if prepared is not None else {}
    reranked_scopes: dict[str, seeding.ScopeSeeds] = {}
    for scope_id, raw_scope in raw_plan.scopes.items():
        obs_seeds = [
            seed for seed in raw_scope.seeds
            if not seed.sources or any(src.origin != "structural" for src in seed.sources)
        ]
        # The ends of high and critical flows come before everything else. The way between them gets at
        # most half of what is left; every other finding, with the ends of its flows, shares the rest.
        scope_flows = flows.get(scope_id, ())
        severe_flows = [flow for flow in scope_flows if flow.severe]
        merged = {seed.key: seed for seed in obs_seeds}
        for seed in seeding.flow_end_seeds(flow for flow in scope_flows if not flow.severe):
            merged[seed.key] = seeding.merge_sources(merged[seed.key], seed) if seed.key in merged else seed
        obs_seeds = list(merged.values())
        flow_seeds = {seed.key: seed for seed in seeding.select_flow_seeds(
            severe_flows, limit=seed_limit, path_tier=codeql_seed_path_tier, share_rest=True)}
        for seed in obs_seeds:
            if seed.key in flow_seeds:
                flow_seeds[seed.key] = seeding.merge_sources(seed, flow_seeds[seed.key])
        kept_obs: tuple[seeding.Seed, ...] = ()
        if len(flow_seeds) < seed_limit:
            kept_obs, _ = select_codeql_seeds((seed for seed in obs_seeds if seed.key not in flow_seeds),
                                              seed_limit=seed_limit - len(flow_seeds))
        chosen: dict[tuple[str, int, int], seeding.Seed] = {
            **flow_seeds, **{seed.key: seed for seed in kept_obs}}
        candidates = {seed.key for seed in obs_seeds} | {step for flow in severe_flows for step in flow.steps}
        dropped = len(candidates) - len(chosen)
        folders = (seeding.folder_counts((key[0] for key in candidates), (key[0] for key in chosen))
                   if dropped else ())
        if len(chosen) < seed_limit:
            if scope_id in prepared_structural:
                ordered_fallbacks = sorted(
                    prepared_structural[scope_id],
                    key=lambda pair: (codeql_seed_path_tier(pair[1].path), *pair[0][1:]),
                )
                fallback_iter = [pair[1] for pair in ordered_fallbacks]
            else:
                struct_only = [
                    seed for seed in raw_scope.seeds
                    if seed.sources and all(src.origin == "structural" for src in seed.sources)
                ]
                fallback_iter = sorted(
                    struct_only,
                    key=lambda item: (codeql_seed_path_tier(item.path), item.rank, item.key),
                )
            for fb_seed in fallback_iter:
                if fb_seed.key in chosen:
                    continue
                chosen[fb_seed.key] = fb_seed
                if len(chosen) >= seed_limit:
                    break
        final_seeds = tuple(chosen[key] for key in sorted(chosen))
        reranked_scopes[scope_id] = seeding.ScopeSeeds(
            scope_id,
            final_seeds,
            max(len(candidates), len(final_seeds)),
            dropped,
            folders,
            seeding.count_flow_ends(scope_flows, chosen),
        )
    return replace(raw_plan, scopes=reranked_scopes)


def _export_gap(scope: CodeQLScope) -> str:
    return _source_only_step_gap(scope, "graph export", "failed", "have no CodeQL facts in the code graph")


def _export_one(unit: UnitContext, database: Mapping[str, Any], *,
                executor_factory: Any = None, seed_plan: seeding.SeedPlan | None = None,
                runtime_settings: Any = None) -> Mapping[str, Any]:
    """Run (or verify and reuse) the hash-pinned graph export of one scope's database.

    In seeded mode the export runs only when the scope has seeds; a scope without any is SKIPPED
    with a named gap and a ``seeded`` ledger, never reported as a clean export.
    """
    settings = _settings(unit)
    scope = _scope_from(database["scope"])
    base = _export_base(scope, database)
    profile = _export_profile(settings, scope.language)
    if profile is None:
        reason = ("graph export is disabled in central configuration" if not settings.export_queries.enabled
                  else f"no hash-pinned CodeQL graph export pack for {scope.language}")
        return {**base, "export_status": "NOT_APPLICABLE", "reason": reason, "gaps": []}
    if database.get("terminal_status") != "SUCCEEDED":
        reason = "CodeQL graph export skipped because database creation failed"
        _emit_unexecuted(unit, "CODEQL_ACTION_SKIPPED", scope, tool_id="codeql-graph-export",
                         action="export", reason=reason, profile=profile)
        return {**base, "export_status": "SKIPPED", "gaps": [reason]}
    run_root = unit.job.run_root
    export = settings.export_queries
    seeded_mode = export.mode == "seeded"
    plan = seed_plan if seed_plan is not None or not seeded_mode else _seed_plan(unit, [scope])
    scope_seeds = plan.for_scope(scope.scope_id) if plan is not None else seeding.ScopeSeeds(scope.scope_id)
    if seeded_mode and not scope_seeds.seeds:
        section = seeding.skipped_section(depth=export.seed_depth, seed_limit=_effective_seed_limit(export),
                                          scope_seeds=scope_seeds, plan=plan or seeding.SeedPlan())
        _emit_unexecuted(unit, "CODEQL_ACTION_SKIPPED", scope, tool_id="codeql-graph-export",
                         action="export", reason=seeding.NO_SEEDS_GAP, profile=profile)
        return {**base, "export_status": "SKIPPED", "reason": seeding.NO_SEEDS_GAP,
                "seeded": section, "gaps": list(section["gaps"])}
    seed_rows = scope_seeds.rows if seeded_mode else ()
    releases = _release_projection(unit, "codeql_runner", f"export_{scope.language}")
    identity = _export_identity(database, profile, settings,
                               runner_sha256=json.dumps(releases, sort_keys=True), seeds=seed_rows)
    scope_instance = sanitize_instance_slug(scope.scope_id)
    db_dir = _resolve_scope_database_dir(unit, scope, database)
    scope_root = _scope_scratch_root(unit, scope.scope_id)
    raw_exports_root, staging = scope_root / "exports", scope_root / "export"
    published_exports_root = _job_output_dir(unit.job, CODEQL_GRAPH_EXPORT) / scope_instance
    checkpoint_path = scope_root / "export-checkpoint.json"
    from uuid import uuid4
    event = {"unit_id": unit.unit_id, "tool_id": "codeql-graph-export", "tool_invocation_id": uuid4().hex,
             **_metrics_scope(scope), "action": "export",
             "database_identity": database["database_identity"], "export_identity": identity,
             "export_pack": profile["query_pack"], "export_pack_version": profile["query_pack_version"],
             "query_suite": profile["query_suite"]}
    existing = _eligible_checkpoint(unit, checkpoint_path, identity, EXPORT_CHECKPOINT_SCHEMA,
                                   "codeql_runner", f"export_{scope.language}")
    if existing is not None:
        unit.job.events.write("TOOL_INVOCATION_STARTED", **event, checkpoint_reused=True)
        try:
            documents = load_graph_exports(published_exports_root, bytes_limit=settings.export_queries.max_bytes)
            manifest = _verify_export_manifest(published_exports_root, scope, profile, settings,
                                               seed_count=len(seed_rows))
            _require_seed_reports(documents, settings)
        except (OSError, ValueError) as exc:
            raise FrameworkIntegrityError("accepted CodeQL graph export changed after its checkpoint") from exc
        if file_sha256(published_exports_root / EXPORT_MANIFEST_NAME) != existing.get("manifest_sha256"):
            raise FrameworkIntegrityError("accepted CodeQL graph export manifest changed after its checkpoint")
        value = _export_success(unit, base, identity, published_exports_root, manifest, documents,
                                reused=True, execution=None,
                                seeded=_seeded_record(settings, scope_seeds, plan, documents, manifest))
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", **event, disposition="SUCCEEDED",
                              duration_ms=0, result_count=value["exported_rows"],
                              gap_count=len(value["gaps"]), checkpoint_reused=True,
                              truncated=bool(value["truncated_queries"]), **_REUSED_QUERY_METRICS,
                              metrics_receipt=_artifact(run_root, checkpoint_path))
        return value
    checkpoint_path.unlink(missing_ok=True)
    for path in (published_exports_root, raw_exports_root, staging, scope_root / "executions" / "export",
                 scope_root / "executions" / "compile"):
        if path.is_dir():
            shutil.rmtree(path)
    with operation_span(unit.job.events, "codeql.prepare.export", unit_id=unit.unit_id,
                        scope_id=scope.scope_id, tool_invocation_id=event["tool_invocation_id"]):
        _stage_export(unit, scope_root, staging, profile, mode=export.mode,
                     depth=export.seed_depth if seeded_mode else 0, seed_rows=seed_rows)
    exec_settings = settings if (runtime_settings is None or executor_factory is not None) else runtime_settings
    image = CodeQLImage(**_safe_json(run_root, database["image"]))
    executor = (executor_factory or _default_export_executor)(image, run_root, exec_settings)
    failure_is_gap = _source_only_csharp(scope)
    compiled = _precompile_export_pack(unit, image, executor, scope_root, profile, exec_settings,
                                       language=scope.language, event=event, failure_is_gap=failure_is_gap)
    if compiled is not None:
        shutil.rmtree(staging, ignore_errors=True)
        return {**base, "export_status": "FAILED", "export_identity": identity,
                "export_execution": compiled["execution"],
                "gaps": [*compiled["gaps"], *([_export_gap(scope)] if failure_is_gap else [])]}
    is_runtime_executor = isinstance(executor, _RuntimeCodeQLExecutor)
    if is_runtime_executor:
        _stage_batch_export_runner(staging, _runtime_user(unit))
    export_threads, export_ram_mb = action_resources(exec_settings, "export")
    outer_export_timeout = action_timeout(exec_settings, "export") if is_runtime_executor else None
    inner_batch_timeout = (
        batch_export_timeout_seconds(outer_export_timeout)
        if outer_export_timeout is not None
        else None
    )
    argv = graph_export_arguments(
        database="export/database", pack="export/pack", columns="export/columns.json",
        asset_lock="export/assets.lock.json", language=scope.language, output_dir="exports",
        row_limit=settings.export_queries.row_limit, max_bytes=settings.export_queries.max_bytes,
        threads=export_threads, ram_mb=export_ram_mb, scope_file=f"export/{SCOPE_FILE}",
        seeds_file=f"export/{SEEDS_FILE}",
        batch_timeout_seconds=inner_batch_timeout,
        export_timeout_seconds=outer_export_timeout,
        max_functions=EXPORT_MAX_FUNCTIONS if is_runtime_executor and seeded_mode else None)
    unit.job.events.write("TOOL_INVOCATION_STARTED", **event, image_id=image.image_id)
    if "database_source" in inspect.signature(executor.execute).parameters:
        result = executor.execute("export", argv, scratch_root=scope_root, database_source=db_dir,
                                  **_gap_on_failure(failure_is_gap))
    else:
        _copy_directory_files(db_dir, staging / "database", hardlink=True)
        _make_workspace_accessible(staging / "database", _runtime_user(unit), writable_files=True)
        result = executor.execute("export", argv, scratch_root=scope_root, **_gap_on_failure(failure_is_gap))
    safety.failed_result((result.timed_out or result.exit_code != 0) and not failure_is_gap,
                         "CodeQL graph export failed", action="codeql.export")
    shutil.rmtree(staging, ignore_errors=True)
    status = "FAILED" if result.timed_out or result.exit_code != 0 else "SUCCEEDED"
    gaps = (["CodeQL graph export timed out"] if result.timed_out else
            [f"CodeQL graph export exited {result.exit_code}"] if result.exit_code != 0 else [])
    if failure_is_gap:
        _refuse_linked("codeql.export", raw_exports_root)
    documents: Mapping[str, Mapping[str, Any]] = {}
    manifest: Mapping[str, Any] = {}
    if status == "SUCCEEDED":
        try:
            documents = load_graph_exports(raw_exports_root, bytes_limit=settings.export_queries.max_bytes)
            manifest = _verify_export_manifest(raw_exports_root, scope, profile, settings,
                                               seed_count=len(seed_rows))
            _require_seed_reports(documents, settings)
        except (OSError, ValueError) as exc:
            ordinary = failure_is_gap and isinstance(exc, _MALFORMED_EXPORT)
            safety.failed_result(not ordinary, f"CodeQL export output is invalid: {type(exc).__name__}",
                                 action="codeql.export")
            if failure_is_gap and not ordinary:
                raise
            status, gaps = "FAILED", [f"CodeQL graph export produced an invalid bounded export ({type(exc).__name__})"]
    if status == "FAILED" and failure_is_gap:
        gaps = [*gaps, _export_gap(scope)]
    seeded: Mapping[str, Any] | None = None
    if status == "SUCCEEDED":
        seeded = _seeded_record(settings, scope_seeds, plan, documents, manifest)
        gaps = _export_gaps(manifest, documents, seeded)
    execution = _execution_artifact(unit, scope_root, "export")
    per_query = _query_metrics(run_root, scope_root / "executions" / "export",
                               execution_metrics.export_query_metrics(manifest))
    unit.job.events.write("TOOL_INVOCATION_COMPLETED", **event, image_id=image.image_id,
                          disposition=status, duration_ms=result.duration_ms,
                          result_count=sum(len(item["rows"]) for item in documents.values()),
                          gap_count=len(gaps), gaps=gaps, checkpoint_reused=False,
                          truncated=(result.stdout_truncated or result.stderr_truncated or
                                     any(item["truncated"] for item in documents.values())),
                          timed_out=result.timed_out, **per_query,
                          metrics_receipt=execution)
    if status != "SUCCEEDED":
        shutil.rmtree(raw_exports_root, ignore_errors=True)
        return {**base, "export_status": "FAILED", "export_identity": identity,
                "export_execution": execution, "gaps": gaps}
    published_exports_root.parent.mkdir(parents=True, exist_ok=True)
    if published_exports_root.exists():
        shutil.rmtree(published_exports_root)
    os.replace(raw_exports_root, published_exports_root)
    if not manifest.get("failed_queries"):
        atomic_json(checkpoint_path, {"schema": EXPORT_CHECKPOINT_SCHEMA, "identity": identity,
                    "terminal_status": "SUCCEEDED",
                    "manifest_sha256": file_sha256(published_exports_root / EXPORT_MANIFEST_NAME)})
    return _export_success(unit, base, identity, published_exports_root, manifest, documents,
                           reused=False, execution=execution, seeded=seeded)


_PRECOMPILE_LOCKS: dict[str, threading.Lock] = {}
_PRECOMPILED: set[str] = set()
_PRECOMPILE_GUARD = threading.Lock()


def _precompile_export_pack(unit: UnitContext, image: Any, executor: Any, scope_root: Path,
                            profile: Mapping[str, Any], settings: CodeQLAnalysisSettings, *,
                            language: str, event: Mapping[str, Any],
                            failure_is_gap: bool = False) -> Mapping[str, Any] | None:
    """Fill the persistent compile cache before evaluation, under its own timeout and resources.

    A cold compile of the export pack costs minutes of CPU and would otherwise be charged to the
    evaluation timeout. Scopes that share the cache wait for the first compile and then hit it.
    Returns ``None`` when the cache is warm and a failure record (a named gap, never a clean
    result) when the compile fails or times out.
    """
    release = _policy(unit).releases.values.get(f"export_{language}")
    cacheable = bool(image.component_release_id and image.runner_release_id and release)
    key = (f"{getattr(image, 'platform', 'linux')}:"
           f"{compile_cache_volume(image, unit.job.run_root)}:{language}:{release}")
    with _PRECOMPILE_GUARD:
        lock = _PRECOMPILE_LOCKS.setdefault(key, threading.Lock())
    with lock:
        if cacheable and key in _PRECOMPILED:
            return None
        argv = graph_compile_arguments(
            pack="export/pack", columns="export/columns.json", asset_lock="export/assets.lock.json",
            language=language, threads=settings.compile_threads, ram_mb=settings.compile_ram_mb)
        from uuid import uuid4
        compile_event = {**event, "tool_id": "codeql-graph-export-compile", "action": "compile",
                         "tool_invocation_id": uuid4().hex}
        unit.job.events.write("TOOL_INVOCATION_STARTED", **compile_event, image_id=image.image_id)
        result = executor.execute("compile", argv, scratch_root=scope_root, **_gap_on_failure(failure_is_gap))
        safety.failed_result((result.timed_out or result.exit_code != 0) and not failure_is_gap,
                             "CodeQL query compilation failed", action="codeql.compile")
        failed = result.timed_out or result.exit_code != 0
        gaps = (["CodeQL graph export query compile timed out"] if result.timed_out else
                [f"CodeQL graph export query compile exited {result.exit_code}"] if failed else [])
        execution = _execution_artifact(unit, scope_root, "compile")
        stdout = getattr(result, "stdout_path", None)
        per_query = _query_metrics(unit.job.run_root, scope_root / "executions" / "compile",
                                   execution_metrics.compile_query_metrics(
                                       unit.job.run_root / str(stdout) if stdout else None))
        unit.job.events.write("TOOL_INVOCATION_COMPLETED", **compile_event, image_id=image.image_id,
                              disposition="FAILED" if failed else "SUCCEEDED",
                              duration_ms=result.duration_ms, result_count=0, gap_count=len(gaps),
                              gaps=gaps, checkpoint_reused=False,
                              truncated=result.stdout_truncated or result.stderr_truncated,
                              timed_out=result.timed_out, **per_query,
                              metrics_receipt=execution)
        if failed:
            return {"execution": execution, "gaps": gaps}
        if cacheable:
            _PRECOMPILED.add(key)
        return None


def _export_isolated(unit: UnitContext, database: Mapping[str, Any], *,
                     executor_factory: Any = None,
                     seed_plan: seeding.SeedPlan | None = None,
                     runtime_settings: Any = None) -> Mapping[str, Any]:
    try:
        return _export_one(unit, database, executor_factory=executor_factory, seed_plan=seed_plan,
                           runtime_settings=runtime_settings)
    except (RuntimeError, TimeoutError) as exc:
        safety.fail(f"CodeQL export producer failed: {type(exc).__name__}", action="codeql.export")
        scope = _scope_from(database["scope"])
        gap = f"CodeQL {scope.language} graph export producer failed ({type(exc).__name__})"
        _emit_unexecuted(unit, "CODEQL_ACTION_FAILED", scope, tool_id="codeql-graph-export",
                         action="export", reason=gap,
                         profile=_export_profile(_settings(unit), scope.language))
        return {**_export_base(scope, database), "export_status": "FAILED", "gaps": [gap]}


def _export_dispositions(exports: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{"scope_id": item["scope_id"], "language": item["language"],
             "action": "export",
             "terminal_status": "GAP" if item["export_status"] == "SKIPPED" else item["export_status"]}
            for item in exports]


def _export_scopes(unit: UnitContext, *, executor_factory: Any = None) -> Mapping[str, Any]:
    """The ``export.scopes`` unit: one bounded graph export per successful exportable database."""
    settings = _settings(unit)
    values = unit.output("database.scopes")["databases"]
    verified: set[str] = set()
    for value in values:
        language = str(value["scope"]["language"])
        profile = _export_profile(settings, language)
        if (profile is not None and language not in verified and
                value.get("terminal_status") == "SUCCEEDED"):
            _verify_export_sources(unit.job.repository_root, profile, settings)
            verified.add(language)
    plan = None
    if settings.export_queries.mode == "seeded" and verified:
        # One pass over the accepted observation shards seeds every scope.
        plan = _seed_plan(unit, [_scope_from(value["scope"]) for value in values])
    with ThreadPoolExecutor(max_workers=settings.concurrency) as pool:
        results = list(pool.map(lambda value: _export_isolated(
            unit, value, executor_factory=executor_factory, seed_plan=plan), values))
    gaps = [gap for item in results for gap in item.get("gaps", ())]
    document = {"schema": GRAPH_EXPORTS_SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
                "settings": asdict(settings.export_queries), "exports": results}
    artifact = _json_artifact(unit.job.run_root,
                              _job_output_file(unit.job, CODEQL_GRAPH_EXPORT, "graph-exports.json"), document)
    return {"schema": GRAPH_EXPORTS_SCHEMA, "artifact": artifact, "exports": results,
            "export_count": sum(item["export_status"] == "SUCCEEDED" for item in results),
            "export_reused": sum(bool(item.get("export_reused")) for item in results),
            "gaps": gaps,
            "dispositions": _export_dispositions(results),
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}


def _location(unit: UnitContext, value: Mapping[str, Any]) -> SourceLocation | None:
    path = value.get("path")
    digest = value.get("file_sha256")
    if not isinstance(path, str) or not isinstance(digest, str):
        return None
    from appsec_review.storage.shared import safe_path
    source = safe_path(unit.job.target_root or Path(), path)
    if not source.is_file() or source.is_symlink() or file_sha256(source) != digest:
        raise FrameworkIntegrityError("CodeQL normalized source identity changed")
    return SourceLocation(unit.job.source_fingerprint, path, digest, 0, source.stat().st_size,
        int(value["start_line"]), int(value["end_line"]), int(value["start_column"]),
        int(value["end_column"]), value.get("producer_location", {}),
        "codeql-sarif-exact-path" if float(value.get("confidence", 0)) == 1.0 else "codeql-sarif-suffix",
        float(value.get("confidence", 0)), bool(value.get("ambiguous", False)))


@functools.lru_cache(maxsize=1)
def _accepted_sources(run_root: Path, source_identity: str) -> AcceptedSources:
    catalog = load_target_catalog(run_root)
    if catalog.source_fingerprint != source_identity:
        raise FrameworkIntegrityError("CodeQL accepted target snapshot changed")
    return AcceptedSources.of(catalog.files)


def _normalize_one(unit: UnitContext, query: Mapping[str, Any]) -> Mapping[str, Any]:
    scope = _scope_from(query["scope"])
    profile = query.get("query_profile") if isinstance(query.get("query_profile"), Mapping) else {
        "query_id": "default", "kind": "default"}
    query_id = str(profile["query_id"])
    gaps = list(query.get("gaps", ()))
    retained = None
    records: list[dict[str, Any]] = []
    excluded_results: dict[str, int] = {}
    provenance_receipt = None
    reduction = query.get("sarif_reduction")
    if isinstance(query.get("sarif"), Mapping) and query.get("query_execution") is None:
        gaps.append("provenance_unavailable: CodeQL execution receipt is unavailable")
    if query.get("terminal_status") == "SUCCEEDED":
        pinned_sarif = artifact_reference(unit.job.run_root, query["sarif"])
        sarif_path = unit.job.run_root / pinned_sarif.path
        sarif = load_sarif(sarif_path, bytes_limit=_settings(unit).sarif_bytes_limit,
                           result_limit=_settings(unit).result_limit)
        retained = retain_native_output(
            unit.job.run_root, sarif_path, expected=pinned_sarif.as_dict(),
            parser_identity=NORMALIZER_IDENTITY, complete=reduction is None,
            native_result_count=sum(len(run.get("results", ())) for run in sarif["runs"]),
            execution_reference=query.get("query_execution"), events=getattr(unit.job, "events", None),
            unit_id=unit.unit_id)
        records, normalization_gaps = normalize_sarif(
            sarif, files=scope.files, root=scope.root,
            query_identity=str(query["query_identity"]), result_limit=_settings(unit).result_limit,
            source_prefixes=_scope_source_prefixes(unit, scope, query),
            catalog=lambda: _accepted_sources(unit.job.run_root, unit.job.source_fingerprint))
        all_native_ids = {str(rec.get("native_id")) for rec in records if rec.get("native_id")}
        records, filtered_third_party = filter_first_party_codeql_observations(records)
        dropped_native_ids = all_native_ids - {
            str(rec.get("native_id")) for rec in records if rec.get("native_id")
        }
        if dropped_native_ids:
            normalization_gaps = [
                gap for gap in normalization_gaps
                if not any(f"result {nid} " in gap or f"for {nid} " in gap for nid in dropped_native_ids)
            ]
        gaps.extend(normalization_gaps)
        # First-party scoping (T-5016): results located in vendored, SDK, generated or test files are counted,
        # never published and never a gap; the database itself covered the whole unit. A result in a file
        # the accepted source does not contain is a gap: nothing says that file is not first-party.
        dispositions = getattr(_settings(unit), "source_dispositions", None) or SourceDispositions()
        missing = outside_target_gap(records, dispositions)
        if missing:
            gaps.append(missing)
        records, excluded_results = scope_first_party(records, dispositions)
        if filtered_third_party:
            excluded_results = dict(
                sorted({
                    **excluded_results,
                    "vendored": excluded_results.get("vendored", 0) + filtered_third_party,
                }.items())
            )
        for kind, count in (reduction["excluded_results"] if reduction is not None else {}).items():
            excluded_results[kind] = excluded_results.get(kind, 0) + count
    elif isinstance(query.get("sarif"), Mapping):
        pinned_sarif = artifact_reference(unit.job.run_root, query["sarif"])
        if pinned_sarif.size_bytes > _settings(unit).sarif_bytes_limit:
            raise FrameworkIntegrityError("failed CodeQL SARIF exceeded its retained byte bound")
        retained = retain_native_output(
            unit.job.run_root, unit.job.run_root / pinned_sarif.path, expected=pinned_sarif.as_dict(),
            parser_identity=NORMALIZER_IDENTITY, complete=False, native_result_count=0,
            execution_reference=query.get("query_execution"), events=getattr(unit.job, "events", None),
            unit_id=unit.unit_id)
    artifacts = [query[key] for key in ("database_manifest", "database_execution", "query_execution", "sarif", "image")
                 if isinstance(query.get(key), Mapping)]
    fingerprint = index_fingerprint(name="observations", target_snapshot=unit.job.source_fingerprint,
        producer_artifacts=artifacts,
        tool_identity={"tool": "codeql", "language": scope.language,
                       "query_profile": query_id,
                       "database_identity": query.get("database_identity"),
                       "query_identity": query.get("query_identity"),
                       "normalizer_release": _release_projection(unit, "codeql_normalizer")},
        parser_identity=NORMALIZER_IDENTITY, normalizer_identity=NORMALIZER_IDENTITY,
        mapping_identity="accepted-codeql-source-map/1")
    shard = f"codeql-{scope.language}-{scope.scope_id}-{query_id}"
    physical = hashlib.sha256(shard.encode()).hexdigest()[:16]
    path = _job_output_file(unit.job, CODEQL_OBSERVATIONS, f"{fingerprint}-{physical}.sqlite")
    builder = IndexBuilder(path, name="observations", fingerprint=fingerprint,
                           target_snapshot=unit.job.source_fingerprint, shard_id=shard)
    evidence = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, unit.job.source_fingerprint,
        {"producer": "codeql", "scope": scope.scope_id, "query_profile": query_id,
         "database": query.get("database_identity"),
         "query": query.get("query_identity")})
    builder.add_entity(EntityRecord(evidence, f"codeql:{scope.scope_id}:{query_id}",
        f"CodeQL {query_id} execution",
        "; ".join(gaps), {"producer": "codeql", "language": scope.language,
                          "query_profile": query_id, "query_kind": profile.get("kind"),
                          "source_languages": list(scope.source_languages),
                          "status": query.get("terminal_status"), "scope_id": scope.scope_id,
                          "artifact": retained.artifact.as_dict() if retained else None,
                          "native_output": retained.as_dict() if retained else None}))
    observation_count = support_count = 0
    if query.get("terminal_status") == "SUCCEEDED":
        source_entities: dict[str, str] = {}
        validated_payloads = []
        for record in records:
            location_value = record.get("location")
            location = _location(unit, location_value) if isinstance(location_value, Mapping) else None
            native = {"producer": "codeql", "scope": scope.scope_id,
                      "query_profile": query_id,
                      "query_identity": query["query_identity"], "rule_id": record["rule_id"],
                      "native_id": record["native_id"], "location": location_value,
                      "partial_fingerprints": record["payload"].get("partial_fingerprints", {})}
            observation = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION,
                                                  unit.job.source_fingerprint, native)
            observation_payload = {**record["payload"], "language": scope.language,
                "query_profile": query_id, "query_kind": profile.get("kind"),
                "source_languages": list(scope.source_languages), "scope_id": scope.scope_id,
                "root": scope.root, "build_unit_id": scope.build_unit_id,
                "database_identity": query.get("database_identity"),
                "query_identity": query.get("query_identity")}
            observation_payload["common"] = common_metadata(
                observation_payload,
                evidence_refs=(select_native(retained, record["_native_selector"]).as_dict(),),
                payload_schema=NORMALIZER_IDENTITY,
                gaps=(*(("provenance_unavailable",) if query.get("query_execution") is None else ()),
                      *(("location_unresolved",) if location is None else ())))
            validated_payloads.append(observation_payload)
            builder.add_entity(EntityRecord(observation, record["native_id"], record["rule_id"],
                                             record["message"], observation_payload, location))
            builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, observation.value,
                                                evidence.value, True, 1.0))
            if location is not None:
                if location.path not in source_entities:
                    source = LogicalIdentity.derive(EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                        {"path": location.path, "sha256": location.file_sha256})
                    source_entities[location.path] = source.value
                    builder.add_entity(EntityRecord(source, location.path, PurePosixPath(location.path).name,
                        location.path, {"sha256": location.file_sha256, "scope_id": scope.scope_id}, location))
                builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, observation.value,
                                                    source_entities[location.path], True, 1.0))
            for flow in record.get("flows", ()):
                flow_location_value = flow.get("location")
                flow_location = (_location(unit, flow_location_value)
                                 if isinstance(flow_location_value, Mapping) else None)
                if flow_location is None:
                    continue
                if flow_location.path not in source_entities:
                    source = LogicalIdentity.derive(EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                        {"path": flow_location.path, "sha256": flow_location.file_sha256})
                    source_entities[flow_location.path] = source.value
                    builder.add_entity(EntityRecord(source, flow_location.path,
                        PurePosixPath(flow_location.path).name, flow_location.path,
                        {"sha256": flow_location.file_sha256, "scope_id": scope.scope_id}, flow_location))
                span = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, unit.job.source_fingerprint,
                    {"producer": "codeql", "observation": observation.value,
                     "ordinal": flow["ordinal"], "path": flow_location.path,
                     "line": flow_location.start_line, "column": flow_location.start_column})
                builder.add_entity(EntityRecord(span, str(flow["ordinal"]),
                    f"CodeQL flow step {flow['ordinal']}", str(flow.get("message", "flow step")),
                    {"producer": "codeql", "scope_id": scope.scope_id, "code_flow": flow.get("code_flow"),
                     "thread_flow": flow.get("thread_flow")}, flow_location))
                builder.add_relation(RelationRecord(RelationKind.SUPPORTS, span.value,
                                                    observation.value, True, 1.0))
                builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, span.value,
                                                    source_entities[flow_location.path], True, 1.0))
                support_count += 1
            observation_count += 1
        provenance_receipt = validate_observation_provenance(
            unit.job.run_root, validated_payloads, parser_identity=NORMALIZER_IDENTITY,
            events=getattr(unit.job, "events", None), unit_id=unit.unit_id)
    else:
        builder.add_coverage(f"codeql-{scope.language}", "unavailable", "; ".join(bounded_gap_messages(gaps, 10)))
    if query.get("terminal_status") == "SUCCEEDED":
        builder.add_coverage(f"codeql-{scope.language}", "partial" if gaps else "complete",
                             "; ".join(bounded_gap_messages(gaps, 10)) or None)
    sha = builder.build()
    identity = IndexIdentity("observations", "appsec-review/retrieval-index/2", sha, fingerprint,
        path.relative_to(unit.job.run_root).as_posix(),
        {"job": "job_codeql_analysis", "unit": unit.unit_id, "language": scope.language,
         "query_profile": query_id},
        tuple(dict.fromkeys(gaps)), shard)
    return {**query, "index_identity": asdict(identity), "index": _artifact(unit.job.run_root, path),
            "observation_count": observation_count, "support_count": support_count,
            "excluded_results": excluded_results,
            "gaps": list(dict.fromkeys(gaps)),
            "native_output": retained.as_dict() if retained else None,
            "provenance_receipt": provenance_receipt}


def _validate_config(context, _result) -> None:
    expected = {"plan": ("inventory",), "execution": ("scopes",), "acceptance": ("publish_handoff",)}
    if tuple(context.config.steps) != tuple(expected):
        raise ValueError("CodeQL analysis topology does not match central configuration")
    for step, tasks in expected.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"CodeQL analysis task configuration mismatch: {step}")
        if context.config.step(step).workers != 1 or any(
                task.workers != 1 for task in context.config.step(step).tasks.values()):
            raise ValueError("CodeQL settings.concurrency is the only action fan-out control")
    settings = getattr(context.config, "typed_settings", None)
    if isinstance(settings, CodeQLAnalysisSettings):
        # Re-run the typed validation: mode, 0 <= seed_depth <= max_seed_depth <= ceiling, seed_limit >= 1.
        CodeQLExportSettings(**{name: getattr(settings.export_queries, name)
                                for name in CodeQLExportSettings.__dataclass_fields__})


def _validate_scope_assets(scope: CodeQLScope, settings: CodeQLAnalysisSettings,
                           lock: Mapping[str, Any]) -> None:
    configured = settings.languages.get(scope.language)
    source_only = _source_only_csharp(scope) and getattr(settings, "csharp_source_fallback", False)
    if (configured is None or not configured.enabled or
            (scope.mode != "imported" and not source_only and configured.runtime_mode is not None and configured.runtime_mode != scope.mode)):
        raise FrameworkIntegrityError(f"CodeQL {scope.language} mode differs from central configuration")
    locked = lock["query_packs"].get(scope.language)
    if not isinstance(locked, Mapping) or any((
        configured.query_pack != locked["name"],
        configured.query_pack_version != locked["version"],
        configured.query_suite != locked["suite"],
        configured.query_suite_sha256 != locked["suite_sha256"],
        configured.query_pack_sha256 != locked["qlpack_sha256"],
        configured.query_lock_sha256 != locked["lock_sha256"],
    )):
        raise FrameworkIntegrityError(f"CodeQL {scope.language} query assets differ from the lock")
    locked_custom = lock.get("custom_query_packs", {}).get(scope.language, [])
    locked_additional = locked.get("additional_suites", [])
    configured_additional = [asdict(item) for item in configured.additional_queries]
    if configured_additional != locked_additional:
        raise FrameworkIntegrityError(
            f"CodeQL {scope.language} additional query assets differ from the lock")
    configured_custom = [asdict(item) for item in configured.custom_queries]
    if configured_custom != locked_custom:
        raise FrameworkIntegrityError(
            f"CodeQL {scope.language} custom query assets differ from the lock")


def publication_status(processing_decisions: Sequence[Mapping[str, Any]],
                       scopes: Sequence[Mapping[str, Any]], *,
                       exports: Sequence[Mapping[str, Any]] = (),
                       gaps: Sequence[str] = ()) -> str:
    """CodeQL's terminal status: missing planned coverage is COMPLETED_WITH_GAPS, never SUCCEEDED.

    A retained plan/publication gap, a processing decision GAP, a scope that did not succeed,
    or an incomplete graph export leaves coverage missing; empty results are not clean analysis.
    """
    uncovered = (bool(gaps)
                 or any(
                     item.get("disposition") == ProcessingDisposition.GAP.value
                     or (item.get("action") == ApplicabilityAction.RUN.value and item.get("disposition") is None)
                     for item in processing_decisions
                 )
                 or any(item.get("terminal_status") != "SUCCEEDED" for item in scopes)
                 or any(item.get("export_status") not in {"SUCCEEDED", "NOT_APPLICABLE"}
                        or bool(_export_completeness_gaps(item))
                        for item in exports))
    return "COMPLETED_WITH_GAPS" if uncovered else "SUCCEEDED"


def build_job() -> Job:
    def plan(unit: UnitContext) -> Mapping[str, Any]:
        settings = _settings(unit)
        catalog, accepted = load_target_catalog(unit.job.run_root), load_accepted_language_build(unit.job.run_root)
        if (catalog.source_fingerprint != unit.job.source_fingerprint or
                accepted.get("source_fingerprint") != unit.job.source_fingerprint or
                source_fingerprint(unit.job.target_root or Path()) != unit.job.source_fingerprint):
            raise FrameworkIntegrityError("CodeQL accepted target snapshot changed")
        lock = load_asset_lock(unit.job.repository_root)
        root = unit.unit_root / "inventory"
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(unit.job.repository_root / "containers" / "tools" / "codeql" / "assets.lock.json",
                        root / "assets.lock.json")
        inventory_path = root / "extractor-inventory.json"
        runtime_gaps: list[str] = []
        try:
            image, _stdout, _stderr = _resolve_image(unit, build_image_tag=settings.source_image_tag,
                build_image_id=settings.source_image_id, runtime_user=settings.runtime_user,
                windows=_windows_enabled(settings))
            executor = CodeQLExecutor(image=image, run_root=unit.job.run_root, settings=settings)
            result = executor.execute("inventory", ("--asset-lock", "assets.lock.json",
                                      "--output", "extractor-inventory.json"), scratch_root=root)
            if result.timed_out or result.exit_code != 0:
                raise FrameworkIntegrityError("pinned CodeQL capability validation failed")
            inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
            if inventory.get("schema") != "appsec-review/codeql-extractor-inventory/1":
                raise FrameworkIntegrityError("pinned CodeQL extractor inventory is invalid")
        except ImagePreparationUnavailable as exc:
            # Any other runtime failure propagates: an empty inventory would plan no analysis at all.
            safety.fail(f"CodeQL runtime failed: {type(exc).__name__}", action="codeql.inventory")
            runtime_gaps.append(str(exc))
            inventory = {"schema": "appsec-review/codeql-extractor-inventory/1", "languages": [],
                         "roots": {}, "extractors": {}, "query_packs": {}, "prerequisites": {},
                         "gap": runtime_gaps[0]}
            atomic_json(inventory_path, inventory)
        build_capture_cfg = getattr(unit.job.config, "build_capture", None)
        external_entries: list[dict[str, Any]] = []
        seen_ext_ids: set[str] = set()
        for ext in settings.external_databases:
            _, ext_manifest = _inspect_external_database(
                unit.job.repository_root, ext.path, run_root=unit.job.run_root, language=ext.language,
                file_limit=settings.database_file_limit, bytes_limit=settings.database_bytes_limit)
            external_entries.append({
                "id": ext.id, "language": ext.language, "path": ext.path,
                "root": ext.root, "source_prefix": ext.source_prefix,
                "min_compiled_files": ext.min_compiled_files,
                "tree_sha256": ext_manifest["tree_sha256"],
            })
            seen_ext_ids.add(ext.id)
        for receipt in accepted.get("receipts", ()):
            if not isinstance(receipt, Mapping) or receipt.get("terminal_status") not in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}:
                continue
            cap = receipt.get("captured_codeql_database")
            if not isinstance(cap, Mapping):
                continue
            cap_id = str(cap.get("id") or receipt.get("build_unit_id") or "")
            cap_lang = str(cap.get("language") or "")
            cap_rel = str(cap.get("run_database_path") or "")
            if not cap_id or not cap_lang or not cap_rel or cap_id in seen_ext_ids:
                continue
            run_db_ref = f"run:{cap_rel}"
            _, cap_manifest = _inspect_external_database(
                unit.job.repository_root, run_db_ref, run_root=unit.job.run_root, language=cap_lang,
                file_limit=settings.database_file_limit, bytes_limit=settings.database_bytes_limit)
            external_entries.append({
                "id": cap_id,
                "language": cap_lang,
                "path": run_db_ref,
                "root": str(cap.get("root") or receipt.get("root") or "."),
                "source_prefix": str(cap.get("source_prefix") or ""),
                "min_compiled_files": int(cap.get("min_compiled_files") or 0),
                "tree_sha256": cap_manifest["tree_sha256"],
            })
            seen_ext_ids.add(cap_id)
        planned = build_codeql_plan(source_fingerprint=unit.job.source_fingerprint,
            files=catalog.files, receipts=accepted.get("receipts", ()),
            supported_extractors=inventory["languages"], source_image_id=settings.source_image_id,
            projects=catalog.projects,
            language_modes={language: value.mode.value for language, value in settings.languages.items()},
            configuration_sha256=resolved_configuration_identity(unit.job.run_root),
            enable_swift=unit.job.tools.enable_swift,
            build_capture_disabled=bool(
                build_capture_cfg is not None and str(build_capture_cfg.mode.value) == "disabled"
            ),
            external_databases=external_entries,
            csharp_source_fallback=_csharp_source_runtime(unit, settings, catalog.files))
        if runtime_gaps:
            planned = replace(planned, gaps=tuple(dict.fromkeys([*runtime_gaps, *planned.gaps])))
        for scope in planned.scopes:
            _validate_scope_assets(scope, settings, lock)
        export_mismatches = export_lock_mismatches(
            {language: [asdict(item) for item in value.export_queries]
             for language, value in settings.languages.items()}, lock)
        if export_mismatches:
            raise FrameworkIntegrityError("CodeQL graph export query assets differ from the lock: " +
                                          ", ".join(export_mismatches))
        export_plan = plan_graph_exports(
            planned.scopes, enabled=settings.export_queries.enabled,
            export_languages=(language for language, value in settings.languages.items()
                              if value.export_queries))
        plan_path = _job_output_file(unit.job, CODEQL_PLAN_AND_SUMMARY, "plan.json")
        published_inventory = _job_output_file(unit.job, CODEQL_PLAN_AND_SUMMARY, "extractor-inventory.json")
        copy_file(inventory_path, published_inventory)
        upstream_handoffs, upstream_manifests = {}, []
        for job_id in ("job_target_catalog", "job_language_build", "job_artifact_indexing",
                       "job_cpp_compiled_analysis"):
            identity = _accepted_handoff_identity(unit.job.run_root, job_id)
            upstream_handoffs[job_id] = identity
            upstream_manifests.extend(_accepted_index_manifests(unit.job.run_root, identity, job_id=job_id))
        # Direct application runs may not schedule these sibling seed producers, while Wave 1 does.
        for job_id in ("job_evidence_collection", "job_tree_sitter_ast", "job_cpp_symbol_index"):
            identity = _optional_accepted_handoff_identity(unit.job.run_root, job_id)
            if identity is None:
                continue
            upstream_handoffs[job_id] = identity
            upstream_manifests.extend(_accepted_index_manifests(unit.job.run_root, identity, job_id=job_id))
        return {"plan": _json_artifact(unit.job.run_root, plan_path, planned.as_dict()),
                "inventory": _artifact(unit.job.run_root, published_inventory),
                "asset_lock": {"path": Path(lock["path"]).relative_to(unit.job.repository_root).as_posix(),
                               "release_id": unit.job.review_policy.releases.values.get("codeql")},
                "scope_count": len(planned.scopes), "gaps": list(planned.gaps),
                "non_applicable": list(planned.non_applicable),
                "processing_decisions": list(planned.decisions),
                "export_plan": [dict(item) for item in export_plan],
                "upstream_handoffs": upstream_handoffs,
                "upstream_manifests": list({(item["path"], item["sha256"]): item
                                             for item in upstream_manifests}.values())}

    def execute_scopes(unit: UnitContext) -> Mapping[str, Any]:
        plan_value, receipts, settings = _plan_from(unit), _receipt_map(unit), _settings(unit)
        receipts = {**receipts, **{item["scope_id"]: {"image": item["image"]}
                                   for item in getattr(plan_value, "source_fallbacks", ())}}
        _preflight_runtime_environments(unit, plan_value.scopes, receipts, settings)
        imported = _import_predecessor_databases(unit, plan_value.scopes, receipts, settings)
        budget = unit.job.review_policy.resources
        admission = ResourceAdmission(unit.job.metadata_root, budget)
        normalized_lock = threading.Lock()
        normalized_by_scope: dict[str, list[Mapping[str, Any]]] = {}
        shared_seeds = None
        shared_seed_lock = threading.Lock()

        export_runtime = _export_execution_settings(settings, budget=budget)

        def admitted(action, function, *args, scope_id, query_profile=None):
            effective_settings = export_runtime if action == "export" else settings
            threads, ram = (
                (1, 1) if action == "normalize" else action_resources(effective_settings, action)
            )
            overhead = 0 if action == "normalize" else 1024
            if action in {"database", "query", "export"} and _windows_enabled(settings):
                scope_value = args[1] if action == "database" else _scope_from(
                    (args[1] if action == "query" else args[0])["scope"])
                if _uses_windows(settings, scope_value):
                    # The Windows container holds its own memory; only the transfer runs here.
                    threads, ram = 1, 0
            request = Reservation(threads, ram + overhead + budget.staging_memory_mb)
            queue_headroom = max(1, int(getattr(settings, "concurrency", 2)))
            reserve_timeout = max(
                action_timeout(settings, "database"),
                action_timeout(settings, "query"),
                (action_timeout(settings, "compile") + action_timeout(settings, "export")) * queue_headroom,
            )
            try:
                with admission.reserve(request, events=unit.job.events, action=f"codeql.{action}",
                                       timeout_seconds=reserve_timeout,
                                       unit_id=unit.unit_id, scope_id=scope_id,
                                       query_profile=query_profile) as lease_id, \
                        operation_span(unit.job.events, f"codeql.{action}", unit_id=unit.unit_id,
                                       scope_id=scope_id, query_profile=query_profile,
                                       resource_lease_id=lease_id):
                    return function(*args)
            except (RuntimeError, TimeoutError) as exc:
                safety.fail(f"CodeQL {action} failed: {type(exc).__name__}", action=f"codeql.{action}")
                if action == "database":
                    base = {"scope": asdict(args[1]), "database_identity": None, "database_reused": False}
                elif action == "export":
                    base = _export_base(_scope_from(args[0]["scope"]), args[0])
                else:
                    base = dict(args[1])
                    if action == "query":
                        base.update(query_profile=dict(args[2]), query_identity=None, query_reused=False)
                reason = f"CodeQL {action} operational failure ({type(exc).__name__})"
                failed_scope = _scope_from(args[0]["scope"] if action == "export" else base["scope"])
                profile = (dict(args[2]) if action == "query" else
                           _export_profile(settings, failed_scope.language) if action == "export" else None)
                unit.job.events.write("CODEQL_ACTION_FAILED", action=action, reason=reason,
                                      unit_id=unit.unit_id,
                                      tool_id={"export": "codeql-graph-export"}.get(action, "codeql"),
                                      **_metrics_scope(failed_scope), **_metrics_pack(profile))
                return {**base, "terminal_status": "FAILED",
                        **({"export_status": "FAILED"} if action == "export" else {}),
                        "gaps": [*base.get("gaps", ()), reason]}

        def normalize_ready(value):
            item = admitted("normalize", _normalize_one, unit, value,
                            scope_id=value["scope"]["scope_id"],
                            query_profile=value["query_profile"]["query_id"])
            with normalized_lock:
                normalized_by_scope.setdefault(value["scope"]["scope_id"], []).append(item)
            return item

        export_languages = frozenset(
            lang for lang in settings.languages if _export_profile(settings, lang) is not None
        )
        seeds_by_language: dict[str, seeding.PreparedSeeds] = {}

        def export_one(value):
            nonlocal shared_seeds
            scope = _scope_from(value["scope"])
            profile = _export_profile(settings, scope.language)
            if profile is not None and value.get("terminal_status") == "SUCCEEDED":
                _verify_export_sources(unit.job.repository_root, profile, settings)
            scope_plan = None
            if settings.export_queries.enabled and settings.export_queries.mode == "seeded":
                with shared_seed_lock:
                    if shared_seeds is None:
                        try:
                            shared_seeds = _filter_prepared_outside_seeds(
                                seeding.prepare_seeds(
                                    unit.job.run_root,
                                    unit.output("plan.inventory").get("upstream_manifests", ()),
                                    plan_value.scopes,
                                    include_structural_fallbacks=True,
                                    fallback_below=_effective_seed_limit(settings.export_queries),
                                ),
                                plan_value,
                                export_languages=export_languages,
                            )
                        except seeding.SeedIntegrityError as exc:
                            raise FrameworkIntegrityError(str(exc)) from exc
                    language_seeds = seeds_by_language.get(scope.language)
                    if language_seeds is None:
                        language_seeds = _filter_prepared_outside_seeds(
                            shared_seeds,
                            plan_value,
                            language=scope.language,
                            export_languages=export_languages,
                        )
                        seeds_by_language[scope.language] = language_seeds
                with normalized_lock:
                    extra_shards = [
                        item["index_identity"]
                        for item in normalized_by_scope.get(scope.scope_id, ())
                        if isinstance(item.get("index_identity"), Mapping)
                    ]
                scope_plan = _seed_plan(unit, plan_value.scopes, extra_observation_shards=extra_shards,
                                        prepared=language_seeds)
            return _export_isolated(unit, value, seed_plan=scope_plan, runtime_settings=export_runtime)

        def export_ready(value):
            if (not settings.export_queries.enabled or value.get("terminal_status") != "SUCCEEDED"
                    or _export_profile(settings, value["scope"]["language"]) is None):
                return export_one(value)
            return admitted("export", export_one, value, scope_id=value["scope"]["scope_id"])

        def run_scopes(scopes):
            return ready_scopes(
                scopes, concurrency=settings.concurrency,
                database=lambda scope: admitted("database", _database_isolated, unit, scope, receipts,
                                                 scope_id=scope.scope_id),
                profiles=lambda value: _query_profiles(settings.languages[value["scope"]["language"]]),
                query=lambda value, profile: admitted("query", _query_one, unit, value, profile,
                                                      scope_id=value["scope"]["scope_id"],
                                                      query_profile=profile["query_id"]),
                normalize=normalize_ready,
                export=export_ready,
            )

        results = run_scopes(plan_value.scopes)
        fallback, fallback_record, fallback_gaps = _replay_fallback(unit, settings, results["database"])
        if any(_replay_has_fallback(scope, settings) for scope in plan_value.scopes):
            _drop_other_replay_fallback(unit, fallback)
        if fallback is not None:
            # Every worker of the first pass has finished, so the plan and the seeds can move to the new scope.
            replaced = set(fallback_record["replaced_scope_ids"])
            plan_value = replace(plan_value, scopes=(
                *(scope for scope in plan_value.scopes if scope.scope_id not in replaced), fallback))
            receipts = {**receipts, fallback.scope_id: {"image": fallback_record["image"]}}
            shared_seeds = None
            seeds_by_language.clear()
            second = run_scopes((fallback,))
            results = {kind: [*values, *second[kind]] for kind, values in results.items()}
        normalized, exports = results["normalize"], results["export"]
        artifact = _json_artifact(unit.job.run_root,
            _job_output_file(unit.job, CODEQL_GRAPH_EXPORT, "graph-exports.json"),
            {"schema": GRAPH_EXPORTS_SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
             "settings": asdict(settings.export_queries), "exports": exports,
             **({"fallback_scopes": [asdict(fallback)]} if fallback is not None else {}),
             **({"seed_accounting": shared_seeds.accounting()} if shared_seeds is not None else {})})
        # The runner projects away normalized scopes. Publish only the bounded binding
        # metadata consumers need, never the full source inventory, commands or tool streams.
        bindings = []
        for item in normalized:
            identity = item.get("index_identity")
            bindings.append({
                "scope": {key: item["scope"].get(key) for key in ("scope_id", "language", "build_unit_id")},
                "terminal_status": item.get("terminal_status"),
                "index_identity": None if not isinstance(identity, Mapping) else {
                    **{key: identity[key] for key in (
                        "name", "shard_id", "schema", "sha256", "fingerprint", "relative_path")},
                    "producer": {key: identity["producer"].get(key)
                                 for key in ("job", "unit", "language", "query_profile")},
                },
            })
        domain = {"schema": SCHEMA, "record_type": "scope_index_bindings",
                  "run_id": unit.job.run_id, "attempt_id": unit.job.attempt_id,
                  "source_fingerprint": unit.job.source_fingerprint, "scopes": bindings,
                  "scope_count": len(bindings),
                  "indexed_scope_count": sum(item["index_identity"] is not None for item in bindings)}
        from appsec_review.storage.shared import immutable_bytes
        domain_bytes = canonical_json(domain)
        domain_path = _job_output_file(unit.job, CODEQL_PLAN_AND_SUMMARY, f"execution-result-{hashlib.sha256(domain_bytes).hexdigest()}.json")
        immutable_bytes(unit.job.run_root, domain_path.relative_to(unit.job.run_root).as_posix(),
                        domain_bytes)
        execution_artifact = _artifact(unit.job.run_root, domain_path)
        gaps = list(dict.fromkeys([
            *fallback_gaps,
            *(gap for item in normalized for gap in item.get("gaps", ())),
            *(gap for item in exports for gap in _export_completeness_gaps(item)),
        ]))
        return {"scopes": normalized, "exports": exports, "graph_export_artifact": artifact,
                "artifact": execution_artifact,
                "databases": results["database"], "queries": results["query"],
                **({"predecessor_import": imported} if imported is not None else {}),
                **({"source_fallbacks": [fallback_record]} if fallback_record is not None else {}),
                "observation_count": sum(int(item.get("observation_count", 0)) for item in normalized),
                "gaps": gaps, "dispositions": _export_dispositions(exports),
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        plan_value, normalized = _plan_from(unit), unit.output("execution.scopes")
        for item in normalized["scopes"]:
            if "index_identity" not in item and (
                    item.get("terminal_status") != "FAILED" or not item.get("gaps")):
                raise FrameworkIntegrityError("CodeQL normalization omitted its index without an explicit failure gap")
        indexes = [IndexIdentity(**{**item["index_identity"],
                                    "gaps": tuple(item["index_identity"].get("gaps", ()))})
                   for item in normalized["scopes"] if "index_identity" in item]
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        destination = _job_output_file(unit.job, CODEQL_PLAN_AND_SUMMARY, f"codeql-{unit.job.attempt_id}.json")
        current = {"path": upstream_path.relative_to(unit.job.run_root).as_posix(),
                   "sha256": upstream_sha}
        upstream_manifests = [current, *unit.output("plan.inventory")["upstream_manifests"]]
        upstream_manifests = list({(item["path"], item["sha256"]): item
                                   for item in upstream_manifests}.values())
        write_manifest(destination, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
            target_root=unit.job.target_root or Path(), indexes=indexes,
            upstream_manifests=tuple(upstream_manifests))
        export_by_scope = {
            item["scope_id"]: item for item in normalized["exports"] if "scope_id" in item
        }
        scopes = []
        query_selections: dict[str, Mapping[str, Any]] = {}
        for item in normalized["scopes"]:
            scope = item["scope"]
            selection = item.get("query_selection")
            if selection:
                query_selections[query_policy.selection_sha256(selection)] = selection
            profile = item.get("query_profile", {"query_id": "default", "kind": "default"})
            export_item = export_by_scope.get(scope["scope_id"], {})
            scope_gaps = list(dict.fromkeys([*item.get("gaps", ()), *_export_completeness_gaps(export_item)]))
            scopes.append({"scope_id": scope["scope_id"], "language": scope["language"],
                "source_languages": scope["source_languages"], "root": scope["root"],
                "build_unit_id": scope["build_unit_id"], "mode": scope["mode"],
                **({"external_database_id": scope["external_database_id"]}
                   if scope.get("external_database_id") else {}),
                "query_profile": profile["query_id"], "query_kind": profile["kind"],
                "terminal_status": item["terminal_status"],
                "database_identity": item.get("database_identity"),
                "database_reused": bool(item.get("database_reused")),
                "query_identity": item.get("query_identity"), "query_reused": bool(item.get("query_reused")),
                "query_suite": profile["query_suite"],
                "sarif_results": item.get("sarif_result_count", 0),
                **({"sarif_reduction": item["sarif_reduction"]} if item.get("sarif_reduction") else {}),
                **({"unfinished_queries": item["unfinished_queries"]} if item.get("unfinished_queries") else {}),
                **({"query_selection": query_policy.scope_summary(selection)} if selection else {}),
                "normalized_observations": item.get("observation_count", 0),
                "source_coverage": item.get("source_coverage"), "results_coverage": item.get("results_coverage"),
                "gaps": scope_gaps})
        gaps = list(dict.fromkeys([*plan_value.gaps, *normalized["gaps"]]))
        scopes_by_key: dict[tuple[Any, Any], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
        for idx, item in enumerate(scopes):
            scopes_by_key[(item["language"], item["build_unit_id"])].append((idx, item))
            if item.get("external_database_id"):
                scopes_by_key[(item["language"], f"external:{item['external_database_id']}")].append((idx, item))
        hard_failures = {"FAILED", "BLOCKED", "TIMED_OUT", "TIMEOUT", "OOM_KILLED", "UNAVAILABLE"}
        scope_statuses: dict[tuple[Any, Any], str] = {}
        processing_decisions = []
        for raw in plan_value.decisions:
            decision = decision_from_mapping(raw)
            if decision.action is ApplicabilityAction.RUN:
                exact = scopes_by_key.get((decision.language, decision.project_id), ())
                if decision.project_id.startswith("source:"):
                    unscoped = scopes_by_key.get((decision.language, None), ())
                    if exact and unscoped:
                        matching = [item for _, item in sorted([*exact, *unscoped], key=lambda pair: pair[0])]
                    else:
                        matching = [item for _, item in (exact or unscoped)]
                else:
                    matching = [item for _, item in exact]
                matching_exports = [
                    export_by_scope[item["scope_id"]]
                    for item in matching if item["scope_id"] in export_by_scope
                ]
                if matching:
                    failed_status = next(
                        (
                            str(status)
                            for status in [
                                *(item.get("terminal_status") for item in matching),
                                *(item.get("export_status") for item in matching_exports),
                            ]
                            if isinstance(status, str) and status in hard_failures
                        ),
                        None,
                    )
                    scope_statuses[(decision.language, decision.project_id)] = (
                        failed_status or "COMPLETED_WITH_GAPS"
                    )
                exports_succeeded = all(
                    item.get("export_status") in {"SUCCEEDED", "NOT_APPLICABLE"}
                    for item in matching_exports
                )
                exports_complete = exports_succeeded and not any(
                    _export_completeness_gaps(item) for item in matching_exports
                )
                decision = finalize_processing(
                    decision, succeeded=bool(matching) and exports_succeeded and all(
                        item["terminal_status"] == "SUCCEEDED" for item in matching),
                    evidence_complete=bool(matching) and exports_complete and not any(
                        item.get("gaps") for item in matching),
                    toolchain_available=bool(plan_value.extractor_inventory),
                )
            processing_decisions.append(decision.as_dict())
        gaps.extend(f"{item['project_id']}: {item['reason_code']}"
                    for item in processing_decisions if item.get("disposition") == "GAP")
        gaps = list(dict.fromkeys(gaps))
        graph_exports = [dict(item) for item in normalized["exports"]]
        source_fallbacks = [dict(item) for item in (*getattr(plan_value, "source_fallbacks", ()),
                                                    *normalized.get("source_fallbacks", ()))]
        summary = {"schema": SCHEMA, "source_fingerprint": unit.job.source_fingerprint,
                   "scopes": scopes, "graph_exports": graph_exports,
                   "minimum_codeql_query_level": _settings(unit).minimum_codeql_query_level,
                   "query_selections": query_selections,
                   "extractor_inventory": list(plan_value.extractor_inventory),
                   "non_applicable": list(plan_value.non_applicable), "gaps": gaps,
                   "processing_decisions": processing_decisions,
                   "observation_count": normalized["observation_count"], "security_findings": [],
                   **({"subsumed_scopes": [dict(item) for item in getattr(plan_value, "subsumed_scopes", ())]}
                      if getattr(plan_value, "subsumed_scopes", ()) else {}),
                   **({"source_fallbacks": source_fallbacks} if source_fallbacks else {})}
        summary_path = _job_output_file(unit.job, CODEQL_PLAN_AND_SUMMARY, "summary.json")
        artifact = _json_artifact(unit.job.run_root, summary_path, summary)
        unit.job.events.write("CODEQL_SCOPES_RECORDED", unit_id=unit.unit_id,
            receipt=artifact, scope_count=len(scopes), gap_count=len(gaps),
            metrics_semantics="appsec-review/review-metrics-semantics/1")
        return {"schema": SCHEMA, "artifact": artifact,
                "terminal_status": publication_status(processing_decisions, scopes, exports=graph_exports, gaps=gaps),
                "index_manifest": _artifact(unit.job.run_root, destination),
                "item_count": normalized["observation_count"], "scope_count": len(scopes),
                "gaps": gaps, "non_applicable": list(plan_value.non_applicable),
                "processing_decisions": processing_decisions,
                "dispositions": _control_dispositions(processing_decisions, scope_statuses),
                "scope_dispositions": {f"{item['scope_id']}:{item['query_profile']}": item["terminal_status"]
                                       for item in scopes}}

    units = (
        Unit("plan.inventory", plan),
        Unit("execution.scopes", execute_scopes, ("plan.inventory",)),
        Unit("acceptance.publish_handoff", publish, ("execution.scopes",)),
    )
    implementation = None
    validation = None
    return Job("job_codeql_analysis", "codeql_analysis", UnitExecutor(units).execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA,
               implementation_identity=implementation, validation_identity=validation, units=units,
               stop_on_fault=True, external_input_identity=external_input_identity,
               produces=PRODUCES, consumes=CONSUMES, schedule_after=SCHEDULE_AFTER)
