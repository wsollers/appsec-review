"""Small run-owned identity reads; never rebuild topology from the current registry."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from uuid import UUID

from appsec_review.config.operational import operational_changes
from appsec_review.observability.model_metrics import label
from appsec_review.observability.monitor_scope import event_dispatch, observation_epoch
from appsec_review.runtime.selection import resolved_job_is_enabled
from appsec_review.storage import canonical_json

CONFIGURATION_SCHEMA = "appsec-review/run-configuration/2"
CONFIGURATION_SCHEMA_V3 = "appsec-review/run-configuration/3"
_CONFIGURATION_SCHEMAS = {CONFIGURATION_SCHEMA, CONFIGURATION_SCHEMA_V3}
RUN_METADATA_SCHEMA = "appsec-review/run-metadata/1"
REVISION_SCHEMA = "appsec-review/operational-configuration/1"
BINDING_SCHEMA = "appsec-review/implementation-binding/1"
REPAIR_SCHEMA = "appsec-review/repair-admission/1"
GRAPH_SCHEMA = "appsec-review/run-graph/1"
MAX_JSON_BYTES = 8 * 1024 * 1024
_SHA256 = re.compile(r"[a-f0-9]{64}")


def _parse_json_object(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid run artifact encoding or nesting") from exc
    if not isinstance(value, dict):
        raise ValueError("run artifact must be an object")
    return value


def read_bytes(root: Path, relative: str, *, limit: int = MAX_JSON_BYTES,
               expected: str | None = None,
               expected_size: int | None = None) -> tuple[bytes, str]:
    if not relative or Path(relative).is_absolute():
        raise ValueError("run artifact escapes root")
    resolved_root = root.resolve()
    path = root
    for part in Path(relative).parts:
        if part in ("", ".", ".."):
            raise ValueError("run artifact escapes root")
        path = path / part
        if path.is_symlink():
            raise ValueError("run artifact escapes root")
    if resolved_root not in path.resolve().parents:
        raise ValueError("run artifact escapes root")
    with path.open("rb") as stream:
        # Asking for the whole allowance would reserve that much memory whatever the file holds.
        data = stream.read(min(limit, max(MAX_JSON_BYTES, os.fstat(stream.fileno()).st_size)) + 1)
    if len(data) > limit:
        raise ValueError("run artifact exceeds read bound")
    if expected_size is not None and (type(expected_size) is not int or len(data) != expected_size):
        raise ValueError("run artifact size mismatch")
    digest = hashlib.sha256(data).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("run artifact hash mismatch")
    return data, digest


def read_json(root: Path, relative: str, *, limit: int = MAX_JSON_BYTES,
              expected: str | None = None) -> tuple[dict[str, Any], str]:
    data, digest = read_bytes(root, relative, limit=limit, expected=expected)
    return _parse_json_object(data), digest


def validate_graph(value: Mapping[str, Any], *, run_id: str, config_sha256: str) -> None:
    if (value.get("schema") != GRAPH_SCHEMA or value.get("run_id") != run_id
            or value.get("resolved_config_sha256") != config_sha256):
        raise ValueError("run graph provenance mismatch")
    if (set(value) != {"schema", "run_id", "resolved_config_sha256", "dagster_run_id",
                      "profile", "source_sha256", "jobs", "partial_jobs"}
            or not re.fullmatch(r"[a-f0-9]{64}", config_sha256)
            or (value["source_sha256"] is not None and (
                not isinstance(value["source_sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", value["source_sha256"])))
            or (value["profile"] is not None and (
                not isinstance(value["profile"], str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value["profile"])))):
        raise ValueError("invalid run graph identity fields")
    if value["dagster_run_id"] is not None:
        if not isinstance(value["dagster_run_id"], str):
            raise ValueError("invalid Dagster graph identity")
        UUID(value["dagster_run_id"])
    jobs = value.get("jobs")
    if not isinstance(jobs, dict) or not 1 <= len(jobs) <= 200:
        raise ValueError("run graph job bound")
    partial = value["partial_jobs"]
    if (not isinstance(partial, list) or not all(isinstance(job, str) and job in jobs for job in partial)
            or len(set(partial)) != len(partial)):
        raise ValueError("invalid partial job selection")
    for job, parents in jobs.items():
        if (not isinstance(job, str) or not re.fullmatch(r"job_[a-z0-9_]{1,120}", job)
                or not isinstance(parents, list)
                or not all(isinstance(parent, str) and parent in jobs and parent != job for parent in parents)
                or len(parents) != len(set(parents))):
            raise ValueError("invalid run graph dependencies")
    visited: set[str] = set()
    while len(visited) < len(jobs):
        ready = {job for job, parents in jobs.items() if job not in visited and set(parents) <= visited}
        if not ready:
            raise ValueError("run graph has a cycle")
        visited.update(ready)


def _reference(root: Path, ref: Any) -> tuple[dict[str, Any], str]:
    if (not isinstance(ref, dict) or not isinstance(ref.get("path"), str)
            or not isinstance(ref.get("sha256"), str)
            or not _SHA256.fullmatch(ref["sha256"])):
        raise ValueError("invalid run artifact reference")
    data, digest = read_bytes(root, ref["path"], expected=ref["sha256"],
                              expected_size=ref.get("size_bytes"))
    return _parse_json_object(data), digest


def _has_relative_artifact(root: Path, relative: str) -> bool:
    path = root
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("run artifact escapes root")
    return path.exists()


def _verify_snapshot_sources(root: Path, relative_dir: str,
                             manifest: Mapping[str, Any],
                             document: Mapping[str, Any]) -> None:
    source_sha = manifest.get("source_sha256")
    if source_sha is not None:
        if not isinstance(source_sha, str) or not _SHA256.fullmatch(source_sha):
            raise ValueError("invalid configuration source hash")
        if (
            manifest.get("schema") != CONFIGURATION_SCHEMA_V3
            or _has_relative_artifact(root, f"{relative_dir}/appsec-review.toml")
        ):
            read_bytes(root, f"{relative_dir}/appsec-review.toml", expected=source_sha)
    layers = manifest.get("source_layers", ())
    if not isinstance(layers, (list, tuple)):
        raise ValueError("invalid configuration source layers")
    for layer in layers:
        if not isinstance(layer, Mapping):
            raise ValueError("invalid configuration source layer")
        filename = layer.get("file")
        expected = layer.get("sha256")
        if (filename not in ("profile.toml", "overlay.toml", "exclusions.toml")
                or not isinstance(expected, str) or not _SHA256.fullmatch(expected)):
            raise ValueError("unsupported immutable configuration source layer")
        raw, _ = read_bytes(root, f"{relative_dir}/{filename}", expected=expected)
        import tomllib
        key = "configuration_" + filename.removesuffix(".toml")
        try:
            source_document = tomllib.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise ValueError("invalid configuration source layer") from exc
        provenance = document.get(key)
        if not isinstance(provenance, Mapping) or source_document != provenance.get("document"):
            raise ValueError("source layer differs from its recorded resolved provenance")
    host_pins = document.get("configuration_host_pins")
    if host_pins is not None:
        if (not isinstance(host_pins, Mapping)
                or not isinstance(host_pins.get("sha256"), str)
                or not _SHA256.fullmatch(host_pins["sha256"])):
            raise ValueError("invalid configuration host-pins provenance")
        read_bytes(root, f"{relative_dir}/host-pins.toml", expected=host_pins["sha256"])


def _read_resolved_snapshot(root: Path, relative_dir: str, manifest: Mapping[str, Any], *,
                            expected_sha: str, require_resolved_ref: bool) -> dict[str, Any]:
    resolved_ref = manifest.get("resolved")
    if resolved_ref is not None or require_resolved_ref:
        if (not isinstance(resolved_ref, Mapping)
                or resolved_ref.get("path") != "resolved.json"
                or resolved_ref.get("sha256") != expected_sha):
            raise ValueError("invalid configuration resolved reference")
    expected_size = resolved_ref.get("size_bytes") if isinstance(resolved_ref, Mapping) else None
    raw, _ = read_bytes(root, f"{relative_dir}/resolved.json", expected=expected_sha,
                        expected_size=expected_size)
    document = _parse_json_object(raw)
    _verify_snapshot_sources(root, relative_dir, manifest, document)
    return document


def admitted_run_configuration(
    root: Path, *, require_base_schema: bool = True,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Resolve the run's verified effective configuration snapshot from immutable control records."""
    base_manifest, _ = read_json(root, "data/configuration/manifest.json")
    base_sha = base_manifest.get("resolved_sha256")
    base_schema = base_manifest.get("schema")
    if ((require_base_schema or base_schema is not None) and base_schema not in _CONFIGURATION_SCHEMAS
            or not isinstance(base_sha, str) or not _SHA256.fullmatch(base_sha)):
        raise ValueError("invalid frozen configuration manifest")
    base_config = _read_resolved_snapshot(
        root, "data/configuration", base_manifest, expected_sha=base_sha, require_resolved_ref=False)
    if not _has_relative_artifact(root, "data/recovery/current.json"):
        return base_config, base_sha, base_manifest
    binding, _ = read_json(root, "data/recovery/current.json")
    if binding.get("schema") != BINDING_SCHEMA:
        raise ValueError("invalid implementation binding")
    repair_ref = binding.get("repair")
    if repair_ref is None:
        return base_config, base_sha, base_manifest
    release_ref = binding.get("release")
    if release_ref is None:
        raise ValueError("repair admission requires a release manifest")
    from appsec_review.runtime.release import validate_release
    release, _ = _reference(root, release_ref)
    if validate_release(release)["sha256"] != binding.get("release_sha256"):
        raise ValueError("source identity mismatch")
    repair_doc, _ = _reference(root, repair_ref)
    admitted_sha = repair_doc.get("resolved_config_sha256")
    if (repair_doc.get("schema") != REPAIR_SCHEMA or repair_doc.get("admitted") is not True
            or repair_doc.get("run_id") != root.name
            or repair_doc.get("release_sha256") != binding.get("release_sha256")
            or repair_doc.get("deployment") != binding.get("deployment")
            or not isinstance(admitted_sha, str) or not _SHA256.fullmatch(admitted_sha)):
        raise ValueError("repair publication does not match the implementation binding")
    expected_manifest_path = ("data/configuration/manifest.json" if admitted_sha == base_sha
                              else f"data/configuration/revisions/{admitted_sha}/manifest.json")
    cfg_ref = repair_doc.get("configuration")
    if cfg_ref is None and admitted_sha != base_sha:
        raise ValueError("repair admission lacks operational configuration reference")
    referenced_manifest: dict[str, Any] | None = None
    if cfg_ref is not None:
        if not isinstance(cfg_ref, dict) or cfg_ref.get("path") != expected_manifest_path:
            raise ValueError("repair configuration reference path mismatch")
        referenced_manifest, _ = _reference(root, cfg_ref)
        if referenced_manifest.get("resolved_sha256") != admitted_sha:
            raise ValueError("repair configuration reference does not match its admitted identity")
    if admitted_sha == base_sha:
        return base_config, base_sha, base_manifest
    if base_schema not in _CONFIGURATION_SCHEMAS:
        raise ValueError("operational configuration revision requires v2+ base manifest")
    rev_dir = f"data/configuration/revisions/{admitted_sha}"
    rev_manifest = referenced_manifest if referenced_manifest is not None else read_json(
        root, f"{rev_dir}/manifest.json")[0]
    if (rev_manifest.get("schema") != REVISION_SCHEMA
            or rev_manifest.get("base_resolved_sha256") != base_sha
            or rev_manifest.get("resolved_sha256") != admitted_sha):
        raise ValueError("invalid operational configuration revision manifest")
    rev_config = _read_resolved_snapshot(
        root, rev_dir, rev_manifest, expected_sha=admitted_sha, require_resolved_ref=True)
    if operational_changes(base_config, rev_config) != rev_manifest.get("operational_changes"):
        raise ValueError("configuration revision deltas differ from its recorded admission")
    return rev_config, admitted_sha, rev_manifest


def freeze_run_graph(run_root: Path, jobs: Mapping[str, Sequence[str]], *,
                     config_sha256: str, dagster_run_id: str | None = None,
                     profile: str | None = None, source_sha256: str | None = None,
                     partial_jobs: Sequence[str] = ()) -> dict[str, Any]:
    """Called by the graph owner at launch, never by the read-only monitor."""
    from appsec_review.storage.shared import immutable_bytes

    value = {"schema": GRAPH_SCHEMA, "run_id": run_root.name, "resolved_config_sha256": config_sha256,
             "dagster_run_id": dagster_run_id, "profile": profile, "source_sha256": source_sha256,
             "partial_jobs": sorted(partial_jobs),
             "jobs": {job: sorted(parents) for job, parents in sorted(jobs.items())}}
    validate_graph(value, run_id=run_root.name, config_sha256=config_sha256)
    payload = canonical_json(value)
    digest = hashlib.sha256(payload).hexdigest()
    return dict(immutable_bytes(run_root, f"data/configuration/graphs/{digest}.json", payload))


def record_graph_selection(config: Any, run_root: Path, jobs: Mapping[str, Sequence[str]], *,
                           dagster_run_id: str | None = None,
                           partial_jobs: Sequence[str] = ()) -> dict[str, Any]:
    """Persist exact driver selection, with no current-registry reconstruction or target reads."""
    from appsec_review.observability.events import PipelineLog
    from appsec_review.runtime.release import load_release

    release = load_release(config.runtime.repository_root)
    ref = freeze_run_graph(run_root, jobs, config_sha256=config.resolved_sha256, profile=config.profile,
                           source_sha256=release["sha256"] if release else None,
                           dagster_run_id=dagster_run_id, partial_jobs=partial_jobs)
    PipelineLog(run_root).write("RUN_GRAPH_SNAPSHOT", run_id=run_root.name,
                               orchestrator="dagster" if dagster_run_id else "application",
                               details={"graph_reference": ref, "dagster_run_id": dagster_run_id})
    return ref


def frozen_inputs(root: Path, events: Sequence[Mapping[str, Any]], *, max_rows: int = 8) -> dict[str, Any]:
    gaps: list[str] = []
    config: dict[str, Any] = {}
    config_sha = None
    profile = None
    try:
        config, config_sha, manifest = admitted_run_configuration(root, require_base_schema=True)
        selection = manifest.get("selection", {})
        if not isinstance(selection, Mapping):
            raise ValueError("invalid frozen configuration selection")
        profile = label(selection.get("profile"))
    except (OSError, ValueError, TypeError, AttributeError):
        gaps.append("frozen_configuration_unavailable_or_invalid")
    enabled = []
    models: set[tuple[str, str]] = set()

    def walk(value: Any, depth: int = 0) -> None:
        if not isinstance(value, dict) or depth > 20:
            return
        if (isinstance(value.get("provider"), str) and isinstance(value.get("model"), str)
                and value.get("enabled", True) is not False):
            models.add((label(value["provider"]), label(value["model"])))
        for nested in value.values():
            walk(nested, depth + 1)

    try:
        jobs = config.get("jobs", {})
        if not isinstance(jobs, dict) or len(jobs) > 200:
            raise ValueError("invalid frozen jobs")
        for job, settings in jobs.items():
            if not isinstance(settings, dict):
                raise ValueError("invalid frozen job")
            if resolved_job_is_enabled(job, settings):
                enabled.append(job)
                walk(settings.get("settings"))
    except (ValueError, TypeError, AttributeError):
        gaps.append("frozen_job_configuration_invalid")
        enabled, models = [], set()
    graph = None
    graph_sha = None
    referenced_dispatch = None
    epoch = observation_epoch(events)
    latest_graph = epoch.graph_event
    gaps.extend(epoch.gaps)
    try:
        ref = latest_graph["details"]["graph_reference"] if latest_graph else None
        if not isinstance(ref, dict) or config_sha is None:
            raise ValueError("no frozen actual graph")
        graph, graph_sha = _reference(root, ref)
        validate_graph(graph, run_id=root.name, config_sha256=config_sha)
        referenced_dispatch = graph["dagster_run_id"]
        if (not epoch.owner_known or graph["dagster_run_id"] != epoch.dispatch
                or event_dispatch(latest_graph).value != graph["dagster_run_id"]
                or set(epoch.gaps) - {"late_foreign_dispatch_boundary_ignored"}):
            raise ValueError("graph dispatch ownership is unconfirmed")
        if not set(graph["jobs"]) <= set(enabled):
            raise ValueError("run graph disagrees with enabled configuration")
        if graph["partial_jobs"]:
            graph, graph_sha = None, None
            gaps.append("partial_job_op_selection_has_no_whole_job_denominator")
    except (OSError, ValueError, TypeError, KeyError):
        graph, graph_sha = None, None
        gaps.append("actual_run_graph_unavailable_or_invalid")
    source_sha = None
    try:
        if _has_relative_artifact(root, "data/recovery/current.json"):
            binding, _ = read_json(root, "data/recovery/current.json")
            if binding.get("schema") != "appsec-review/implementation-binding/1":
                raise ValueError("invalid implementation binding")
            ref = binding["release"]
            release, _ = _reference(root, ref)
            from appsec_review.runtime.release import validate_release
            release = validate_release(release)
            if release["sha256"] != binding["release_sha256"]:
                raise ValueError("source identity mismatch")
            source_sha = release["sha256"]
        elif _has_relative_artifact(root, "run.json"):
            run_meta, _ = read_json(root, "run.json")
            if run_meta.get("schema") != RUN_METADATA_SCHEMA or run_meta.get("run_id") != root.name:
                raise ValueError("invalid run metadata")
            if config_sha is not None and run_meta.get("resolved_config_sha256") not in (None, "", config_sha):
                raise ValueError("run metadata configuration mismatch")
            if profile is None and isinstance(run_meta.get("profile"), str):
                profile = label(run_meta["profile"])
            if graph is not None and isinstance(graph.get("source_sha256"), str) and _SHA256.fullmatch(graph["source_sha256"]):
                source_sha = graph["source_sha256"]
            else:
                for candidate_key in ("release_sha256", "source_fingerprint", "resolved_config_sha256"):
                    cand = run_meta.get(candidate_key)
                    if isinstance(cand, str) and _SHA256.fullmatch(cand):
                        source_sha = cand
                        break
                if source_sha is None and graph is not None and graph.get("source_sha256") is None:
                    source_sha = None
                elif source_sha is None:
                    raise ValueError("run metadata lacks source identity")
        else:
            raise FileNotFoundError("no frozen source identity")
    except (OSError, ValueError, TypeError, KeyError):
        gaps.append("frozen_source_identity_unavailable_or_invalid")
    if graph and ((graph["profile"] is not None and label(graph["profile"]) != profile)
                  or graph["source_sha256"] != source_sha):
        graph, graph_sha = None, None
        gaps.append("graph_source_or_profile_identity_mismatch")
    return {
        "profile": profile, "configuration_sha256": config_sha, "source_sha256": source_sha,
        "configured_models": [{"provider": provider, "model": model}
                              for provider, model in sorted(models)[:max_rows]],
        "omitted_configured_models": max(0, len(models) - max_rows),
        "configured_enabled_jobs": len(enabled) if config_sha else None,
        "graph": graph, "graph_sha256": graph_sha, "gaps": gaps,
        "observed_dispatch_id": epoch.dispatch if epoch.owner_known and epoch.dispatch else referenced_dispatch,
    }
