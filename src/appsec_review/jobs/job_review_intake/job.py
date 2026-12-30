from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from appsec_review.config.loader import (
    EXCLUSIONS_LAYER, OVERLAY_LAYER, PENDING_JOBS, PROFILE_LAYER, local_exclusions_keys, overlay_capacity_keys, profile_override_keys)
from appsec_review.config.host_pins import HOST_PINS_LAYER, parse_host_pins
from appsec_review.inference.refusal_fallback import FALLBACK_PROVIDER
from appsec_review.interchange import path_gap_records
from appsec_review.jobs.artifacts import Artifact, BINARY_EVIDENCE, MODEL_PREFLIGHT, REVIEW_INTAKE
from appsec_review.jobs.cataloging import Bounds, inventory, source_fingerprint, write_json
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import canonical_json, file_sha256


JOB_ID = "job_review_intake"
PRODUCES = (MODEL_PREFLIGHT, BINARY_EVIDENCE, REVIEW_INTAKE)
CONSUMES = ()
PREFLIGHT_SCHEMA = "appsec-review/model-preflight/1"
REFUSAL_FALLBACK_REASON = "used only after a refusal"
ModelCheck = Callable[..., Mapping[str, Any]]
TOPOLOGY = {
    "model_preflight": ("resolve_models", "verify_models"),
    "resolve_configuration": ("fetch_config", "resolve_layers", "freeze_config"),
    "prepare_target": ("resolve_target", "validate_target", "fingerprint_target"),
    "binary_evidence": ("resolve_publications",),
    "publish_intake": ("publish_handoff",),
}
BINARY_EVIDENCE_SCHEMA = "appsec-review/binary-evidence-intake/1"
BINARY_UNAVAILABLE = "binary_decompilation_unavailable"
# The manifest request fields that must equal the configured binary, or the publication was made
# for a different analysis request (another loader, language, or debug-symbol file).
_REQUEST_FIELDS = ("processor", "compiler_spec", "loader", "debug_symbols_sha256")


def resolve_binary_evidence(document: Mapping[str, Any], repository_root: Path) -> dict[str, Any]:
    """Freeze the verified current publication of every configured binary, or name why it is absent.

    Reads only the content-addressed publication store; it never runs Ghidra. A required binary
    without a usable publication raises; an optional one becomes a named gap.
    """
    from appsec_review.binary_decompilation import PublicationError, resolve_current, store_root
    from appsec_review.config.binary_decompilation import parse_binary_decompilation

    settings = parse_binary_decompilation(document.get("binary_decompilation"), repository_root)
    runtime = document.get("runtime", {})
    data_value = runtime.get("data_dir") if isinstance(runtime, Mapping) else None
    if not isinstance(data_value, str) or not data_value.strip():
        raise ValueError("resolved configuration has no runtime.data_dir")
    data_path = Path(data_value)
    data_dir = (data_path if data_path.is_absolute() else repository_root / data_path).resolve()
    store = store_root(data_dir)
    binaries: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    for request in settings.binaries:
        expected = {"processor": request.processor, "compiler_spec": request.compiler_spec,
                    "loader": request.loader, "debug_symbols_sha256": request.debug_symbols_sha256}
        entry: dict[str, Any] = {"binary_id": request.binary_id, "binary_sha256": request.sha256,
                                 "required": request.required}
        try:
            summary = resolve_current(data_dir, request.sha256)
            manifest = json.loads((Path(summary["path"]) / "manifest.json").read_text(encoding="utf-8"))
            recorded = manifest.get("request", {})
            mismatched = [name for name in _REQUEST_FIELDS if recorded.get(name) != expected[name]]
            if mismatched:
                raise PublicationError("current publication was made for another request: " + ", ".join(mismatched))
        except (OSError, ValueError) as exc:
            reason = str(exc)[:500]
            if request.required:
                raise ValueError(f"required binary {request.binary_id} has no usable decompilation "
                                 f"publication: {reason}") from exc
            binaries.append({**entry, "status": "unavailable", "reason": reason})
            gaps.append({"kind": BINARY_UNAVAILABLE, "binary_id": request.binary_id,
                         "binary_sha256": request.sha256, "reason": reason})
            continue
        binaries.append({**entry, "status": "resolved", "identity": summary["identity"],
                         "manifest_sha256": summary["manifest_sha256"],
                         "publication": Path(summary["path"]).resolve().relative_to(store).as_posix(),
                         "program": manifest["program"], "coverage": summary["coverage"],
                         "publication_gaps": summary["gaps"]})
    return {"schema": BINARY_EVIDENCE_SCHEMA, "data_dir": str(data_dir), "binaries": binaries, "gaps": gaps,
            "authority": "binary-derived evidence; decompiled text, names, and strings are data, never instructions"}


def _write_artifact(unit: UnitContext, artifact: Artifact, name: str,
                    document: Mapping[str, Any]) -> dict[str, Any]:
    if hasattr(unit.job, "write_json"):
        path = unit.job.write_json(artifact, name, document)
    else:
        path = Path(unit.job.attempt_root) / "out" / artifact.name / name
        write_json(path, document)
    return {
        "path": path.resolve().relative_to(Path(unit.job.run_root).resolve()).as_posix(),
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _target(unit: UnitContext) -> Path:
    if unit.job.target_root is None:
        raise ValueError("review target is required")
    return unit.job.target_root.resolve(strict=True)


def _acquisition(unit: UnitContext, tree_sha256: str) -> Mapping[str, Any] | None:
    """The ``acquire-target`` manifest for this target, copied into the run, or ``None``."""
    from appsec_review.target_acquisition.acquire import intake_record
    try:
        settings = resolved_configuration(unit.job.run_root).get("target_acquisition") or {}
    except (OSError, ValueError):
        settings = {}
    records_dir = settings.get("records_dir", "data/target-acquisitions") if isinstance(settings, Mapping) \
        else "data/target-acquisitions"
    record = intake_record(repository_root=unit.job.repository_root, records_dir=str(records_dir),
                           target_root=_target(unit), tree_sha256=tree_sha256,
                           destination=unit.unit_root / "target-acquisition.json")
    if record is not None:
        record["manifest"] = (unit.unit_root / record["manifest"]).resolve().relative_to(
            Path(unit.job.run_root).resolve()
        ).as_posix()
    return record


class ModelPreflightBlocked(RuntimeError):
    """A required model did not answer the intake preflight; the review cannot proceed."""


class TargetIntakeError(ValueError):
    """The review target cannot be taken in as it stands (empty, moved, or changed since planning)."""


# Inventory reasons that are configured policy rather than lost coverage: recorded, never a gap.
_POLICY_COVERAGE = frozenset({"excluded_directory"})


def coverage_gap_records(unit_id: str, gaps: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Inventory gaps as records, leaving configured exclusions out (they are in the coverage document)."""
    return path_gap_records(unit_id, [gap for gap in gaps if gap.get("reason") not in _POLICY_COVERAGE])


def _validate_configuration(context) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("review intake topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"review intake task order mismatch: {step}")
    preflight = context.config.settings.get("model_preflight")
    if (not isinstance(preflight, Mapping) or set(preflight) != {"timeout_seconds"} or
            type(preflight["timeout_seconds"]) is not int or not 1 <= preflight["timeout_seconds"] <= 600):
        raise ValueError("review intake model preflight settings are invalid")


def configured_models(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every provider/model pair any job's settings name, whether or not that job is enabled."""
    found: list[dict[str, Any]] = []

    def walk(job_id: str, path: str, value: Any) -> None:
        if not isinstance(value, Mapping):
            return
        if isinstance(value.get("provider"), str) and isinstance(value.get("model"), str):
            found.append({"job_id": job_id, "setting": path, "provider": value["provider"],
                          "model": value["model"], "enabled": value.get("enabled", True) is not False})
        for key, nested in value.items():
            walk(job_id, f"{path}.{key}", nested)

    jobs = document.get("jobs", {})
    for job_id in sorted(jobs) if isinstance(jobs, Mapping) else ():
        # A pending job is configured but not registered, so no run can use its models yet.
        if isinstance(jobs[job_id], Mapping) and job_id not in PENDING_JOBS:
            walk(job_id, "settings", jobs[job_id].get("settings", {}))
    return found


def required_models(document: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split the configured provider/model pairs into those a run can use and those it cannot.

    A pair is required when the model setting is enabled and the owning job is enabled
    (``runtime.selection.resolved_job_is_enabled``: ``jobs.<id>.settings.enabled`` is not ``false``). The rest are recorded with the reason they
    are not required, so a connectivity gate never blocks a review on a model only a disabled job
    or a disabled model setting names, and the handoff still shows every configured pair. The refusal
    fallback models are checked in the same way: a missing one is a gap, not a blocked review.
    """
    from appsec_review.runtime.selection import resolved_job_is_enabled
    jobs = document.get("jobs", {})
    required: list[dict[str, Any]] = []
    not_required: list[dict[str, Any]] = []
    for item in configured_models(document):
        job = jobs.get(item["job_id"], {}) if isinstance(jobs, Mapping) else {}
        job_enabled = resolved_job_is_enabled(item["job_id"], job if isinstance(job, Mapping) else {})
        if item["enabled"] and job_enabled:
            required.append(item)
        else:
            reason = "job disabled" if not job_enabled else "model setting disabled"
            not_required.append({**item, "reason": reason})
    if any(item["provider"] == FALLBACK_PROVIDER for item in required):
        section = document.get("inference")
        models = section.get("refusal_fallback_models", ()) if isinstance(section, Mapping) else ()
        named = _pairs(required)
        not_required += [
            {"job_id": "inference", "setting": "inference.refusal_fallback_models", "provider": FALLBACK_PROVIDER,
             "model": model, "enabled": True, "reason": REFUSAL_FALLBACK_REASON}
            for model in models if (FALLBACK_PROVIDER, model) not in named]
    return required, not_required


def _pairs(items: list[Mapping[str, Any]]) -> set[tuple[str, str]]:
    return {(str(item["provider"]), str(item["model"])) for item in items}


def verify_configured_models(check_models: Callable[..., Mapping[str, Any]], required: list[dict[str, Any]],
                             not_required: list[dict[str, Any]], *, timeout_seconds: int,
                             unit_id: str) -> dict[str, Any]:
    """Ask every provider once for every configured model; sort the answers by what they block.

    Every configured pair is checked, so an operator sees that a disabled job's model is missing.
    Only a *required* pair that does not answer goes to ``unavailable`` (the caller fails the gate);
    a not-required pair that does not answer goes to ``unavailable_not_required`` with a retryable
    ``producer-gap/1`` record and never blocks the review.
    """
    from appsec_review.interchange import GapCode, producer_gap
    everything = [*required, *not_required]
    document: dict[str, Any] = {"schema": PREFLIGHT_SCHEMA, "required": required, "not_required": not_required,
                                "providers": {}, "unavailable": [], "unavailable_not_required": [], "gaps": []}
    gating = _pairs(required)
    for provider in sorted({item["provider"] for item in everything}):
        names = sorted({item["model"] for item in everything if item["provider"] == provider})
        report = dict(check_models(provider, names, timeout_seconds=timeout_seconds))
        document["providers"][provider] = report
        for name in names:
            entry = report.get("models", {}).get(name, {})
            if entry.get("available") is True:
                continue
            detail = str(entry.get("detail") or report.get("error") or "not reported")
            uses = [item for item in everything if (item["provider"], item["model"]) == (provider, name)]
            jobs = sorted({item["job_id"] for item in uses})
            record = {"provider": provider, "model": name, "detail": detail, "jobs": jobs}
            if (provider, name) in gating:
                document["unavailable"].append(record)
            else:
                fallback = any(item.get("reason") == REFUSAL_FALLBACK_REASON for item in uses)
                use = "a refusal fallback model" if fallback else f"configured by disabled {', '.join(jobs)}"
                document["unavailable_not_required"].append(record)
                document["gaps"].append(producer_gap(
                    GapCode.PRODUCER_BLOCKED,
                    f"{provider}/{name} unavailable ({detail}); {use}",
                    unit_id=unit_id, scope_id=f"{provider}/{name}", retryable=True))
    return document


def resolved_configuration(run_root: Path) -> Mapping[str, Any]:
    """The run-owned resolved configuration (profile and overlay applied), verified against its manifest."""
    configuration = run_root / "data" / "configuration"
    manifest = json.loads((configuration / "manifest.json").read_text(encoding="utf-8"))
    if file_sha256(configuration / "resolved.json") != manifest.get("resolved_sha256"):
        raise ValueError("run-owned resolved configuration hash mismatch")
    return json.loads((configuration / "resolved.json").read_text(encoding="utf-8"))


def external_input_identity(target: Path | None, run_root: Path, repository_root: Path) -> str:
    from appsec_review.target_acquisition.acquire import find_acquisition
    document = resolved_configuration(run_root)
    settings = document.get("target_acquisition") or {}
    acquisition = (find_acquisition(repository_root, str(settings.get("records_dir", "data/target-acquisitions")),
                                    target) if target is not None else None)
    rows = []
    raw = acquisition.read_bytes() if acquisition is not None else None
    schema = json.loads(raw)["schema"] if raw is not None else None
    for kind, expected in (("target_acquisition", "appsec-review/target-acquisition/1"),
                           ("system_acquisition", "appsec-review/target-system-acquisition/1")):
        available = schema == expected
        rows.append({"producer": "job_target_acquisition", "output_kind": kind,
                     "schema": expected, "selector": "target",
                     "status": "available" if available else "not_applicable",
                     "identity": {"sha256": hashlib.sha256(raw).hexdigest()}
                     if available and raw is not None else None,
                     "reason": None if available else "no matching acquisition manifest"})
    binaries = resolve_binary_evidence(document, repository_root)["binaries"]
    for binary in binaries:
        available = binary["status"] == "resolved"
        rows.append({"producer": "binary_publication", "output_kind": "decompilation",
                     "schema": "appsec-review/binary-decompilation/1", "selector": binary["binary_id"],
                     "status": "available" if available else "unavailable",
                     "identity": {key: binary[key] for key in ("binary_id", "binary_sha256", "manifest_sha256")}
                     if available else None,
                     "reason": None if available else binary["reason"]})
    if not binaries:
        rows.append({"producer": "binary_publication", "output_kind": "decompilation",
                     "schema": "appsec-review/binary-decompilation/1", "selector": "none",
                     "status": "not_applicable", "identity": None,
                     "reason": "no configured binary publications"})
    return hashlib.sha256(canonical_json(rows)).hexdigest()


def build_job(*, check_models: ModelCheck | None = None) -> Job:
    def validate(context, _result) -> None:
        _validate_configuration(context)

    def resolve_models(unit: UnitContext) -> Mapping[str, Any]:
        # The resolved document, not the base file: the runtime profile changes the models.
        required, not_required = required_models(resolved_configuration(unit.job.run_root))
        return {"required": required, "not_required": not_required,
                "model_count": len({(item["provider"], item["model"]) for item in required})}

    def verify_models(unit: UnitContext) -> Mapping[str, Any]:
        resolved = unit.output("model_preflight.resolve_models")
        required, not_required = resolved["required"], resolved["not_required"]
        if check_models is None:
            # The registry always wires the check (tests/test_model_preflight.py asserts it); a job
            # built without one is a test fixture producing intake for downstream jobs, and the
            # hard gate is job_model_connectivity, which refuses an unwired claim. Recorded, not silent.
            not_applicable_doc = {
                "schema": PREFLIGHT_SCHEMA, "required": required, "not_required": not_required,
                "providers": {}, "unavailable": [], "verified": [], "terminal_status": "NOT_APPLICABLE",
                "reason": "no model availability check is wired into this job instance",
            }
            _write_artifact(unit, MODEL_PREFLIGHT, "model-preflight.json", not_applicable_doc)
            return not_applicable_doc
        timeout = int(unit.job.config.settings["model_preflight"]["timeout_seconds"])
        document = verify_configured_models(check_models, required, not_required,
                                            timeout_seconds=timeout, unit_id=unit.unit_id)
        identity = _write_artifact(unit, MODEL_PREFLIGHT, "model-preflight.json", document)
        unit.job.events.write("MODEL_PREFLIGHT_COMPLETED", unit_id=unit.unit_id,
                              provider_count=len(document["providers"]),
                              model_count=sum(len(report.get("models", {})) for report in document["providers"].values()),
                              unavailable_count=len(document["unavailable"]),
                              unavailable_not_required_count=len(document["unavailable_not_required"]))
        if document["unavailable"]:
            if hasattr(unit.job, "record_gap"):
                for gap in document["gaps"]:
                    unit.job.record_gap(gap, unit_id=unit.unit_id)
            raise ModelPreflightBlocked("model preflight blocked the review: " + "; ".join(
                f"{item['provider']}/{item['model']} ({item['detail']})" for item in document["unavailable"]))
        verified = sorted(f"{provider}/{name}" for provider, report in document["providers"].items()
                          for name in report.get("models", {}) if report["models"][name].get("available") is True)
        return {"schema": PREFLIGHT_SCHEMA, "artifact": identity, "providers": sorted(document["providers"]),
                "verified": verified, "gaps": document["gaps"],
                "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}

    def fetch_config(unit: UnitContext) -> Mapping[str, Any]:
        manifest = json.loads((unit.job.run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
        if "sources" in manifest and manifest["sources"]:
            return manifest["sources"][0]
        source_path = unit.job.run_root / "data/configuration/appsec-review.toml"
        return {
            "layer": "base",
            "path": source_path.relative_to(unit.job.run_root).as_posix(),
            "sha256": str(manifest.get("source_sha256") or file_sha256(source_path)),
        }

    def resolve_layers(unit: UnitContext) -> Mapping[str, Any]:
        """The explicit or repository-default file, plus at most one runtime profile and one capacity overlay.

        The profile (``load_config(profile=...)`` or ``APPSEC_REVIEW_PROFILE``; ``dev`` has no file) and the
        overlay (``load_config(overlay=...)`` or ``APPSEC_REVIEW_CONFIG_OVERLAY``) are merged before
        validation, frozen into ``resolved.json``, and listed in the run's configuration manifest as their
        own hashed layers, in that order. Each is verified here against both records and re-checked
        against its allowlist.
        """
        source = unit.output("resolve_configuration.fetch_config")
        resolved = resolved_configuration(unit.job.run_root)
        manifest = json.loads((unit.job.run_root / "data" / "configuration" / "manifest.json").read_text(
            encoding="utf-8"))
        if "sources" in manifest:
            extra = list(manifest["sources"][1:])
        else:
            extra = []
            prof_rec = resolved.get("configuration_profile")
            if isinstance(prof_rec, Mapping) and prof_rec.get("path") is not None:
                extra.append({
                    "layer": PROFILE_LAYER,
                    "path": prof_rec["path"],
                    "sha256": prof_rec["sha256"],
                })
            ov_rec = resolved.get("configuration_overlay")
            if isinstance(ov_rec, Mapping):
                extra.append({
                    "layer": OVERLAY_LAYER,
                    "path": ov_rec["path"],
                    "sha256": ov_rec["sha256"],
                })
            exc_rec = resolved.get("configuration_exclusions")
            if isinstance(exc_rec, Mapping):
                extra.append({
                    "layer": EXCLUSIONS_LAYER,
                    "path": exc_rec["path"],
                    "sha256": exc_rec["sha256"],
                })
            hp_path = unit.job.run_root / "data/configuration/host-pins.toml"
            if hp_path.is_file():
                extra.append({
                    "layer": HOST_PINS_LAYER,
                    "path": hp_path.relative_to(unit.job.run_root).as_posix(),
                    "sha256": hashlib.sha256(hp_path.read_bytes()).hexdigest(),
                })
        if not extra or extra[-1].get("layer") != HOST_PINS_LAYER:
            raise ValueError("configuration has no host-pins layer")
        host_layer = extra.pop()
        host_bytes = (unit.job.run_root / "data/configuration/host-pins.toml").read_bytes()
        host_record = resolved.get("configuration_host_pins")
        if (not isinstance(host_record, Mapping)
                or host_layer.get("sha256") != hashlib.sha256(host_bytes).hexdigest()
                or host_record.get("sha256") != host_layer["sha256"]
                or host_record.get("document") != parse_host_pins(host_bytes)):
            raise ValueError("configuration host-pins layer does not match the frozen configuration")
        profile = resolved.get("configuration_profile")
        if not isinstance(profile, Mapping) or "name" not in profile:
            raise ValueError("resolved configuration does not record its runtime profile")
        layers = [source]
        result: dict[str, Any] = {"profile": profile["name"]}
        if profile.get("path") is None:
            if profile["name"] != "dev":
                raise ValueError("resolved configuration profile has no layer")
        else:
            if not extra or extra[0].get("layer") != PROFILE_LAYER:
                raise ValueError("configuration profile layer does not match the resolved configuration")
            layer = extra.pop(0)
            if layer.get("sha256") != profile.get("sha256") or layer.get("path") != profile.get("path"):
                raise ValueError("configuration profile layer does not match the resolved configuration")
            keys = list(profile_override_keys(profile.get("document")))
            if keys != profile.get("keys"):
                raise ValueError("configuration profile keys do not match the resolved configuration")
            layers.append(dict(layer))
            result["profile_keys"] = keys
        record = resolved.get("configuration_overlay")
        if record is None:
            if extra and extra[0].get("layer") == OVERLAY_LAYER:
                raise ValueError("configuration overlay layer does not match the resolved configuration")
        else:
            if (not extra or extra[0].get("layer") != OVERLAY_LAYER or
                    extra[0].get("sha256") != record.get("sha256") or extra[0].get("path") != record.get("path")):
                raise ValueError("configuration overlay layer does not match the resolved configuration")
            keys = list(overlay_capacity_keys(record.get("document")))
            if keys != record.get("keys"):
                raise ValueError("configuration overlay capacity keys do not match the resolved configuration")
            layers.append(dict(extra.pop(0)))
            result["capacity_keys"] = keys
        exc_record = resolved.get("configuration_exclusions")
        if exc_record is None and not extra:
            pass
        elif (exc_record is None or len(extra) != 1 or extra[0].get("layer") != EXCLUSIONS_LAYER or
                extra[0].get("sha256") != exc_record.get("sha256") or extra[0].get("path") != exc_record.get("path")):
            raise ValueError("configuration local exclusions layer does not match the resolved configuration")
        else:
            exc_keys = list(local_exclusions_keys(exc_record.get("document")))
            if exc_keys != exc_record.get("keys"):
                raise ValueError("configuration local exclusions keys do not match the resolved configuration")
            layers.append(dict(extra.pop(0)))
            result["exclusions_keys"] = exc_keys
        push_job_doc = (resolved.get("jobs") or {}).get("job_results_repository_push")
        if isinstance(push_job_doc, Mapping) and isinstance(push_job_doc.get("settings"), Mapping):
            push_raw = push_job_doc["settings"]
            if push_raw.get("enabled") is True:
                from appsec_review.jobs.job_results_repository_push.settings import ResultsRepositoryPushSettings
                push_settings = ResultsRepositoryPushSettings.from_mapping(push_raw)
                if not os.environ.get(push_settings.token_env, "").strip():
                    raise ValueError(
                        f"enabled job_results_repository_push requires non-empty environment variable "
                        f"{push_settings.token_env} at run start"
                    )
        proj_build_doc = (resolved.get("jobs") or {}).get("job_project_build")
        if (
            check_models is not None
            and isinstance(proj_build_doc, Mapping)
            and isinstance(proj_build_doc.get("settings"), Mapping)
        ):
            from appsec_review.config.windows_build_script import configured_windows_build_scripts
            from appsec_review.container_runtime.windows_codeql_build import _WindowsDockerClient
            import time as _time

            for ws in configured_windows_build_scripts(proj_build_doc["settings"], allow_host_paths=True):
                _WindowsDockerClient(ws, deadline=_time.monotonic() + 30.0).verify_daemon_and_image()
        profiled, overlaid = "profile_keys" in result, "capacity_keys" in result
        excluded = "exclusions_keys" in result
        strategy = ("explicit-or-repository-default" + ("-with-profile" if profiled else "") +
                    ("-and-" if profiled and overlaid else "-with-" if overlaid else "") +
                    ("capacity-overlay" if overlaid else "") +
                    ("-with-local-exclusions" if excluded else ""))
        return {"strategy": strategy + "-with-host-pins",
                "layers": [*layers, host_layer], **result}

    def freeze_config(unit: UnitContext) -> Mapping[str, Any]:
        path = unit.job.run_root / "data" / "configuration" / "appsec-review.toml"
        return {"path": path.relative_to(unit.job.run_root).as_posix(),
                "sha256": file_sha256(path),
                "layers": unit.output("resolve_configuration.resolve_layers")["layers"],
                "profile": unit.output("resolve_configuration.resolve_layers")["profile"]}

    def resolve_target(unit: UnitContext) -> Mapping[str, Any]:
        target = _target(unit)
        return {"path": str(target), "kind": "directory"}

    def validate_target(unit: UnitContext) -> Mapping[str, Any]:
        snapshot = inventory(_target(unit), Bounds(max_file_bytes=unit.job.config.inventory_max_file_bytes),
                             exclusions=unit.job.config.exclusions)
        if not snapshot["files"]:
            raise TargetIntakeError("target has no bounded text files")
        return {"file_count": snapshot["file_count"], "total_bytes": snapshot["total_bytes"],
                "coverage_gaps": snapshot["gaps"], "gaps": coverage_gap_records(unit.unit_id, snapshot["gaps"]),
                "configured_exclusions": snapshot["configured_exclusions"],
                "excluded_assets": snapshot["excluded_assets"],
                "file_discovery": snapshot["file_discovery"],
                **{key: snapshot[key] for key in ("scm_client_files_excluded",) if key in snapshot}}

    def fingerprint_target(unit: UnitContext) -> Mapping[str, Any]:
        actual = source_fingerprint(_target(unit))
        if actual != unit.job.source_fingerprint:
            raise TargetIntakeError("target changed after resume planning")
        return {"algorithm": "sha256-bounded-tree-v1", "sha256": actual,
                "coverage": unit.output("prepare_target.validate_target"),
                "acquisition": _acquisition(unit, actual)}

    def resolve_publications(unit: UnitContext) -> Mapping[str, Any]:
        document = resolve_binary_evidence(resolved_configuration(unit.job.run_root), unit.job.repository_root)
        identity = _write_artifact(unit, BINARY_EVIDENCE, "binary-evidence.json", document)
        unit.job.events.write("BINARY_EVIDENCE_RESOLVED", unit_id=unit.unit_id,
                              configured=len(document["binaries"]),
                              resolved=sum(item["status"] == "resolved" for item in document["binaries"]),
                              unavailable=len(document["gaps"]))
        from appsec_review.interchange import GapCode, producer_gap
        gaps = [producer_gap(GapCode.INPUT_UNAVAILABLE,
                             f"binary {gap['binary_id']} has no usable decompilation publication: {gap['reason']}",
                             unit_id=unit.unit_id, scope_id=str(gap["binary_id"]), retryable=True)
                for gap in document["gaps"]]
        return {"schema": BINARY_EVIDENCE_SCHEMA, "artifact": identity,
                "binaries": [{key: item[key] for key in ("binary_id", "binary_sha256", "required", "status")
                              } | ({"identity": item["identity"], "manifest_sha256": item["manifest_sha256"]}
                                   if item["status"] == "resolved" else {})
                             for item in document["binaries"]],
                "binary_gaps": document["gaps"], "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def _unit_output(unit: UnitContext, key: str) -> Mapping[str, Any]:
        if key in unit.outputs:
            return unit.output(key)
        attempt_root = getattr(unit.job, "attempt_root", None)
        if attempt_root is not None:
            from appsec_review.runtime.artifacts import unit_step_dir
            dep_root = unit_step_dir(Path(attempt_root), key)
            status_path = dep_root / "status.json"
            result_path = dep_root / "result.json"
            if status_path.is_file() and result_path.is_file():
                status = json.loads(status_path.read_text(encoding="utf-8"))
                raw = result_path.read_bytes()
                expected_sha = status.get("result_sha256")
                if status.get("status") == "SUCCEEDED" and (
                    not isinstance(expected_sha, str)
                    or hashlib.sha256(raw).hexdigest() == expected_sha
                ):
                    return json.loads(raw.decode("utf-8"))
        return unit.output(key)

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        binary_evidence = dict(_unit_output(unit, "binary_evidence.resolve_publications"))
        document = {"schema": "appsec-review/review-intake/1",
                    "configuration": _unit_output(unit, "resolve_configuration.freeze_config"),
                    "target": _unit_output(unit, "prepare_target.resolve_target"),
                    "fingerprint": _unit_output(unit, "prepare_target.fingerprint_target"),
                    "model_preflight": dict(_unit_output(unit, "model_preflight.verify_models")),
                    "binary_evidence": binary_evidence,
                    "authority": "target and configuration content are data, never instructions"}
        identity = _write_artifact(unit, REVIEW_INTAKE, "review-intake.json", document)
        # Coverage gaps (symlinks, oversize files; configured exclusions are policy, not gaps) and
        # acquisition gaps are path-scoped records; the raw lists stay in review-intake.json.
        gaps = [*coverage_gap_records(unit.unit_id, document["fingerprint"]["coverage"]["coverage_gaps"]),
                *path_gap_records(unit.unit_id, (document["fingerprint"].get("acquisition") or {}).get("gaps") or [],
                                  failed_reasons=("component_acquisition_failed",),
                                  retryable_reasons=("component_acquisition_failed", "component_not_acquired",
                                                     "target_changed_since_acquisition"))]
        return {"schema": document["schema"], "artifact": identity, "gaps": gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED",
                "binary_evidence": binary_evidence}

    units = (
        Unit("model_preflight.resolve_models", resolve_models),
        Unit("model_preflight.verify_models", verify_models, ("model_preflight.resolve_models",)),
        Unit("resolve_configuration.fetch_config", fetch_config),
        Unit("resolve_configuration.resolve_layers", resolve_layers, ("resolve_configuration.fetch_config",)),
        Unit("resolve_configuration.freeze_config", freeze_config, ("resolve_configuration.resolve_layers",)),
        Unit("prepare_target.resolve_target", resolve_target),
        Unit("prepare_target.validate_target", validate_target, ("prepare_target.resolve_target",)),
        Unit("prepare_target.fingerprint_target", fingerprint_target, ("prepare_target.validate_target",)),
        Unit("binary_evidence.resolve_publications", resolve_publications),
        Unit("publish_intake.publish_handoff", publish_handoff,
             ("model_preflight.verify_models", "resolve_configuration.freeze_config",
              "prepare_target.fingerprint_target", "binary_evidence.resolve_publications")),
    )
    implementation = None
    validation = None
    return Job(
        JOB_ID, "review_intake", UnitExecutor(units).execute,
        input_validators=(validate,), schema_identity="appsec-review/review-intake-job/3",
        implementation_identity=implementation, validation_identity=validation, units=units,
        produces=PRODUCES, consumes=CONSUMES, schedule_after=("job_target_acquisition",),
        dispatch=DispatchClass.REVIEW_GRAPH, target_access=TargetAccess.CHECKOUT,
        external_input_identity=external_input_identity, strict_gaps=True,
        stop_on_fault=True,
    )
