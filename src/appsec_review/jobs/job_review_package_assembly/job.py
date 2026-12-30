"""Publish and verify packages from the final accepted retrieval manifest."""

from __future__ import annotations

from collections import Counter
import functools
import json
from pathlib import Path
import tomllib
from typing import Any, Mapping

from appsec_review.config.timeouts import retrieval_limits
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS
from appsec_review.jobs.artifacts import ACCEPTED_INPUT_SUMMARY, ASSEMBLED_REVIEW_PACKAGES
from appsec_review.retrieval.core import RetrievalCore, resolve_context_manifest
from appsec_review.retrieval.model import canonical_json
from appsec_review.review.dispositions import FIRST_PARTY, IN_SCOPE_DISPOSITIONS, SourceDispositions
import appsec_review.review_packages as _review_packages
from appsec_review.review_packages import (
    ASSEMBLY_RULE,
    ReviewPackageBounds,
    _digest,
    _gap,
    _identity,
    _projection_relative_path,
    parse_review_package_bounds,
    verify_review_packages,
)
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import immutable_bytes, publish_named, safe_path
from appsec_review.storage.whole_file import read_file_text


JOB_ID = "job_review_package_assembly"
SCHEMA = "appsec-review/review-package-assembly/1"
TOPOLOGY = {"publication": ("publish_packages",)}

PRODUCES = (ASSEMBLED_REVIEW_PACKAGES,)
CONSUMES = SOURCE_CONTEXT_ARTIFACTS

_REPO_ROOT = Path(__file__).resolve().parents[4]
_DISPOSITION_OWNERS = (
    "job_review_package_assembly",
    "job_review_data_indexing",
    "job_inference_security_review",
    "job_tree_sitter_ast",
    "job_code_graph_index",
)
_PATH_COVERAGE_PRODUCERS = frozenset({
    "source",
    "priority",
    "tags",
    "build",
    "artifacts",
    "observations",
    "analysis",
    "documents",
    "graph",
    "history",
})
_PATH_LIST_GAP_PRODUCERS = frozenset({
    "security_tagging",
    "history_context",
    "build_provenance",
    "compiled_analysis",
})


def _parse_bounds(settings: Mapping[str, Any]) -> ReviewPackageBounds:
    if not isinstance(settings, Mapping):
        raise ValueError("review package settings must be a mapping")
    if "source_dispositions" in settings:
        raw_sd = settings["source_dispositions"]
        if raw_sd is not None:
            SourceDispositions.from_mapping(raw_sd)
        filtered = {k: v for k, v in settings.items() if k != "source_dispositions"}
        return parse_review_package_bounds(filtered)
    return parse_review_package_bounds(settings)


@functools.lru_cache(maxsize=4)
def _default_repo_dispositions(repo_root_str: str) -> SourceDispositions:
    toml_path = Path(repo_root_str) / "appsec-review.toml"
    if not toml_path.is_file():
        return SourceDispositions()
    try:
        doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        jobs = doc.get("jobs") or {}
        for owner in _DISPOSITION_OWNERS:
            cand = ((jobs.get(owner) or {}).get("settings") or {}).get("source_dispositions")
            if isinstance(cand, Mapping):
                return SourceDispositions.from_mapping(cand)
    except (OSError, ValueError, TypeError, KeyError):
        return SourceDispositions()
    return SourceDispositions()


def _extract_dispositions_mapping(raw: Any) -> Mapping[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    return {k: v for k, v in raw.items() if k != "rule"}


def _resolve_source_dispositions(
    run_root: Path,
    *,
    settings: Mapping[str, Any] | None = None,
    repository_root: Path | None = None,
    job_ctx: Any = None,
) -> SourceDispositions:
    if isinstance(settings, Mapping) and "source_dispositions" in settings:
        return SourceDispositions.from_mapping(_extract_dispositions_mapping(settings["source_dispositions"]))

    summary_doc: Mapping[str, Any] | None = None
    if job_ctx is not None and hasattr(job_ctx, "read_first_json"):
        try:
            loaded = job_ctx.read_first_json(ACCEPTED_INPUT_SUMMARY)
            if isinstance(loaded, Mapping):
                summary_doc = loaded
        except (OSError, ValueError, KeyError, TypeError):
            summary_doc = None
    if summary_doc is None:
        try:
            for item in resolve_artifact_inputs(run_root, ACCEPTED_INPUT_SUMMARY):
                if item.path.is_file():
                    loaded = json.loads(read_file_text(item.path))
                    if isinstance(loaded, Mapping):
                        summary_doc = loaded
                        break
        except (OSError, ValueError, KeyError, TypeError):
            summary_doc = None
    if summary_doc is not None:
        sd_map = _extract_dispositions_mapping(summary_doc.get("source_dispositions"))
        if sd_map is not None:
            return SourceDispositions.from_mapping(sd_map)

    resolved_cfg_path = run_root / "data" / "configuration" / "resolved.json"
    if resolved_cfg_path.is_file():
        try:
            resolved_doc = json.loads(resolved_cfg_path.read_text(encoding="utf-8"))
            jobs = resolved_doc.get("jobs") or {}
            for owner in _DISPOSITION_OWNERS:
                cand = ((jobs.get(owner) or {}).get("settings") or {}).get("source_dispositions")
                sd_map = _extract_dispositions_mapping(cand)
                if sd_map is not None:
                    return SourceDispositions.from_mapping(sd_map)
        except (OSError, ValueError, KeyError, TypeError):
            pass

    repo = Path(repository_root).resolve() if repository_root is not None else _REPO_ROOT
    return _default_repo_dispositions(str(repo))


def _lead_disposition(lead: Mapping[str, Any], dispositions: SourceDispositions) -> str:
    explicit = lead.get("source_disposition")
    if isinstance(explicit, str) and explicit:
        return explicit
    component_id = str(lead.get("component_id") or "")
    if component_id.startswith("disposition:"):
        suffix = component_id.split(":", 1)[1]
        return suffix if suffix else "vendored"
    location = lead.get("location")
    src_path = location.get("source_path") if isinstance(location, Mapping) else None
    if dispositions.configured and isinstance(src_path, str) and src_path:
        return dispositions.classify(src_path)
    return FIRST_PARTY


def _filter_mixed_package_gaps(
    gaps: list[dict[str, str]],
    *,
    non_fp_obs_ids: set[str],
    dispositions: SourceDispositions,
) -> list[dict[str, str]]:
    if not gaps:
        return gaps
    kept: list[dict[str, str]] = []
    for gap in gaps:
        scope = str(gap.get("scope") or "")
        producer = str(gap.get("producer") or "")
        if scope in non_fp_obs_ids:
            continue
        if ":" in scope and producer in _PATH_COVERAGE_PRODUCERS:
            _shard_part, path_part = scope.split(":", 1)
            if dispositions.configured and dispositions.classify(path_part) != FIRST_PARTY:
                continue
        elif (
            producer in _PATH_LIST_GAP_PRODUCERS
            and scope
            and scope != "unresolved-source"
            and not scope.startswith("asr:")
            and dispositions.configured
        ):
            parts = [part for part in scope.split(",") if part]
            fp_parts = [part for part in parts if dispositions.classify(part) == FIRST_PARTY]
            if not fp_parts:
                continue
            if fp_parts != parts:
                gap = _gap(producer, ",".join(fp_parts), str(gap["state"]), str(gap["reason"]))
        kept.append(gap)
    return sorted({item["gap_id"]: item for item in kept}.values(), key=lambda item: item["gap_id"])


def _filter_non_first_party_package_gaps(
    packages: list[dict[str, Any]],
    manifest: dict[str, Any],
    dispositions: SourceDispositions,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    changed = False
    new_packages: list[dict[str, Any]] = []

    for pkg in packages:
        kind = pkg.get("kind")
        leads = pkg.get("lead_menu")
        if kind not in {"finding_lead", "hunt"} or not isinstance(leads, list) or not leads:
            new_packages.append(pkg)
            continue

        lead_disps = [_lead_disposition(lead, dispositions) for lead in leads]
        if all(disp in IN_SCOPE_DISPOSITIONS for disp in lead_disps):
            new_packages.append(pkg)
            continue

        old_gaps = pkg.get("coverage_gaps") or []
        if not old_gaps:
            new_packages.append(pkg)
            continue

        if all(disp not in IN_SCOPE_DISPOSITIONS for disp in lead_disps):
            new_gaps: list[dict[str, str]] = []
        else:
            non_fp_obs = {
                str(lead["observation_id"])
                for lead, disp in zip(leads, lead_disps)
                if disp not in IN_SCOPE_DISPOSITIONS and isinstance(lead.get("observation_id"), str)
            }
            new_gaps = _filter_mixed_package_gaps(
                list(old_gaps),
                non_fp_obs_ids=non_fp_obs,
                dispositions=dispositions,
            )

        if new_gaps == old_gaps:
            new_packages.append(pkg)
            continue

        changed = True
        updated_pkg = {**pkg, "coverage_gaps": new_gaps}
        updated_pkg["package_id"] = _identity(updated_pkg)
        new_packages.append(updated_pkg)

    if not changed:
        return packages, manifest

    lead_or_hunt_raw_gap_ids = {
        gap["gap_id"]
        for pkg in packages
        if pkg.get("kind") in {"finding_lead", "hunt"}
        for gap in pkg.get("coverage_gaps", ())
    }
    run_only_gaps = [
        gap for gap in manifest["coverage_gaps"] if gap["gap_id"] not in lead_or_hunt_raw_gap_ids
    ]

    new_manifest = {k: v for k, v in manifest.items() if k != "content_sha256"}
    new_manifest["packages"] = [
        {"package_id": item["package_id"], "sha256": _digest(item), "kind": item["kind"]}
        for item in new_packages
    ]
    new_manifest["coverage_gaps"] = sorted(
        {
            gap["gap_id"]: gap
            for gap in [
                *run_only_gaps,
                *(gap for item in new_packages for gap in item["coverage_gaps"]),
            ]
        }.values(),
        key=lambda item: item["gap_id"],
    )
    new_manifest["content_sha256"] = _digest(new_manifest)
    return new_packages, new_manifest


def publish_review_packages_with_manifest(
    core: RetrievalCore,
    *,
    max_page_size: int = 20,
    bounds: ReviewPackageBounds | None = None,
    output_dir: Path | None = None,
    source_dispositions: SourceDispositions | Mapping[str, Any] | None = None,
    gap_packages: Counter[str] | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Publish the packages; ``gap_packages`` receives, by gap ID, how many packages carry each gap."""
    resolved_bounds = bounds if bounds is not None else ReviewPackageBounds()
    resolved_dispositions = (
        source_dispositions
        if isinstance(source_dispositions, SourceDispositions)
        else (
            SourceDispositions.from_mapping(_extract_dispositions_mapping(source_dispositions))
            if source_dispositions is not None
            else _resolve_source_dispositions(core.run_root)
        )
    )
    raw_packages, raw_manifest = _review_packages.assemble_review_packages(
        core,
        max_page_size=max_page_size,
        bounds=resolved_bounds,
    )
    packages, manifest = _filter_non_first_party_package_gaps(
        raw_packages,
        raw_manifest,
        resolved_dispositions,
    )
    if gap_packages is not None:
        gap_packages.update(gap["gap_id"] for item in packages for gap in item["coverage_gaps"])
    base_dir = (
        safe_path(core.run_root, Path(output_dir).relative_to(core.run_root).as_posix())
        if output_dir is not None
        else core.run_root / "data" / "review-packages"
    )
    projection_doc = {
        "schema": "appsec-review/package-projection/1",
        "run_id": core.run_id,
        "target_snapshot": core.manifest["target_snapshot"],
        "manifest": manifest,
    }
    immutable_bytes(
        core.run_root,
        _projection_relative_path(core, base_dir, max_page_size, resolved_bounds),
        canonical_json(projection_doc) + b"\n",
    )
    destination = base_dir / manifest["content_sha256"]
    safe_path(core.run_root, destination.relative_to(core.run_root).as_posix())
    destination.mkdir(parents=True, exist_ok=True)
    computation = {"assembly_rule": ASSEMBLY_RULE, "manifest_sha256": core.manifest_sha256}
    for item in packages:
        path = destination / f"{item['package_id']}.json"
        publish_named(
            core.run_root,
            path,
            canonical_json(item) + b"\n",
            namespace="review-package",
            computation=computation,
        )
    publish_named(
        core.run_root,
        destination / "manifest.json",
        canonical_json(manifest) + b"\n",
        namespace="review-package",
        computation=computation,
    )
    return destination, manifest


def publish_review_packages(
    core: RetrievalCore,
    *,
    max_page_size: int = 20,
    bounds: ReviewPackageBounds | None = None,
    output_dir: Path | None = None,
    source_dispositions: SourceDispositions | Mapping[str, Any] | None = None,
) -> Path:
    destination, _manifest = publish_review_packages_with_manifest(
        core,
        max_page_size=max_page_size,
        bounds=bounds,
        output_dir=output_dir,
        source_dispositions=source_dispositions,
    )
    return destination


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("review package assembly topology differs from central configuration")
    if tuple(context.config.step("publication").tasks) != TOPOLOGY["publication"]:
        raise ValueError("review package assembly task differs from central configuration")
    page_size = context.config.settings.get("max_page_size")
    if type(page_size) is not int or not 1 <= page_size <= 100:
        raise ValueError("review package max_page_size must be an integer from 1 through 100")
    _parse_bounds(context.config.settings)


def _core(unit: UnitContext) -> tuple[RetrievalCore, Path, str]:
    from appsec_review.storage.validation import current_validation
    manifest_path, manifest_sha = resolve_context_manifest(unit.job)
    validation = current_validation(unit.job.run_root)
    key = ("package-core", str(manifest_path), manifest_sha)
    if validation is not None and key in validation.records:
        return validation.records[key], manifest_path, manifest_sha
    core = RetrievalCore(unit.job.run_root.parent, unit.job.run_id,
                         manifest_sha256=manifest_sha, manifest_path=manifest_path,
                         limits=retrieval_limits(unit.job))
    if validation is not None:
        validation.records[key] = core
    return core, manifest_path, manifest_sha


def _validate_output(unit: UnitContext, result: Mapping[str, Any] | None) -> None:
    if result is None:
        raise ValueError("review package publication result is unavailable")
    core, manifest_path, manifest_sha = _core(unit)
    try:
        if manifest_sha != str(result["accepted_manifest_sha256"]):
            raise ValueError("review package publication used a different input manifest")
        directory = unit.job.run_root / str(result["package_directory"])
        bounds = _parse_bounds(unit.job.config.settings)
        manifest = verify_review_packages(core, directory, bounds=bounds)
    finally:
        core.close()
    manifest_path = directory / "manifest.json"
    if (manifest["content_sha256"] != result["content_sha256"] or
            file_sha256(manifest_path) != result["manifest_sha256"] or
            manifest["counts"] != result["counts"] or
            len(manifest["coverage_gaps"]) != result["coverage_gap_count"]):
        raise ValueError("review package publication receipt differs from verified output")


def build_job() -> Job:
    def publish(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        core, accepted_path, accepted_sha = _core(unit)
        try:
            if core.manifest["target_snapshot"] != unit.job.source_fingerprint:
                raise ValueError("review package target snapshot differs from the graph target")
            handoff = accepted_handoff(run_root, "job_review_data_indexing")
            input_manifest = json.loads(read_file_text(accepted_path))
            bound = {
                ((run_root / str(item["path"])).resolve(), item.get("sha256"))
                for item in (handoff.handoff.get("artifacts", ()) if handoff is not None else ())
                if item.get("path")
            }
            lineage = {
                ((run_root / str(item["path"])).resolve(), item.get("sha256"))
                for item in input_manifest.get("upstream_manifests", ())
                if item.get("path")
            }
            if handoff is None or not (bound & (lineage | {(accepted_path.resolve(), accepted_sha)})):
                raise ValueError("review packages require the accepted review-data-indexing manifest")
            bounds = _parse_bounds(unit.job.config.settings)
            dispositions = _resolve_source_dispositions(
                run_root,
                settings=unit.job.config.settings,
                repository_root=getattr(unit.job, "repository_root", None),
                job_ctx=unit.job,
            )
            out_dir = unit.job.output_dir(ASSEMBLED_REVIEW_PACKAGES)
            gap_packages: Counter[str] = Counter()
            directory, manifest = publish_review_packages_with_manifest(
                core,
                max_page_size=unit.job.config.settings["max_page_size"],
                bounds=bounds,
                output_dir=out_dir,
                source_dispositions=dispositions,
                gap_packages=gap_packages,
            )
        finally:
            core.close()
        gaps = manifest["coverage_gaps"]
        manifest_path = directory / "manifest.json"
        manifest_rel = manifest_path.relative_to(run_root).as_posix()
        artifacts = [{"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
                      "size_bytes": path.stat().st_size}
                     for path in sorted(directory.glob("*.json"))]
        manifest_entry = next((item for item in artifacts if item["path"] == manifest_rel), None)
        package_manifest_sha = (
            manifest_entry["sha256"] if manifest_entry is not None else file_sha256(manifest_path)
        )
        unit.job.events.write("REVIEW_PACKAGES_PUBLISHED", package_count=len(manifest["packages"]),
                              coverage_gap_count=len(gaps), manifest_sha256=accepted_sha,
                              package_manifest_sha256=package_manifest_sha,
                              counts=manifest["counts"], unit_id=unit.unit_id)
        return {"schema": SCHEMA, "accepted_manifest_sha256": accepted_sha,
                "package_directory": directory.relative_to(run_root).as_posix(),
                "content_sha256": manifest["content_sha256"],
                "manifest_sha256": package_manifest_sha,
                "artifacts": artifacts,
                "counts": manifest["counts"], "package_count": len(manifest["packages"]),
                "coverage_gap_count": len(gaps),
                # Each manifest coverage gap becomes a producer-gap/1 record carrying its cause; the
                # manifest gap id stays readable in the reason so the two accounts line up.
                "gaps": [producer_gap(GapCode.PRODUCER_REPORTED_GAP,
                                      f"{item['producer']}: {item['scope']} ({item['state']}): {item['reason']} "
                                      + (f"({gap_packages[item['gap_id']]} packages) "
                                         if gap_packages[item["gap_id"]] > 1 else "")
                                      + f"[{item['gap_id']}]",
                                      unit_id=unit.unit_id, scope_id=str(item["scope"]))
                         for item in gaps],
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    units = (Unit("publication.publish_packages", publish, output_validators=(_validate_output,)),)
    return Job(JOB_ID, "review_package_assembly", UnitExecutor(units).execute,
               input_validators=(_validate_config,), schema_identity=SCHEMA,
               units=units, strict_gaps=True,
               produces=PRODUCES, consumes=CONSUMES,
               schedule_after=("job_review_data_indexing",),
               dispatch=DispatchClass.REVIEW_GRAPH,
               target_access=TargetAccess.CHECKOUT,
               always_execute=False,
               propagate_handoff=True,
               stop_on_fault=True)


__all__ = ["CONSUMES", "JOB_ID", "PRODUCES", "SCHEMA", "TOPOLOGY", "build_job", "publish_review_packages"]
