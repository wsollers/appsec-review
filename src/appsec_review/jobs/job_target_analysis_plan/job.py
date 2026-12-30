from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, replace
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from appsec_review.application_paths import application_root
from appsec_review.guidance.skills import load_runtime_skill
from appsec_review.indexing.store import accepted_handoff
from appsec_review.inference import Infer, ModelRequest
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BINARY_EVIDENCE,
    BUILD_ENVIRONMENT,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    HISTORY_DOCUMENTS,
    MODEL_PREFLIGHT,
    PLANNING_FEEDBACK_CACHE,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.build_discovery import (
    build_recipe_inference_policy, required_image_profile,
)
from appsec_review.jobs.build_topology import validate_build_topology
from appsec_review.jobs.cataloging import write_json
from appsec_review.jobs.job_source_history_analysis import load_accepted_history
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog, read_artifact
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import _resolve_external_endpoints, load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import read_instance_status, resolve_artifact_inputs
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from appsec_review.swift_policy import (
    SWIFT_KNOWN_GAP, contains_swift_derived, filter_swift_files, reject_swift_derived,
    swift_enabled_from_run, swift_inventory_count,
)

from .planning import (
    PLAN_SCHEMA, PROPOSAL_SCHEMA,
    ambiguity_reasons, deterministic_plan, merge_proposal, summarize_catalog,
    validate_plan, bounded_feedback, evidence_catalog, _publish_build_graph,
    feedback_request, prepare_feedback_request,
)


JOB_ID = "job_target_analysis_plan"
PRODUCES = (PLANNING_FEEDBACK_CACHE, ANALYSIS_PLAN, ANALYSIS_PLAN_DOCUMENTS)
CONSUMES = (
    BUILD_ENVIRONMENT,
    MODEL_PREFLIGHT,
    BINARY_EVIDENCE,
    REVIEW_INTAKE,
    HISTORY_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)

TOPOLOGY = {
    "catalog_summary": ("load_accepted_catalog", "summarize_components"),
    "analysis_decisions": ("apply_deterministic_rules", "resolve_ambiguity"),
    "plan_acceptance": ("validate_plan", "index_plan", "publish_handoff"),
}


def publish_guidance_bundle(run_root: Path, *, persona: str, role: str, guidance: str,
                            model: Mapping[str, Any], family: str, build_system: str,
                            repository_root: Path | None = None) -> str:
    """Write one immutable bundle per model and recipe group before inference uses it."""
    from appsec_review.guidance.workers import publish_worker_guidance
    root = repository_root or application_root("pipeline/guidance/registry.json")
    return publish_worker_guidance(root, run_root, "build_planning", family=family, model=model, build_system=build_system,
        texts={"persona": persona, "role": role, "procedure": guidance})[1]


def _job_proposal_bounds(job_obj: Any):
    from appsec_review.config.loader import parse_proposal_bounds
    config = getattr(job_obj, "config", None)
    settings = getattr(config, "settings", None)
    raw = settings.get("proposal_bounds") if isinstance(settings, Mapping) else None
    return parse_proposal_bounds(raw)


def _artifact(unit: UnitContext, name: str, value: Mapping[str, Any],
              *, max_artifact_bytes: int | None = None) -> dict[str, Any]:
    bound = (max_artifact_bytes if max_artifact_bytes is not None
             else _job_proposal_bounds(unit.job).max_artifact_bytes)
    if len(canonical_json(value)) > bound:
        label = f"{bound // (1024 * 1024)} MiB" if bound % (1024 * 1024) == 0 else f"{bound}-byte"
        raise ValueError(f"planning artifact exceeds its {label} reader bound")
    if hasattr(unit.job, "write_json"):
        path = unit.job.write_json(ANALYSIS_PLAN_DOCUMENTS, name, value)
    else:
        path = Path(unit.job.attempt_root) / "out" / ANALYSIS_PLAN_DOCUMENTS.name / name
        write_json(path, value)
    return {
        "path": path.resolve().relative_to(Path(unit.job.run_root).resolve()).as_posix(),
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _load_config_document(run_root: Path, expected_sha256: str | None = None) -> Mapping[str, Any]:
    root = Path(run_root)
    manifest_path = root / "data/configuration/manifest.json"
    resolved_path = root / "data/configuration/resolved.json"
    if manifest_path.is_file() and resolved_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(manifest, Mapping) and manifest.get("schema") == "appsec-review/run-configuration/3":
            resolved_sha = str(manifest.get("resolved_sha256") or "")
            target_sha = expected_sha256 or resolved_sha
            if resolved_sha and resolved_sha == target_sha and file_sha256(resolved_path) == resolved_sha:
                return json.loads(resolved_path.read_text(encoding="utf-8"))
    from appsec_review.runtime.configuration import configuration_snapshot
    return configuration_snapshot(root, expected_sha256).document


def _resolve_environment_contract(job_ctx: Any) -> Mapping[str, Any]:
    orchestration = getattr(job_ctx, "orchestration", None) or {}
    if "build_environment_contract" in orchestration:
        return json.loads(orchestration["build_environment_contract"])
    from appsec_review.jobs.job_build_environment_analysis.job import environment_contract

    run_root = Path(job_ctx.run_root)
    config_sha = getattr(job_ctx, "resolved_config_sha256", None) or None
    document = _load_config_document(run_root, config_sha)
    raw_jobs = document.get("jobs", {})
    cfg = SimpleNamespace(
        jobs={
            jid: SimpleNamespace(settings=dict(jdoc.get("settings", {})))
            for jid, jdoc in (raw_jobs.items() if isinstance(raw_jobs, Mapping) else ())
            if isinstance(jdoc, Mapping)
        }
    )
    env_accepted = accepted_handoff(run_root, "job_build_environment_analysis")
    upstream = (
        {"job_build_environment_analysis": env_accepted.sha256}
        if env_accepted is not None
        else {}
    )
    return environment_contract(cfg, orchestration, upstream)


@lru_cache(maxsize=2)
def _verify_source_topology(plan_bytes: bytes) -> None:
    from appsec_review.jobs.build_topology import (
        compile_build_topology, topology_evidence_bundle, refine_build_topology,
    )
    plan = json.loads(plan_bytes)
    topology = plan["build_topology"]
    graph, actions, bundle = topology["executable_graph"], topology["build_actions"], topology["evidence_bundle"]
    if (bundle["environment"] != plan.get("build_environment")
            or compile_build_topology(actions, source_fingerprint=plan["source_fingerprint"],
                               environment=bundle["environment"], profiles=bundle["profiles"]) != graph
            or bundle != topology_evidence_bundle(actions, source_fingerprint=plan["source_fingerprint"],
                                                 environment=bundle["environment"], profiles=bundle["profiles"])
            or topology["planning_refinement"] != refine_build_topology(
                graph, actions, environment=bundle["environment"], profiles=bundle["profiles"])):
        raise ValueError("accepted graph/refinement does not reproduce from its whole evidence bundle")


def load_accepted_plan(run_root: Path, *, max_artifact_bytes: int | None = None) -> Mapping[str, Any]:
    from appsec_review.config.loader import ProposalBoundsSettings

    root = Path(run_root)
    byte_bound = (max_artifact_bytes if max_artifact_bytes is not None
                  else ProposalBoundsSettings().max_artifact_bytes)
    accepted = accepted_handoff(root, "job_target_analysis_plan")
    if accepted is None:
        raise ValueError("accepted job_target_analysis_plan output is unavailable")
    handoff = accepted.handoff
    identity = handoff.get("outputs", {}).get("plan_acceptance.publish_handoff", {}).get("artifact")
    if not isinstance(identity, Mapping):
        resolved_docs = resolve_artifact_inputs(root, ANALYSIS_PLAN_DOCUMENTS)
        plan_entry = next(
            (item for item in resolved_docs if item.path.name == "accepted-analysis-plan.json"),
            None,
        )
        if plan_entry is None:
            raise ValueError("accepted analysis plan document is unavailable")
        identity = {
            "path": plan_entry.relative_path,
            "sha256": file_sha256(plan_entry.path),
            "size_bytes": plan_entry.path.stat().st_size,
        }
    plan = read_artifact(root, identity, byte_limit=byte_bound)
    if plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("accepted analysis plan schema is unsupported")
    graph = plan.get("build_topology", {}).get("executable_graph")
    if not isinstance(graph, Mapping) or graph.get("source_fingerprint") != plan.get("source_fingerprint"):
        raise ValueError("accepted analysis plan has no source-bound executable build graph")
    validate_build_topology(graph)
    if graph["schema"] == "appsec-review/build-topology/2":
        environment = plan.get("build_environment")
        if environment is not None:
            from appsec_review.jobs.job_build_environment_analysis.job import load_environment
            contract = {key: environment[key] for key in
                        ("schema", "workflow", "expected_producer", "mode", "reference", "reason")}
            if "windows_msvc" in environment:
                from appsec_review.config.windows_msvc import parse_windows_msvc
                status_doc = read_instance_status(root, "job_target_analysis_plan", "default") or {}
                config_sha = status_doc.get("resolved_config_sha256") or handoff.get("resolved_config_sha256") or None
                document = _load_config_document(root, config_sha)
                settings = document.get("jobs", {}).get("job_project_build", {}).get("settings", {})
                if parse_windows_msvc(settings.get("windows_msvc")) != parse_windows_msvc(environment["windows_msvc"]):
                    raise ValueError("accepted planning execution profile differs from its frozen configuration")
                contract["windows_msvc"] = environment["windows_msvc"]
            current = load_environment(root, plan["source_fingerprint"], contract)
            # Availability reason is a persisted outcome, not the launch reason.
            if any(environment[key] != current[key] for key in
                   ("availability", "artifact", "evidence", "reference", "mode", "workflow", "expected_producer")):
                raise ValueError("accepted planning environment identity changed")
        _verify_source_topology(canonical_json(plan))
    reject_swift_derived(
        plan, enabled=swift_enabled_from_run(root),
        context="accepted target analysis plan")
    return plan


def _validate_config(context, result) -> None:
    from appsec_review.config import PlanningFeedbackSettings, parse_bounded_settings
    from appsec_review.config.loader import parse_proposal_bounds
    parse_bounded_settings(context.config.settings.get("feedback", {}), PlanningFeedbackSettings)
    parse_proposal_bounds(context.config.settings.get("proposal_bounds"))
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("target analysis plan topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"target analysis plan task order mismatch: {step}")
    settings = context.config.settings
    for key in ("summary_max_items", "summary_max_bytes", "summary_sample_per_prefix"):
        if type(settings.get(key)) is not int or int(settings[key]) < 1:
            raise ValueError(f"target analysis plan setting is invalid: {key}")
    if settings["summary_max_bytes"] < 1024 or settings["summary_sample_per_prefix"] > settings["summary_max_items"]:
        raise ValueError("target analysis plan summary bounds are inconsistent")
    model = settings.get("model")
    if not isinstance(model, Mapping):
        raise ValueError("target analysis plan model settings are required")
    required = {"enabled", "provider", "model", "reasoning", "max_input_tokens", "max_output_tokens",
                "timeout_seconds", "retries", "workers"}
    if not required <= set(model):
        raise ValueError("target analysis plan model settings are incomplete")
    if type(model["enabled"]) is not bool:
        raise ValueError("target analysis plan model enabled setting must be a boolean")
    for key in ("provider", "model", "reasoning"):
        if not isinstance(model[key], str) or not model[key].strip():
            raise ValueError(f"target analysis plan model setting is invalid: {key}")
    for key in ("max_input_tokens", "max_output_tokens", "timeout_seconds"):
        if type(model[key]) is not int or model[key] < 1:
            raise ValueError(f"target analysis plan model setting is invalid: {key}")
    if type(model["retries"]) is not int or not 0 <= model["retries"] <= 5:
        raise ValueError("target analysis plan model retries must be between zero and five")
    if type(model["workers"]) is not int or not 1 <= model["workers"] <= 16:
        raise ValueError("target analysis plan model workers must be between one and sixteen")


def _base_indexes(context) -> tuple[list[IndexIdentity], Path, str]:
    run_root = Path(context.run_root)
    manifest_path, manifest_sha = resolve_context_manifest(context)
    manifest, _ = load_verified_manifest(run_root, manifest_path, manifest_sha)
    while any(item["name"] == "observations" for item in manifest["indexes"]):
        upstream = manifest.get("upstream_manifests", [])
        if not upstream:
            break
        manifest_path = (run_root / upstream[0]["path"]).resolve()
        manifest_sha = str(upstream[0]["sha256"])
        manifest, _ = load_verified_manifest(run_root, manifest_path, manifest_sha)
    indexes = [
        IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
        for item in manifest["indexes"]
        if item["name"] != "observations"
        and not (item["name"] == "analysis" and item.get("shard_id") == "target-analysis-plan")
    ]
    return indexes, manifest_path, manifest_sha


def apply_swift_catalog_policy(catalog: Mapping[str, Any], *, enabled: bool) -> dict[str, Any]:
    """Keep Swift inventory upstream while removing it from every executable planning input."""
    if enabled:
        return dict(catalog)
    files = tuple(catalog.get("files", ()))
    return {
        **dict(catalog),
        "files": filter_swift_files(files, enabled=False),
        "accepted_artifacts": tuple(item for item in catalog.get("accepted_artifacts", ())
                                    if not contains_swift_derived(item)),
        "build_units": tuple(item for item in catalog.get("build_units", ())
                             if not contains_swift_derived(item)),
        "gaps": (*catalog.get("gaps", ()), *([SWIFT_KNOWN_GAP]
                 if swift_inventory_count(files) else [])),
    }


def build_job(*, infer: Infer | None = None, fail_task: str | None = None) -> Job:
    def maybe_fail(unit: UnitContext) -> None:
        if unit.unit_id == fail_task:
            raise RuntimeError(f"injected bounded failure: {fail_task}")

    def load_catalog(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        catalog = load_accepted_catalog(unit.job.run_root)
        if catalog["source_fingerprint"] != unit.job.source_fingerprint:
            raise ValueError("graph target fingerprint does not match the accepted catalog")
        history = load_accepted_history(unit.job.run_root)
        if history is not None and history.get("target_snapshot") != catalog["source_fingerprint"]:
            history = {"stale_reason": "accepted source history describes a different target snapshot"}
        unit.job.events.write("ANALYSIS_PLAN_STARTED", catalog_handoff_sha256=catalog["catalog_handoff_sha256"])
        from appsec_review.jobs.job_build_environment_analysis.job import load_environment
        contract = _resolve_environment_contract(unit.job)
        environment = load_environment(unit.job.run_root, catalog["source_fingerprint"], contract)
        return {"catalog": catalog, "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
                "history": history, "environment": environment}

    def summarize(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        catalog = apply_swift_catalog_policy(
            unit.output("catalog_summary.load_accepted_catalog")["catalog"],
            enabled=unit.job.tools.enable_swift)
        settings = unit.job.config.settings
        proposal_bounds = _job_proposal_bounds(unit.job)
        value = summarize_catalog(catalog, max_items=int(settings["summary_max_items"]),
                                  max_bytes=int(settings["summary_max_bytes"]),
                                  sample_per_prefix=int(settings["summary_sample_per_prefix"]))
        return {"schema": value["schema"],
                "artifact": _artifact(unit, "catalog-summary.json", value,
                                      max_artifact_bytes=proposal_bounds.max_artifact_bytes),
                "summary": value, "gaps": (["analysis summary was truncated by configured bounds"]
                                              if value["bounds"]["truncated"] else [])}

    def deterministic(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        catalog = apply_swift_catalog_policy(
            unit.output("catalog_summary.load_accepted_catalog")["catalog"],
            enabled=unit.job.tools.enable_swift)
        summary = unit.output("catalog_summary.summarize_components")["summary"]
        value = deterministic_plan(catalog, summary,
                                   unit.output("catalog_summary.load_accepted_catalog").get("history"))
        value["build_environment"] = unit.output("catalog_summary.load_accepted_catalog")["environment"]
        environment = value["build_environment"]
        windows = "windows_msvc" in environment
        if windows:
            for action in value["build_topology"]["build_actions"]:
                if action["family"] == "native" and action["build_system"] == "msbuild":
                    action["requires_inference"] = False
        environment_gaps = environment["evidence"]["gaps"] if environment["evidence"] is not None else []
        if environment["availability"] == "UNAVAILABLE":
            environment_gaps = [*environment_gaps, environment["reason"]]
        value["coverage_gaps"] = [*value["coverage_gaps"],
                                  *("build environment: " + gap for gap in environment_gaps)]
        _publish_build_graph(value)
        unit.job.events.write("ANALYSIS_PLAN_DETERMINISTIC_DECISIONS",
                              selected_scanner_count=len(value["scanner_selections"]),
                              skipped_scanner_count=len(value["scanner_non_selections"]),
                              build_system_count=len(value["build_topology"]["build_systems"]),
                              gap_count=len(value["coverage_gaps"]))
        return {"plan": value, "ambiguities": ambiguity_reasons(summary, windows_msvc=windows)}

    def resolve(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        feedback_cache_root = (
            unit.job.output_dir(PLANNING_FEEDBACK_CACHE)
            if hasattr(unit.job, "output_dir")
            else Path(unit.job.attempt_root) / "out" / PLANNING_FEEDBACK_CACHE.name
        )
        feedback_cache_root.mkdir(parents=True, exist_ok=True)
        base = unit.output("analysis_decisions.apply_deterministic_rules")
        plan = dict(base["plan"])
        environment_gaps = [gap for gap in plan["coverage_gaps"] if gap.startswith("build environment: ")]
        ambiguities = list(base["ambiguities"])
        model = unit.job.config.settings["model"]
        if not ambiguities:
            return {"plan": plan, "gaps": environment_gaps, "model_calls": 0, "validation_rejections": 0,
                    "terminal_status": "COMPLETED_WITH_GAPS" if environment_gaps else "SUCCEEDED"}
        if not bool(model["enabled"]):
            gap = "analysis planning ambiguity was not model-assisted because the configured model is disabled"
            plan["coverage_gaps"] = [*plan["coverage_gaps"], gap]
            plan["model"] = {"status": "DISABLED", "proposal_sha256": None}
            return {"plan": plan, "gaps": [gap], "model_calls": 0, "validation_rejections": 0,
                    "terminal_status": "COMPLETED_WITH_GAPS"}
        if infer is None:
            gap = "analysis planning model is unavailable; deterministic safe plan published"
            plan["coverage_gaps"] = [*plan["coverage_gaps"], gap]
            plan["model"] = {"status": "UNAVAILABLE", "proposal_sha256": None}
            return {"plan": plan, "gaps": [gap], "model_calls": 0, "validation_rejections": 0,
                    "terminal_status": "COMPLETED_WITH_GAPS"}
        catalog = apply_swift_catalog_policy(
            unit.output("catalog_summary.load_accepted_catalog")["catalog"],
            enabled=unit.job.tools.enable_swift)
        summary = unit.output("catalog_summary.summarize_components")["summary"]
        catalog_units = {str(value["build_unit_id"]): value for value in catalog.get("build_units", ())}
        from appsec_review.config import PlanningFeedbackSettings, parse_bounded_settings
        from appsec_review.config.loader import parse_proposal_bounds
        from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
        limits = parse_bounded_settings(unit.job.config.settings.get("feedback", {}), PlanningFeedbackSettings)
        proposal_bounds = parse_proposal_bounds(unit.job.config.settings.get("proposal_bounds"))
        explicit_rem = (
            model.get("response_remediation_attempts")
            if isinstance(model, Mapping) and "response_remediation_attempts" in model
            else unit.job.config.settings.get("response_remediation_attempts")
            if isinstance(unit.job.config.settings, Mapping)
            else None
        )
        eff_remediation = (
            resolve_response_remediation_attempts(
                explicit_rem, settings=unit.job.config.settings, run_root=unit.job.run_root
            )
            if explicit_rem is not None or int(model["retries"]) > 0
            else 0
        )
        limits = replace(
            limits,
            max_calls=min(limits.max_calls, max(1 + int(model["retries"]), 1 + eff_remediation)),
        )
        guidance = load_runtime_skill(unit.job.repository_root, "target-analysis-planning",
                                      job_id="job_target_analysis_plan").text
        prompt_root = unit.job.repository_root / "pipeline" / "prompt-fragments"
        if not prompt_root.is_dir():
            prompt_root = (application_root("pipeline/prompt-fragments/personas/devops-engineer.md") /
                           "pipeline" / "prompt-fragments")
        persona_path = prompt_root / "personas" / "devops-engineer.md"
        persona = persona_path.read_text(encoding="utf-8")
        grouped: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
        for raw_unit in summary.get("build_units", ()):
            if raw_unit.get("build_system") == "unity" or (
                    "windows_msvc" in plan["build_environment"] and raw_unit.get("family") == "native"
                    and raw_unit.get("build_system") == "msbuild"):
                continue
            image_profile = required_image_profile(raw_unit)
            # The policy reads descriptor documents, which a byte-bounded summary can omit.
            policy_unit = catalog_units.get(str(raw_unit["build_unit_id"]), raw_unit)
            build_unit = {**dict(raw_unit), "required_image_profile": image_profile,
                          "command_policy": build_recipe_inference_policy(policy_unit)}
            grouped.setdefault((str(build_unit["family"]), str(build_unit["build_system"]),
                                image_profile), []).append(build_unit)

        if not grouped:
            plan["model"] = {"status": "NOT_NEEDED", "proposal_sha256": None}
            return {"plan": plan, "gaps": environment_gaps, "model_calls": 0, "validation_rejections": 0,
                    "terminal_status": "COMPLETED_WITH_GAPS" if environment_gaps else "SUCCEEDED"}

        @lru_cache(maxsize=None)
        def group_guidance(family: str, build_system: str):
            role_path = prompt_root / "roles" / f"build-engineer-{family}.md"
            role = role_path.read_text(encoding="utf-8")
            from appsec_review.guidance.workers import publish_worker_guidance
            governed, guidance_sha = publish_worker_guidance(
                unit.job.repository_root, unit.job.run_root, "build_planning", family=family, model=model,
                build_system=build_system,
                texts={"persona": persona, "role": role, "procedure": guidance})
            return role, governed, guidance_sha

        def prepare_group(key, build_units):
            family, build_system, image_profile = key
            role, governed, guidance_sha = group_guidance(family, build_system)
            paths = sorted({str(value["path"]) for build_unit in build_units
                            for value in (*build_unit.get("markers", ()),
                                          *build_unit.get("descriptor_package", {}).get("documents", ()))})
            compact_summary = {**summary, "components": [], "prefixes": [],
                               "recognized_build_files": [value for value in summary["recognized_build_files"]
                                                          if str(value["path"]) in paths],
                               "compile_databases": [value for value in summary["compile_databases"]
                                                     if str(value["path"]) in paths],
                               "accepted_artifacts": [], "build_units": build_units,
                               "build_environment": {key: value for key, value in plan["build_environment"].items()
                                                     if key != "windows_msvc"},
                               "feedback_limits": asdict(limits),
                               "capability_limits": {
                                   "min_documents": limits.min_documents,
                                   "max_documents": limits.max_documents,
                                   "max_proposals": proposal_bounds.max_proposals,
                               },
                               "guidance_bundle_sha256": guidance_sha}
            request = ModelRequest(
                schema=PROPOSAL_SCHEMA, persona=persona, role=role, guidance=governed,
                summary=compact_summary, allowed_scanners=(), allowed_build_systems=(build_system,),
                allowed_components=(), allowed_paths=tuple(paths),
                allowed_build_units=tuple(str(value["build_unit_id"]) for value in build_units),
                allowed_image_profiles=(image_profile,),
                provider=str(model["provider"]), model=str(model["model"]),
                reasoning=str(model["reasoning"]), max_input_tokens=int(model["max_input_tokens"]),
                max_output_tokens=int(model["max_output_tokens"]),
            )
            request_identity = {
                "schema": request.schema, "summary": request.summary, "persona_sha256": hashlib.sha256(persona.encode()).hexdigest(),
                "role_sha256": hashlib.sha256(role.encode()).hexdigest(), "allowed_paths": request.allowed_paths,
                "allowed_build_units": request.allowed_build_units, "provider": request.provider,
                "allowed_image_profiles": request.allowed_image_profiles,
                "model": request.model, "reasoning": request.reasoning,
                "max_input_tokens": request.max_input_tokens, "max_output_tokens": request.max_output_tokens,
                "guidance_sha256": guidance_sha,
                "source_fingerprint": catalog["source_fingerprint"],
                "whole_bundle": plan["build_topology"]["evidence_bundle"],
                "environment": plan["build_environment"],
                "profiles": plan["build_topology"]["evidence_bundle"]["profiles"],
                "rules": plan["build_topology"]["executable_graph"]["rules"],
                "proposal_bounds": asdict(proposal_bounds),
            }
            accepted_units = [catalog_units[str(value["build_unit_id"])] for value in build_units]
            group_catalog = {**catalog, "build_units": accepted_units}
            request = feedback_request(request, group_catalog, limits, proposal_bounds=proposal_bounds)
            return request, group_catalog, request_identity, guidance_sha

        def partition_group(key, build_units):
            prepared = prepare_group(key, build_units)
            request = prepared[0]
            _, request_bytes = prepare_feedback_request(request)
            if (len(build_units) > 1 and
                    len(request_bytes) > min(limits.max_request_bytes, request.max_input_tokens * 4)):
                midpoint = len(build_units) // 2
                yield from partition_group(key, build_units[:midpoint])
                yield from partition_group(key, build_units[midpoint:])
            else:
                # Feedback trims an oversized singleton, or names the gap when it cannot.
                yield prepared

        partitions, omitted = [], 0
        for key, values in sorted(grouped.items()):
            ordered = sorted(values, key=lambda value: value["build_unit_id"])
            for offset in range(0, len(ordered), limits.units_per_scope):
                for prepared in partition_group(key, ordered[offset:offset + limits.units_per_scope]):
                    if len(partitions) < limits.max_scopes:
                        partitions.append(prepared)
                    else:
                        omitted += 1

        def infer_group(prepared) -> dict[str, Any]:
            request, group_catalog, request_identity, guidance_sha = prepared
            from appsec_review.storage.shared import safe_path

            def read_document(item, bound):
                if unit.job.target_root is None:
                    raise ValueError("planning evidence source custody is missing")
                path = safe_path(unit.job.target_root, item["path"])
                with path.open("rb") as stream:
                    return stream.read(bound + 1)

            from appsec_review.inference.errors import CopilotRoutingError, ExecutionContractError
            from appsec_review.inference.execution import CallContext
            from appsec_review.runtime import execution_safety as safety
            try:
                return bounded_feedback(infer, request, catalog=group_catalog, limits=limits,
                    read_document=read_document,
                    cache_root=feedback_cache_root,
                    identity=request_identity,
                    guidance_sha256=guidance_sha,
                    context=CallContext(unit.job.run_root, unit.job.run_id, "job_target_analysis_plan",
                                        unit.job.attempt_id, "inference", unit.unit_id),
                    call_timeout_seconds=int(model["timeout_seconds"]),
                    proposal_bounds=proposal_bounds,
                    response_remediation_attempts=eff_remediation)
            except ExecutionContractError as exc:
                if isinstance(exc, CopilotRoutingError) or safety.active():
                    raise
                # One group's failed call must not discard the groups that were accepted.
                named = ", ".join(request.allowed_build_units)
                return {
                    "status": "PARTIAL", "proposal": None, "documents": [], "calls": 0,
                    "errors": ["planning_group_failed"], "gap": f"planning_group_failed: {named}: {exc}",
                    "cache_key": hashlib.sha256(canonical_json(request_identity)).hexdigest(), "cache_hit": False,
                    "metrics": {"request_bytes": 0, "response_bytes": 0, "evidence_bytes": 0,
                                "evidence_rounds": 0, "elapsed_seconds": 0.0},
                }

        workers = max(1, min(int(model.get("workers", 4)), len(partitions)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(infer_group, partitions))
        accepted_recipes = [recipe for value in results if value["proposal"] is not None
                            for recipe in value["proposal"]["build_recipes"]]
        gaps = [*environment_gaps, *(str(value["gap"]) for value in results if value["gap"])]
        if omitted:
            gaps.append(f"feedback_scope_bound: {omitted} deterministic partitions were not inferred")
        captured = {document["path"]: document for value in results for document in value["documents"]}
        plan["planning_evidence"] = [captured[path] for path in sorted(captured)]
        catalog = evidence_catalog(catalog, plan["planning_evidence"])
        for action in plan["build_topology"]["build_actions"]:
            accepted = next(item for item in catalog["build_units"]
                            if item["build_unit_id"] == action["build_unit_id"])
            action["descriptor_package"] = accepted["descriptor_package"]
        errors = [error for value in results for error in value["errors"]]
        if accepted_recipes:
            proposal = {"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                        "build_recipes": accepted_recipes, "hints": [], "abstentions": []}
            plan = merge_proposal(plan, proposal, catalog, proposal_bounds=proposal_bounds)
            plan["model"] = {"status": "ACCEPTED" if not gaps else "PARTIAL",
                             "proposal_sha256": hashlib.sha256(canonical_json(proposal)).hexdigest(),
                             "groups": [{"status": value["status"]} for value in results]}
        else:
            terminal_model = "PARTIAL" if any(value["status"] == "PARTIAL" for value in results) else "FAILED"
            plan["model"] = {"status": terminal_model, "proposal_sha256": None,
                             "groups": [{"status": value["status"]} for value in results]}
        plan["coverage_gaps"] = [*plan["coverage_gaps"], *gaps]
        _publish_build_graph(plan)
        plan["feedback"] = [{"cache_key": value["cache_key"], "cache_hit": value["cache_hit"],
                             "calls": value["calls"], "status": value["status"], "metrics": value["metrics"],
                             **({"refusal_fallback": value["refusal_fallback"]} if "refusal_fallback" in value else {})}
                            for value in results]
        plan["contradictions"] = [*plan.get("contradictions", []), *errors[:20]]
        return {"plan": plan, "gaps": gaps, "model_calls": sum(value["calls"] for value in results),
                "validation_rejections": len(errors),
                "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def validate(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        proposal_bounds = _job_proposal_bounds(unit.job)
        plan = unit.output("analysis_decisions.resolve_ambiguity")["plan"]
        catalog = apply_swift_catalog_policy(
            unit.output("catalog_summary.load_accepted_catalog")["catalog"],
            enabled=unit.job.tools.enable_swift)
        validate_plan(plan, catalog)
        artifact = _artifact(unit, "accepted-analysis-plan.json", plan,
                             max_artifact_bytes=proposal_bounds.max_artifact_bytes)
        return {"status": "VALID", "artifact": artifact, "plan": plan,
                "gaps": list(plan["coverage_gaps"]),
                "terminal_status": unit.output("analysis_decisions.resolve_ambiguity")["terminal_status"]}

    def index_plan(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        accepted = unit.output("plan_acceptance.validate_plan")
        plan = accepted["plan"]
        fingerprint = index_fingerprint(name="analysis", target_snapshot=unit.job.source_fingerprint,
            producer_artifacts=[accepted["artifact"]], tool_identity={"producer": "job_target_analysis_plan"},
            parser_identity="analysis-plan-parser/2", normalizer_identity="analysis-plan-normalizer/2",
            mapping_identity="catalog-identity/1")
        shard_filename = f"{fingerprint}-target-analysis-plan.sqlite"
        if hasattr(unit.job, "open_sqlite_output"):
            path = unit.job.open_sqlite_output(ANALYSIS_PLAN, shard_filename)
        else:
            path = Path(unit.job.attempt_root) / "out" / ANALYSIS_PLAN.name / shard_filename
            path.parent.mkdir(parents=True, exist_ok=True)
        reused = path.exists()
        run_root_resolved = Path(unit.job.run_root).resolve()
        existing, upstream_path, upstream_sha = _base_indexes(unit.job)
        if not reused:
            builder = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                                   target_snapshot=unit.job.source_fingerprint, shard_id="target-analysis-plan")
            graph = plan["build_topology"]["executable_graph"]
            candidate_pairs: dict[tuple[str, str], str] = {}
            for selection in plan["scanner_selections"]:
                for scope in selection["scope"]:
                    pair = (str(scope["path"]), str(scope["sha256"]))
                    candidate_pairs.setdefault(
                        pair,
                        LogicalIdentity.derive(
                            EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                            {"path": pair[0], "sha256": pair[1]},
                        ).value,
                    )
            for system in plan["build_topology"]["build_systems"]:
                manifest = system.get("manifest")
                if isinstance(manifest, Mapping):
                    pair = (str(manifest["path"]), str(manifest["sha256"]))
                    candidate_pairs.setdefault(
                        pair,
                        LogicalIdentity.derive(
                            EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                            {"path": pair[0], "sha256": pair[1]},
                        ).value,
                    )
            for fact in graph.get("facts", []):
                pair = (str(fact["path"]), str(fact["sha256"]))
                candidate_pairs.setdefault(
                    pair,
                    LogicalIdentity.derive(
                        EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                        {"path": pair[0], "sha256": pair[1]},
                    ).value,
                )
            admitted_base_paths = [(run_root_resolved / item.relative_path).resolve() for item in existing]
            missing_source_ids = (
                _resolve_external_endpoints(
                    admitted_base_paths,
                    (("plan_inputs", tuple(sorted(set(candidate_pairs.values()))), "target-analysis-plan"),),
                )
                if candidate_pairs
                else set()
            )
            materialized_inputs: dict[tuple[str, str], str] = {}

            def _resolve_plan_input(path_value: str, sha_value: str) -> str:
                pair = (str(path_value), str(sha_value))
                src_val = candidate_pairs[pair]
                if src_val not in missing_source_ids:
                    return src_val
                existing_alt = materialized_inputs.get(pair)
                if existing_alt is not None:
                    return existing_alt
                alt = LogicalIdentity.derive(
                    EntityKind.EVIDENCE_ARTIFACT,
                    unit.job.source_fingerprint,
                    {"analysis_plan_input": pair[0], "sha256": pair[1]},
                )
                builder.add_entity(EntityRecord(
                    alt, pair[0], "analysis_plan_input", pair[0],
                    {"path": pair[0], "sha256": pair[1]},
                ))
                materialized_inputs[pair] = alt.value
                return alt.value

            component_ids: dict[str, str] = {}
            for component in plan["components"]:
                identity = LogicalIdentity.derive(EntityKind.COMPONENT, unit.job.source_fingerprint,
                    {"component_id": component["component_id"], "manifest": component.get("manifest")})
                component_ids[component["component_id"]] = identity.value
                builder.add_entity(EntityRecord(identity, component["component_id"], component["component_id"],
                    " ".join([component["component_id"], component["root"], *component["scanner_ids"]]), component))
            for selection in plan["scanner_selections"]:
                identity = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, unit.job.source_fingerprint,
                                                   {"analysis_plan_scanner": selection["scanner_id"]})
                builder.add_entity(EntityRecord(identity, selection["scanner_id"], selection["scanner_id"],
                    selection["reason"], selection))
                for component in plan["components"]:
                    if selection["scanner_id"] in component["scanner_ids"]:
                        builder.add_relation(RelationRecord(RelationKind.SUPPORTS, identity.value,
                            component_ids[component["component_id"]], True, 1.0))
                for scope in selection["scope"]:
                    target_id = _resolve_plan_input(scope["path"], scope["sha256"])
                    builder.add_relation(RelationRecord(RelationKind.SUPPORTS, identity.value,
                                                        target_id, True, 1.0,
                                                        payload={"scope_path": scope["path"]}))
            for index, action in enumerate(plan["build_topology"]["build_actions"], 1):
                identity = LogicalIdentity.derive(EntityKind.BUILD_ACTION, unit.job.source_fingerprint,
                                                   {"analysis_plan_action": index, **action})
                builder.add_entity(EntityRecord(identity, f"planned-build:{index:04d}",
                                                 action["build_system"], action["root"], action))
                system = plan["build_topology"]["build_systems"][index - 1]
                manifest = system.get("manifest")
                if isinstance(manifest, Mapping):
                    target_id = _resolve_plan_input(manifest["path"], manifest["sha256"])
                    builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                                                        target_id, True, 1.0))
            bindings_by_fact = {}
            for binding in graph.get("bindings", []):
                bindings_by_fact.setdefault(binding["fact_id"], []).append({
                    key: binding[key] for key in ("binding_id", "build_unit_id", "subject", "stage", "scope_rule")})
            for fact in graph.get("facts", []):
                identity = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, unit.job.source_fingerprint,
                                                   {"topology": graph["topology_id"], "fact": fact["fact_id"]})
                payload = {key: fact[key] for key in ("fact_id", "predicate", "path", "sha256", "span", "rule")}
                payload["bindings"] = bindings_by_fact.get(fact["fact_id"], [])
                builder.add_entity(EntityRecord(identity, "build-fact:" + fact["fact_id"][:16],
                                                 fact["predicate"], fact["path"], payload))
                target_id = _resolve_plan_input(fact["path"], fact["sha256"])
                builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, identity.value,
                                                    target_id, True, 1.0,
                                                    payload={"span": fact["span"]}))
            builder.add_coverage("analysis-plan", "complete" if not plan["coverage_gaps"] else "partial",
                                 None if not plan["coverage_gaps"] else "; ".join(plan["coverage_gaps"][:10]))
            sha256 = builder.build()
        else:
            sha256 = IndexBuilder(path, name="analysis", fingerprint=fingerprint,
                                  target_snapshot=unit.job.source_fingerprint,
                                  shard_id="target-analysis-plan").attest_existing()
        rel_path = path.resolve().relative_to(run_root_resolved).as_posix()
        identity = IndexIdentity("analysis", "appsec-review/retrieval-index/2", sha256, fingerprint,
            rel_path,
            {"job": "job_target_analysis_plan", "unit": unit.unit_id}, tuple(plan["coverage_gaps"]),
            "target-analysis-plan")
        if hasattr(unit.job, "output_file"):
            manifest_path = unit.job.output_file(ANALYSIS_PLAN_DOCUMENTS, "index-manifest.json")
        else:
            manifest_path = Path(unit.job.attempt_root) / "out" / ANALYSIS_PLAN_DOCUMENTS.name / "index-manifest.json"
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
            target_root=unit.job.target_root or Path(), indexes=[*existing, identity],
            upstream_manifests=({"path": upstream_path.resolve().relative_to(run_root_resolved).as_posix(),
                                 "sha256": upstream_sha},))
        load_verified_manifest(unit.job.run_root, manifest_path, file_sha256(manifest_path))
        manifest_rel = manifest_path.resolve().relative_to(run_root_resolved).as_posix()
        return {"artifact": {"path": rel_path, "sha256": sha256,
                             "size_bytes": path.stat().st_size},
                "index_identity": asdict(identity),
                "index_manifest": {"path": manifest_rel,
                                   "sha256": file_sha256(manifest_path), "size_bytes": manifest_path.stat().st_size},
                "item_count": len(plan["components"]) + len(plan["scanner_selections"])
                              + len(plan["build_topology"]["build_actions"])
                              + len(plan["build_topology"]["executable_graph"].get("facts", [])),
                "gaps": list(plan["coverage_gaps"]), "index_reused": reused}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        maybe_fail(unit)
        accepted = unit.output("plan_acceptance.validate_plan")
        indexed = unit.output("plan_acceptance.index_plan")
        resolution = unit.output("analysis_decisions.resolve_ambiguity")
        plan = accepted["plan"]
        build_graph = plan["build_topology"]["executable_graph"]
        unit.job.events.write("ANALYSIS_PLAN_COMPLETED",
            selected_scanner_count=len(plan["scanner_selections"]),
            skipped_scanner_count=len(plan["scanner_non_selections"]),
            build_system_count=len(plan["build_topology"]["build_systems"]),
            gap_count=len(plan["coverage_gaps"]), model_calls=resolution["model_calls"],
            validation_rejections=resolution["validation_rejections"],
            plan_sha256=accepted["artifact"]["sha256"], index_sha256=indexed["index_identity"]["sha256"])
        return {"schema": PLAN_SCHEMA, "artifact": accepted["artifact"],
                 "build_topology_id": build_graph["topology_id"], "build_topology_schema": build_graph["schema"],
                "index_manifest": indexed["index_manifest"], "index_identity": indexed["index_identity"],
                "item_count": indexed["item_count"], "gaps": list(plan["coverage_gaps"]),
                "terminal_status": resolution["terminal_status"],
                "disposition_counts": {"selected_scanners": len(plan["scanner_selections"]),
                                       "skipped_scanners": len(plan["scanner_non_selections"]),
                                       "model_calls": resolution["model_calls"],
                                       **{f"build_units_{disposition}": sum(
                                           node["disposition"] == disposition for node in build_graph["nodes"])
                                          for disposition in ("independent", "contained", "unsupported", "unresolved")}}}

    u = Unit
    units = (
        u("catalog_summary.load_accepted_catalog", load_catalog),
        u("catalog_summary.summarize_components", summarize, ("catalog_summary.load_accepted_catalog",)),
        u("analysis_decisions.apply_deterministic_rules", deterministic,
          ("catalog_summary.load_accepted_catalog", "catalog_summary.summarize_components")),
        u("analysis_decisions.resolve_ambiguity", resolve,
          ("analysis_decisions.apply_deterministic_rules", "catalog_summary.load_accepted_catalog",
           "catalog_summary.summarize_components")),
        u("plan_acceptance.validate_plan", validate,
          ("analysis_decisions.resolve_ambiguity", "catalog_summary.load_accepted_catalog")),
        u("plan_acceptance.index_plan", index_plan, ("plan_acceptance.validate_plan",)),
        u("plan_acceptance.publish_handoff", publish,
          ("plan_acceptance.validate_plan", "plan_acceptance.index_plan", "analysis_decisions.resolve_ambiguity")),
    )
    implementation = None
    return Job(
        JOB_ID, "target_analysis_plan", UnitExecutor(units).execute,
        input_validators=(_validate_config,), schema_identity=PLAN_SCHEMA,
        implementation_identity=implementation,
        validation_identity=None,
        units=units,
        produces=PRODUCES, consumes=CONSUMES,
        schedule_after=(),
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        stop_on_fault=True,
    )
