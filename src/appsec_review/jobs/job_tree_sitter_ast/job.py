from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import as_completed
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from appsec_review.config.first_party import job_dispositions
from appsec_review.container_runtime import ContainerExecutor, load_catalog
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import GAP_SCHEMA, GapCode, producer_gap
from appsec_review.jobs.artifacts import (
    BUILD_ACTIONS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    GENERATED_SOURCE_BACKING,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
    TREE_SITTER_ACCEPTANCE,
    TREE_SITTER_AST,
    TREE_SITTER_CFG,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_SCOPE_RESULTS,
    TREE_SITTER_TOOL_IO,
)
from appsec_review.jobs.delivery_scope import source_in_scope
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.whole_file import read_file_text
from appsec_review.swift_policy import SWIFT_KNOWN_GAP, is_swift_language

from .cfg import (
    MAX_CFG_BLOCKS_PER_FUNCTION,
    MAX_CFG_EDGES_PER_FUNCTION,
    MAX_CFG_FUNCTIONS_PER_FILE,
    cfg_limits_context,
)
from .model import GrammarLock, is_vendor_source_path, partition_scopes, plan_scopes
from .normalize import NORMALIZER_SCHEMA
from .scope_execution import (
    _ParserBatchCache,
    _invalidate_mode_changed_paths,
    _observed_file_digest,
    _remember_file_digest,
    _remember_scope_result_digests,
    _run_validation_scope,
    _verified_file_digest,
    parse_scope_parts,
)
from .generated_sources import (
    MAX_GENERATED_FILES,
    MAX_GENERATED_TOTAL_BYTES,
    load_generated_sources,
)


PRODUCES = (
    TREE_SITTER_AST,
    TREE_SITTER_COVERAGE,
    TREE_SITTER_NODE_SHARDS,
    TREE_SITTER_CFG,
    TREE_SITTER_SCOPE_RESULTS,
    TREE_SITTER_ACCEPTANCE,
    GENERATED_SOURCE_BACKING,
    TREE_SITTER_TOOL_IO,
)

CONSUMES = (
    REVIEW_INTAKE,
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
)

TOPOLOGY = {
    "load": ("accepted_inputs",),
    "plan": ("route_scopes",),
    "parse": ("dynamic_scopes",),
    "acceptance": ("publish_handoff",),
}
SCHEMA = "appsec-review/tree-sitter-ast/1"
ExecutorFactory = Callable[[UnitContext], ContainerExecutor]
_SUMMARY_GAP_SCOPES = frozenset({"generated-source-lane", "catalog-exclusions", "vendor-ast-slimming"})


def _gap_reason_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        if value.get("schema") == GAP_SCHEMA:
            return str(value["reason"])
        path = value.get("path")
        reason = value.get("reason")
        if path is not None and reason is not None:
            return f"{path}: {reason}"
        if isinstance(reason, str) and reason:
            return reason
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _disposition_gap_records(
    unit_id: str,
    dispositions: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for value in dispositions:
        scope_id = str(value["scope_id"])
        reasons = [text for gap in value.get("gaps", ()) if (text := _gap_reason_text(gap))]
        reason = value.get("reason")
        if isinstance(reason, str) and reason:
            if scope_id != "vendor-ast-slimming" and (
                not reasons or (scope_id not in _SUMMARY_GAP_SCOPES and reason not in reasons)
            ):
                reasons.append(reason)
        for text in reasons:
            record = producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                text,
                unit_id=unit_id,
                scope_id=scope_id,
            )
            gid = str(record["gap_id"])
            if gid not in seen:
                seen.add(gid)
                records.append(record)
    return records


def _gap_reasons(records: Iterable[Any]) -> list[str]:
    return sorted({text for item in records if (text := _gap_reason_text(item))})


def _read_verified(run_root: Path, identity: Mapping[str, Any]) -> Mapping[str, Any]:
    path = (run_root / str(identity.get("path", ""))).resolve()
    if run_root.resolve() not in path.parents or not path.is_file():
        raise ValueError("accepted upstream artifact is unavailable or outside the run")
    expected_sha = identity.get("sha256")
    try:
        if not isinstance(expected_sha, str) or _verified_file_digest(
            run_root, path, expected_sha, sha_fn=file_sha256
        ) != expected_sha:
            raise ValueError("accepted upstream artifact hash changed")
    except ValueError as exc:
        raise ValueError("accepted upstream artifact hash changed") from exc
    value = json.loads(read_file_text(path))
    if not isinstance(value, Mapping):
        raise ValueError("accepted upstream artifact must be an object")
    return value


def _load_intake(run_root: Path) -> tuple[Mapping[str, Any], str]:
    accepted = accepted_handoff(run_root, "job_review_intake")
    if accepted is None:
        raise ValueError("accepted job_review_intake output is unavailable")
    published = accepted.handoff.get("outputs", {}).get("publish_intake.publish_handoff", {})
    if isinstance(published, Mapping) and isinstance(published.get("artifact"), Mapping):
        return _read_verified(run_root, published["artifact"]), accepted.sha256
    resolved = resolve_artifact_inputs(run_root, REVIEW_INTAKE)
    if not resolved:
        raise ValueError("accepted review intake document is unavailable")
    value = json.loads(read_file_text(resolved[0].path))
    if not isinstance(value, Mapping):
        raise ValueError("accepted upstream artifact must be an object")
    return value, accepted.sha256


def _load_inputs(
    run_root: Path,
    *,
    settings: Mapping[str, Any] | None = None,
    generated_output_dir: Path | None = None,
) -> Mapping[str, Any]:
    with _run_validation_scope(run_root):
        return _load_inputs_scoped(
            run_root,
            settings=settings,
            generated_output_dir=generated_output_dir,
        )


def _load_inputs_scoped(
    run_root: Path,
    *,
    settings: Mapping[str, Any] | None = None,
    generated_output_dir: Path | None = None,
) -> Mapping[str, Any]:
    intake, intake_sha = _load_intake(run_root)
    catalog = load_accepted_catalog(run_root)
    if intake.get("schema") != "appsec-review/review-intake/1":
        raise ValueError("accepted Tree-sitter inputs use unsupported schemas")
    if catalog.get("source_fingerprint") != intake.get("fingerprint", {}).get("sha256"):
        raise ValueError("target snapshot and catalog identities disagree")
    limits = settings or {}
    generated, generated_gaps, build_sha = load_generated_sources(
        run_root,
        target_snapshot=catalog["source_fingerprint"],
        relevant=bool(catalog.get("build_units")),
        max_files=int(limits.get("max_generated_files", MAX_GENERATED_FILES)),
        max_file_bytes=int(limits.get("max_file_bytes", 2 * 1024 * 1024)),
        max_total_bytes=int(limits.get("max_generated_total_bytes", MAX_GENERATED_TOTAL_BYTES)),
        output_dir=generated_output_dir,
    )
    target_paths = {item["path"] for item in catalog.get("files", ())}
    if len({item["path"] for item in generated}) != len(generated) or any(
            item["path"] in target_paths for item in generated):
        raise ValueError("generated logical source identity collides with an accepted source")
    catalog_gaps = tuple(item for item in catalog.get("gaps", ()) if isinstance(item, Mapping))
    return {"source_fingerprint": catalog["source_fingerprint"],
            "files": [*catalog.get("files", ()), *generated],
            "generated_sources": generated, "generated_source_gaps": generated_gaps,
            "language_build_handoff_sha256": build_sha,
            "gaps": catalog_gaps, "components": catalog.get("components", ()),
            "build_units": catalog.get("build_units", ()), "intake_handoff_sha256": intake_sha,
            "catalog_handoff_sha256": catalog["catalog_handoff_sha256"]}


def _grammar_locks(repository_root: Path) -> tuple[Mapping[str, GrammarLock], Mapping[str, Any]]:
    path = repository_root / "containers" / "tools" / "tree-sitter" / "assets.lock.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != "appsec-review/assets-lock/1" or document.get("image_id") != "tool-tree-sitter":
        raise ValueError("Tree-sitter asset lock identity is invalid")
    values = {item["language"]: GrammarLock(**{key: item[key] for key in GrammarLock.__slots__})
              for item in document.get("grammars", ())}
    values["C/C++"] = values["C++"]
    return values, document


def _validate(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("Tree-sitter AST topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"Tree-sitter AST task order mismatch: {step}")
    settings = context.config.settings
    for key in ("workers", "max_file_bytes", "max_nodes_per_file", "max_nodes_per_scope",
                "max_files_per_scope", "max_source_bytes_per_scope"):
        if type(settings.get(key)) is not int or int(settings[key]) < 1:
            raise ValueError(f"Tree-sitter setting is invalid: {key}")
    if (settings["workers"] > 64 or settings["max_file_bytes"] > 64 * 1024 * 1024 or
        settings["max_files_per_scope"] > 100_000 or
        settings["max_source_bytes_per_scope"] > 2_147_483_648 or
        settings["max_nodes_per_file"] > 2_000_000 or settings["max_nodes_per_scope"] > 20_000_000):
        raise ValueError("Tree-sitter bounds exceed the production ceiling")
    optional_bounds: dict[str, tuple[int, int]] = {
        "max_generated_files": (1, 100_000),
        "max_generated_total_bytes": (1024, 2_147_483_648),
        "max_cfg_functions_per_file": (1, 50_000),
        "max_cfg_blocks_per_function": (1, 100_000),
        "max_cfg_edges_per_function": (1, 500_000),
    }
    for key, (minimum, ceiling) in optional_bounds.items():
        if key not in settings:
            continue
        value = settings[key]
        if type(value) is not int or value < minimum:
            raise ValueError(f"Tree-sitter setting is invalid: {key}")
        if value > ceiling:
            raise ValueError("Tree-sitter bounds exceed the production ceiling")


def build_job(*, executor_factory: ExecutorFactory | None = None) -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        accepted = _load_inputs(
            unit.job.run_root,
            settings=unit.job.config.settings,
            generated_output_dir=unit.job.output_dir(GENERATED_SOURCE_BACKING),
        )
        if accepted["source_fingerprint"] != unit.job.source_fingerprint:
            raise ValueError("graph target fingerprint does not match accepted inputs")
        locks, asset_lock = _grammar_locks(unit.job.repository_root)
        catalog = load_catalog(unit.job.repository_root)
        executor = executor_factory(unit) if executor_factory else ContainerExecutor(catalog, unit.job.run_root)
        image_id = executor.resolve_image(catalog.tool("tool-tree-sitter"))
        unit.job.events.write("TREE_SITTER_AST_STARTED", image_id=image_id,
                              catalog_handoff_sha256=accepted["catalog_handoff_sha256"])
        return {"accepted": accepted, "grammar_locks": {key: asdict(value) for key, value in locks.items()},
                "asset_lock": asset_lock, "image_id": image_id}

    def route(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        accepted = loaded["accepted"]
        settings = unit.job.config.settings
        disp = job_dispositions(settings)
        non_vendor_files: list[Any] = []
        vendor_skipped: list[Mapping[str, Any]] = []
        vendor_excluded_counts: dict[str, int] = {}
        for item in accepted.get("files", ()):
            if not isinstance(item, Mapping):
                continue
            path = str(item.get("path", ""))
            language = item.get("language")
            if path and language is not None and source_in_scope(item):
                ownership_path = str(item.get("workspace_path", path)) if item.get("source_backing") else path
                raw_disp = str(item.get("disposition") or disp.classify(ownership_path))
                if is_vendor_source_path(ownership_path, disposition=raw_disp) or (
                    ownership_path != path and is_vendor_source_path(path, disposition=raw_disp)
                ):
                    vendor_skipped.append(item)
                    eff_disp = raw_disp if raw_disp and raw_disp != "first_party" else "vendored"
                    vendor_excluded_counts[eff_disp] = vendor_excluded_counts.get(eff_disp, 0) + 1
                    continue
            non_vendor_files.append(item)
        vendor_files_skipped = len(vendor_skipped)
        vendor_bytes_skipped = sum(max(0, int(item.get("size_bytes", 0))) for item in vendor_skipped)
        vendor_excluded_by_disposition = dict(sorted(vendor_excluded_counts.items()))
        vendor_slimming_summary = (
            {
                "scope_id": "vendor-ast-slimming",
                "vendor_files_skipped": vendor_files_skipped,
                "vendor_bytes_skipped": vendor_bytes_skipped,
                "excluded_by_disposition": vendor_excluded_by_disposition,
                "reason": (
                    f"skipped full AST and CFG shard emission for {vendor_files_skipped} "
                    f"third-party/vendor source file(s) ({vendor_bytes_skipped} bytes); "
                    "first-party files parsed in full"
                ),
            }
            if vendor_files_skipped > 0
            else None
        )
        routed_catalog = {**accepted, "files": non_vendor_files} if vendor_skipped else accepted
        scopes = plan_scopes(routed_catalog, max_files_per_scope=int(settings["max_files_per_scope"]),
                             max_source_bytes_per_scope=int(settings["max_source_bytes_per_scope"]),
                             dispositions=disp,
                             skip_vendor_files=True)
        policy_gaps = ()
        if not unit.job.tools.enable_swift:
            swift_scopes = tuple(scope for scope in scopes if is_swift_language(scope.language))
            scopes = tuple(scope for scope in scopes if not is_swift_language(scope.language))
            policy_gaps = tuple({
                "scope_id": scope.scope_id, "language": scope.language,
                "terminal_status": "UNAVAILABLE", "reason": SWIFT_KNOWN_GAP,
                "gaps": [SWIFT_KNOWN_GAP],
            } for scope in swift_scopes)
        locks = loaded["grammar_locks"]
        runnable, unrunnable = partition_scopes(scopes, {key: GrammarLock(**value) for key, value in locks.items()})
        skipped_scopes = (*policy_gaps, *unrunnable)
        if loaded["accepted"].get("generated_source_gaps"):
            gen_gaps = list(dict.fromkeys(
                f"{item['path']}: {item['reason']}"
                for item in loaded["accepted"]["generated_source_gaps"]
            ))
            skipped_scopes = (*skipped_scopes, {"scope_id": "generated-source-lane", "language": "n/a",
                                                "terminal_status": "PARTIAL", "reason": "generated source coverage gaps",
                                                "gaps": gen_gaps})
        retained = {str(item.get("path")) for scope in scopes for item in scope.exclusions}
        orphaned = [item for item in loaded["accepted"]["gaps"]
                    if isinstance(item, Mapping)
                    and item.get("reason") in {"excluded_directory", "generated_file_excluded", "file_too_large"}
                    and str(item.get("path")) not in retained]
        if orphaned:
            orphan_gaps = list(dict.fromkeys(
                f"{item.get('path')}: {item.get('reason')}" for item in orphaned
            ))
            skipped_scopes = (*skipped_scopes, {"scope_id": "catalog-exclusions", "language": "n/a",
                                                "terminal_status": "UNAVAILABLE",
                                                "reason": "accepted exclusions outside source scopes",
                                                "gaps": orphan_gaps})
        gap_records = _disposition_gap_records(unit.unit_id, skipped_scopes)
        values = [asdict(scope) for scope in runnable]
        return {"scopes": values, "skipped_scopes": list(skipped_scopes), "gaps": gap_records,
                "scope_count": len(scopes), "runnable_scope_count": len(values),
                "vendor_files_skipped": vendor_files_skipped,
                "vendor_bytes_skipped": vendor_bytes_skipped,
                "vendor_excluded_by_disposition": vendor_excluded_by_disposition,
                "vendor_slimming_summary": vendor_slimming_summary,
                "terminal_status": "PARTIAL" if skipped_scopes else "SUCCEEDED"}

    def parse_scopes(unit: UnitContext) -> Mapping[str, Any]:
        planned = unit.output("plan.route_scopes")
        results: list[Mapping[str, Any]] = []
        dynamic_root = unit.unit_root / "dynamic"
        dynamic = [dynamic_root / f"{scope['scope_id']}.json" for scope in planned["scopes"]]
        if dynamic and all(path.is_file() for path in dynamic):
            results = [result for path in dynamic
                       for result in json.loads(read_file_text(path))["results"]]
        else:
            settings = unit.job.config.settings
            cfg_fns = int(settings.get("max_cfg_functions_per_file", MAX_CFG_FUNCTIONS_PER_FILE))
            cfg_blocks = (
                int(settings["max_cfg_blocks_per_function"])
                if "max_cfg_blocks_per_function" in settings
                else None
            )
            cfg_edges = int(settings.get("max_cfg_edges_per_function", MAX_CFG_EDGES_PER_FUNCTION))
            workers = (
                1
                if os.environ.get("APPSEC_REVIEW_REDUCED_CONCURRENCY") == "1"
                else min(int(settings["workers"]), max(1, len(planned["scopes"])))
            )
            parser_cache = _ParserBatchCache()
            with cfg_limits_context(
                max_functions_per_file=cfg_fns,
                max_blocks_per_function=cfg_blocks,
                max_edges_per_function=cfg_edges,
            ):
                with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tree-sitter-scope") as pool:
                    starts = {}
                    futures = []
                    for scope in planned["scopes"]:
                        future = pool.submit(
                            parse_scope_parts,
                            unit,
                            scope,
                            executor_factory,
                            parser_cache=parser_cache,
                        )
                        starts[future] = time.monotonic_ns()
                        futures.append(future)
                    for future in as_completed(futures):
                        parts = future.result()
                        duration_ms = (time.monotonic_ns() - starts[future]) // 1_000_000
                        for result in parts:
                            _remember_scope_result_digests(unit.job.run_root, result)
                            results.append(result)
                            counts = result.get("counts", {})
                            unit.job.events.write("TREE_SITTER_SCOPE_COMPLETED", scope_id=result["scope_id"],
                                language=result["language"], disposition=result["terminal_status"],
                                duration_ms=duration_ms,
                                files_parsed=counts.get("files_parsed", 0),
                                bytes_parsed=counts.get("bytes_parsed", 0),
                                nodes_parsed=counts.get("nodes_parsed", 0),
                                cfg_functions_built=counts.get("cfg_functions_built", 0),
                                cfg_nodes_emitted=counts.get("cfg_nodes_emitted", 0),
                                cfg_edges_emitted=counts.get("cfg_edges_emitted", 0),
                                cfg_guards_classified=counts.get("cfg_guards_classified", 0),
                                errors=counts.get("diagnostic_count", 0), gaps=len(result.get("gaps", ())),
                                reused=bool(result.get("index_reused")))
        results.sort(key=lambda value: str(value["scope_id"]))
        skipped_scopes = (
            list(planned["skipped_scopes"])
            if "skipped_scopes" in planned
            else [
                item for item in planned.get("gaps", ())
                if isinstance(item, Mapping) and item.get("schema") != GAP_SCHEMA and "scope_id" in item
            ]
        )
        dispositions = [*skipped_scopes, *results]
        gap_records = _disposition_gap_records(unit.unit_id, dispositions)
        gap_messages = _gap_reasons(gap_records)
        terminal = "PARTIAL" if any(value.get("terminal_status") != "SUCCEEDED" for value in dispositions) else "SUCCEEDED"
        return {"dispositions": dispositions, "gaps": gap_records, "gap_messages": gap_messages,
                "terminal_status": terminal,
                "vendor_files_skipped": int(planned.get("vendor_files_skipped", 0)),
                "vendor_bytes_skipped": int(planned.get("vendor_bytes_skipped", 0)),
                "vendor_excluded_by_disposition": dict(planned.get("vendor_excluded_by_disposition") or {}),
                "vendor_slimming_summary": planned.get("vendor_slimming_summary"),
                "scope_count": planned["scope_count"] + len(results) - len(planned["scopes"]),
                "successful_scope_count": sum(
                    value.get("terminal_status") in {"SUCCEEDED", "PARTIAL"} and "index_identity" in value for value in results)}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        parsed = unit.output("parse.dynamic_scopes")
        successful = [value for value in parsed["dispositions"] if "index_identity" in value]
        vendor_files_skipped = int(parsed.get("vendor_files_skipped", 0)) + sum(
            int(value.get("vendor_files_skipped", 0)) for value in successful
        )
        vendor_bytes_skipped = int(parsed.get("vendor_bytes_skipped", 0)) + sum(
            int(value.get("vendor_bytes_skipped", 0)) for value in successful
        )
        vendor_excluded_route: dict[str, int] = {
            str(name): int(count)
            for name, count in (parsed.get("vendor_excluded_by_disposition") or {}).items()
        }
        vendor_excluded_all: dict[str, int] = dict(vendor_excluded_route)
        for value in successful:
            for name, count in (value.get("vendor_excluded_by_disposition") or {}).items():
                vendor_excluded_all[str(name)] = vendor_excluded_all.get(str(name), 0) + int(count)
        vendor_excluded_all = dict(sorted(vendor_excluded_all.items()))
        indexes = [IndexIdentity(**{**value["index_identity"],
                                    "gaps": tuple(value["index_identity"].get("gaps", ()))}) for value in successful]
        coverage_payload: dict[str, Any] = {
            "schema": SCHEMA, "attempt_id": unit.job.attempt_id,
            "target_snapshot": unit.job.source_fingerprint, "dispositions": parsed["dispositions"],
        }
        if vendor_files_skipped > 0:
            coverage_payload["vendor_ast_slimming"] = {
                "vendor_files_skipped": vendor_files_skipped,
                "vendor_bytes_skipped": vendor_bytes_skipped,
                "excluded_by_disposition": vendor_excluded_all,
            }
        coverage_fingerprint = hashlib.sha256(
            json.dumps(coverage_payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        if not successful:
            empty_shard_id = f"tree-sitter-coverage-empty-{unit.job.attempt_id}"
            empty_path = unit.job.open_sqlite_output(TREE_SITTER_AST, f"{empty_shard_id}.sqlite")
            empty_sha = IndexBuilder(
                empty_path,
                name="analysis",
                fingerprint=coverage_fingerprint,
                target_snapshot=unit.job.source_fingerprint,
                shard_id=empty_shard_id,
            ).build()
            _remember_file_digest(unit.job.run_root, empty_path, empty_sha)
        coverage_path = unit.job.open_sqlite_output(
            TREE_SITTER_COVERAGE,
            f"tree-sitter-coverage-{unit.job.attempt_id}.sqlite",
        )
        coverage = IndexBuilder(coverage_path, name="analysis", fingerprint=coverage_fingerprint,
                                target_snapshot=unit.job.source_fingerprint,
                                shard_id=f"tree-sitter-coverage-{unit.job.attempt_id}")
        for value in parsed["dispositions"]:
            status = ("complete" if value.get("terminal_status") == "SUCCEEDED" else
                      "partial" if "index_identity" in value else "unavailable")
            detail = "; ".join(value.get("gaps", ())) or value.get("reason")
            coverage.add_coverage(str(value["scope_id"]), status, detail)
        if vendor_files_skipped > 0:
            coverage.add_coverage(
                "vendor-ast-slimming",
                "partial",
                f"skipped full AST and CFG shard emission for {vendor_files_skipped} "
                f"third-party/vendor source file(s) ({vendor_bytes_skipped} bytes); "
                "first-party files parsed in full",
            )
        coverage_sha = coverage.build()
        _remember_file_digest(unit.job.run_root, coverage_path, coverage_sha)
        gap_records = _disposition_gap_records(unit.unit_id, parsed["dispositions"])
        gap_messages = list(parsed.get("gap_messages") or _gap_reasons(gap_records))
        scope_languages = {str(value["scope_id"]): str(value["language"])
                           for value in parsed["dispositions"]}
        if vendor_files_skipped > 0:
            scope_languages["vendor-ast-slimming"] = "n/a"
        indexes.append(IndexIdentity("analysis", "appsec-review/retrieval-index/2", coverage_sha,
            coverage_fingerprint, coverage_path.relative_to(unit.job.run_root).as_posix(),
            {"job": "job_tree_sitter_ast", "unit": unit.unit_id,
             "scope_languages": scope_languages}, tuple(gap_messages),
            f"tree-sitter-coverage-{unit.job.attempt_id}"))
        _invalidate_mode_changed_paths(
            unit.job.run_root,
            (unit.job.run_root / idx.relative_path for idx in indexes),
        )
        upstream_path, upstream_sha = resolve_context_manifest(unit.job)
        upstream, _ = load_verified_manifest(unit.job.run_root, upstream_path, upstream_sha)
        base = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                for item in upstream["indexes"]
                if item.get("producer", {}).get("job") != "job_tree_sitter_ast"]
        manifest_path = unit.job.output_file(
            TREE_SITTER_TOOL_IO,
            f"tree-sitter-{unit.job.attempt_id}.json",
        )
        write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
            target_root=unit.job.target_root or Path(), indexes=[*base, *indexes],
            upstream_manifests=({"path": upstream_path.relative_to(unit.job.run_root).as_posix(),
                                 "sha256": upstream_sha},))
        manifest_sha = _observed_file_digest(unit.job.run_root, manifest_path, sha_fn=file_sha256)
        load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
        manifest = {"path": manifest_path.relative_to(unit.job.run_root).as_posix(),
                    "sha256": manifest_sha, "size_bytes": manifest_path.stat().st_size}
        counts: dict[str, Any] = {
            key: sum(int(value.get("counts", {}).get(key, 0)) for value in successful)
            for key in (
                "files_parsed", "bytes_parsed", "nodes_parsed", "diagnostic_count",
                "cfg_functions_built", "cfg_nodes_emitted", "cfg_edges_emitted", "cfg_guards_classified",
                "cfg_partial_functions", "cfg_truncated_functions", "cfg_unmodeled_constructs",
            )
        }
        counts["cfg_languages"] = sorted({
            str(lang)
            for value in successful
            for lang in (value.get("counts", {}).get("cfg_languages") or ())
        })
        if vendor_files_skipped > 0:
            counts["vendor_files_skipped"] = vendor_files_skipped
            counts["vendor_bytes_skipped"] = vendor_bytes_skipped
        dispositions: dict[str, dict[str, int]] = {"files": {}, "nodes": {}, "excluded_files": {}}
        for value in successful:
            for table, entries in (value.get("counts", {}).get("dispositions") or {}).items():
                for name, count in entries.items():
                    dispositions.setdefault(table, {})[name] = dispositions.get(table, {}).get(name, 0) + int(count)
        for name, count in vendor_excluded_route.items():
            dispositions["excluded_files"][name] = dispositions["excluded_files"].get(name, 0) + int(count)
        vendor_ast_slimming = (
            parsed.get("vendor_slimming_summary")
            if isinstance(parsed.get("vendor_slimming_summary"), Mapping)
            and int(parsed.get("vendor_files_skipped", 0)) == vendor_files_skipped
            and vendor_files_skipped > 0
            else (
                {
                    "scope_id": "vendor-ast-slimming",
                    "vendor_files_skipped": vendor_files_skipped,
                    "vendor_bytes_skipped": vendor_bytes_skipped,
                    "excluded_by_disposition": vendor_excluded_all,
                    "reason": (
                        f"skipped full AST and CFG shard emission for {vendor_files_skipped} "
                        f"third-party/vendor source file(s) ({vendor_bytes_skipped} bytes); "
                        "first-party files parsed in full"
                    ),
                }
                if vendor_files_skipped > 0
                else {
                    "vendor_files_skipped": 0,
                    "vendor_bytes_skipped": 0,
                    "excluded_by_disposition": {},
                }
            )
        )
        document = {"schema": SCHEMA, "target_snapshot": unit.job.source_fingerprint,
                    "generated_sources": unit.output("load.accepted_inputs")["accepted"].get("generated_sources", []),
                    "language_build_handoff_sha256": unit.output("load.accepted_inputs")["accepted"].get(
                        "language_build_handoff_sha256"),
                    "image_id": unit.output("load.accepted_inputs")["image_id"],
                    "asset_lock": unit.output("load.accepted_inputs")["asset_lock"],
                    "normalizer_schema": NORMALIZER_SCHEMA, "dispositions": parsed["dispositions"],
                    "counts": counts, "source_dispositions": dispositions,
                    "vendor_ast_slimming": vendor_ast_slimming,
                    "gaps": gap_messages, "index_manifest": manifest,
                    "terminal_status": parsed["terminal_status"]}
        artifact_path = unit.job.output_file(TREE_SITTER_ACCEPTANCE, "accepted-tree-sitter-ast.json")
        atomic_json(artifact_path, document)
        artifact_sha = _observed_file_digest(unit.job.run_root, artifact_path, sha_fn=file_sha256)
        artifact = {"path": artifact_path.relative_to(unit.job.run_root).as_posix(),
                    "sha256": artifact_sha, "size_bytes": artifact_path.stat().st_size}
        unit.job.events.write("TREE_SITTER_AST_COMPLETED", **counts, gap_count=len(gap_records),
                              first_party_files=dispositions["files"].get("first_party", 0),
                              excluded_files=sum(dispositions["excluded_files"].values()),
                              successful_scope_count=parsed["successful_scope_count"],
                              scope_count=parsed["scope_count"])
        return {"schema": SCHEMA, "artifact": artifact, "index_manifest": manifest,
                "item_count": counts["nodes_parsed"], "counts": counts, "gaps": gap_records,
                "dispositions": parsed["dispositions"], "terminal_status": parsed["terminal_status"]}

    def _scoped(fn: Callable[[UnitContext], Mapping[str, Any]]) -> Callable[[UnitContext], Mapping[str, Any]]:
        def _wrapped(unit: UnitContext) -> Mapping[str, Any]:
            with _run_validation_scope(unit.job.run_root):
                return fn(unit)

        _wrapped.__name__ = fn.__name__
        return _wrapped

    units = (
        Unit("load.accepted_inputs", _scoped(load)),
        Unit("plan.route_scopes", _scoped(route), ("load.accepted_inputs",)),
        Unit("parse.dynamic_scopes", _scoped(parse_scopes), ("load.accepted_inputs", "plan.route_scopes")),
        Unit("acceptance.publish_handoff", _scoped(publish), ("load.accepted_inputs", "parse.dynamic_scopes")),
    )
    implementation = None
    return Job("job_tree_sitter_ast", "tree_sitter_ast", UnitExecutor(units).execute,
               input_validators=(_validate,), schema_identity=SCHEMA,
               implementation_identity=implementation, units=units,
               produces=PRODUCES, consumes=CONSUMES,
               stop_on_fault=True)
