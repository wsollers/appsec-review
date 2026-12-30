"""``job_code_graph_index``: normalize accepted CodeQL graph exports into the ``graph`` index.

docs/architecture/code-graph-precomputation.md (D4, sections 7.1 to 7.4) is normative. Units:

``load.accepted_inputs``
    Reads the accepted ``job_codeql_analysis`` handoff and the accepted retrieval manifest, verifies
    every succeeded scope's export directory against the export-manifest identity bound to that
    handoff (a mismatch is an :class:`IntegrityError`), checks the graph catalog against the run-bound
    CodeQL export pin, restores clangd/IR/AST shards the accepted manifest dropped from their producers'
    verified handoffs, assigns each clangd/IR/AST/SVF shard to one CodeQL scope and each tree-sitter shard
    to every C/C++ scope that plans one of its files, computes every scope's checkpoint identity and
    reuses verified checkpoints.
``normalize.scopes``
    ``graph.normalize.normalize_scope`` per scope that needs a rebuild.
``crosscheck.scopes``
    ``graph.crosscheck.cross_check`` with only that scope's own secondary shards; disagreements and
    ``secondary_only`` facts make the ``call_site`` coverage row partial, and so do the named gaps
    ``no_secondary_index`` and ``no_tree_sitter_index`` of a scope no such shard could check. A tree-sitter
    shard of several scopes is read once. When a ``clang-static`` shard is
    accepted, ``graph.analyzers.apply_analyzer_sinks`` corroborates CodeQL ``sink_site`` facts with mapped
    Clang-Tidy / Static Analyzer diagnostics and adds inexact, never direct-eligible analyzer-only sinks.
``correlate.scopes``
    ``graph.correlate.correlate`` with the scope's CodeQL observations (and the prioritization shard
    when accepted); broken flows become ``dataflow_path`` coverage gaps. A seeded scope's family rows
    are ``partial`` with the neighborhood gap. Publishes one ``graph`` shard per ``(scope, family)``,
    one database-card shard (``graph-<scope_id>-database``, ``appsec-review/codeql-database/1``) and
    the scope checkpoint. A scope without a usable export publishes seven coverage-only shards with
    ``unavailable`` rows and no entities, plus its card.
``acceptance.publish_handoff``
    Synthesizes and publishes the alternate graph, writes a ``sink_site`` fact for each of its sinks that has
    none (``graph_sinks``), and composes the graph shards onto the current accepted manifest, replacing only
    this job's earlier shards.
"""
from __future__ import annotations

from functools import partial

from collections.abc import Callable, Iterable, Mapping, Sequence
from appsec_review.storage.shared import PublicationThreadPoolExecutor as ThreadPoolExecutor
from dataclasses import asdict
import hashlib
from pathlib import Path
from typing import Any

from appsec_review.config.first_party import job_dispositions
from appsec_review.graph.analyzers import apply_analyzer_sinks
from appsec_review.graph.catalog import Catalog, load_catalog
from appsec_review.graph.contract import Coverage, Family, GraphSettings, Producer
from appsec_review.graph.correlate import correlate
from appsec_review.graph.crosscheck import CrossCheckInputs, SharedSyntaxCalls, cross_check, read_secondary
from appsec_review.graph.svf_crosscheck import read_svf, svf_cross_check
from appsec_review.graph.normalize import COLUMNS_PATH, EXPORT_UPSTREAM_INDEX, normalize_scope
from appsec_review.graph.scorecard import assemble_scorecard, render_scorecard, scope_scorecard
from appsec_review.graph.settings import RunConfigurationError, run_configuration
from appsec_review.indexing.store import ShardSet
from appsec_review.observability.spans import PhaseSequence
from appsec_review.retrieval import IndexIdentity, write_manifest
from appsec_review.retrieval.core import resolve_context_manifest
from appsec_review.retrieval.index import (
    IndexSelection,
    _resolve_external_endpoints,
    _verified_shard_payloads,
    _verify_payload_publication,
    load_verified_manifest,
)
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.validation import ValidationContext, validation_scope
from appsec_review.swift_policy import swift_enabled_from_run

from . import scopes as s
from .build_membership import builds_of_files, uncompiled_files
from .cpg_spill import SpillArea
from .graph_sinks import GRAPH_SINK_RULE, derive_sink_facts, publish_sink_facts
from .syntactic_models import supplement_scope_graph_facts
from .alternate_cpg import (
    ALTERNATE_CPG_SCHEMA,
    AlternateCpgSettings,
    build_run_alternate_cpg,
    publish_alternate_cpg,
)
from appsec_review.jobs.artifacts import (
    ALTERNATE_CPG,
    ALTERNATE_CPG_INDEX,
    ARTIFACTS_BY_JOB,
    CODE_GRAPH_CHECKPOINTS,
    CODE_GRAPH_FACTS,
    CODE_GRAPH_SCORECARD,
    CODE_GRAPH_STAGES,
    CODE_GRAPH_SUMMARY,
)

JOB_ID = s.JOB_ID
SCHEMA = "appsec-review/code-graph-index/1"
PRODUCES = (
    CODE_GRAPH_FACTS,
    CODE_GRAPH_STAGES,
    CODE_GRAPH_CHECKPOINTS,
    CODE_GRAPH_SUMMARY,
    CODE_GRAPH_SCORECARD,
    ALTERNATE_CPG_INDEX,
    ALTERNATE_CPG,
)
_UPSTREAM_JOBS = (
    "job_clang_static_analysis",
    "job_codeql_analysis",
    "job_cpg_analysis",
    "job_cpp_compiled_analysis",
    "job_cpp_symbol_index",
    "job_review_prioritization",
    "job_svf_alias_analysis",
    "job_target_catalog",
    "job_tree_sitter_ast",
)
CONSUMES = tuple(artifact for job_name in _UPSTREAM_JOBS for artifact in ARTIFACTS_BY_JOB[job_name])
SCHEDULE_AFTER = (
    "job_codeql_analysis",
    "job_cpp_compiled_analysis",
    "job_clang_static_analysis",
    "job_cpp_symbol_index",
    "job_svf_alias_analysis",
    "job_tree_sitter_ast",
    "job_review_prioritization",
)
TOPOLOGY = (("load", "accepted_inputs"), ("normalize", "scopes"), ("crosscheck", "scopes"),
            ("correlate", "scopes"), ("acceptance", "publish_handoff"))
_SETTING_KEYS = frozenset({"workers", "graph", "alternate_cpg", "source_dispositions"})
_ENVELOPE_SELECTION = IndexSelection(producer_indexes=())
_CONSUMED_JOBS = frozenset(_UPSTREAM_JOBS)


def _consumed_scope_shards(
    scopes: Iterable[Mapping[str, Any]],
    extra: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for scope in scopes:
        inputs = scope["inputs"]
        for values in (
            *inputs["secondary"].values(),
            *inputs["analyzers"].values(),
            inputs["observations"],
            inputs["priority"] or (),
        ):
            for shard in values:
                ref = s.shard_ref(shard)
                key = (ref["name"], ref["shard_id"], ref["sha256"])
                if key not in by_key:
                    by_key[key] = dict(shard)
    for shard in extra:
        ref = s.shard_ref(shard)
        key = (ref["name"], ref["shard_id"], ref["sha256"])
        if key not in by_key:
            by_key[key] = dict(shard)
    return [by_key[key] for key in sorted(by_key)]


def _verify_shards(
    run_root: Path,
    manifest: Mapping[str, Any],
    shards: Sequence[Mapping[str, Any]],
    *,
    endpoint_shards: Sequence[Mapping[str, Any]] = (),
) -> None:
    if not shards:
        return
    swift_enabled = swift_enabled_from_run(run_root)
    admitted_paths: dict[tuple[str, str], Path] = {}
    external_relations: list[tuple[str, tuple[str, ...], str]] = []
    for shard_path_key, candidate, shard_relations in _verified_shard_payloads(
            run_root, shards, manifest, swift_enabled=swift_enabled):
        admitted_paths[shard_path_key] = candidate
        external_relations.extend(shard_relations)
    if external_relations:
        def _candidate_paths() -> Iterable[Path]:
            yield from admitted_paths.values()
            for raw in endpoint_shards:
                identity = IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
                summary_shard_key = (identity.relative_path, identity.sha256)
                if summary_shard_key not in admitted_paths:
                    admitted_paths[summary_shard_key] = _verify_payload_publication(run_root, identity)
                    yield admitted_paths[summary_shard_key]

        unresolved = _resolve_external_endpoints(_candidate_paths(), external_relations)
        if unresolved:
            for relation_id, missing_endpoints, shard_id in external_relations:
                if any(endpoint in unresolved for endpoint in missing_endpoints):
                    raise ValueError(f"relation closure mismatch: {shard_id}/{relation_id}")


def _verified_files(context: ValidationContext, attempt_id: str,
                    shards: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Which accepted index files this step has read in full, for a later step of the same attempt."""
    files = {}
    for shard in shards:
        path, digest = str(shard["relative_path"]), str(shard["sha256"])
        stamp = context.verified_stamp(context.run_root / path, digest)
        if stamp is not None:
            files[path] = [digest, *stamp]
    return {"attempt_id": attempt_id, "files": files}


def _accept_verified_files(context: ValidationContext, attempt_id: str, record: Mapping[str, Any] | None) -> None:
    """Spare the step a second read of index files that have not changed since ``load`` verified them."""
    if not record or record["attempt_id"] != attempt_id:
        return
    for path, (digest, device, inode, size, mtime, ctime) in record["files"].items():
        candidate = context.run_root / path
        if candidate.is_file():
            context.accept_stamp(candidate, digest, (device, inode, size, mtime, ctime))


def graph_settings(unit: UnitContext) -> GraphSettings:
    return GraphSettings.from_mapping(unit.job.config.settings.get("graph"))


def alternate_cpg_settings(unit: UnitContext) -> AlternateCpgSettings:
    return AlternateCpgSettings.from_mapping(unit.job.config.settings.get("alternate_cpg"))


def _workers(unit: UnitContext) -> int:
    return max(1, int(unit.job.config.settings.get("workers", 1)))


def _map(unit: UnitContext, function: Callable[[Any], Any], values: list[Any]) -> list[Any]:
    with ThreadPoolExecutor(max_workers=_workers(unit)) as pool:
        return list(pool.map(function, values))


def _status(gaps: list[str], *, empty: bool) -> str:
    return "NOT_APPLICABLE" if empty else "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"


def _scope_block(scope: Mapping[str, Any]) -> dict[str, Any]:
    return {"scope_id": scope["scope_id"], "language": scope["language"], "build_unit_id": scope["build_unit_id"],
            "component_id": None}


def _validate(context, _result) -> None:
    steps = context.config.steps
    if tuple(steps) != tuple(step for step, _task in TOPOLOGY):
        raise ValueError("code-graph index topology does not match central configuration")
    for step, task in TOPOLOGY:
        if tuple(context.config.step(step).tasks) != (task,):
            raise ValueError(f"code-graph index task configuration mismatch: {step}")
    unknown = set(context.config.settings) - _SETTING_KEYS
    if unknown:
        raise ValueError("jobs.job_code_graph_index.settings has unknown settings: " + ", ".join(sorted(unknown)))
    GraphSettings.from_mapping(context.config.settings.get("graph"))
    AlternateCpgSettings.from_mapping(context.config.settings.get("alternate_cpg"))
    job_dispositions(context.config.settings)


def verify_catalog_pin(
    run_root: Path,
    current: Catalog,
    scopes: list[Mapping[str, Any]],
    *,
    resolved_config_sha256: str | None = None,
) -> None:
    """Bind the operator declaration, never fingerprint the supplied catalog."""
    exported = sorted({str(scope["language"]) for scope in scopes if scope["export_status"] == s.SUCCEEDED})
    if not exported:
        return
    try:
        document = (
            run_configuration(run_root)
            if resolved_config_sha256 is None
            else run_configuration(run_root, resolved_config_sha256)
        )
    except RunConfigurationError as error:
        raise IntegrityError(str(error)) from error
    if document is None:
        raise IntegrityError("the run has no bound configuration; the graph catalog pin cannot be verified")
    declared = document.get("review_policy", {}).get("releases", {}).get("graph_catalog", "undeclared")
    if current.release_id != declared:
        raise IntegrityError("graph catalog release differs from the frozen operator declaration")


def build_job(*, catalog_path: Path | None = None) -> Job:
    """Build the job; ``catalog_path`` overrides the repository catalog (tests only)."""

    def catalog(unit: UnitContext) -> Catalog:
        return load_catalog(catalog_path,
                            release_id=unit.job.review_policy.releases.values.get("graph_catalog", "undeclared"))

    def loaded_catalog(unit: UnitContext) -> Catalog:
        value = catalog(unit)
        if value.release_id != unit.output("load.accepted_inputs")["catalog"]["release_id"]:
            raise IntegrityError("the graph catalog declaration changed during this attempt")
        return value

    def scopes_needing(unit: UnitContext) -> list[Mapping[str, Any]]:
        return [scope for scope in unit.output("load.accepted_inputs")["scopes"]
                if scope["reused"] is None and scope["export_status"] == s.SUCCEEDED]

    def load(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        with validation_scope(run_root) as validation:
            settings = graph_settings(unit)
            codeql = s.load_codeql_inputs(run_root, unit.job.source_fingerprint)
            manifest_path, manifest_sha = resolve_context_manifest(unit.job)
            manifest, _ = load_verified_manifest(
                run_root, manifest_path, manifest_sha, selection=_ENVELOPE_SELECTION)
            if manifest.get("target_snapshot") != unit.job.source_fingerprint:
                raise IntegrityError("accepted index manifest belongs to a different target snapshot")
            shard_set = ShardSet(run_root, manifest["indexes"])
            current = catalog(unit)
            verify_catalog_pin(run_root, current, codeql["scopes"], resolved_config_sha256=getattr(unit.job, "resolved_config_sha256", None))
            releases = unit.job.review_policy.releases
            columns = releases.values.get("graph_columns", "undeclared")
            tool_version = s.codeql_version(run_root)
            implementation = releases.values.get("graph_normalizer", "undeclared")
            restored = s.restored_secondary(run_root, shard_set.shards)
            secondary = s.assign_secondary(run_root, [*shard_set.shards, *restored], codeql["scopes"])
            absent = s.secondary_absence([*shard_set.shards, *restored], codeql["scopes"], secondary)
            analyzers = s.assign_analyzers([*shard_set.shards, *restored], codeql["scopes"])
            assigned_obs, unclaimed_obs = s.assign_observations(shard_set, codeql["scopes"])
            priority = s.priority_shards(shard_set) or None
            dispositions = job_dispositions(unit.job.config.settings)
            values: list[dict[str, Any]] = []
            for record in codeql["scopes"]:
                scope = {**record, "attempt_id": unit.job.attempt_id}
                scope["source_dispositions"] = dispositions.record()
                if scope["export_status"] == s.SUCCEEDED:
                    s.verify_exports(run_root, scope, settings)
                    s.scope_sources(unit.job.target_root, scope["files"])
                    scope["secondary_absent"] = absent.get(scope["scope_id"], {})
                scope["inputs"] = {
                    "secondary": secondary.get(scope["scope_id"], {producer.value: [] for producer in s.SECONDARY_PRODUCERS}),
                    "analyzers": analyzers.get(scope["scope_id"], {}),
                    "observations": assigned_obs.get(scope["scope_id"], []), "priority": priority}
                scope["identity"] = s.scope_identity(
                    scope, snapshot=unit.job.source_fingerprint, catalog_release=current.release_id, columns_release=columns,
                    settings=settings, tool_version=tool_version, implementation=implementation)
                reusable, reason = releases.require("graph_catalog", "graph_columns", "graph_normalizer", "validation")
                scope["reused"] = s.reuse_checkpoint(run_root, scope["scope_id"], scope["identity"], attempt_id=unit.job.attempt_id, checkpoints_dir=unit.job.output_dir(CODE_GRAPH_CHECKPOINTS)) if reusable else None
                if not reusable:
                    unit.job.events.write("CHECKPOINT_MISSED", scope_id=scope["scope_id"], reason=reason)
                values.append(scope)
            consumed_shards = _consumed_scope_shards(values, unclaimed_obs)
            endpoint_candidates = sorted(
                [
                    item
                    for item in (*manifest["indexes"], *restored)
                    if (item.get("producer") or {}).get("job") in _CONSUMED_JOBS
                ],
                key=lambda item: 0 if item.get("name") in {"observations", "source", "compiled", "analysis"} else 1,
            )
            _verify_shards(run_root, manifest, consumed_shards, endpoint_shards=endpoint_candidates)
            document = {
                "schema": SCHEMA, "codeql_handoff": codeql["handoff"],
                "accepted_manifest": {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": manifest_sha},
                "catalog": {"release_id": current.release_id, "version": current.version, "revision": current.revision},
                "columns_release": columns, "settings": asdict(settings), "tool_version": tool_version,
                "implementation": implementation, "restored_secondary": restored,
                "unclaimed_observations": unclaimed_obs, "scopes": values}
            summary = unit.job.output_file(CODE_GRAPH_SUMMARY, "code-graph-inputs.json")
            atomic_json(summary, {**{k: v for k, v in document.items() if k != "unclaimed_observations"}, "scopes": [
                {key: scope[key] for key in ("scope_id", "language", "build_unit_id", "export_status", "identity")}
                | {"reused": scope["reused"] is not None} for scope in values]})
            unit.job.events.write("CODE_GRAPH_INPUTS_LOADED", scope_count=len(values),
                                  reused_count=sum(scope["reused"] is not None for scope in values),
                                  restored_secondary_count=len(restored), catalog_release=current.release_id)
            return {**document, "artifact": s.artifact(run_root, summary), "scope_count": len(values),
                    "verified_files": _verified_files(
                        validation, unit.job.attempt_id, (*manifest["indexes"], *restored)),
                    "reused_count": sum(scope["reused"] is not None for scope in values), "gaps": [],
                    "terminal_status": "SUCCEEDED" if values else "NOT_APPLICABLE"}

    def normalize(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        run_root, settings = unit.job.run_root, graph_settings(unit)
        current = loaded_catalog(unit)

        def one(scope: Mapping[str, Any]) -> dict[str, Any]:
            exports = s.verify_exports(run_root, scope, settings)
            sources = s.scope_sources(unit.job.target_root, scope["files"])
            result = normalize_scope(
                exports, scope={**_scope_block(scope), "root": scope["root"], "files": scope["files"]},
                target_snapshot=unit.job.source_fingerprint, sources=sources, catalog=current, settings=settings,
                tool_version=loaded["tool_version"], export_pack_sha256=str(scope["export_pack"]["tree_sha256"]),
                upstream=[{"index": EXPORT_UPSTREAM_INDEX, "shard_id": f"{scope['scope_id']}:export-manifest",
                           "sha256": scope["export_manifest"]["sha256"]}],
                dispositions=job_dispositions(unit.job.config.settings))
            stage = partial(s.write_stage, attempt_id=unit.job.attempt_id, stages_dir=unit.job.output_dir(CODE_GRAPH_STAGES))(run_root, scope["scope_id"], "normalized", s.encode_stage(
                scope["scope_id"], result.facts, result.symbols, result.relations, result.coverage, {}))
            gaps = [f"{scope['scope_id']}: {row.family.value}: {row.status.value}"
                    for row in result.coverage if row.status is not Coverage.COMPLETE]
            return {"scope_id": scope["scope_id"], "stage": stage, "facts": len(result.facts),
                    "symbols": len(result.symbols), "relations": len(result.relations), "gaps": gaps}

        results = _map(unit, one, scopes_needing(unit))
        gaps = [gap for item in results for gap in item["gaps"]]
        return {"scopes": results, "scope_count": len(results), "gaps": gaps,
                "terminal_status": _status(gaps, empty=not results)}

    def crosscheck(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        run_root = unit.job.run_root
        settings = graph_settings(unit)
        dispositions = job_dispositions(unit.job.config.settings)
        stages = {item["scope_id"]: item["stage"] for item in unit.output("normalize.scopes")["scopes"]}
        scopes = [scope for scope in scopes_needing(unit) if scope["scope_id"] in stages]
        uses: dict[tuple[str, ...], list[tuple[Mapping[str, Any], Mapping[str, Any]]]] = {}
        for scope in scopes:
            for values in scope["inputs"]["secondary"].values():
                for shard in values:
                    uses.setdefault(tuple(s.shard_ref(shard).values()), []).append((shard, scope))
        shard_set = ShardSet(run_root, [users[0][0] for users in uses.values()])
        # Only tree-sitter shards have more than one scope.
        shared_shards = {key for key, users in uses.items() if len(users) > 1}
        shared_paths = {str(item["path"]) for key in shared_shards for _, scope in uses[key] for item in scope["files"]}

        def one(scope: Mapping[str, Any]) -> dict[str, Any]:
            facts, symbols, relations, coverage = s.decode_stage(s.read_artifact(run_root, stages[scope["scope_id"]]))
            sources = s.scope_sources(unit.job.target_root, scope["files"])
            secondary = {producer: tuple(
                read_secondary(shard_set, shard, producer,
                               tool_version=str((shard.get("producer") or {}).get("tool_version") or "unknown"),
                               shared=syntax if tuple(s.shard_ref(shard).values()) in shared_shards else None)
                for shard in scope["inputs"]["secondary"].get(producer.value, ())) for producer in s.CALL_EDGE_PRODUCERS}
            svf = tuple(read_svf(shard_set, shard) for shard in scope["inputs"]["secondary"].get(Producer.SVF.value, ()))
            result = cross_check(facts, CrossCheckInputs(clangd=secondary[Producer.CLANGD],
                                                         llvm_ir=secondary[Producer.LLVM_IR],
                                                         clang_ast=secondary[Producer.CLANG_AST],
                                                         tree_sitter=secondary[Producer.TREE_SITTER]),
                                 target_snapshot=unit.job.source_fingerprint, scope=_scope_block(scope),
                                 sources=sources, graph_symbols=symbols)
            summary = dict(result.summary)
            summary["gaps"] = [*summary.get("gaps", ()), *s.absence_gaps(
                scope, facts=len(facts), calls=sum(fact.family is Family.CALL_SITE for fact in facts))]
            facts_out = result.facts
            analyzer_shards = scope["inputs"]["analyzers"].get(Producer.CLANG_STATIC.value) or []
            sink_gaps: list[str] = []
            sink_counts: dict[str, int] = {}
            if analyzer_shards:
                analyzer_set = ShardSet(run_root, analyzer_shards)
                analyzer = apply_analyzer_sinks(
                    result.facts, analyzer_set.entities(analyzer_set.shards, kinds=("tool_observation",)),
                    [{"index": ref["name"], "shard_id": ref["shard_id"], "sha256": ref["sha256"]}
                     for ref in map(s.shard_ref, analyzer_shards)], target_snapshot=unit.job.source_fingerprint,
                    scope=_scope_block(scope))
                facts_out, sink_gaps = analyzer.facts, list(analyzer.summary["gaps"])
                sink_counts = {"analyzer_corroborated": int(analyzer.summary["corroborated"]),
                               "analyzer_only": int(analyzer.summary["analyzer_only"])}
                summary["analyzer_sinks"] = dict(analyzer.summary)
            svf_result = svf_cross_check(facts_out, svf, target_snapshot=unit.job.source_fingerprint,
                                         scope=_scope_block(scope))
            facts_out = svf_result.facts
            summary["svf"] = dict(svf_result.summary)
            calls = [fact for fact in facts_out if fact.family is Family.CALL_SITE]
            sinks = [fact for fact in facts_out if fact.family is Family.SINK_SITE]
            disagreements = int(summary["states"].get("disagree", 0))
            svf_disagreements = int(svf_result.summary.get("states", {}).get("disagree", 0))
            secondary_only = sum(int(value) for value in summary.get("secondary_only", {}).values()) + \
                int(svf_result.summary.get("secondary_only", 0))
            gaps = [*summary.get("gaps", ())]
            if disagreements:
                gaps.append(f"cross_check_disagreements: {disagreements} call_site facts are contradicted by a "
                            "secondary producer and are not direct-eligible")
            if svf_disagreements:
                gaps.append(f"svf_cross_check_disagreements: {svf_disagreements} facts are contradicted by closed-world "
                            "SVF points-to results and are not direct-eligible")
            if secondary_only:
                gaps.append(f"secondary_only: {secondary_only} call sites are reported only by a secondary producer "
                            "(missing CodeQL coverage, not a CodeQL negative)")
            coverage = [s.with_gaps(row, gaps, facts=len(calls), counts={
                "cross_check_disagreements": disagreements, "secondary_only": secondary_only})
                if row.family is Family.CALL_SITE else row for row in coverage]
            if analyzer_shards:
                coverage = [s.with_gaps(row, sink_gaps, partial=False, facts=len(sinks), counts=sink_counts)
                            if row.family is Family.SINK_SITE else row for row in coverage]
                gaps.extend(sink_gaps)
            stage_relations = [*relations, *result.relations, *svf_result.relations]
            supplement = supplement_scope_graph_facts(
                facts=facts_out,
                symbols=symbols,
                relations=stage_relations,
                coverage=coverage,
                sources=sources,
                scope=_scope_block(scope),
                target_snapshot=unit.job.source_fingerprint,
                settings=settings,
                catalog_version=str((loaded.get("catalog") or {}).get("version") or ""),
                tool_version=str(loaded.get("tool_version") or "unknown"),
                upstream=[
                    {
                        "index": EXPORT_UPSTREAM_INDEX,
                        "shard_id": f"{scope['scope_id']}:export-manifest",
                        "sha256": str(scope["export_manifest"]["sha256"]),
                    },
                    *(sh.upstream for sh in secondary[Producer.TREE_SITTER]),
                ],
                dispositions=dispositions,
                build_membership=scope.get("build_membership"),
            )
            facts_out = supplement.facts
            symbols_out = supplement.symbols
            stage_relations = list(supplement.relations)
            coverage = list(supplement.coverage)
            if supplement.summary.get("added"):
                summary["syntactic_models"] = dict(supplement.summary)
                gaps.extend(supplement.summary.get("gaps", ()))
            stage = partial(s.write_stage, attempt_id=unit.job.attempt_id, stages_dir=unit.job.output_dir(CODE_GRAPH_STAGES))(run_root, scope["scope_id"], "crosschecked", s.encode_stage(
                scope["scope_id"], facts_out, symbols_out,
                stage_relations, coverage,
                {"cross_check": summary}))
            return {"scope_id": scope["scope_id"], "stage": stage, "states": summary["states"],
                    "secondary_only": secondary_only, "symbol_links": summary.get("symbol_links", 0),
                    "producers": summary.get("producers", {}),
                    "gaps": [f"{scope['scope_id']}: {gap}" for gap in gaps]}

        with validation_scope(run_root), SharedSyntaxCalls(unit.unit_root, shared_paths) as syntax:
            results = _map(unit, one, scopes)
        gaps = [gap for item in results for gap in item["gaps"]]
        return {"scopes": results, "scope_count": len(results), "gaps": gaps,
                "terminal_status": _status(gaps, empty=not results)}

    def correlate_scopes(unit: UnitContext) -> Mapping[str, Any]:
        loaded = unit.output("load.accepted_inputs")
        run_root = unit.job.run_root
        catalog_release = loaded["catalog"]["release_id"]
        stages = {item["scope_id"]: item["stage"] for item in unit.output("crosscheck.scopes")["scopes"]}
        if stages:
            loaded_catalog(unit)

        dispositions = job_dispositions(unit.job.config.settings)

        def one(scope: Mapping[str, Any]) -> dict[str, Any]:
            if scope["reused"] is not None:
                s.attest_scope_shards(run_root, scope["reused"]["shards"], snapshot=unit.job.source_fingerprint)
                return dict(scope["reused"])
            attached = {name: shards for name, shards in scope["inputs"]["secondary"].items() if shards}
            if scope["export_status"] != s.SUCCEEDED:
                facts, symbols, relations = (), (), ()
                coverage = s.unavailable_coverage(scope)
                card = s.database_card(scope, snapshot=unit.job.source_fingerprint, coverage=coverage)
                neighborhood = s.producers.build(run_root, scope=scope, snapshot=unit.job.source_fingerprint,
                                                 relations=())
                shards = s.publish_scope(run_root, scope=scope, snapshot=unit.job.source_fingerprint,
                                         identity=scope["identity"], facts=(), symbols=(), relations=(),
                                         coverage=coverage, catalog_release=catalog_release, unit_id=unit.unit_id,
                                         card=card, neighborhood=neighborhood, facts_dir=unit.job.output_dir(CODE_GRAPH_FACTS))
                summary: dict[str, Any] = {}
                all_relations: list[Any] = []
            else:
                facts, symbols, relations, coverage = s.decode_stage(
                    s.read_artifact(run_root, stages[scope["scope_id"]]))
                sources = s.scope_sources(unit.job.target_root, scope["files"])
                observations = s.load_scope_observations(
                    run_root, scope=scope, scopes=loaded["scopes"]
                )
                priority = None
                if scope["inputs"]["priority"] is not None:
                    priority_set = ShardSet(run_root, scope["inputs"]["priority"])
                    priority = list(priority_set.entities(priority_set.shards,
                                                          kinds=("review_signal", "review_flow_step")))
                result = correlate(facts, observations, sources=sources, priority=priority)
                summary = dict(result.summary)
                broken = list(summary.get("broken", ()))
                gaps = [*summary.get("gaps", ())]
                gaps.extend(f"sarif_correlation_broken: observation {item['observation']} code_flow "
                            f"{item['code_flow']}.{item['thread_flow']}: {item['reason']}"
                            for item in broken[:s.MAX_BROKEN_GAPS])
                if len(broken) > s.MAX_BROKEN_GAPS:
                    gaps.append(f"sarif_correlation_broken: {len(broken) - s.MAX_BROKEN_GAPS} further broken "
                                "code flows are not listed")
                coverage = [s.with_gaps(row, gaps, counts=s.broken_correlation_counts(summary),
                                        first=s.broken_correlation_gaps(summary))
                            if row.family is Family.DATAFLOW_PATH else row for row in coverage]
                coverage = s.apply_seeded_coverage(scope, coverage)
                card = s.database_card(scope, snapshot=unit.job.source_fingerprint, coverage=coverage)
                neighborhood = s.producers.build(run_root, scope=scope, snapshot=unit.job.source_fingerprint,
                                                 relations=[*relations, *result.relations])
                all_relations = [*relations, *result.relations]
                shards = s.publish_scope(run_root, scope=scope, snapshot=unit.job.source_fingerprint,
                                         identity=scope["identity"], facts=facts, symbols=symbols,
                                         relations=all_relations, coverage=coverage,
                                         catalog_release=catalog_release, unit_id=unit.unit_id, card=card,
                                         neighborhood=neighborhood, facts_dir=unit.job.output_dir(CODE_GRAPH_FACTS))
            scorecard = scope_scorecard(scope=scope, facts=facts, symbols=symbols, relations=all_relations,
                                        coverage=coverage, dispositions=dispositions,
                                        cross_check={"producers": attached}, correlation_summary=summary)
            gaps = [f"{row.area}: {row.status.value}" + (f": {row.gap}" if row.gap else "")
                    for row in coverage if row.status is not Coverage.COMPLETE]
            value = {"scope_id": scope["scope_id"], "language": scope["language"],
                     "build_unit_id": scope["build_unit_id"], "export_status": scope["export_status"],
                     "shards": shards, "coverage": s.coverage_dicts(coverage),
                     "database": {"identity": card.identity.value, "mode": card.payload["mode"],
                                  "coverage": card.payload["coverage"], "gaps": card.payload["gaps"]},
                     "counts": {"facts": sum(row.facts for row in coverage),
                                "code_flows": int(summary.get("code_flows", 0) or 0),
                                "correlation_states": dict(summary.get("states", {})),
                                "correlation_broken": dict(summary.get("broken_breakdown", {}))},
                     "scorecard": scorecard,
                     "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}
            checkpoint = s.save_checkpoint(run_root, scope["scope_id"], scope["identity"], value, attempt_id=unit.job.attempt_id, checkpoints_dir=unit.job.output_dir(CODE_GRAPH_CHECKPOINTS))
            return {**value, "checkpoint": checkpoint, "checkpoint_reused": False}

        with validation_scope(run_root):
            results = _map(unit, one, list(loaded["scopes"]))
            unclaimed_gaps = s.unclaimed_observation_gaps(
                run_root, loaded["scopes"], loaded.get("unclaimed_observations", ())
            )
        gaps = [*(gap for item in results for gap in item["gaps"]), *unclaimed_gaps]
        return {"scopes": results, "scope_count": len(results),
                "reused_count": sum(bool(item.get("checkpoint_reused")) for item in results), "gaps": gaps,
                "terminal_status": _status(gaps, empty=not results)}

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        loaded, published = unit.output("load.accepted_inputs"), unit.output("correlate.scopes")
        run_root = unit.job.run_root
        with validation_scope(run_root) as validation:
            _accept_verified_files(validation, unit.job.attempt_id, loaded.get("verified_files"))
            upstream_path, upstream_sha = resolve_context_manifest(unit.job)
            upstream, _ = load_verified_manifest(
                run_root, upstream_path, upstream_sha, selection=_ENVELOPE_SELECTION)
            if upstream.get("target_snapshot") != unit.job.source_fingerprint:
                raise IntegrityError("accepted index manifest belongs to a different target snapshot")
            # Secondary shards the accepted manifest had dropped were consumed from their producers' own
            # verified handoffs; this manifest composes them back so every consumed shard stays resolvable.
            restored = [item for item in loaded.get("restored_secondary", ())
                        if (str(item["name"]), str(item.get("shard_id", "default"))) not in {
                            (str(entry["name"]), str(entry.get("shard_id", "default"))) for entry in upstream["indexes"]}]
            upstream_indexes = [*upstream["indexes"], *restored]
            present = {(str(item["name"]), str(item.get("shard_id", "default")), str(item["sha256"]))
                       for item in upstream_indexes}
            consumed_shards = _consumed_scope_shards(loaded["scopes"], loaded.get("unclaimed_observations", ()))
            consumed = {(shard["name"], shard["shard_id"], shard["sha256"])
                        for shard in map(s.shard_ref, consumed_shards)}
            missing = sorted(consumed - present)
            if missing:
                raise IntegrityError("the accepted manifest no longer holds the shards this graph was built from: "
                                     + ", ".join(f"{name}/{shard_id}" for name, shard_id, _ in missing[:10])
                                     + (f"; {len(missing) - 10} additional shards omitted" if len(missing) > 10 else ""))
            loaded_catalog = loaded["catalog"]
            loaded_codeql_handoff = loaded["codeql_handoff"]
            uncompiled = uncompiled_files(loaded["scopes"])
            builds = builds_of_files(loaded["scopes"])
            planned = [{**{key: scope.get(key) for key in (
                "scope_id", "language", "build_unit_id", "files", "build_membership")},
                "attempt_id": unit.job.attempt_id} for scope in loaded["scopes"]]
            del loaded, upstream, restored, present, consumed
            base = [IndexIdentity(**{**item, "gaps": tuple(item.get("gaps", ()))})
                    for item in upstream_indexes if (item.get("producer") or {}).get("job") != JOB_ID]
            raw_graph_shards = [shard for scope in published["scopes"] for shard in scope["shards"]]
            indexes = [IndexIdentity(**{**shard, "gaps": tuple(shard.get("gaps", ()))})
                       for shard in raw_graph_shards]
            dispositions = job_dispositions(unit.job.config.settings)
            declared = getattr(unit.job.config, "declared_entry_points", None)
            with SpillArea(unit.unit_root) as spill:
                alt_cpg, alt_file_shas = build_run_alternate_cpg(
                    run_root,
                    run_id=unit.job.run_id,
                    target_snapshot=unit.job.source_fingerprint,
                    upstream_shards=upstream_indexes,
                    graph_shards=raw_graph_shards,
                    settings=alternate_cpg_settings(unit),
                    dispositions=dispositions,
                    spill=spill,
                    uncompiled_files=uncompiled,
                    declared_entries=declared.entries if declared is not None else (),
                    target_root=unit.job.target_root,
                    builds_of_file=builds,
                )
                named_sinks = alt_cpg.pop("sinks_without_fact", [])
                fact_sink_spans = alt_cpg.pop("fact_sink_spans", {})
                # Publishing empties the graph and its file hashes.
                sink_shas = {sink.path: alt_file_shas[sink.path] for sink in named_sinks if sink.path in alt_file_shas}
                alt_summary, alt_shard = publish_alternate_cpg(
                    run_root,
                    unit.unit_root,
                    alt_cpg,
                    job_id=JOB_ID,
                    unit_id=unit.unit_id,
                    file_shas=alt_file_shas,
                    attempt_id=unit.job.attempt_id,
                    consume_cpg=True,
                    cpg_dir=unit.job.output_dir(ALTERNATE_CPG),
                    shard_dir=unit.job.output_dir(ALTERNATE_CPG_INDEX),
                    summary_path=unit.job.output_file(CODE_GRAPH_SUMMARY, "alternate-cpg-summary.json"),
                )
                del alt_cpg, alt_file_shas
            phases = PhaseSequence()
            phases.start("graph.sink_facts")
            sink_facts, sink_gaps = derive_sink_facts(
                named_sinks, fact_spans=fact_sink_spans, scopes=planned, file_shas=sink_shas,
                target_root=unit.job.target_root, snapshot=unit.job.source_fingerprint,
                catalog_version=str(loaded_catalog["release_id"]), attempt_id=unit.job.attempt_id,
                limit=graph_settings(unit).max_facts_per_family_per_scope, dispositions=dispositions,
                enable_swift=swift_enabled_from_run(run_root))
            sink_shards = publish_sink_facts(
                sink_facts, partial(s._publish_one, run_root), snapshot=unit.job.source_fingerprint,
                identity=s.digest({"rule": GRAPH_SINK_RULE, "graph": alt_shard.sha256}),
                catalog_release=str(loaded_catalog["release_id"]), unit_id=unit.unit_id,
                facts_dir=unit.job.output_dir(CODE_GRAPH_FACTS))
            sink_fact_count = sum(len(item.facts) for item in sink_facts)
            sink_gaps = [*sink_gaps, *(f"{item.scope['scope_id']}: {gap}" for item in sink_facts for gap in item.gaps)]
            raw_graph_shards.extend(sink_shards)
            indexes.extend(IndexIdentity(**{**shard, "gaps": tuple(shard.get("gaps", ()))}) for shard in sink_shards)
            del planned, named_sinks, fact_sink_spans, sink_shas, sink_facts
            phases.start("graph.manifest")
            manifest_path = unit.job.output_file(CODE_GRAPH_SUMMARY, f"code-graph-{unit.job.attempt_id}.json")
            write_manifest(manifest_path, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                           target_root=unit.job.target_root or Path(), indexes=[*base, *indexes, alt_shard],
                           upstream_manifests=({"path": upstream_path.relative_to(run_root).as_posix(),
                                                "sha256": upstream_sha},))
            manifest_doc, _ = load_verified_manifest(
                run_root, manifest_path, file_sha256(manifest_path), selection=_ENVELOPE_SELECTION)
            phases.start("graph.verify_shards")
            _verify_shards(
                run_root,
                manifest_doc,
                [*raw_graph_shards, asdict(alt_shard)],
                endpoint_shards=[
                    *consumed_shards,
                    *(
                        item
                        for item in upstream_indexes
                        if (item.get("producer") or {}).get("job") in _CONSUMED_JOBS
                    ),
                ],
            )
            phases.start("graph.scorecard")
            del upstream_indexes, consumed_shards, base, raw_graph_shards
            families: dict[str, dict[str, int]] = {family.value: {state.value: 0 for state in Coverage} for family in Family}
            for scope in published["scopes"]:
                for row in scope["coverage"]:
                    families[row["family"]][row["status"]] += 1
            scorecard = assemble_scorecard(
                run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint,
                scopes=[scope["scorecard"] for scope in published["scopes"] if isinstance(scope.get("scorecard"), Mapping)],
                catalog=loaded_catalog, dispositions=dispositions)
            scorecard_path = unit.job.output_file(CODE_GRAPH_SCORECARD, "graph-quality-scorecard.json")
            atomic_json(scorecard_path, scorecard)
            rendering_path = unit.job.output_file(CODE_GRAPH_SCORECARD, "graph-quality-scorecard.txt")
            rendering_path.write_text(render_scorecard(scorecard), encoding="utf-8", newline="\n")
            phases.stop()
            alt_counts = alt_summary["counts"]
            gaps = [*published["gaps"], *alt_shard.gaps, *sink_gaps]
            counts = {"scopes": len(published["scopes"]), "databases": len(published["scopes"]), "shards": len(indexes),
                      "reused_scopes": published["reused_count"],
                      "facts": sum(int(scope["counts"]["facts"]) for scope in published["scopes"]) + sink_fact_count,
                      "sink_facts_from_graph": sink_fact_count,
                      "first_party_functions": int(scorecard["totals"]["first_party_functions"]),
                      "call_sites_agreed": int(scorecard["totals"]["call_sites_agreed"]),
                      "paths_eligible": int(scorecard["totals"]["paths_eligible"]),
                      "alternate_cpg_nodes": int(alt_counts["alternate_cpg_nodes"]),
                      "alternate_cpg_edges": int(alt_counts["alternate_cpg_edges"]),
                      "semantic_edges_count": int(alt_counts["semantic_edges_count"]),
                      "syntactic_fallback_edges_count": int(alt_counts["syntactic_fallback_edges_count"]),
                      "entrypoints_linked": int(alt_counts["entrypoints_linked"]),
                      "reachable_sink_paths_precomputed": int(alt_counts["reachable_sink_paths_precomputed"]),
                      **{name: int(alt_counts[name]) for name in (
                          "declared_entry_functions", "declared_entry_functions_with_path") if name in alt_counts}}
            summary_path = unit.job.output_file(CODE_GRAPH_SUMMARY, "code-graph-summary.json")
            atomic_json(summary_path, {"schema": SCHEMA, "codeql_handoff": loaded_codeql_handoff,
                                       "catalog": loaded_catalog, "counts": counts, "families": families,
                                       "scopes": [{key: scope[key] for key in (
                                           "scope_id", "language", "build_unit_id", "export_status", "coverage",
                                           "database", "counts", "gaps")} for scope in published["scopes"]],
                                       "gaps": gaps})
            alt_artifact_refs = {
                f"{name}_artifact": s.artifact(run_root, run_root / rel_path)
                for name, rel_path in sorted(alt_summary["artifacts"].items())
            }
            shard_artifacts = [
                s.artifact(run_root, run_root / item.relative_path)
                for item in (*indexes, alt_shard)
            ]
            unit.job.events.write("CODE_GRAPH_INDEX_COMPLETED", **counts, gap_count=len(gaps))
            return {"schema": SCHEMA, "artifact": s.artifact(run_root, summary_path),
                    "index_manifest": s.artifact(run_root, manifest_path), "item_count": counts["facts"],
                    "shard_artifacts": shard_artifacts,
                    "scorecard": {"document": s.artifact(run_root, scorecard_path),
                                  "rendering": s.artifact(run_root, rendering_path), "totals": scorecard["totals"]},
                    "alternate_cpg": {"schema": ALTERNATE_CPG_SCHEMA,
                                      "summary": s.artifact(run_root, unit.job.output_file(CODE_GRAPH_SUMMARY, "alternate-cpg-summary.json")),
                                      **alt_artifact_refs,
                                      "counts": dict(alt_counts),
                                      "resolution_breakdown": dict(alt_summary["resolution_breakdown"])},
                    "counts": counts, "families": families, "gaps": gaps,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else published["terminal_status"]}

    units = (
        Unit("load.accepted_inputs", load),
        Unit("normalize.scopes", normalize, ("load.accepted_inputs",)),
        Unit("crosscheck.scopes", crosscheck, ("load.accepted_inputs", "normalize.scopes")),
        Unit("correlate.scopes", correlate_scopes, ("load.accepted_inputs", "crosscheck.scopes")),
        Unit("acceptance.publish_handoff", publish, ("load.accepted_inputs", "correlate.scopes")),
    )
    implementation = None
    return Job(JOB_ID, "code_graph_index", UnitExecutor(units).execute, input_validators=(_validate,),
               schema_identity=SCHEMA, implementation_identity=implementation, units=units,
               produces=PRODUCES, consumes=CONSUMES, schedule_after=SCHEDULE_AFTER,
               stop_on_fault=True)
