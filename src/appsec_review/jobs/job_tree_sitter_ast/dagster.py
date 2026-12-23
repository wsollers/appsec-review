"""Dagster dynamic-map adapter for independent accepted Tree-sitter scopes."""

from __future__ import annotations

import hashlib
import os
import time
from types import MappingProxyType

from dagster import DynamicOut, DynamicOutput, In, Nothing, Out, graph, multiprocess_executor, op

from appsec_review.config.run_selection import reject_run_selection
from appsec_review.observability import write_run_metrics
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import unit_step_dir
from appsec_review.runtime.launch import begin as launch_begin, configured_target, launch_inputs
from appsec_review.storage import atomic_json

from .job import build_job
from .scope_execution import parse_scope_parts


def build_dagster_job(config, runner_factory):
    job = build_job()

    @op(name="standalone__tree_sitter_ast__begin", out=Out(dict),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def begin(context):
        tags = dict(context.dagster_run.tags)
        reject_run_selection(config, tags, "tree_sitter_ast")
        inputs = launch_inputs(
            job,
            target=configured_target(
                config.runtime.repository_root,
                config.target_acquisition.targets_dir,
            ),
        )
        claim = launch_begin(runner_factory(config), job, inputs,
            run_id=tags.get("appsec/application_run_id"),
            trigger="schedule" if "dagster/schedule_name" in tags else "manual",
            orchestration={"system": "dagster", "run_id": context.run_id, "node": context.op.name})
        context.instance.add_run_tags(context.run_id, {
            "appsec/application_run_id": str(claim["run_id"]),
            "appsec/trigger": str(claim["trigger"]),
        })
        return dict(claim)

    @op(name="standalone__tree_sitter_ast__load__accepted_inputs",
        ins={"claim": In(dict)}, out=Out(dict), tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def load(context, claim):
        correlated = {**claim, "orchestration": {**dict(claim.get("orchestration", {})),
                                                  "node": context.op.name}}
        return dict(runner_factory(config).execute_or_reuse_unit(job, correlated, "load.accepted_inputs"))

    @op(name="standalone__tree_sitter_ast__plan__route_scopes",
        ins={"claim": In(dict), "loaded": In(dict)}, out=DynamicOut(dict),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def route(context, claim, loaded):
        del loaded
        correlated = {**claim, "orchestration": {**dict(claim.get("orchestration", {})),
                                                  "node": context.op.name}}
        planned = runner_factory(config).execute_or_reuse_unit(job, correlated, "plan.route_scopes")
        for scope in planned["scopes"]:
            key = "scope_" + hashlib.sha256(scope["scope_id"].encode()).hexdigest()[:20]
            yield DynamicOutput(dict(scope), mapping_key=key)

    @op(name="standalone__tree_sitter_ast__parse__scope",
        ins={"scope": In(dict), "claim": In(dict)}, out=Out(dict),
        tags={"appsec/pool": "index"}, pool="index")
    def parse_dynamic(context, scope, claim):
        runner = runner_factory(config)
        correlated = {**claim, "orchestration": {**dict(claim.get("orchestration", {})),
                                                   "node": context.op.name}}
        loaded = runner.execute_or_reuse_unit(job, correlated, "load.accepted_inputs")
        context_builder = getattr(runner, "_context", None) or runner._context_from_claim
        job_context = context_builder(job, claim)
        unit_root = unit_step_dir(job_context.attempt_root, "parse.dynamic_scopes")
        unit = UnitContext(job_context, "parse.dynamic_scopes", "parse", "dynamic_scopes", unit_root,
                           MappingProxyType({"load.accepted_inputs": loaded}))
        started = time.monotonic_ns()
        results = [dict(result) for result in parse_scope_parts(unit, scope)]
        duration_ms = (time.monotonic_ns() - started) // 1_000_000
        dynamic_root = unit_root / "dynamic"
        dynamic_root.mkdir(parents=True, exist_ok=True)
        document = {"scope_id": scope["scope_id"], "results": results}
        atomic_json(dynamic_root / f"{scope['scope_id']}.json", document)
        for result in results:
            counts = result.get("counts", {})
            job_context.events.write("TREE_SITTER_SCOPE_COMPLETED", unit_id="parse.dynamic_scopes",
                scope_id=result["scope_id"], language=result["language"], disposition=result["terminal_status"],
                files_parsed=counts.get("files_parsed", 0), bytes_parsed=counts.get("bytes_parsed", 0),
                nodes_parsed=counts.get("nodes_parsed", 0), errors=counts.get("diagnostic_count", 0),
                gaps=len(result.get("gaps", ())), reused=bool(result.get("index_reused")),
                duration_ms=duration_ms)
        return document

    @op(name="standalone__tree_sitter_ast__parse__dynamic_scopes",
        ins={"results": In(list), "claim": In(dict)}, out=Out(Nothing),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def collect(context, results, claim):
        del results
        correlated = {**claim, "orchestration": {**dict(claim.get("orchestration", {})),
                                                  "node": context.op.name}}
        runner_factory(config).execute_or_reuse_unit(job, correlated, "parse.dynamic_scopes")

    @op(name="standalone__tree_sitter_ast__acceptance__publish_handoff",
        ins={"claim": In(dict), "parsed": In(Nothing)}, out=Out(Nothing),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def publish(context, claim):
        correlated = {**claim, "orchestration": {**dict(claim.get("orchestration", {})),
                                                  "node": context.op.name}}
        runner_factory(config).execute_or_reuse_unit(job, correlated, "acceptance.publish_handoff")

    @op(name="standalone__tree_sitter_ast__finalize",
        ins={"claim": In(dict), "published": In(Nothing)}, out=Out(dict),
        tags={"appsec/pool": "lifecycle"}, pool="lifecycle")
    def finalize(context, claim):
        outcome = runner_factory(config).finalize_attempt(job, claim)
        # This standalone graph is the whole run, so its end writes the run metrics once.
        write_run_metrics(config.runtime.runs_dir / str(outcome["status"]["run_id"]))
        context.instance.add_run_tags(context.run_id, {
            "appsec/application_run_id": str(outcome["status"]["run_id"]),
            "appsec/job_tree_sitter_ast/status": str(outcome["status"]["status"]),
        })
        attempt_id = str(outcome.get("attempt_id") or outcome["status"].get("attempt_id", ""))
        return {
            "run_id": outcome["status"]["run_id"],
            "completed_attempts": {"job_tree_sitter_ast": attempt_id},
            "handoffs": {"job_tree_sitter_ast": outcome.get("handoff_sha256", attempt_id)},
            "completion_status": outcome["status"]["status"],
        }

    @graph(name="tree_sitter_ast")
    def tree_sitter_graph():
        claim = begin()
        loaded = load(claim)
        scopes = route(claim, loaded)
        results = scopes.map(lambda scope: parse_dynamic(scope, claim))
        parsed = collect(results.collect(), claim)
        published = publish(claim, parsed)
        return finalize(claim, published)

    reduced_concurrency = os.environ.get("APPSEC_REVIEW_REDUCED_CONCURRENCY") == "1"
    executor = multiprocess_executor.configured({
        "max_concurrent": 1 if reduced_concurrency else config.dagster.max_concurrent,
        "tag_concurrency_limits": [
            {"key": "appsec/pool", "value": pool, "limit": 1 if reduced_concurrency else limit}
            for pool, limit in sorted(config.dagster.pool_limits.items())
        ],
    })
    return tree_sitter_graph.to_job(description="Dynamic per-scope Tree-sitter AST production.",
                                    executor_def=executor)
