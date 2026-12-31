"""Composite review-graph topology derived directly from Python ``Artifact`` declarations."""
from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Set
import json
import os
from pathlib import Path
import sys
from typing import Any

from appsec_review.runtime.artifacts import completed_instances
from appsec_review.config.collection import COLLECTION_GRAPH

WAVE1_GRAPH = "wave1_review"
WAVE1_REQUIRED = frozenset({
    "job_model_connectivity",
    "job_review_intake",
    "job_target_catalog",
    "job_target_analysis_plan",
})


def gate_ids(registered: Set[str]) -> tuple[str, ...]:
    from appsec_review.runtime.contracts import TargetAccess
    from appsec_review.runtime.registry import builtin_jobs

    jobs = builtin_jobs()
    order = wave1_dependencies(registered | WAVE1_REQUIRED) or {}
    pre_intake = (
        set(upstream_closure("job_review_intake", order, set(order)))
        if "job_review_intake" in order
        else set(order)
    )
    return tuple(
        name
        for name in order
        if name in registered and name in pre_intake and jobs[name].target_access is TargetAccess.NONE
    )


def gate_dependencies(registered: Set[str]) -> dict[str, tuple[str, ...]]:
    gates = gate_ids(registered)
    return {
        job_id: ((gates[position - 1],) if position else ())
        for position, job_id in enumerate(gates)
    }


def graph_edges() -> dict[str, tuple[str, ...]]:
    """Every review-graph job with its declared ``schedule_after`` and ``consumes`` producers."""
    from appsec_review.runtime.contracts import DispatchClass
    from appsec_review.runtime.registry import builtin_jobs

    edges = {
        name: tuple(dict.fromkeys((*job.schedule_after, *job.consumed_jobs)))
        for name, job in builtin_jobs().items()
        if job.dispatch is DispatchClass.REVIEW_GRAPH
    }
    for name, parents in edges.items():
        if set(parents) - edges.keys():
            raise ValueError(f"graph contract names a non-graph producer: {name}")
    return edges


def wave1_dependencies(registered: Set[str]) -> dict[str, tuple[str, ...]] | None:
    """Project enabled graph jobs from their ``Artifact`` ``consumes`` and ``schedule_after`` edges."""
    if not WAVE1_REQUIRED <= registered:
        return None
    if "job_remediation_validation" in registered and "job_remediation_planning" not in registered:
        raise ValueError("job_remediation_validation requires enabled job_remediation_planning")
    if "job_threat_model_report" in registered and "job_threat_model_generation" not in registered:
        raise ValueError("job_threat_model_report requires enabled job_threat_model_generation")
    if "job_lean_history" in registered and "job_lean_formalization" not in registered:
        raise ValueError("job_lean_history requires enabled job_lean_formalization")
    return project_dependencies(graph_edges(), registered)


def project_dependencies(
    edges: Mapping[str, Iterable[str]],
    registered: Set[str],
) -> dict[str, tuple[str, ...]]:
    """Keep the registered jobs: an absent job passes its producers on, and implied edges are dropped."""
    result: dict[str, tuple[str, ...]] = {}
    memo: dict[str, tuple[str, ...]] = {}
    visiting: set[str] = set()

    def visit(name: str) -> tuple[str, ...]:
        if name in visiting:
            raise ValueError(f"job contract dependency cycle: {name}")
        if name in memo:
            return memo[name]
        visiting.add(name)
        parents = tuple(dict.fromkeys(parent for dep in edges[name] for parent in visit(dep)))
        visiting.remove(name)
        if name in registered:
            result[name] = parents
            out = (name,)
        else:
            out = parents
        memo[name] = out
        return out

    for name in edges:
        visit(name)

    return {
        name: tuple(
            parent
            for parent in parents
            if not any(
                parent in upstream_closure(other, result, set(result))
                for other in parents
                if other != parent
            )
        )
        for name, parents in result.items()
    }


def enabled_wave1_dependencies(
    registered: Set[str],
    all_registered: Set[str],
) -> dict[str, tuple[str, ...]] | None:
    if not registered <= all_registered:
        raise ValueError("enabled selection names unregistered jobs")
    return wave1_dependencies(registered)


def upstream_closure(
    job_id: str,
    dependencies: Mapping[str, Iterable[str]],
    propagating: Set[str],
) -> tuple[str, ...]:
    """Return transitive upstream ancestors of ``job_id`` present in ``propagating``."""
    seen: set[str] = set()
    pending = list(dependencies.get(job_id, ()))
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(dependencies.get(current, ()))
    return tuple(sorted(seen & set(propagating)))


def verify_completed_upstreams(run_root: Path, job_ids: Iterable[str], *, optional: Set[str] = frozenset()) -> dict[str, str]:
    """Verify required upstream jobs have at least one completed ``current/`` instance."""
    resolved: dict[str, str] = {}
    for job_id in job_ids:
        instances = completed_instances(Path(run_root), job_id)
        if not instances:
            if job_id in optional:
                continue
            raise ValueError(f"upstream {job_id} has no completed current/ instance in {run_root.name}")
        resolved[job_id] = ",".join(f"{name}:{attempt.name}" for name, attempt, _ in instances)
    return resolved


def required_upstreams(described: Mapping[str, Any], job_id: str) -> tuple[str, ...]:
    """The jobs in a described graph whose artifacts ``job_id`` reads.

    A producer outside the graph is disabled and is not required. A job that only has to run
    earlier (``schedule_after``) is not required either.
    """
    jobs = {item["job_id"]: item for item in described["jobs"]}
    if job_id not in jobs:
        raise ValueError(f"job is not in wave1_review: {job_id}")
    return tuple(dict.fromkeys(art["job"] for art in jobs[job_id]["consumes"] if art["job"] in jobs))


def describe_wave1(config: Any, registry: Any, include: Iterable[str] = ()) -> dict[str, Any]:
    """Describe ``wave1_review`` directly from registered ``Artifact`` contracts."""
    from appsec_review.runtime import job_is_enabled

    registered = {job_id for job_id in registry.job_ids() if job_is_enabled(config, job_id)}
    registered |= {job_id for job_id in include if job_id in set(registry.job_ids())}
    dependencies = (config.collection_graph if config.collection_only else
                    enabled_wave1_dependencies(registered, set(registry.job_ids())))
    if dependencies is None:
        raise ValueError("wave1_review is not defined by this configuration")
    jobs_out: list[dict[str, Any]] = []
    for job_id in dependencies:
        job = registry.build(job_id)
        jobs_out.append({
            "job_id": job_id,
            "name": config.job(job_id).name,
            "dependencies": list(dependencies[job_id]),
            "schedule_after": list(job.schedule_after),
            "produces": [
                {
                    "job": art.job,
                    "name": art.name,
                    "pattern": art.pattern,
                    "kind": art.kind,
                    "optional": art.optional,
                    "description": art.description,
                }
                for art in job.produces
            ],
            "consumes": [
                {
                    "job": art.job,
                    "name": art.name,
                    "pattern": art.pattern,
                    "kind": art.kind,
                    "optional": art.optional,
                    "description": art.description,
                }
                for art in job.consumes
            ],
        })
    return {
        "schema": "appsec-review/graph-topology/2",
        "graph": COLLECTION_GRAPH if config.collection_only else WAVE1_GRAPH,
        "jobs": jobs_out,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the wave1_review topology as JSON.")
    parser.add_argument("--collection-only", action="store_true", help="describe the admitted publication prefix")
    parser.add_argument(
        "--config",
        default=os.environ.get("APPSEC_REVIEW_CONFIG", "appsec-review.toml"),
    )
    args = parser.parse_args(argv)
    from appsec_review.config import load_config
    from appsec_review.runtime.registry import builtin_registry

    json.dump(describe_wave1(load_config(args.config, collection_only=args.collection_only), builtin_registry()),
              sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
