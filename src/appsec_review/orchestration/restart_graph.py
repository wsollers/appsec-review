"""What a checkout's review graph and configuration mean for restarting an existing run, without Dagster.

``review-restart`` asks this before it stops anything, for the current checkout or for the version it is
about to update to (``python -m appsec_review.orchestration.restart_graph <request json>`` in that tree).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import json
from pathlib import Path
import sys
from typing import Any

from appsec_review.orchestration.topology import WAVE1_GRAPH, project_dependencies

SCHEMA = "appsec-review/restart-graph/1"
_CLAIM, _ORDER = "PythonDict", "Nothing"  # Dagster's names of the two types steps pass on


def never_part_of(enabled: Iterable[str], frozen_jobs: Iterable[str]) -> list[str]:
    """Jobs the run's frozen configuration doesn't know.

    An earlier restart may have run one of them since. Only Dagster's records tell; a job folder doesn't.
    """
    known = set(frozen_jobs)
    return [job for job in enabled if job not in known]


def frozen_job_ids(run_root: Path) -> set[str]:
    from appsec_review.runtime.configuration import configuration_snapshot

    return set(configuration_snapshot(run_root).document.get("jobs") or ())


def describe(config: Any, run_root: Path) -> dict[str, Any]:
    from appsec_review.orchestration.topology import graph_edges
    from appsec_review.runtime.artifacts import read_instance_status
    from appsec_review.runtime.configuration import candidate_configuration_changes, configuration_matches
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.selection import job_is_enabled

    registry = builtin_registry()
    registry.require_matches(config.jobs, surface="restart")
    edges = graph_edges()
    enabled = [job for job in edges if job_is_enabled(config, job)]
    refusal, stale = None, []
    try:
        candidate_configuration_changes(config, run_root)
        matches: dict[str, bool] = {}
        for job in edges:
            sha = (read_instance_status(run_root, job, "default") or {}).get("resolved_config_sha256")
            if isinstance(sha, str) and sha:
                if sha not in matches:
                    matches[sha] = configuration_matches(config, run_root, sha)
                if not matches[sha]:
                    stale.append(job)
    except (OSError, ValueError) as error:
        refusal = str(error)
    contracts = {job: registry.build(job) for job in enabled}
    return {
        "schema": SCHEMA,
        "edges": {job: list(parents) for job, parents in edges.items()},
        "enabled": enabled,
        "consumed": {job: list(contract.consumed_jobs) for job, contract in contracts.items()},
        "units": {job: {unit.unit_id: list(unit.dependencies) for unit in contract.units}
                  for job, contract in contracts.items()},
        "new": never_part_of(enabled, frozen_job_ids(run_root)),
        "configuration_refusal": refusal,
        "incompatible": stale,
    }


def _boundary(job: str, name: str) -> str:
    return f"{job.removeprefix('job_')}__{name}"


def begin_sources(dependencies: Mapping[str, Sequence[str]]) -> dict[str, list[str]]:
    """The steps each job's first step reads from."""
    return {_boundary(job, "begin"): sorted(_boundary(parent, "finalize") for parent in parents)
            for job, parents in dependencies.items()}


def plan_steps(units: Mapping[str, Mapping[str, Sequence[str]]],
               dependencies: Mapping[str, Sequence[str]]) -> dict[str, dict[str, list]]:
    """The steps Dagster will plan for the review graph, in the form of ``reexecute_run.snapshot_shape``."""
    def step(inputs: Iterable[tuple[str, str, str]], output: str) -> dict[str, list]:
        return {"inputs": sorted([name, kind, [[source, "result", None]]] for name, kind, source in inputs),
                "outputs": [["result", output, False]]}

    steps = {}
    for job, parents in dependencies.items():
        claim = ("claim", _CLAIM, _boundary(job, "begin"))
        names = {unit: unit.replace(".", "__") for unit in units[job]}
        steps[_boundary(job, "begin")] = step(
            ((f"upstream_{index}", _CLAIM, _boundary(parent, "finalize")) for index, parent in enumerate(parents)), _CLAIM)
        for unit, needs in units[job].items():
            steps[_boundary(job, names[unit])] = step(
                [claim, *((names[need], _ORDER, _boundary(job, names[need])) for need in needs)], _ORDER)
        steps[_boundary(job, "finalize")] = step(
            [claim, *((name, _ORDER, _boundary(job, name)) for name in names.values())], _CLAIM)
    steps[f"{WAVE1_GRAPH}__complete"] = step(
        ((job, _CLAIM, _boundary(job, "finalize")) for job in terminal_jobs(dependencies)), _CLAIM)
    return steps


def terminal_jobs(dependencies: Mapping[str, Sequence[str]]) -> set[str]:
    """Jobs nothing depends on. The review's last step waits for each of them."""
    return dependencies.keys() - {parent for parents in dependencies.values() for parent in parents}


def without(edges: Mapping[str, Sequence[str]], enabled: Iterable[str], left_out: Iterable[str]) -> dict[str, list[str]]:
    """Step sources of the graph as it would be if the left-out jobs didn't exist.

    Unlike a disabled job, a job that doesn't exist passes nothing on to its readers.
    """
    gone = set(left_out)
    rest = {job: [parent for parent in parents if parent not in gone] for job, parents in edges.items() if job not in gone}
    return begin_sources(project_dependencies(rest, set(enabled) - gone))


def main(argument: str) -> int:
    from appsec_review.config import load_config

    request = json.loads(argument)
    config = load_config(Path(request["root"]) / "appsec-review.toml", _use_cbmc_env=False, **request["selection"])
    print(json.dumps(describe(config, Path(request["run_root"]))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
