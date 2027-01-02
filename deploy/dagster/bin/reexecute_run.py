"""Guarded native Dagster parent re-execution; never a whole-graph fallback."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import pickle
import re
import sys


SCHEMA = "appsec-review/parent-reexecution-plan/1"
BINDING_SCHEMA = "appsec-review/immutable-run-binding/1"
_JOB_RE = re.compile(r"job_[a-z0-9_]+")
_PIN_RE = re.compile(r"(?:attempt_[0-9]{4,}|[0-9a-f]{64})")


def selected_steps(dependencies: dict[str, set[str]], job_id: str, *,
                   additional_jobs: list[str] | tuple[str, ...] = (),
                   from_steps: list[str] | tuple[str, ...] = ()) -> list[str]:
    if not isinstance(additional_jobs, (list, tuple)):
        raise ValueError("additional restart boundaries must be a list of jobs")
    if not isinstance(from_steps, (list, tuple)):
        raise ValueError("step restart boundaries must be a list of step keys")
    roots = [job_id, *additional_jobs]
    if (any(not isinstance(root, str) or not re.fullmatch(r"job_[a-z][a-z0-9_]*", root)
            for root in roots) or len(set(roots)) != len(roots)):
        raise ValueError("restart boundary must name a distinct registered job")
    if any(not isinstance(step, str) or not step for step in from_steps) or len(set(from_steps)) != len(from_steps):
        raise ValueError("step restart boundaries must name distinct step keys")
    selected = set()
    for idx, root in enumerate(roots):
        prefix = root.removeprefix("job_") + "__"
        steps = {key for key in dependencies if key.startswith(prefix)}
        if prefix + "begin" not in steps or prefix + "finalize" not in steps:
            raise ValueError("restart boundary is absent from the parent execution plan")
        if idx == 0 and from_steps:
            for step in from_steps:
                if step not in steps or step == prefix + "begin":
                    raise ValueError(f"step restart boundary must be a non-begin step of {job_id}: {step}")
            selected.update(from_steps)
        else:
            selected.update(steps)
    if any(not parents <= dependencies.keys() for parents in dependencies.values()):
        raise ValueError("execution plan contains unknown dependencies")
    while True:
        added = {key for key, parents in dependencies.items() if parents & selected} - selected
        if not added:
            break
        selected.update(added)
    primary_prefix = job_id.removeprefix("job_") + "__"
    if primary_prefix + "finalize" not in selected:
        raise ValueError("step restart selection must reach job finalize")
    return sorted(selected)


def snapshot_shape(snapshot) -> dict:
    return {
        step.key: {
            "inputs": sorted(
                (item.name, item.dagster_type_key,
                 sorted((handle.step_key, handle.output_name, handle.mapping_key)
                        for handle in item.upstream_output_handles))
                for item in step.inputs),
            "outputs": sorted((item.name, item.dagster_type_key, item.properties.is_dynamic)
                              for item in step.outputs),
        }
        for step in snapshot.steps
    }


def waits_for_more(key: str, parent: dict, current: dict, selected: set[str]) -> bool:
    """Whether a kept step only gained inputs that carry no data, each from a step kept from the parent run.

    The step isn't executed, so such an input changes nothing for this run.
    """
    if key in selected or key not in parent or key not in current:
        return False
    old, new = parent[key], current[key]
    gained = [item for item in new["inputs"] if item not in old["inputs"]]
    return (bool(gained) and old["outputs"] == new["outputs"]
            and all(item in new["inputs"] for item in old["inputs"])
            and all(kind == "Nothing" and handle[0] in parent and handle[0] in current and handle[0] not in selected
                    for _name, kind, handles in gained for handle in handles))


def changed_steps(parent: dict, current: dict, selected: set[str], *, left_out: tuple[str, ...] | list[str] = (),
                  without_left_out: dict[str, list[str]] | None = None) -> list[str]:
    """Steps that differ between the parent's plan and the current one, all of which must run again.

    A kept step must be the same in both plans, except that it may also wait for other kept steps (see
    ``waits_for_more``). A step missing from the current plan is accepted only when its whole job runs
    again, because nothing of that job is kept. ``left_out`` names new jobs that
    this restart doesn't run: their own steps are not compared, and a kept job's first step may differ
    only if the parent's read exactly the steps ``without_left_out`` lists, the graph without those jobs.
    """
    absent = {job.removeprefix("job_") for job in left_out}
    before = without_left_out or {}

    def sources(step: dict) -> list:
        return sorted(handle[0] for _name, _type, handles in step["inputs"] for handle in handles)

    def only_left_out(key: str) -> bool:
        if not absent or key not in before or key not in parent or key not in current:
            return False
        old, new = parent[key], current[key]
        return (sources(old) == sorted(before[key]) and old["outputs"] == new["outputs"]
                and len({kind for step in (old, new) for _name, kind, _handles in step["inputs"]}) <= 1)

    changed = sorted(key for key in parent.keys() | current.keys()
                     if parent.get(key) != current.get(key)
                     and (key in selected or not waits_for_more(key, parent, current, selected) and (key.split("__", 1)[0] not in absent and not only_left_out(key))))
    kept = [key for key in changed
            if key not in selected and (key in current or key.split("__", 1)[0] + "__begin" not in selected)]
    if kept:
        shown = ", ".join(kept[:10]) + (f" and {len(kept) - 10} more" if len(kept) > 10 else "")
        raise ValueError(f"execution graph or I/O types changed in steps that would not run again: {shown}; "
                         "inspect a new dependency plan")
    return changed


def retained_outputs(instance, snapshot, selected: set[str], known_state) -> list[dict]:
    handles = {
        handle for step in snapshot.steps if step.key in selected
        for item in step.inputs if item.dagster_type_key != "Nothing"
        for handle in item.upstream_output_handles if handle.step_key not in selected
    }
    storage = Path(instance.storage_directory())
    outputs = []
    for handle in sorted(handles, key=lambda item: (item.step_key, item.output_name)):
        if handle.mapping_key is not None:
            raise ValueError("mapped parent outputs require a separate re-execution plan")
        state = known_state.parent_state
        while state is not None and handle not in state.produced_outputs:
            state = state.parent_state
        if state is None:
            raise ValueError(f"parent has no committed output for {handle.step_key}/{handle.output_name}")
        path = storage / state.run_id / handle.step_key / handle.output_name
        if (not path.is_file() or path.is_symlink()
                or not path.resolve().is_relative_to(storage.resolve())):
            raise ValueError(f"retained parent output is unavailable: {handle.step_key}/{handle.output_name}")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        outputs.append({
            "run_id": state.run_id, "step_key": handle.step_key, "output_name": handle.output_name,
            "sha256": digest, "size_bytes": path.stat().st_size,
        })
    return outputs


def canonical(value) -> bytes:
    from appsec_review.storage import canonical_json
    return canonical_json(value)


class ParentContextReader(pickle.Unpickler):
    def find_class(self, module, name):
        raise ValueError("retained parent context must contain primitive data, not Python objects")


def retained_handoff_pins(instance, outputs: list[dict], run_root: Path) -> dict[str, str]:
    from appsec_review.runtime.artifacts import completed_instances, read_instance_status

    pins: dict[str, str] = {}
    for output in outputs:
        path = Path(instance.storage_directory()) / output["run_id"] / output["step_key"] / output["output_name"]
        with path.open("rb") as stream:
            payload = stream.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024 or hashlib.sha256(payload).hexdigest() != output["sha256"]:
            raise ValueError("retained parent context changed or exceeds its metadata bound")
        value = ParentContextReader(io.BytesIO(payload)).load()
        if not isinstance(value, dict) or value.get("run_id") != run_root.name:
            raise ValueError("retained parent context belongs to another application run")
        supplied = (
            value["completed_attempts"]
            if "completed_attempts" in value
            else value.get("completed_handoffs", value.get("handoffs", {}))
        )
        if not isinstance(supplied, dict):
            raise ValueError("retained parent handoffs are not a mapping")
        for producer, pin in supplied.items():
            if (not isinstance(producer, str) or not _JOB_RE.fullmatch(producer)
                    or not isinstance(pin, str) or not _PIN_RE.fullmatch(pin)):
                raise ValueError("retained parent handoff identity is invalid")
            if producer in pins and pins[producer] != pin:
                raise ValueError(f"retained parent contexts disagree about {producer}")
            pins[producer] = pin
    for producer, pin in sorted(pins.items()):
        instances = completed_instances(run_root, producer)
        if not instances:
            raise ValueError(f"retained upstream job has no sealed current publication: {producer}")
        default_status = read_instance_status(run_root, producer, "default")
        if default_status is None:
            raise ValueError(f"retained upstream job lacks default current status: {producer}")
        if pin.startswith("attempt_") and default_status.get("attempt_id") != pin:
            raise ValueError(
                f"retained upstream attempt mismatch for {producer}: "
                f"{default_status.get('attempt_id')} != {pin}"
            )
    return dict(sorted(pins.items()))


def current_run_binding(run_root: Path, retained_handoffs: dict[str, str]) -> dict:
    from appsec_review.runtime.artifacts import read_instance_status
    from appsec_review.runtime.configuration import configuration_snapshot
    from appsec_review.runtime.release import read_document

    snapshot = configuration_snapshot(run_root)
    release_shas: set[str] = set()
    config_shas: set[str] = set()
    target_fps: set[str] = set()
    for producer in sorted(retained_handoffs):
        status = read_instance_status(run_root, producer, "default")
        if status is None:
            raise ValueError(f"retained upstream job lacks default current status: {producer}")
        cfg_sha = status.get("resolved_config_sha256")
        if isinstance(cfg_sha, str) and cfg_sha:
            config_shas.add(cfg_sha)
        fp_val = status.get("source_fingerprint")
        if isinstance(fp_val, str) and fp_val and fp_val != "none":
            target_fps.add(fp_val)
        claim_path = run_root / "jobs" / producer / "default" / "current" / "claim.json"
        if claim_path.is_file():
            claim = read_document(claim_path, limit=1024 * 1024)
            rel_sha = claim.get("implementation", {}).get("release", {}).get("sha256")
            if isinstance(rel_sha, str) and rel_sha:
                release_shas.add(rel_sha)
    if len(target_fps) > 1:
        raise ValueError("retained upstream producers disagree on target snapshot")
    return {
        "schema": BINDING_SCHEMA,
        "run_id": run_root.name,
        "base_resolved_config_sha256": snapshot.sha256,
        "retained_config_sha256s": sorted(config_shas),
        "retained_release_sha256s": sorted(release_shas),
        "target_fingerprint": next(iter(target_fps), "none"),
    }


def scoped_source_repair(config, root, roots: list[str], selected: list[str], all_steps: set[str],
                         release: dict, binding: dict, retained_handoffs: dict[str, str],
                         left_out: list[str] | tuple[str, ...] = ()):
    from appsec_review.jobs.cataloging import source_fingerprint
    from appsec_review.orchestration.topology import enabled_wave1_dependencies
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.runtime.configuration import configuration_matches
    from appsec_review.runtime.launch import configured_target
    from appsec_review.runtime import job_is_enabled
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.repair import PLAN_SCHEMA, transitive_descendants

    for cfg_sha in binding["retained_config_sha256s"]:
        if not configuration_matches(config, root, cfg_sha):
            raise ValueError("candidate configuration is incompatible with retained upstream outputs")
    registry = builtin_registry()
    all_ids = set(registry.job_ids())
    enabled_ids = {job_id for job_id in all_ids if job_is_enabled(config, job_id)}
    full_deps = enabled_wave1_dependencies(enabled_ids, all_ids)
    if full_deps is None:
        raise ValueError("registered wave1 topology is unavailable")
    active_jobs = [job_id for job_id in full_deps if job_id.removeprefix("job_") + "__begin" in all_steps]
    active_set = set(active_jobs)
    active_deps = {
        job_id: tuple(parent for parent in full_deps[job_id] if parent in active_set)
        for job_id in active_jobs
    }
    selected_set = set(selected)
    selected_jobs = [
        job_id for job_id in active_jobs
        if job_id.removeprefix("job_") + "__begin" in selected_set
        or job_id.removeprefix("job_") + "__finalize" in selected_set
    ]
    if not selected_jobs:
        raise ValueError("parent re-execution selects no registered application jobs")
    selected_job_set = set(selected_jobs)
    for root_job in roots:
        if root_job not in active_deps:
            raise ValueError(f"restart boundary is absent from enabled topology: {root_job}")
        desc = set(transitive_descendants(root_job, active_deps))
        if not desc <= selected_job_set:
            raise ValueError("parent step selection omits topological descendants of restart boundary")
    for job_id in active_jobs:
        if job_id in selected_job_set or job_id in left_out:
            continue
        if job_id not in retained_handoffs or not completed_instances(root, job_id):
            raise ValueError(f"upstream job outside restart selection is incomplete: {job_id}")
    target = configured_target(config.runtime.repository_root, config.target_acquisition.targets_dir)
    if target is None:
        raise ValueError("parent re-execution requires the original target")
    fp = source_fingerprint(target)
    if binding["target_fingerprint"] not in {"none", fp}:
        raise ValueError("target source tree changed since retained upstream jobs executed")
    same_release = binding["retained_release_sha256s"] == [release["sha256"]]
    same_config = config.resolved_sha256 == binding["base_resolved_config_sha256"]
    if same_release and same_config:
        return None, active_deps, target
    decisions = [{"job_id": job_id, "decision": "REEXECUTE"} for job_id in selected_jobs]
    repair_body = {
        "schema": PLAN_SCHEMA,
        "run_id": root.name,
        "from_job": roots[0],
        "additional_jobs": list(roots[1:]),
        "decisions": decisions,
        "release_sha256": release["sha256"],
        "prior_release_sha256s": binding["retained_release_sha256s"],
        "resolved_config_sha256": config.resolved_sha256,
        "source_fingerprint": fp,
    }
    source_repair = {**repair_body, "plan_sha256": hashlib.sha256(canonical(repair_body)).hexdigest()}
    return source_repair, active_deps, target


def container_command(container_id: str, request: dict) -> list[str]:
    return ["exec", container_id, "python", "-c", Path(__file__).read_text(encoding="utf-8"),
            json.dumps(request, sort_keys=True)]


def left_out_graph(config, root: Path, left_out: list[str], roots: list[str],
                   dispatched: set[str]) -> dict[str, list[str]]:
    """Step sources of the graph without the new jobs a restart leaves out; refuses any other job.

    ``dispatched`` are the steps that the parent and the runs it continues were started with.
    """
    if not left_out:
        return {}
    from appsec_review.orchestration.restart_graph import frozen_job_ids, never_part_of, without
    from appsec_review.orchestration.topology import graph_edges
    from appsec_review.runtime import job_is_enabled

    edges = graph_edges()
    enabled = [job_id for job_id in edges if job_is_enabled(config, job_id)]
    new = {job_id for job_id in never_part_of(enabled, frozen_job_ids(root))
           if job_id.removeprefix("job_") + "__begin" not in dispatched}
    refused = set(left_out) - new | set(left_out) & set(roots)
    if refused or len(set(left_out)) != len(left_out):
        raise ValueError("only a job that is new to this run can be left out: " + ", ".join(sorted(refused or left_out)))
    return without(edges, enabled, left_out)


def continued_run_config(run_config, prior_policy: dict | None, safety: dict | None) -> dict:
    """The parent's configuration; a first-error run gets the policy of the restart, for its own Dagster UUID."""
    if (prior_policy is None) != (safety is None):
        raise ValueError("a restart keeps the run's first-error mode; it neither adds nor drops it")
    value = json.loads(json.dumps(run_config))
    if safety is not None:
        value.setdefault("execution", {}).setdefault("config", {})["safety"] = safety
    return value


def execute_request(request: dict) -> dict:
    from dagster import DagsterInstance, DagsterRunStatus, RunsFilter
    from dagster._core.execution.plan.state import KnownExecutionState
    from dagster._core.storage.tags import PARENT_RUN_ID_TAG, ROOT_RUN_ID_TAG
    from dagster._core.workspace.context import WorkspaceProcessContext
    from dagster._core.workspace.load_target import WorkspaceFileTarget
    from filelock import FileLock
    from appsec_review.config import load_config
    from appsec_review.config.run_selection import RunConfigurations
    from appsec_review.runtime.configuration import (
        candidate_configuration_changes,
        persist_configuration_revision,
    )
    from appsec_review.config.collection import check_collection_binding
    from appsec_review.runtime import execution_safety
    from appsec_review.runtime.release import load_release
    from appsec_review.runtime.repair import (
        code_server_worker_status,
        prepare_topological_restart,
        stopped_reasons,
    )
    from appsec_review.storage import RunStore
    import os

    if request["action"] not in {"preview", "launch"}:
        raise ValueError("unsupported re-execution action")
    config = load_config(os.environ.get("APPSEC_REVIEW_CONFIG", "appsec-review.toml"))
    config = RunConfigurations(config).for_tags(request["tags"])
    if config.collection_only:
        raise ValueError("collection requires a fresh run; re-execution is refused")
    root = RunStore(config.runtime.runs_dir).resolve(request["application_run_id"])
    prior_policy = execution_safety.run_policy(root)
    if prior_policy is not None:
        alive = execution_safety.surviving_processes(config.runtime.metadata_dir, prior_policy)
        if alive:
            raise ValueError(f"processes of the stopped first-error run still work: {alive}")
    candidate_configuration_changes(config, root)
    release = load_release(config.runtime.repository_root)
    if release is None:
        raise ValueError("parent re-execution requires a measured implementation release")
    reasons = stopped_reasons(config, root)
    if reasons:
        raise ValueError("re-execution requires verified stopped workers: " + "; ".join(reasons))

    roots = [request["from_job"], *request.get("additional_jobs", ())]
    left_out = list(request.get("left_out_jobs") or ())
    from appsec_review.storage.validation import validation_scope
    with validation_scope(root), DagsterInstance.get() as instance, WorkspaceProcessContext(
            instance, WorkspaceFileTarget(paths=["/opt/dagster/home/workspace.yaml"])) as workspace:
        verified_dispatches = []
        dispatches = instance.get_runs(filters=RunsFilter(tags={"appsec/application_run_id": root.name}))
        for prior in dispatches:
            if not prior.is_finished:
                raise ValueError(f"application dispatch is still active: {prior.run_id}")
            launcher = instance.run_launcher
            if launcher.supports_check_run_worker_health:
                worker_status = launcher.check_run_worker_health(prior).status.value
            elif type(launcher).__name__ == "DefaultRunLauncher":
                worker_status = code_server_worker_status(prior)
            else:
                raise ValueError("launcher cannot verify stopped parent workers")
            if worker_status not in {"SUCCESS", "NOT_FOUND"}:
                raise ValueError(f"dispatch worker stop is uncertain: {prior.run_id}: {worker_status}")
            verified_dispatches.append(prior.run_id)
        parent = instance.get_run_by_id(request["parent_run_id"])
        if (parent is None or not parent.is_finished or parent.job_name != "wave1_review"
                or parent.tags.get("appsec/application_run_id") != root.name):
            raise ValueError("parent must be a terminal wave1 dispatch of this application run")
        for name in ("appsec/profile", "appsec/overlay", "appsec/compiler_target", "appsec/no_build", "appsec/cbmc",
                     "appsec/esbmc"):
            if parent.tags.get(name) != request["tags"].get(name):
                raise ValueError(f"parent re-execution cannot change {name}")
        if parent.run_config.get("resources", {}).get("io_manager"):
            raise ValueError("custom parent I/O configuration is not supported by this recovery path")
        first = parent.tags.get(ROOT_RUN_ID_TAG) or parent.run_id
        dispatched: set[str] = set()
        for prior in dispatches if left_out else ():
            if first in (prior.run_id, prior.tags.get(ROOT_RUN_ID_TAG)) and prior.execution_plan_snapshot_id:
                dispatched.update(prior.step_keys_to_execute or instance.get_execution_plan_snapshot(
                    prior.execution_plan_snapshot_id).step_keys_to_execute)
        without_left_out = left_out_graph(config, root, left_out, roots, dispatched)
        request_context = workspace.create_request_context()
        origin = parent.remote_job_origin.repository_origin
        location = request_context.get_code_location(origin.code_location_origin.location_name)
        remote_job = location.get_repository(origin.repository_name).get_full_job(parent.job_name)
        old = instance.get_execution_plan_snapshot(parent.execution_plan_snapshot_id)
        full = location.get_execution_plan(
            remote_job, parent.run_config, step_keys_to_execute=None, known_state=None, instance=instance)
        current = full.execution_plan_snapshot
        shape = snapshot_shape(current)
        dependencies = {
            step.key: {handle.step_key for item in step.inputs for handle in item.upstream_output_handles}
            for step in current.steps
        }
        from_steps = list(request.get("from_steps") or ())
        selected = selected_steps(dependencies, request["from_job"],
                                  additional_jobs=request.get("additional_jobs", ()),
                                  from_steps=from_steps)
        changed = changed_steps(snapshot_shape(old), shape, set(selected), left_out=left_out,
                                without_left_out=without_left_out)
        stats = instance.get_run_step_stats(parent.run_id)
        outside_failures = [step.step_key for step in stats
                            if step.status.value == "FAILURE" and step.step_key in dependencies
                            and step.step_key not in selected]
        if outside_failures:
            raise ValueError("other failed steps are outside the requested boundary: " + ", ".join(outside_failures))
        known = KnownExecutionState.build_for_reexecution(instance, parent)
        outputs = retained_outputs(instance, current, set(selected), known)
        retained_attempt_root = None
        if from_steps:
            from appsec_review.runtime.artifacts import unit_step_dir
            primary_prefix = request["from_job"].removeprefix("job_") + "__"
            retained_job_steps = sorted(
                key for key in dependencies
                if key.startswith(primary_prefix) and key not in set(selected)
            )
            begin_outputs = [item for item in outputs if item["step_key"] == primary_prefix + "begin"]
            if len(begin_outputs) != 1:
                raise ValueError("step-level re-execution requires retained begin claim output")
            begin_path = (
                Path(instance.storage_directory())
                / begin_outputs[0]["run_id"]
                / begin_outputs[0]["step_key"]
                / begin_outputs[0]["output_name"]
            )
            begin_claim = ParentContextReader(io.BytesIO(begin_path.read_bytes())).load()
            if not isinstance(begin_claim, dict) or not isinstance(begin_claim.get("attempt_path"), str):
                raise ValueError("retained begin claim lacks attempt_path")
            retained_attempt_root = (root / begin_claim["attempt_path"]).resolve()
            if root.resolve() not in retained_attempt_root.parents or not (retained_attempt_root / "claim.json").is_file():
                raise ValueError("retained attempt directory or claim.json is missing")
            for step_key in retained_job_steps:
                if step_key == primary_prefix + "begin":
                    continue
                unit_id = step_key.removeprefix(primary_prefix).replace("__", ".")
                u_dir = unit_step_dir(retained_attempt_root, unit_id)
                st_file = u_dir / "status.json"
                res_file = u_dir / "result.json"
                if not st_file.is_file() or not res_file.is_file():
                    raise ValueError(f"retained unit {unit_id} is missing status.json or result.json")
                st_doc = json.loads(st_file.read_text(encoding="utf-8"))
                if st_doc.get("status") != "SUCCEEDED":
                    raise ValueError(f"retained unit {unit_id} is not SUCCEEDED: {st_doc.get('status')}")
                exp_sha = st_doc.get("result_sha256")
                if isinstance(exp_sha, str) and hashlib.sha256(res_file.read_bytes()).hexdigest() != exp_sha:
                    raise ValueError(f"retained unit {unit_id} result.json failed SHA-256 verification")
        if not outputs:
            raise ValueError("targeted recovery requires retained upstream outputs")
        known = known.update_for_step_selection(selected)
        subset = location.get_execution_plan(
            remote_job, parent.run_config, step_keys_to_execute=selected, known_state=known, instance=instance)
        pins = retained_handoff_pins(instance, outputs, root)
        binding = current_run_binding(root, pins)
        source_repair, active_deps, _target = scoped_source_repair(
            config, root, roots, selected, set(dependencies), release, binding, pins, left_out)
        plan = {
            "schema": SCHEMA, "application_run_id": root.name, "parent_run_id": parent.run_id,
            "root_run_id": parent.root_run_id or parent.run_id, "from_job": request["from_job"],
            "release_sha256": release["sha256"], "resolved_config_sha256": config.resolved_sha256,
            "binding_sha256": hashlib.sha256(canonical(binding)).hexdigest(),
            "graph_sha256": hashlib.sha256(canonical(shape)).hexdigest(),
            "step_keys": selected, "retained_outputs": outputs,
            "retained_handoffs": pins, "source_repair": source_repair,
            "retained_step_count": len(dependencies) - len(selected),
            "verified_dispatches": sorted(verified_dispatches),
        }
        if request.get("additional_jobs"):
            plan["additional_jobs"] = request["additional_jobs"]
        if left_out:
            plan["left_out_jobs"] = left_out
        if from_steps:
            plan["from_steps"] = from_steps
        if changed:
            plan["changed_steps"] = changed
        if prior_policy is not None:
            plan["continues_safety_policy"] = execution_safety.identity(prior_policy)
        plan["sha256"] = hashlib.sha256(canonical(plan)).hexdigest()
        if request["action"] == "preview":
            return plan
        if request["plan"] != plan:
            raise ValueError("parent re-execution plan changed; inspect it again before submission")
        run_config = continued_run_config(parent.run_config, prior_policy, request.get("safety"))
        with FileLock(root / "data" / "resume.lock"):
            check_collection_binding(root, config.collection_only, config.resolved_sha256)
            if config.resolved_sha256 != binding["base_resolved_config_sha256"]:
                persist_configuration_revision(config, root)
            if prior_policy is not None:
                execution_safety.continue_run(root, request["safety"])
            for root_job in roots:
                prepare_topological_restart(root, root_job, active_deps)
            if from_steps and retained_attempt_root is not None:
                primary_prefix = request["from_job"].removeprefix("job_") + "__"
                rerun_units = {
                    step_key.removeprefix(primary_prefix).replace("__", ".")
                    for step_key in selected
                    if step_key.startswith(primary_prefix)
                    and step_key not in {primary_prefix + "begin", primary_prefix + "finalize"}
                }
                gaps_path = retained_attempt_root / "gaps.jsonl"
                if gaps_path.is_file():
                    kept_lines: list[bytes] = []
                    for raw_line in gaps_path.read_bytes().splitlines(keepends=True):
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        row = json.loads(stripped.decode("utf-8"))
                        if row.get("unit_id") not in rerun_units:
                            kept_lines.append(raw_line if raw_line.endswith(b"\n") else raw_line + b"\n")
                    tmp_gaps = gaps_path.with_suffix(".jsonl.tmp")
                    tmp_gaps.write_bytes(b"".join(kept_lines))
                    tmp_gaps.replace(gaps_path)
                stale_status = retained_attempt_root / "status.json"
                if stale_status.is_file():
                    stale_status.unlink()
            try:
                from appsec_review.observability.monitor_inputs import record_graph_selection
                selected_set = set(selected)
                selected_job_ids = sorted(
                    job_id for job_id in active_deps
                    if job_id.removeprefix("job_") + "__begin" in selected_set
                    or job_id.removeprefix("job_") + "__finalize" in selected_set
                )
                selected_job_set = set(selected_job_ids)
                monitor_jobs = {
                    job_id: tuple(p for p in active_deps[job_id] if p in selected_job_set)
                    for job_id in selected_job_ids
                }
                partial_jobs = [
                    job_id for job_id in selected_job_ids
                    if not ({k for k in dependencies if k.startswith(job_id.removeprefix("job_") + "__")} <= selected_set)
                ]
                record_graph_selection(
                    config,
                    root,
                    monitor_jobs,
                    dagster_run_id=request["dagster_run_id"],
                    partial_jobs=partial_jobs,
                )
            except Exception:  # noqa: BLE001
                pass
        tags = {
            **remote_job.tags,
            **request["tags"],
            "appsec/restart_from_job": request["from_job"],
            PARENT_RUN_ID_TAG: plan["parent_run_id"],
            ROOT_RUN_ID_TAG: plan["root_run_id"],
        }
        run = instance.create_run(
            job_name=parent.job_name, run_id=request["dagster_run_id"], run_config=run_config,
            resolved_op_selection=parent.resolved_op_selection, step_keys_to_execute=selected,
            status=DagsterRunStatus.NOT_STARTED, tags=tags,
            root_run_id=plan["root_run_id"], parent_run_id=parent.run_id,
            job_snapshot=remote_job.job_snapshot, execution_plan_snapshot=subset.execution_plan_snapshot,
            parent_job_snapshot=remote_job.parent_job_snapshot, op_selection=parent.op_selection,
            asset_selection=remote_job.asset_selection, asset_check_selection=remote_job.asset_check_selection,
            remote_job_origin=remote_job.get_remote_origin(), job_code_origin=remote_job.get_python_origin(),
            asset_graph=request_context.asset_graph,
        )
        instance.submit_run(run.run_id, request_context)
        return {"dagster_run_id": run.run_id, "plan_sha256": plan["sha256"]}


if __name__ == "__main__":
    print(json.dumps(execute_request(json.loads(sys.argv[1])), sort_keys=True))
