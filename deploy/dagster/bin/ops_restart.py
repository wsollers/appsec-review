"""``review-restart``: restart one application run after a fix, keeping the jobs that already finished.

One command for the procedure in docs/operations/recovery-repair.md, "Targeted parent re-execution":
stop, wait for Dagster's error-state run, optionally update the checkout, work out the restart roots,
reload, reconcile the old submission, check the launch, launch, and wait until the new run is started.
Every step is the existing guarded function, and the state is read again each time, so the same command
can be run again after a failure.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from itertools import islice
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
from uuid import uuid4

STEPS = 9
RECEIPT_SCHEMA = "appsec-review/review-restart/1"
ERROR_STATE_JOB = "wave1_error_state"
SOURCE_RUN_TAG = "appsec/source_dagster_run_id"
ROOT_RUN_TAG = "dagster/root_run_id"
# The canceled/failure sensors launch the error-state run about a minute after a run ends.
SENSOR_WINDOW_SECONDS = 180.0
EXPENSIVE_BUILDS = ("job_project_build", "job_language_build")
NOT_FINISHED = "not finished in this run"
NAMED = "named by --rerun-job"
PLACEHOLDER = "finished with placeholder output only (--keep-degraded keeps it)"
FAILED_STEP = "one of its steps failed in the parent run"
NEW_JOB = "new in this version, runs for the first time"
# What reading a version's review graph and configuration needs from the repository.
GRAPH_SOURCES = ("src", "profiles", "rules", "pipeline", "docs/schemas", "deploy/dagster", "appsec-review.toml")
# The event log's records of an error that became a gap of a finished job. The second one is only in logs of
# older versions: a review lane that fails now stops the review.
RETRY_EVENT, LANE_EVENT = "EXECUTION_RETRY_OUTCOME", "INFERENCE_REVIEW_LANE_FAILED"
UNHANDLED_ERROR = "unit_exception"  # the other fault types are memory faults and killed workers
# A lane rebuilt after a fault, which has its own retry event, and a memory fault: no error in the code.
NOT_AN_ERROR = ("RetryFaultSalvaged", "MemoryError")
LOG_BYTES = 1 << 30  # the newest part of the event log that is read
LINE_BYTES = 1 << 20
GAPS_READ = 10_000
CHAIN_RUNS = 200  # the longest chain of re-executions that is followed


# -- which jobs run again -------------------------------------------------------------------------
@dataclass(frozen=True)
class RestartPlan:
    kept: tuple[str, ...]
    roots: tuple[str, ...]
    rerun: dict[str, str]  # every job that runs again, with the reason
    sealed_rerun: tuple[str, ...]  # finished jobs among them
    uncovered: tuple[str, ...]
    new: tuple[str, ...] = ()  # jobs among them that this version added
    left_out: tuple[str, ...] = ()  # jobs this version added that nothing here needs


def plan_restart(dependencies: Mapping[str, Sequence[str]], sealed: Iterable[str],
                 reasons: Mapping[str, str]) -> RestartPlan:
    """The smallest set of roots whose descendants cover every job that must run again.

    ``dependencies`` holds exactly the parent plan's jobs. A job must run again when it is not sealed or
    when ``reasons`` names it.
    """
    from appsec_review.runtime.repair import transitive_descendants

    finished = set(sealed) & dependencies.keys()
    seeds = {job: reasons.get(job, NOT_FINISHED) for job in dependencies if job in reasons or job not in finished}
    below = {job: set(transitive_descendants(job, dependencies)) - {job} for job in seeds}
    roots = tuple(job for job in seeds if not any(job in below[other] for other in seeds))
    selected = set(roots).union(*(below[root] for root in roots))
    rerun = {}
    for job in dependencies:
        if job in seeds:
            rerun[job] = seeds[job]
        elif job in selected:
            rerun[job] = f"finished, but it depends on {next(root for root in roots if job in below[root])}"
    return RestartPlan(kept=tuple(job for job in dependencies if job not in rerun), roots=roots, rerun=rerun,
                       sealed_rerun=tuple(job for job in rerun if job in finished),
                       uncovered=tuple(job for job in rerun if job not in selected))


def plan_with_new_jobs(graph: Mapping, known: Iterable[str], sealed: Iterable[str], reasons: Mapping[str, str],
                       named: Iterable[str]) -> RestartPlan:
    """``plan_restart`` over the parent's jobs plus the new jobs that something in it needs.

    A new job runs when it is named, when a job that runs again reads it or waits for it, or when nothing
    depends on it, because the review's last step waits for every such job. The others stay out.
    """
    from appsec_review.orchestration.topology import project_dependencies
    from appsec_review.orchestration.restart_graph import terminal_jobs

    edges, enabled = graph["edges"], set(graph["enabled"])
    known, new = set(known) & enabled, [job for job in graph["new"] if job not in set(known)]
    whole = project_dependencies(edges, enabled)
    last, chosen = terminal_jobs(whole), {job for job in new if job in set(named)}
    while True:
        dependencies = project_dependencies(edges, known | chosen)
        plan = plan_restart(dependencies, set(sealed) - chosen, {**reasons, **dict.fromkeys(chosen, NEW_JOB)})
        needed = {parent for job in plan.rerun for parent in (*edges[job], *whole[job])} | (last if plan.rerun else set())
        more = {job for job in new if job in needed} - chosen
        if not more:
            return replace(plan, new=tuple(job for job in new if job in chosen),
                           left_out=tuple(job for job in new if job not in chosen))
        chosen |= more


def plan_job_ids(step_keys: Iterable[str]) -> set[str]:
    """Jobs a Dagster plan can restart from: both boundary steps exist (a disabled job has neither)."""
    keys = set(step_keys)
    return {"job_" + key.removesuffix("__begin") for key in keys
            if key.endswith("__begin") and key.removesuffix("__begin") + "__finalize" in keys}


def attempt_result(attempt: Path) -> dict | None:
    try:
        result = json.loads((attempt / "result.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return result if isinstance(result, dict) else None


def degraded_state(instances: Iterable[tuple[str, Path, dict]]) -> str | None:
    """``placeholder`` when a job published only synthesized artifacts, ``partial`` when some are real."""
    degraded = real = False
    for _name, attempt, status in instances:
        if status.get("terminal_status") != "COMPLETED_WITH_GAPS":
            real = True
            continue
        result = attempt_result(attempt)
        if result is not None:
            synthesized = set(result.get("synthesized_artifacts") or ())
            if result.get("degraded_after_retry_fault") is not True or not synthesized:
                real = True
                continue
            published = set(status.get("published_artifacts") or ()) or {
                item.name for item in (attempt / "out").glob("*") if item.is_dir()}
            degraded = True
            real = real or bool(published - synthesized)
        else:
            files = [item for item in (attempt / "out").rglob("*") if item.is_file()]
            marked = [item for item in files if item.name.startswith("degraded-")]
            degraded = degraded or bool(marked)
            real = real or len(marked) != len(files) or not files
    if not degraded:
        return None
    return "partial" if real else "placeholder"


def fault_events(run_root: Path) -> tuple[list[dict], bool]:
    """The event log's records of faults that became gaps, and whether the whole log was read."""
    found: list[dict] = []
    try:
        stream = (run_root / "data" / "logs" / "pipeline.jsonl").open("rb")
    except OSError:
        return found, False
    names = (RETRY_EVENT.encode(), LANE_EVENT.encode())
    with stream:
        size = os.fstat(stream.fileno()).st_size
        left = min(size, LOG_BYTES)
        stream.seek(size - left)
        while left > 0 and (line := stream.readline(min(left, LINE_BYTES))):
            left -= len(line)
            if any(name in line for name in names):
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and isinstance(record.get("details"), dict):
                    found.append(record)
    return found, size <= LOG_BYTES


def recorded_gap(attempts: Iterable[Path], unit_id: str) -> str | None:
    """The gap that the fault guard recorded for this unit."""
    from appsec_review.runtime.artifacts import iter_instance_gaps

    for attempt in attempts:
        try:
            for gap in islice(iter_instance_gaps(attempt), GAPS_READ):
                if gap.unit_id == unit_id and "after retry fault: attempt_1(" in gap.reason:
                    return gap.reason
        except (OSError, ValueError, LookupError):
            continue
    return None


def error_gaps(run_root: Path, kept: Mapping[str, Iterable[tuple[str, Path, dict]]]
               ) -> tuple[list[tuple[str, str]], list[str], bool]:
    """Gaps of kept jobs that an unexpected error caused, degraded jobs whose cause the log does not hold, and
    whether the whole log was read. The fault type in the log decides, not the wording of a gap."""
    attempts: dict[tuple[str, str], list[Path]] = {}
    for job, instances in kept.items():
        for _name, attempt, status in instances:
            if status.get("terminal_status") == "COMPLETED_WITH_GAPS":
                attempts.setdefault((job, attempt.name), []).append(attempt)
    if not attempts:
        return [], [], True
    events, complete = fault_events(run_root)
    explained, rows = set(), {}
    for event in events:
        key, details = (event.get("job_id"), event.get("attempt_id")), event["details"]
        if key not in attempts:
            continue
        if event.get("event_type") == LANE_EVENT:
            lane, error = details.get("lane"), details.get("error_type")
            if error not in NOT_AN_ERROR:
                rows[key, f"lane {lane}"] = f"the review lane {lane} failed: {error}"
        elif event.get("event_type") == RETRY_EVENT and details.get("outcome") == "FAULTED_AGAIN":
            explained.add(key)
            if details.get("fault_type") == UNHANDLED_ERROR:
                unit = str(details.get("unit_id"))
                rows[key, unit] = recorded_gap(attempts[key], unit) or f"{unit}: {details.get('error_summary')}"
    unknown = [job for (job, name), paths in attempts.items() if (job, name) not in explained
               and any((attempt_result(path) or {}).get("degraded_after_retry_fault") is True for path in paths)]
    return [(key[0], " ".join(text.split())) for (key, _unit), text in rows.items()], unknown, complete


# -- the parent run's steps -------------------------------------------------------------------------
def stored_steps(job: Mapping) -> dict[str, dict[str, list]]:
    """The steps of a job as Dagster stored it, in the form of ``reexecute_run.snapshot_shape``.

    In the review graph every op is one step with one output. Anything else is refused, not guessed.
    """
    steps = {}
    for handle in job["solidHandles"]:
        op = handle["solid"]
        outputs = [[item["definition"]["name"], item["definition"]["type"]["key"], item["definition"]["isDynamic"]]
                   for item in op["outputs"]]
        if (handle["handleID"] != op["name"] or op["isDynamicMapped"] or len(outputs) != 1
                or outputs[0][0] != "result" or outputs[0][2]):
            raise ValueError(f"{handle['handleID']} is not a plain step")
        steps[op["name"]] = {"outputs": outputs, "inputs": sorted(
            [item["definition"]["name"], item["definition"]["type"]["key"],
             [[source, output, None] for source, output in sorted(
                 (origin["solid"]["name"], origin["definition"]["name"]) for origin in item["dependsOn"])]]
            for item in op["inputs"])}
    return steps


# -- one restart ----------------------------------------------------------------------------------
class Restart:
    def __init__(self, ops, args: argparse.Namespace) -> None:
        self.ops, self.args, self.run_id = ops, args, args.run_id
        self.run_root = ops.run_directory(args.run_id)
        self.receipts = ops.ROOT / "runs" / "metadata" / "review-restart" / args.run_id
        self.untouched = "Nothing was stopped or reloaded"  # what a refusal can still promise
        self.parent_steps: dict[str, dict] = {}
        self.graph_read: tuple[tuple, dict] | None = None  # what the last graph was read from, and the graph

    def refuse(self, message: str):
        raise self.ops.OpsError(message, self.ops.REFUSED)

    @contextmanager
    def step(self, number: int, name: str):
        self.ops.say(f"step {number}/{STEPS}: {name}")
        try:
            yield
        except (self.ops.OpsError, OSError, ValueError, LookupError, RuntimeError,
                subprocess.SubprocessError) as error:
            detail = f"missing {error}" if isinstance(error, LookupError) else error
            raise self.ops.OpsError(
                f"step {number}/{STEPS} ({name}) failed: {detail}\nNo later step ran. Fix the cause, then run the same "
                "review-restart command again; it continues from the current state.",
                getattr(error, "code", self.ops.FAILED)) from error

    def poll(self, check, what: str, seconds: float | None = None):
        """Call ``check`` until it returns a value; give up after the bound."""
        bound = self.args.wait if seconds is None else seconds
        deadline = time.monotonic() + bound
        while (value := check()) is None:
            if time.monotonic() >= deadline:
                raise self.ops.OpsError(f"after {bound:g} s, {what}")
            time.sleep(self.args.interval)
        return value

    # -- what Dagster and the run folder say
    def dispatches(self) -> list[dict]:
        """This application run's review dispatches, newest first (Dagster's listing order)."""
        return [run for run in self.ops.list_runs(self.args.url, 1000)
                if run["pipelineName"] == self.ops.JOB_NAME
                and self.ops.tag_map(run).get("appsec/application_run_id") == self.run_id]

    def choose_parent(self, dispatches: list[dict]) -> dict:
        wanted = self.args.parent_run_id
        parent = next((run for run in dispatches if wanted in (None, run["runId"])), None)
        if parent is None:
            raise self.ops.OpsError(
                f"Dagster run {wanted} is not a review dispatch of {self.run_id}" if wanted else
                f"Dagster records no review dispatch for application run {self.run_id}; start a review with "
                "review-start", self.ops.NOT_FOUND)
        return parent

    def parent_jobs(self, parent: dict, dispatches: list[dict]) -> set[str]:
        """Jobs in the parent's graph. Dagster lists only the selected steps of a re-execution, so the
        steps of the other runs in its re-execution chain are added."""
        def root_of(run: dict) -> str:
            return self.ops.tag_map(run).get(ROOT_RUN_TAG) or run["runId"]

        chain = dict.fromkeys([parent["runId"], root_of(parent), *(
            run["runId"] for run in dispatches if root_of(run) == root_of(parent))])
        keys: set[str] = set()
        for uuid in chain:
            value = self.ops.graphql(self.args.url, self.ops.PLAN_QUERY, {"runId": uuid})["runOrError"]
            keys.update(item["key"] for item in (value.get("executionPlan") or {}).get("steps") or [])
        jobs = plan_job_ids(keys)
        if not jobs:
            self.refuse(f"Dagster has no execution plan for parent run {parent['runId']}; pass another --parent-run-id")
        return jobs

    def plan(self, parent: dict, dispatches: list[dict], graph: dict) -> RestartPlan:
        """Work out and print what is kept and what runs again; refuse an unwanted rebuild."""
        from appsec_review.orchestration.topology import WAVE1_REQUIRED
        from appsec_review.runtime.artifacts import completed_instances

        say = self.ops.say
        in_parent = self.parent_jobs(parent, dispatches)
        if not WAVE1_REQUIRED <= in_parent:
            self.refuse(f"parent run {parent['runId']} does not contain the required review jobs; choose the run that "
                        "holds the whole graph with --parent-run-id")
        dependencies = [job for job in graph["enabled"] if job in in_parent]
        named = list(dict.fromkeys(self.args.rerun_job or []))
        absent = [job for job in named if job not in dependencies and job not in graph["new"]]
        if absent:
            self.refuse(f"--rerun-job {', '.join(absent)}: not in this run's Dagster graph (disabled when the run "
                        "started, or not a review job)")
        instances = {job: completed_instances(self.run_root, job) for job in dependencies}
        sealed = [job for job, items in instances.items() if any(name == "default" for name, _path, _status in items)]
        degraded = {job: degraded_state(instances[job]) for job in sealed}
        failed = {"job_" + step["stepKey"].split("__")[0] for step in parent.get("stepStats") or []
                  if step.get("status") == "FAILURE"}
        reasons = {job: FAILED_STEP for job in sealed if job in failed}
        if not self.args.keep_degraded:
            reasons.update({job: PLACEHOLDER for job in sealed if degraded[job] == "placeholder"})
        reasons.update(dict.fromkeys((job for job in named if job in dependencies), NAMED))
        plan = plan_with_new_jobs(graph, dependencies, sealed, reasons, named)

        def names(items: Iterable[str]) -> str:
            return ", ".join(items) or "-"

        say(f"  kept, already finished ({len(plan.kept)}): {names(plan.kept)}")
        say(f"  restart from ({len(plan.roots)}): {names(plan.roots)}")
        say(f"  run again ({len(plan.rerun)}):" + ("" if plan.rerun else " -"))
        for job, reason in plan.rerun.items():
            say(f"    {job}  {reason}")
        say(f"  finished jobs that run again ({len(plan.sealed_rerun)}): {names(plan.sealed_rerun)}")
        say(f"  not reached from a restart job ({len(plan.uncovered)}): {names(plan.uncovered)}")
        weak = [job for job in plan.kept if degraded.get(job)]
        if weak:
            say(f"  kept although degraded ({len(weak)}): {names(weak)} (add --rerun-job <job> to run one again)")
        errors, unknown, complete = error_gaps(self.run_root, {job: instances[job] for job in plan.kept})
        if errors:
            say(f"  kept with a gap from an unexpected internal error ({len(errors)}); if the fix concerns it, run the job again:")
            for job, text in errors:
                say(f"    --rerun-job {job}  {text}")
        if unknown:
            say(f"  kept although degraded, and the event log does not hold the cause ({len(unknown)}): {names(unknown)}")
        if not complete:
            say(f"  the event log is missing or longer than {LOG_BYTES >> 20} MiB (only its end was read): a gap from an "
                "unexpected internal error may not be listed")
        if plan.left_out:
            say(f"  new in this version, but nothing that runs here needs them, so left out ({len(plan.left_out)}): "
                f"{names(plan.left_out)} (add --rerun-job <job> to run one)")
        outside = sorted(graph["edges"].keys() - set(dependencies) - set(graph["new"]))
        if outside:
            say(f"  not in this run's graph, so not restarted ({len(outside)}): {names(outside)}")
        if plan.uncovered:
            self.refuse("the restart jobs do not reach every job that must run again")
        builds = [job for job in plan.sealed_rerun if job in EXPENSIVE_BUILDS]
        if builds and not self.args.allow_rebuild:
            self.refuse(f"this restart would repeat the finished build job(s) {names(builds)}; add --allow-rebuild to "
                        "accept that cost")
        return plan

    # -- does the launch fit the parent run? (everything here only reads)
    @contextmanager
    def version_to_run(self):
        """The commit this restart will run and a tree holding it: the checkout, or with --update a scratch copy."""
        self.require_clean_checkout()
        before = self.head()
        if not self.args.update:
            yield before, self.ops.ROOT
            return
        for command in (("fetch", "origin"), ("rev-parse", "origin/main"),
                        ("merge-base", "--is-ancestor", before, "origin/main")):
            result = self.git(*command)
            if result.returncode != 0:
                detail = self.ops.redact(result.stderr or result.stdout, 800).strip() or "origin/main is not ahead of it"
                self.refuse(f"--update cannot bring this checkout to origin/main: git {command[0]} failed: {detail}. "
                            + self.untouched)
            if command[0] == "rev-parse":
                after = result.stdout.strip()
        if after == before:
            yield before, self.ops.ROOT
            return
        scratch = self.receipts / f"checked-{after[:12]}-{uuid4().hex[:8]}"
        try:
            tree = scratch / "tree"
            tree.mkdir(parents=True)
            sources = [*GRAPH_SOURCES]
            if self.git("cat-file", "-e", f"{after}:test/acceptance").returncode == 0:
                sources.append("test/acceptance")
            result = self.git("archive", "--format=tar", "-o", str(scratch / "tree.tar"), after, "--", *sources)
            if result.returncode != 0:
                self.refuse(f"cannot read {after[:12]} to check it: {self.ops.redact(result.stderr, 800)}. "
                            + self.untouched)
            with tarfile.open(scratch / "tree.tar") as archive:
                archive.extractall(tree, filter="data")
            yield after, tree
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
            for folder in (self.receipts, self.receipts.parent):
                try:
                    folder.rmdir()
                except OSError:
                    break

    def host_file(self, value: str, tree: Path) -> str:
        """A container path of the checkout as a host path; an untracked file is copied into a scratch tree."""
        root = self.ops.CONTAINER_ROOT + "/"
        relative = value.removeprefix(root)
        if value.startswith("/") and not value.startswith(root):
            return value
        source, target = self.ops.ROOT / relative, tree / relative
        if tree != self.ops.ROOT and source.is_file() and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        return str(target)

    def read_graph(self, tree: Path, options: list[str], code) -> dict:
        """The review graph and configuration this restart would run with, read by that version's own code.

        That takes minutes on a slow disk, so the answer is used again while everything it came from is the same.
        """
        ops = self.ops

        def option(flag: str) -> str | None:
            return options[options.index(flag) + 1] if flag in options else None

        manifest = json.loads((self.run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
        recorded = manifest.get("selection") or {}
        overlay = option("--overlay")
        checkers = {}
        for name, (variable, _) in ops.CHECKERS.items():
            choice = True if f"--{name}" in options else False if f"--no-{name}" in options else recorded.get(name)
            checkers[name] = ops.parse_switch_setting(variable, code.settings.get(variable)) if choice is None else choice
        if checkers["esbmc"] is None:
            del checkers["esbmc"]  # a version from before this checker doesn't know the name
        exclusions = ops.running_value(code, ops.EXCLUSIONS_VARIABLE)
        request = {"root": str(tree), "run_root": str(self.run_root), "selection": {
            "profile": option("--profile"), "compiler_target": option("--compiler-target"),
            "overlay": "" if overlay in (None, ops.NO_OVERLAY) else self.host_file(
                f"{ops.CONTAINER_ACCEPTANCE}/{overlay}", tree),
            "exclusions": self.host_file(exclusions, tree) if exclusions else "",
            "no_build": "--no-build" in options or recorded.get("no_build") is True, **checkers}}
        environment = {**os.environ, ops.PRODUCT_VARIABLE: ops.running_value(code, ops.PRODUCT_VARIABLE),
                       "PYTHONDONTWRITEBYTECODE": "1"}
        if (tree / "src").is_dir():
            environment["PYTHONPATH"] = str(tree / "src")
        pins = Path(environment.get("APPSEC_REVIEW_HOST_PINS") or ops.DEPLOYMENT / "host-pins.toml")
        environment["APPSEC_REVIEW_HOST_PINS"] = str(pins if pins.is_absolute() else ops.ROOT / pins)
        key = self.graph_key(request, environment["APPSEC_REVIEW_HOST_PINS"])
        if self.graph_read is not None and self.graph_read[0] == key:
            return self.graph_read[1]
        result = subprocess.run([sys.executable, "-m", "appsec_review.orchestration.restart_graph", json.dumps(request)],
                                cwd=tree, env=environment, text=True, capture_output=True, check=False, timeout=600,
                                stdin=subprocess.DEVNULL)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines() or ["no output"]
            self.refuse("cannot work out this version's review graph and configuration for the run: "
                        f"{ops.redact(detail[-1], 800)}. {self.untouched}")
        self.graph_read = (key, json.loads(result.stdout.strip().splitlines()[-1]))
        return self.graph_read[1]

    def graph_key(self, request: dict, pins: str) -> tuple:
        """Everything ``read_graph`` answers from: the sources, the settings and what the run has recorded."""
        from appsec_review.runtime.artifacts import read_instance_status

        def stamp(path: Path) -> tuple | None:
            try:
                found = path.stat()
            except OSError:
                return None
            return found.st_mtime_ns, found.st_ctime_ns, found.st_size, found.st_ino

        selection = request["selection"]
        files = [Path(name) for name in (pins, selection["overlay"], selection["exclusions"]) if name]
        files += sorted((self.run_root / "data/configuration").rglob("*"))
        jobs = sorted(path.name for path in (self.run_root / "jobs").glob("job_*"))
        return (json.dumps(request), self.head(), self.git("status", "--porcelain", "--untracked-files=no").stdout,
                tuple((str(path), stamp(path)) for path in files),
                tuple((job, (read_instance_status(self.run_root, job, "default") or {}).get("resolved_config_sha256"))
                      for job in jobs))

    def ask_dagster(self, query: str, variables: dict, field: str, kind: str) -> dict:
        """One record from Dagster's storage, read through its webserver.

        Never through a command in a container: after a change of the checkout, no Python starts there
        until the reload has signed the sources.
        """
        try:
            value = self.ops.graphql(self.args.url, query, variables)[field]
            if value["__typename"] != kind:
                raise ValueError(value.get("message") or value["__typename"])
            return value
        except (self.ops.OpsError, ValueError, LookupError, TypeError) as error:
            self.refuse(f"cannot read the steps of the parent run from Dagster: {self.ops.redact(str(error), 800)}. "
                        f"{self.untouched}")

    def chain_run(self, uuid: str) -> dict:
        return self.ask_dagster(self.ops.CHAIN_RUN_QUERY, {"runId": uuid}, "runOrError", "Run")

    def read_parent_steps(self, run: dict) -> dict:
        """Every step of the parent's version. It can't change, so it is read once."""
        snapshot = run["pipelineSnapshotId"]
        if snapshot not in self.parent_steps:
            job = self.ask_dagster(self.ops.JOB_SNAPSHOT_QUERY, {"snapshotId": snapshot}, "pipelineSnapshotOrError",
                                   "PipelineSnapshot")
            try:
                if job["name"] != self.ops.JOB_NAME:
                    raise ValueError(f"it is a run of {job['name']}")
                self.parent_steps[snapshot] = stored_steps(job)
            except (ValueError, LookupError, TypeError) as error:
                self.refuse(f"cannot compare the steps of parent run {run['runId']}: {error}. {self.untouched}")
        return self.parent_steps[snapshot]

    def not_produced(self, run: dict, needed: set[str]) -> list[str]:
        """The steps among ``needed`` that neither the parent nor a run it continues has finished."""
        missing, seen = set(needed), set()
        while True:
            seen.add(run["runId"])
            missing -= {step["stepKey"] for step in run["stepStats"] if step["status"] == "SUCCESS"}
            if not missing or run["parentRunId"] is None:
                return sorted(missing)
            if run["parentRunId"] in seen or len(seen) == CHAIN_RUNS:
                self.refuse(f"the parent run continues more than {CHAIN_RUNS} runs, or itself. {self.untouched}")
            run = self.chain_run(run["parentRunId"])

    def check_fit(self, parent: dict, plan: RestartPlan, graph: dict) -> set[str]:
        """What the launch check would refuse, found before anything is stopped or reloaded; the steps that run again."""
        import reexecute_run
        from appsec_review.orchestration.restart_graph import plan_steps, without
        from appsec_review.orchestration.topology import project_dependencies

        advice = self.untouched + ". "
        if graph["configuration_refusal"]:
            self.refuse(f"this version's configuration cannot be used for the run: {graph['configuration_refusal']}. "
                        + self.untouched)
        stale = [job for job in plan.kept if job in graph["incompatible"]]
        if stale:
            self.refuse(f"finished job(s) {', '.join(stale)} used settings that this version changed in a way that "
                        f"affects their results. {advice}Add --rerun-job for each to run it again")
        run = self.chain_run(parent["runId"])
        steps = self.read_parent_steps(run)
        current = plan_steps(graph["units"], project_dependencies(graph["edges"], set(graph["enabled"])))
        inputs = {key: {source for _name, _kind, handles in step["inputs"] for source, _output, _mapping in handles}
                  for key, step in current.items()}
        selected = set(reexecute_run.selected_steps(inputs, plan.roots[0], additional_jobs=list(plan.roots[1:])))
        try:
            reexecute_run.changed_steps(steps, current, selected, left_out=plan.left_out,
                                        without_left_out=without(graph["edges"], graph["enabled"], plan.left_out))
        except ValueError as error:
            self.refuse(f"{error}. {advice}Name the job of each step with --rerun-job to run it again")
        missing = self.not_produced(run, {source for key in selected for _name, kind, handles in current[key]["inputs"]
                                          if kind != "Nothing" for source, _output, _mapping in handles
                                          if source not in selected})
        if missing:
            self.refuse(f"Dagster holds no result of {', '.join(missing)}, which the steps that run again read. {advice}"
                        "Name the job of each step with --rerun-job to run it again")
        self.ops.say(f"  checked: {len(selected)} of {len(current)} steps run again; the other steps and the "
                     "configuration fit the parent run")
        return selected

    # -- how to launch
    def recorded_target(self, dispatches: list[dict]) -> str | None:
        import review_run

        directory = review_run.submission_directory(self.ops.ROOT)
        for run in dispatches:
            for path in (directory / "active.json", directory / f"{run['runId']}.json"):
                try:
                    record = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not isinstance(record, dict) or record.get("dagster_run_id") != run["runId"]:
                    continue
                target = (record.get("identity") or {}).get("target")
                if isinstance(target, str):
                    return target
        return None

    def start_options(self, parent: dict, dispatches: list[dict], code) -> list[str]:
        """review-start options that repeat the parent's configuration; a mismatch refuses before the stop."""
        ops, args, tags = self.ops, self.args, self.ops.tag_map(parent)
        profile, overlay = ops.recorded_selection(self.run_id)
        profile = tags.get(ops.PROFILE_TAG) or profile
        overlay = tags.get(ops.OVERLAY_TAG) or (None if overlay is None else overlay or ops.NO_OVERLAY)
        compiler = tags.get(ops.COMPILER_TARGET_TAG)
        requested_overlay = None if args.overlay is None else ops.resolve_overlay(args.overlay) or ops.NO_OVERLAY
        for flag, requested, recorded in (("--profile", args.profile, profile), ("--overlay", requested_overlay, overlay),
                                          ("--compiler-target", args.compiler_target, compiler)):
            if requested is not None and recorded is not None and requested != recorded:
                self.refuse(f"{flag} {requested} differs from the parent run's {recorded}; a restart keeps the parent's "
                            "configuration. Start a fresh review to change it.")
        profile, overlay = args.profile or profile, requested_overlay or overlay
        compiler = args.compiler_target or compiler
        for flag, value in (("--profile", profile), ("--overlay", overlay)):
            if value is None:
                self.refuse(f"the parent run records no {flag.removeprefix('--')}; pass {flag}")
        if profile not in ops.PROFILES:
            self.refuse(f"the parent run's profile {profile!r} is not known to this checkout")
        running = ops.running_value(code, ops.PROFILE_VARIABLE)
        if ops.provider_family(profile) != ops.provider_family(running):
            self.refuse(f"the stack runs profile {running}, whose model provider differs from the run's {profile}; run "
                        f"scripts/stack-restart.sh --profile {profile} once no run is active")
        target, actual = args.target or self.recorded_target(dispatches), ops.running_value(code, ops.TARGET_VARIABLE)
        if target is not None and actual and ops.resolve_target(target) != actual:
            self.refuse(f"the stack is set up for target {actual}, not {ops.resolve_target(target)}; run "
                        "scripts/stack-restart.sh --target <value> once no run is active")
        options = ["--profile", profile, "--overlay", overlay.removeprefix(ops.CONTAINER_ACCEPTANCE + "/")]
        options += ["--target", target] if target and actual else []
        options += ["--compiler-target", compiler] if compiler else []
        options += ["--no-build"] if tags.get(ops.NO_BUILD_TAG) in {"true", "1"} else []
        for name, (_, tag) in ops.CHECKERS.items():
            options += {"true": [f"--{name}"], "false": [f"--no-{name}"]}.get(tags.get(tag, ""), [])
        return options + (["--no-probe"] if args.no_probe else [])

    def check_submission(self, dispatches: list[dict]) -> dict | None:
        """This run's submission record that still blocks a launch; another run's record refuses."""
        import review_run

        record = review_run.read_submission(self.ops.ROOT)
        if record is None or record["state"] == "RECONCILED":
            return None
        uuid = record["dagster_run_id"]
        if uuid not in {run["runId"] for run in dispatches}:
            self.refuse(f"submission {uuid} is {record['state']} and Dagster does not list it as a dispatch of "
                        f"{self.run_id}, so a launch would be refused. Look for that exact run in Dagster. When it has "
                        f"ended: python deploy/dagster/bin/review_run.py reconcile --run-id {uuid} --url "
                        f"{record['identity'].get('url')}")
        return record

    # -- steps
    def git(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.ops.ROOT), *arguments], text=True, capture_output=True, check=False,
                              stdin=subprocess.DEVNULL, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, timeout=600)

    def head(self) -> str:
        result = self.git("rev-parse", "HEAD")
        if result.returncode != 0:
            raise self.ops.OpsError(f"git rev-parse HEAD failed: {self.ops.redact(result.stderr)}")
        return result.stdout.strip()

    def require_clean_checkout(self) -> None:
        status = self.git("status", "--porcelain", "--untracked-files=no")
        if status.returncode != 0:
            raise self.ops.OpsError(f"git status failed: {self.ops.redact(status.stderr)}")
        if status.stdout.strip():
            self.refuse("the checkout has uncommitted changes to tracked files; commit or stash them first:\n"
                        + status.stdout.rstrip())

    def update(self, commit: str) -> bool:
        """Fast-forward to the commit that was checked before the stop; true when the checkout moved."""
        self.require_clean_checkout()
        before = self.head()
        if before != commit:
            self.ops.say(f"+ git merge --ff-only {commit}")
            result = self.git("merge", "--ff-only", commit)
            if result.returncode != 0:
                raise self.ops.OpsError(f"git merge failed: {self.ops.redact(result.stderr or result.stdout, 800)}")
        after = self.head()
        self.ops.say(f"  {before[:12]} -> {after[:12]}" if after != before else f"  already at {after[:12]}")
        return after != before

    def stop(self, active: list[dict]) -> list[dict]:
        ops = self.ops
        if not active:
            ops.say("  already ended; nothing to stop")
        else:
            reason = self.args.reason or f"operator review-restart {self.run_id}"
            code = ops.terminate(argparse.Namespace(now=True, url=self.args.url, dry_run=False), active, reason)
            if code != 0:
                ops.say(f"  warning: the stop command returned {code}; checking the run itself")

        def ended() -> list[dict] | None:
            dispatches = self.dispatches()
            return None if ops.active_only(dispatches) else dispatches

        dispatches = self.poll(ended, "the run has still not ended")
        for run in dispatches:
            ops.say(f"  {ops.describe(run)}")
        return dispatches

    def wait_for_error_state(self, dispatches: list[dict]) -> None:
        """A reload orphans a running error-state run and the orphan then blocks the launch: let it finish."""
        ops, began, shown = self.ops, time.time(), None
        ended = {run["runId"]: run.get("endTime") or began for run in dispatches
                 if run["status"] in {"CANCELED", "FAILURE"}}

        def settled() -> bool | None:
            nonlocal shown
            errors = [run for run in ops.list_runs(self.args.url, 200) if run["pipelineName"] == ERROR_STATE_JOB]
            running = ops.active_only(errors)
            seen = {ops.tag_map(run).get(SOURCE_RUN_TAG) for run in errors}
            missing = [uuid for uuid, end in ended.items()
                       if uuid not in seen and time.time() < end + SENSOR_WINDOW_SECONDS]
            if not running and not missing:
                return True
            text = (f"waiting for {', '.join(run['runId'] for run in running)} to finish" if running else
                    f"waiting for the {ERROR_STATE_JOB} run of {', '.join(missing)} to appear")
            if text != shown:
                ops.say(f"  {text}")
                shown = text
            return None

        # Long enough for a late run to appear and then to finish.
        self.poll(settled, f"the {ERROR_STATE_JOB} run has still not finished (look at it in Dagster; end a stuck one "
                  "with scripts/review-stop-id.sh <uuid> --now)", self.args.wait + SENSOR_WINDOW_SECONDS)
        ops.say(f"  no {ERROR_STATE_JOB} run is active")

    def reload(self, options: list[str]) -> None:
        """Reload with the parent's selection: a plain reload would carry over whatever the stack runs now."""
        command = ["stack-restart", "--code-location-only", "--url", self.args.url]
        for flag in ("--profile", "--overlay", "--target"):
            if flag in options:
                command += [flag, options[options.index(flag) + 1]]
        parsed = self.ops.build_parser().parse_args(command)
        if self.ops.cmd_stack_restart(parsed) != 0:
            raise self.ops.OpsError("the stack is not healthy after the reload (see the checks above)")

    def review_start(self, options: list[str], *, dry_run: bool, dagster_run_id: str | None = None) -> None:
        command = ["review-start", *options, *(["--dry-run"] if dry_run else [])]
        self.ops.say("+ scripts/review-start.sh " + shlex.join(command[1:]))
        parsed = self.ops.build_parser().parse_args(command)
        parsed.dagster_run_id = dagster_run_id
        code = self.ops.cmd_review_start(parsed)
        if code != 0:
            raise self.ops.OpsError(f"review-start returned {code}", code)

    def save_receipt(self, path: Path, receipt: dict, state: str) -> None:
        import review_run

        receipt.update(state=state, updated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        path.parent.mkdir(parents=True, exist_ok=True)
        review_run.atomic_json(path, receipt)

    def unconfirmed(self, active: list[dict]) -> tuple[Path, dict] | None:
        """An earlier review-restart that launched a run which is still active but was never seen to start."""
        identifiers = {run["runId"] for run in active}
        for path in sorted(self.receipts.glob("*.json"), reverse=True):
            try:
                receipt = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if (isinstance(receipt, dict) and receipt.get("schema") == RECEIPT_SCHEMA
                    and receipt.get("state") != "STARTED" and receipt.get("dagster_run_id") in identifiers):
                return path, receipt
        return None

    def wait_started(self, path: Path, receipt: dict) -> int:
        ops, uuid = self.ops, receipt["dagster_run_id"]
        with self.step(9, "wait until the new run is started"):
            def started() -> str | None:
                status = ops.get_run(self.args.url, uuid)["status"]
                return status if status == "STARTED" or status in ops.TERMINAL else None

            status = self.poll(started, f"Dagster run {uuid} has still not started (it stays queued; the same command "
                               f"keeps waiting, scripts/review-stop-id.sh {uuid} --now ends it)")
            if status in ops.TERMINAL and status != "SUCCESS":
                self.save_receipt(path, receipt, status)
                raise ops.OpsError(f"the new Dagster run {uuid} already ended {status}; see its log in Dagster")
            self.save_receipt(path, receipt, "STARTED")
        ops.say(f"restarted {self.run_id}")
        ops.say(f"  old Dagster run: {receipt['parent_dagster_run_id']}")
        ops.say(f"  new Dagster run: {uuid} ({status})")
        ops.say(f"  receipt:         {path.relative_to(ops.ROOT).as_posix()}")
        return ops.OK

    def rerun_updated(self, parent: dict) -> int:
        """Continue in a fresh process: the update may have changed this command and the job contracts."""
        args = self.args
        command = [sys.executable, str(self.ops.BIN / "ops.py"), "review-restart", "--url", args.url,
                   "--run-id", self.run_id, "--parent-run-id", parent["runId"], "--wait", str(args.wait),
                   "--interval", str(args.interval)]
        for flag, value in (("--profile", args.profile), ("--overlay", args.overlay), ("--target", args.target),
                            ("--compiler-target", args.compiler_target), ("--reason", args.reason)):
            command += [flag, value] if value is not None else []
        for job in args.rerun_job or []:
            command += ["--rerun-job", job]
        for flag, enabled in (("--keep-degraded", args.keep_degraded), ("--allow-rebuild", args.allow_rebuild),
                              ("--no-probe", args.no_probe)):
            command += [flag] if enabled else []
        self.ops.say("the checkout changed; continuing with the updated command")
        self.ops.say("+ " + shlex.join(command))
        return subprocess.run(command, cwd=self.ops.ROOT, check=False).returncode

    def launch_options(self, options: list[str], parent: dict, plan: RestartPlan) -> list[str]:
        command = ["--url", self.args.url, *options, "--run-id", self.run_id, "--parent-run-id", parent["runId"]]
        for root in plan.roots:
            command += ["--restart-from-job", root]
        for job in plan.left_out:
            command += ["--left-out-job", job]
        return command

    def print_steps(self, active: list[dict], options: list[str], parent: dict, plan: RestartPlan,
                    commit: str) -> None:
        say, launch = self.ops.say, shlex.join(self.launch_options(options, parent, plan))
        say("dry run: the steps that would run:")
        say("  1. " + ("stop " + "; ".join(self.ops.describe(run) for run in active) if active else
                       "nothing to stop; the run has ended"))
        say(f"  2. wait for the {ERROR_STATE_JOB} run that follows a stopped or failed run")
        say("  3. " + (f"git merge --ff-only {commit} (origin/main, fetched and checked just now)" if self.args.update else
                       "keep the current checkout (--update brings it to origin/main)"))
        say("  4. work out and check the restart plan again")
        say("  5. reload the stack with the parent's profile, overlay and target")
        say("  6. reconcile the old run's submission")
        say(f"  7. + scripts/review-start.sh {launch} --dry-run")
        say(f"  8. + scripts/review-start.sh {launch} --id-wait 60")
        say("  9. wait until the new run is started")
        say("dry run: nothing changed")

    def run(self) -> int:
        ops, args, say = self.ops, self.args, self.ops.say
        project = ops.deployment_project()
        containers = ops.stack_containers(project)
        say(f"review-restart: application run {self.run_id}, project {project}" + (" (dry run)" if args.dry_run else ""))
        _webserver, code = ops.webserver_and_code(containers)
        ops.require_own_stack(containers)
        dispatches = self.dispatches()
        parent = self.choose_parent(dispatches)
        active = ops.active_only(dispatches)
        pending = self.unconfirmed(active)
        if pending:
            path, receipt = pending
            say(f"an earlier review-restart already launched {receipt['dagster_run_id']}; only its start is unconfirmed")
            if args.dry_run:
                say("dry run: would wait for that run to start; nothing changed")
                return ops.OK
            return self.wait_started(path, receipt)

        own = {run["runId"] for run in active}
        others = [run for run in ops.active_only(ops.list_runs(args.url))
                  if run["runId"] not in own and run["pipelineName"] != ERROR_STATE_JOB]
        if others:
            self.refuse("another run is active and a reload would break it: "
                        + "; ".join(ops.describe(run) for run in others))
        options = self.start_options(parent, dispatches, code)
        self.check_submission(dispatches)
        parent = {**parent, **ops.get_run(args.url, parent["runId"])}
        say(f"parent Dagster run: {ops.describe(parent)}")
        say("plan" + (" (as of now; a job that finishes before the stop is kept too):" if active else ":"))
        with self.version_to_run() as (commit, tree):
            graph = self.read_graph(tree, options, code)
        plan = self.plan(parent, dispatches, graph)
        if not plan.rerun:
            say("every job of this run has finished; nothing to restart (use --rerun-job <job> to repeat one)")
            return ops.OK
        selected = self.check_fit(parent, plan, graph)
        ops.guard_windows_codeql(code, options[1], ops.resolve_overlay(options[3]) or "", selected)
        if args.dry_run:
            self.print_steps(active, options, parent, plan, commit)
            return ops.OK
        return self.execute(parent, active, options, commit, code)

    def execute(self, parent: dict, active: list[dict], options: list[str], commit: str, code) -> int:
        import review_run

        ops, args, say = self.ops, self.args, self.ops.say
        with self.step(1, "stop the run"):
            dispatches = self.stop(active)
        with self.step(2, f"wait for the {ERROR_STATE_JOB} run"):
            self.wait_for_error_state(dispatches)
        with self.step(3, "update the checkout"):
            moved = False
            if args.update:
                ops.guard_active_runs(args.url, ops.stack_containers(ops.deployment_project()), False,
                                      "update the checkout")
                moved = self.update(commit)
            else:
                say("  not requested (--update)")
        if moved:
            return self.rerun_updated(parent)
        self.untouched = "Nothing was reloaded or launched"
        with self.step(4, "work out the restart plan"):
            parent = {**parent, **ops.get_run(args.url, parent["runId"])}
            graph = self.read_graph(ops.ROOT, options, code)
            plan = self.plan(parent, dispatches, graph)
            if plan.rerun:
                self.check_fit(parent, plan, graph)
        if not plan.rerun:
            say("every job finished before the stop; nothing to restart")
            return ops.OK
        with self.step(5, "reload the stack"):
            self.reload(options)
        with self.step(6, "reconcile the old submission"):
            record = self.check_submission(dispatches)
            if record is None:
                say("  no submission blocks the launch")
            else:
                review_run.reconcile_submission(record["dagster_run_id"], record["identity"]["url"])
        command = self.launch_options(options, parent, plan)
        with self.step(7, "check the launch"):
            self.review_start(command, dry_run=True)
        with self.step(8, "launch"):
            new_id, now = str(uuid4()), datetime.now(timezone.utc)
            path = self.receipts / f"{now:%Y%m%dT%H%M%S}Z-{new_id[:8]}.json"
            receipt = {"schema": RECEIPT_SCHEMA, "application_run_id": self.run_id,
                       "parent_dagster_run_id": parent["runId"], "parent_status": parent["status"],
                       "dagster_run_id": new_id, "checkout_commit": self.head(), "roots": list(plan.roots),
                       "kept": list(plan.kept), "rerun": plan.rerun, "new": list(plan.new),
                       "left_out": list(plan.left_out), "created_at": now.isoformat(timespec="seconds")}
            self.save_receipt(path, receipt, "LAUNCHING")
            self.review_start([*command, "--id-wait", "60"], dry_run=False, dagster_run_id=new_id)
            self.save_receipt(path, receipt, "SUBMITTED")
        return self.wait_started(path, receipt)


def run(args: argparse.Namespace, ops) -> int:
    if not ops.APP_RUN_ID.fullmatch(args.run_id):
        raise ops.OpsError(f"--run-id {args.run_id!r} is not an application run id like 2026-10-21-0007", ops.USAGE)
    if args.parent_run_id and not ops.DAGSTER_RUN_ID.fullmatch(args.parent_run_id):
        raise ops.OpsError("--parent-run-id must be a Dagster UUID", ops.USAGE)
    if args.wait < 0 or args.interval <= 0:
        raise ops.OpsError("--wait must not be negative and --interval must be positive", ops.USAGE)
    restart = Restart(ops, args)
    if not restart.run_root.is_dir():
        raise ops.OpsError(f"no application run {restart.run_root.relative_to(ops.ROOT).as_posix()} to restart",
                           ops.NOT_FOUND)
    if (ops.ROOT / "runs" / "metadata" / "stepwise" / args.run_id / "state.json").is_file():
        raise ops.OpsError(f"{args.run_id} is a stepwise walk: use deploy/dagster/bin/stepwise.py recover --app-run "
                           f"{args.run_id}", ops.REFUSED)
    try:
        return restart.run()
    except ops.OpsError:
        raise
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        raise ops.OpsError(f"review-restart refused: {error}", ops.REFUSED) from error


def register(commands, add, root: Path) -> None:
    ops = sys.modules[add.__module__]  # ops.py runs as __main__; a second import would have its own OpsError
    sub = add("review-restart", lambda args: run(args, ops),
              "Restart one application run after a fix, keeping its finished jobs.", dry_run=True)
    sub.description = (
        "Restart one application run after a fix, keeping its finished jobs. Stops the run if it is active, waits for "
        f"Dagster's {ERROR_STATE_JOB} run, optionally updates the checkout, works out which jobs must run again, "
        "reloads the stack, reconciles the old submission, checks the launch, launches a re-execution of the parent run "
        "and waits until it is started. The parent's profile, overlay, target and compiler target are used by default. "
        "Run the same command again after a failure: it continues from the current state.")
    sub.add_argument("--run-id", required=True, help="application run id (YYYY-MM-DD-NNNN); never guessed")
    sub.add_argument("--parent-run-id", help="Dagster run to restart from (default: this run's latest dispatch)")
    sub.add_argument("--rerun-job", action="append", metavar="JOB",
                     help="run this finished job again, with every job that depends on it, or run a job this version "
                          "added; repeatable")
    sub.add_argument("--keep-degraded", action="store_true",
                     help="keep finished jobs that hold only placeholder output (default: run them again)")
    sub.add_argument("--allow-rebuild", action="store_true",
                     help=f"allow a finished build job to run again ({', '.join(EXPENSIVE_BUILDS)})")
    sub.add_argument("--update", action="store_true",
                     help="after the stop, fast-forward this checkout to origin/main, checked before the stop "
                          "(default: use the checkout as it is)")
    sub.add_argument("--profile", choices=ops.PROFILES, help="only needed when the parent run records none")
    sub.add_argument("--overlay",
                     help="only needed when the parent run records none: a file under test/acceptance, or 'none'")
    sub.add_argument("--target", help="review target; must equal the running stack's (default: the recorded one)")
    sub.add_argument("--compiler-target", choices=("clang", "msvc"), help="default: the parent run's")
    sub.add_argument("--reason", help="recorded with the stop in runs/metadata/dagster-recovery")
    sub.add_argument("--no-probe", action="store_true", help="launch without the model login probe (see review-start)")
    sub.add_argument("--wait", type=float, default=600, metavar="SECONDS",
                     help="longest wait for the stop, the error-state run and the new run's start, each "
                          "(default %(default)s)")
    sub.add_argument("--interval", type=float, default=5, help="poll seconds (default %(default)s)")
