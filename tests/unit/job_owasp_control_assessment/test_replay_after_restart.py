"""A limited attempt and a full one of the same run: every question already paid for is answered from it."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager, suppress
from copy import deepcopy
from dataclasses import replace
import errno
import json
import os

import pytest

from appsec_review.guidance import compose as guidance
from appsec_review.inference import ModelResult, recording
from appsec_review.inference.errors import ProviderError, process_limit_error
from appsec_review.jobs.job_owasp_control_assessment import build_job, job as job_module
from appsec_review.jobs.job_owasp_control_assessment.job import _questions
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA
from appsec_review.owasp_workbench.batching import without_location
from appsec_review.owasp_workbench.engine import package_identity
from appsec_review.owasp_workbench.compiled_branches import load as load_branches
from appsec_review.owasp_workbench.recorded_expansions import load
from appsec_review.owasp_workbench.standards import load_catalogs
from appsec_review.reporting import owasp_batches
from appsec_review.runtime import capacity, oom_guard
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.runner import JobRunner
from tests.guarded_step import Calls
from tests.unit.job_owasp_control_assessment.support import (
    ROOT, ScriptedAssessment, _base_app_config, accepted_fixture, context_for,
)

builtin_registry()  # the index fixture needs every job module; importing them takes longer than the test
_base_app_config()
JOB = "job_owasp_control_assessment"
CAP = 1
STORE = """#include <sqlite3.h>
#include <string>
int remove(sqlite3 *db, const std::string &name) {
  std::string sql = "DELETE FROM users WHERE name = '" + name + "'";
  return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
}
"""


class Provider(ScriptedAssessment):
    """Every role looks something up first, and the assessor's next answer has to be repaired."""

    def __call__(self, request, **options):
        final = super().__call__(request, **options)
        if not request.transcript:
            reference = next(iter(request.task_input["evidence"].values()))["reference"]
            return ModelResult({"schema": TURN_SCHEMA, "action": "retrieve", "requests": [
                {name: reference[name] for name in ("source_identity", "locator")}]})
        if request.role == "control_assessor" and not request.repair_errors:
            return ModelResult({"schema": TURN_SCHEMA, "action": "final", "results": []})
        return final

    def asked(self) -> dict[str, list[tuple[str, int, bool]]]:
        batches: dict[str, list[tuple[str, int, bool]]] = {}
        for call in self.calls:
            batches.setdefault(call.cell_id.split(":")[1], []).append(
                (call.role, len(call.transcript), bool(call.repair_errors)))
        return batches


@pytest.fixture
def linked(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    # Fixed worker counts: measuring the host before every task is slow and differs per machine.
    monkeypatch.setattr(capacity, "dispatcher", lambda: None)
    # The catalogs and the guidance registry are read-only files of the repository; one reading of them serves every
    # step of every attempt.
    registry = guidance.load_registry(ROOT)
    fresh = deepcopy(registry)
    monkeypatch.setattr(guidance, "load_registry", lambda _root: registry)
    catalogs = {}
    monkeypatch.setattr(job_module, "load_catalogs", lambda root, sources: (
        catalogs.get(repr(sources)) or catalogs.setdefault(repr(sources), load_catalogs(root, sources))))
    yield accepted_fixture(tmp_path, facets="native-network-service", extra_files={
        "store/store.cpp": ("C++", STORE),
        "store/CMakeLists.txt": ("CMake", "add_library(store store.cpp)\n"),
        "native/CMakeLists.txt": ("CMake", "add_executable(server src/main.cpp)\ntarget_link_libraries(server store)\n"),
        "native/src/main.cpp": ("C++", "int main(int argc, char **argv) {\n  return argc;\n}\n"),
    }, extra_components={"component:0003": ("store", "store/CMakeLists.txt")})
    assert registry == fresh, "a step changed the shared registry"


def started(fixture, provider, **changes):
    settings = context_for(fixture, changes=changes).config
    base = _base_app_config()
    config = replace(base, runtime=replace(base.runtime, runs_dir=fixture.runs_dir), jobs={**base.jobs, JOB: settings})
    job, runner = build_job(infer=provider), JobRunner(config)
    return job, runner, runner.begin_attempt(job, run_id=fixture.run_id, trigger="manual_rerun")


def attempt(fixture, provider, *, last="publication.publish_handoff", **changes):
    job, runner, claim = started(fixture, provider, **changes)
    units = [unit.unit_id for unit in job.units]
    return {unit: runner.execute_or_reuse_unit(job, claim, unit) for unit in units[:units.index(last) + 1]}


@pytest.mark.parametrize("named", (False, True))
def test_a_full_attempt_pays_only_for_the_batches_that_the_limited_one_left(linked, monkeypatch, named):
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    limit = {"max_batches": CAP}
    if named:
        packages = attempt(linked, Provider(), last="batching.build_packages")["batching.build_packages"]["packages"]
        limit = {"only_batches": [max(batch_id for batch_id, values in packages.items() if _questions(values))]}
    capped, uncapped = Provider(), Provider()

    first = attempt(linked, capped, last="join.deterministic_join", **limit)
    # The review after the full attempt is the same for both limits, so only one of them pays for it.
    second = attempt(linked, uncapped, last="validation.cell_04" if named else "join.deterministic_join")

    paid, new = capped.asked(), uncapped.asked()
    assert (list(paid) == limit["only_batches"] if named else len(paid) == CAP) and new and not set(paid) & set(new)
    steps = [("control_assessor", 0, False), ("control_assessor", 2, False), ("control_assessor", 2, True),
             ("independent_reviewer", 0, False), ("independent_reviewer", 2, False)]
    assert all(sorted(asked) == steps for asked in paid.values())
    assert all(sorted(asked) == (steps[:3] if named else steps) for asked in new.values())

    def answered(outputs):
        return {row["row_id"]: (row["control_status"], row["verification_status"], row["evidence_used"])
                for row in outputs["join.deterministic_join"]["joined"]["results"] if row["worker_attempt_count"]}

    packages, joined = first["batching.build_packages"], first["join.deterministic_join"]["joined"]["results"]
    assert packages["limited_run"] == {
        "setting": next(iter(limit)), "batches_run": list(paid), "batches_not_run": len(new)}
    assert packages["questions_not_run"] > 0 and second["batching.build_packages"]["limited_run"] is None
    unasked = {package["row_id"] for batch_id in new for package in packages["packages"][batch_id]}
    left = [row for row in joined if row["row_id"] in unasked]
    assert {(row["execution_completion"], row["control_status"], row["lead_eligible"]) for row in left} == {
        ("not_dispatched", "cannot_verify", False)}
    reason = "batch not launched: " + ("not in only_batches" if named else "max_batches cap")
    assert all(any(gap.startswith(reason) for gap in row["gaps"]) for row in left)
    if named:
        return

    before, after = answered(first), answered(second)
    assert before and before.items() <= after.items() and len(after) > len(before)


def test_a_step_that_fails_twice_stops_the_job_and_its_restart_pays_only_for_what_is_missing(linked, monkeypatch):
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    for name, value in ((oom_guard.OOM_WORKER_START_METHOD_ENV, "fork"),
                        (oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05"),
                        (oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")):
        monkeypatch.setenv(name, value)
    jobs = linked.run_root / "jobs"

    def finished():
        return {str(path.parent.relative_to(jobs)): os.readlink(path) for path in jobs.glob("*/*/current")}

    sealed, paid, new = finished(), Provider(), Provider()
    job, runner, claim = started(linked, paid)
    units = [unit.unit_id for unit in job.units]
    faulty = units.index("verification.cell_01")
    for unit in units[:faulty]:
        runner.execute_unit(job, claim, unit)

    def no_thread(*_args):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(job_module, "_part_pool", no_thread)
        with pytest.raises(oom_guard.JobStoppedByFaultError, match="cell_01 failed twice.*can't start new thread"):
            runner.execute_unit(job, claim, units[faulty], oom_guard=True)
    runner.fail_attempt(job, claim, RuntimeError("stopped"))
    assert paid.calls and sealed and finished() == sealed

    stopped = claim["attempt_id"]
    job, runner, claim = started(linked, new)
    assert claim["attempt_id"] > stopped
    for unit in units:
        runner.execute_unit(job, claim, unit)
    runner.finalize_attempt(job, claim)
    assert {call.role for call in paid.calls} == {"control_assessor"}
    assert {call.role for call in new.calls} == {"independent_reviewer"}
    assert finished() == {**sealed, f"{JOB}/default": claim["attempt_id"]}


@pytest.mark.parametrize("cause", ["passing fault", "lasting fault", "refused answer"])
def test_only_a_system_fault_in_a_batch_stops_the_job(linked, tmp_path, monkeypatch, cause):
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    for name, value in ((oom_guard.OOM_WORKER_START_METHOD_ENV, "fork"),
                        (oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05"),
                        (oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")):
        monkeypatch.setenv(name, value)
    paid, hit, healed, first = Calls(tmp_path / "paid"), Calls(tmp_path / "hit"), tmp_path / "healed", tmp_path / "first"

    def is_first(batch):
        """The batches run side by side, so only one may write its name."""
        with suppress(FileExistsError), first.open("x", encoding="utf-8") as stream:
            stream.write(batch)
        return first.read_text(encoding="utf-8") == batch

    class Failing(Provider):
        """The first batch that has looked something up gets no further answer."""

        def __call__(self, request, **options):
            batch = request.cell_id.split(":")[1]
            if request.transcript and not healed.exists() and is_first(batch):
                times = hit.add(batch)
                if cause == "refused answer":
                    raise ProviderError("The model declined", code="content_filter")
                if times == 1 or cause == "lasting fault":
                    raise process_limit_error()
            paid.add(recording.request_key(request)[0])
            return super().__call__(request, **options)

    def whole():
        job, runner, claim = started(linked, Failing())
        outputs = {}
        try:
            for unit in (unit.unit_id for unit in job.units):
                outputs[unit] = runner.execute_unit(job, claim, unit, oom_guard=unit.startswith("validation."))
        except oom_guard.JobStoppedByFaultError as stop:
            runner.fail_attempt(job, claim, stop)
            return None
        runner.finalize_attempt(job, claim)
        return outputs["join.deterministic_join"]["joined"]["results"]

    current = linked.run_root / "jobs" / JOB / "default" / "current"
    rows = whole()
    assert (rows is None) == (cause == "lasting fault") and current.exists() == (rows is not None)
    if rows is None:
        assert len(hit.all()) == 2
        healed.touch()
        rows = whole()
    gaps = [gap for row in rows for gap in row["gaps"] if "ProviderError" in gap or "declined" in gap]
    assert bool(gaps) == (cause == "refused answer")
    if cause != "refused answer":
        assert len(paid.all()) == len(set(paid.all())), "a paid answer was asked for again"


@pytest.mark.parametrize("role", ["control_assessor", "independent_reviewer"])
def test_a_lookup_that_fails_through_the_machine_runs_the_step_again_and_pays_nothing_twice(
        linked, monkeypatch, tmp_path, role):
    """The model isn't told that the source can't be read, which would cost a further answer without it."""
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    monkeypatch.setenv(oom_guard.OOM_WORKER_START_METHOD_ENV, "fork")
    monkeypatch.setenv(oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05")
    monkeypatch.setenv(oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")
    asked, marker = tmp_path / "asked", tmp_path / "failed.marker"

    class Counted(Provider):
        def __call__(self, request, **options):
            with asked.open("a", encoding="utf-8") as stream:  # The steps run in processes of their own.
                stream.write(f"{request.cell_id} {request.role} {len(request.transcript)} {bool(request.repair_errors)}\n")
            return super().__call__(request, **options)

    real = assessment.retrieval_caller

    @contextmanager
    def caller(**names):
        with real(**names):
            if names["role"] == role and not marker.exists():
                marker.touch()
                raise OSError(errno.EMFILE, "too many open files")
            yield

    monkeypatch.setattr(assessment, "retrieval_caller", caller)
    job, runner, claim = started(linked, Counted(), max_batches=CAP)
    for unit in [unit.unit_id for unit in job.units]:
        runner.execute_unit(job, claim, unit, oom_guard=True)
    runner.finalize_attempt(job, claim)

    paid = Counter(asked.read_text(encoding="utf-8").splitlines())
    assert marker.exists() and {line.split()[1] for line in paid} == {"control_assessor", "independent_reviewer"}
    assert set(paid.values()) == {1} and len(paid) == 5


def test_a_limited_attempt_is_published_as_partial(linked):
    outputs = attempt(linked, Provider(), max_batches=CAP)
    limited_run = outputs["batching.build_packages"]["limited_run"]
    end = outputs["publication.publish_handoff"]
    record = json.loads((linked.run_root / end["artifact"]["path"]).read_text(encoding="utf-8"))
    assert end["terminal_status"] == "COMPLETED_WITH_GAPS" and record["coverage_disposition"] == "partial"
    assert any("max_batches cap" in gap for gap in record["gaps"])
    assert record["coverage"]["limited_run"] == limited_run
    assert any(line.startswith(f"Limited run: max_batches kept back {limited_run['batches_not_run']} batches")
               for line in record["limitations"])


@pytest.mark.parametrize("setting", ("only_controls", "skip_controls"))
def test_the_controls_that_were_not_chosen_are_not_checked(linked, setting):
    before = attempt(linked, Provider(), last="batching.build_packages")["batching.build_packages"]
    questions = Counter()
    for package in (package for values in before["packages"].values() for package in values):
        questions[package["control"]["id"]] += _questions([package])
    first, *others = sorted(+questions)
    assert others
    outputs = attempt(linked, Provider(), **{setting: [first] if setting == "only_controls" else others})
    record = json.loads((linked.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))

    coverage, left = record["coverage"], sum(questions[name] for name in others)
    assert coverage["questions_asked"] == questions[first] and coverage["questions_left_out_by_control_choice"] >= left
    assert set(coverage["questions_of_controls_not_chosen"]) == set(others)
    assert coverage["questions"] == before["question_count"] == sum(coverage[name] for name in (
        "questions_asked", "repeated_questions", "questions_left_out_by_control_choice")) + sum(
        sum(counts.values()) for counts in coverage["questions_not_asked_by_reason"].values())
    assert any(line.startswith(f"Limited run: only_controls or skip_controls left out {len(others)} controls")
               for line in record["limitations"]) and record["coverage_disposition"] == "partial"
    of_others = {package["row_id"] for values in before["packages"].values() for package in values
                 if package["control"]["id"] in others and _questions([package])}
    rows = [row for row in outputs["join.deterministic_join"]["joined"]["results"] if row["row_id"] in of_others]
    assert {(row["control_status"], row["worker_attempt_count"], row["lead_eligible"]) for row in rows} == {
        ("cannot_verify", 0, False)}


@pytest.mark.parametrize("problem", ("no such control", "nothing to ask"))
def test_a_chosen_control_that_cannot_be_asked_stops_the_job_before_any_model_call(linked, problem):
    wrong = "V8.99.1"
    if problem == "nothing to ask":
        packages = attempt(linked, Provider(), last="batching.build_packages")["batching.build_packages"]["packages"]
        every = [package for values in packages.values() for package in values]
        wrong = min({package["control"]["id"] for package in every}
                    - {package["control"]["id"] for package in every if _questions([package])})
    provider = Provider()
    with pytest.raises(Exception, match=f"only_controls: .*{problem}.*{wrong}$"):
        attempt(linked, provider, only_controls=[wrong])
    assert not provider.calls


@pytest.mark.parametrize("problem", ("no such batch", "nothing to ask"))
def test_a_named_batch_that_cannot_be_asked_stops_the_job_before_any_model_call(linked, capsys, problem):
    packages = attempt(linked, Provider(), last="batching.build_packages")["batching.build_packages"]["packages"]
    wrong = "batch-" + "0" * 20 if problem == "no such batch" else min(
        batch_id for batch_id, values in packages.items() if not _questions(values))
    right = next(batch_id for batch_id, values in packages.items() if _questions(values))
    provider = Provider()
    with pytest.raises(Exception, match=f"only_batches: .*{problem}.*: {wrong}$"):
        attempt(linked, provider, only_batches=[right, wrong])
    assert not provider.calls

    # The refused attempt has what the listing needs to name the right ones.
    owasp_batches.main(["--run", str(linked.run_root)])
    newest = max(path.name for path in (linked.run_root / "jobs" / JOB).glob("*/attempt_*"))
    first, second, *listed = capsys.readouterr().out.splitlines()
    assert first == f"{newest}: {len(packages)} batches"
    if problem == "no such batch":
        assert "only the rows" in second and len(listed) == len(packages)
    else:
        assert {(line.split()[0], int(line.split()[1])) for line in listed} == {
            (batch_id, _questions(values)) for batch_id, values in packages.items() if _questions(values)}
        assert wrong not in "".join(listed) and "V" in listed[0].split()[3]


@pytest.mark.parametrize("key, loader", [("compiled_branches", load_branches), ("macro_facts", load)])
def test_a_facts_file_that_is_not_used_changes_no_question_and_one_that_cannot_be_read_stops_the_job(
        linked, monkeypatch, key, loader):
    name, sha256 = "data/expansions.jsonl", "0" * 64
    (linked.runs_dir / "data").mkdir(exist_ok=True)
    (linked.runs_dir / name).write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(job_module, "load_macro_facts" if loader is load else "load_branches",
                        lambda _root, *named: loader(linked.runs_dir, *named))

    def packages(**changes):
        outputs = attempt(linked, Provider(), last="batching.build_packages", **changes)
        return outputs["characterization.load_inputs"], outputs["batching.build_packages"]["packages"]

    (before, plain), (after, named) = packages(), packages(**{key: name, f"{key}_sha256": sha256})
    assert {key: [package_identity(package) for package in values] for key, values in named.items()} == {
        key: [package_identity(package) for package in values] for key, values in plain.items()}
    gap, = [item["reason"] for item in after["gaps"] if item not in before["gaps"]]
    assert gap.startswith(f"{key}: {name} has another sha256")
    with pytest.raises(Exception, match=f"{key}: data/gone.jsonl cannot be read"):
        packages(**{key: "data/gone.jsonl", f"{key}_sha256": sha256})


def test_a_package_is_the_same_wherever_its_retrieval_copy_is_stored():
    manifest = {"path": "jobs/x/default/attempt_0001/m.json", "sha256": "1" * 64, "target_snapshot": "s"}
    package = {"row_id": "row", "retrieval_manifest": manifest}

    def identity(**changes):
        return package_identity({**package, "retrieval_manifest": {**manifest, **changes}})

    moved = {"path": "jobs/x/default/attempt_0002/m.json"}
    assert identity(**moved) == identity() and without_location({**manifest, **moved}) == without_location(manifest)
    # Everything that says what a lookup can return stays part of the question.
    others = [identity(sha256="2" * 64), identity(target_snapshot="t"), identity(selection_sha256="3" * 64)]
    assert len({identity(), *others}) == 4
    unhashed = {"path": "m.json"}
    assert without_location(unhashed) == unhashed
