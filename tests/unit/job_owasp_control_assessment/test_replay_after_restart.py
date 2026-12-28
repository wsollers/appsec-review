"""A capped attempt and an uncapped one of the same run: every question already paid for is answered from it."""
from __future__ import annotations

from dataclasses import replace
import json
import os

import pytest

from appsec_review.inference import ModelResult, recording
from appsec_review.jobs.job_owasp_control_assessment import build_job
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA
from appsec_review.owasp_workbench.batching import without_location
from appsec_review.owasp_workbench.engine import package_identity
from appsec_review.runtime import capacity
from appsec_review.runtime.runner import JobRunner
from tests.unit.job_owasp_control_assessment.support import (
    ScriptedAssessment, _base_app_config, accepted_fixture, context_for,
)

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
def linked(tmp_path):
    return accepted_fixture(tmp_path, facets="native-network-service", extra_files={
        "store/store.cpp": ("C++", STORE),
        "store/CMakeLists.txt": ("CMake", "add_library(store store.cpp)\n"),
        "native/CMakeLists.txt": ("CMake", "add_executable(server src/main.cpp)\ntarget_link_libraries(server store)\n"),
        "native/src/main.cpp": ("C++", "int main(int argc, char **argv) {\n  return argc;\n}\n"),
    }, extra_components={"component:0003": ("store", "store/CMakeLists.txt")})


def attempt(fixture, provider, max_batches, *, last="publication.publish_handoff"):
    settings = context_for(fixture, changes={"max_batches": max_batches}).config
    base = _base_app_config()
    config = replace(base, runtime=replace(base.runtime, runs_dir=fixture.runs_dir), jobs={**base.jobs, JOB: settings})
    job, runner = build_job(infer=provider), JobRunner(config)
    claim = runner.begin_attempt(job, run_id=fixture.run_id, trigger="manual_rerun")
    units = [unit.unit_id for unit in job.units]
    return {unit: runner.execute_or_reuse_unit(job, claim, unit) for unit in units[:units.index(last) + 1]}


def test_an_uncapped_attempt_pays_only_for_the_batches_that_the_capped_one_left(linked, monkeypatch):
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    # Fixed worker counts: measuring the host before every task is slow and differs per machine.
    monkeypatch.setattr(capacity, "dispatcher", lambda: None)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    capped, uncapped = Provider(), Provider()

    first = attempt(linked, capped, CAP)
    second = attempt(linked, uncapped, 10_000, last="join.deterministic_join")

    paid, new = capped.asked(), uncapped.asked()
    assert len(paid) == CAP and new and not set(paid) & set(new)
    steps = [("control_assessor", 0, False), ("control_assessor", 2, False), ("control_assessor", 2, True),
             ("independent_reviewer", 0, False), ("independent_reviewer", 2, False)]
    assert all(sorted(asked) == steps for asked in (*paid.values(), *new.values()))

    def answered(outputs):
        return {row["row_id"]: (row["control_status"], row["verification_status"], row["evidence_used"])
                for row in outputs["join.deterministic_join"]["joined"]["results"] if row["worker_attempt_count"]}

    before, after = answered(first), answered(second)
    assert before and before.items() <= after.items() and len(after) > len(before)

    end = first["publication.publish_handoff"]
    record = json.loads((linked.run_root / end["artifact"]["path"]).read_text(encoding="utf-8"))
    assert end["terminal_status"] == "COMPLETED_WITH_GAPS" and record["coverage_disposition"] == "partial"
    assert any("max_batches cap" in gap for gap in record["gaps"])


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
