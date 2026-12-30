"""A fault of the machine in one package runs the whole lane again; an odd file of the target never does.

Every run here is a production lane behind the real ``execute_with_oom_guard``. The fault comes from the read that
the lane really makes there, and the second try must end like an undisturbed run without paying for an answer again.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
import errno
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.inference import ModelResult
from appsec_review.inference.recording import MODE_ENVIRONMENT, recorded, unit_scope
from appsec_review.jobs.job_independent_review_club.manager import _read_seen_identities
from appsec_review.jobs.job_inference_security_review import job as lane_job
from appsec_review.jobs.job_inference_security_review.job import JOB_ID, build_job
from appsec_review.machine_faults import MachineFault
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.source_resolution import MAX_SOURCE_BYTES
from appsec_review.retrieval.workers import LookupLost
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.ledger import merge_shards, project
from appsec_review.runtime.oom_guard import JobStoppedByFaultError, execute_with_oom_guard
from tests.conftest import open_lookups_in_process
from tests.unit.jobs import test_club_bridge_parallel_and_cwe119 as club_fixture
from tests.unit.job_inference_security_review.test_handlers import (
    ROOT, ScriptedInfer, _clone_workspace, _fast_infer, _fast_settings, _index_template, _make_job_ctx,
    _packages_template, _run_unit,
)
from tests.unit.review.test_repeat_after_memory_fault import (
    JOB, UNIT, CountedInfer, _club_answer, _club_outcome, _club_run, _comparable, _fast_unit_fsync, _forked_worker, _guarded,
    lane_run, multi_hop_fixture, shared_review_assets,
)

_IMPORTED_FIXTURES = (_fast_unit_fsync, _forked_worker, _index_template, _packages_template, lane_run,
                      multi_hop_fixture, shared_review_assets)
pytestmark = pytest.mark.usefixtures("lookups_in_process")

FULL = OSError(errno.EMFILE, "too many open files")
DISK = OSError(errno.EIO, "input/output error")
DATABASE = sqlite3.OperationalError("disk I/O error")
LOST = LookupLost("the lookup process ended")


@pytest.fixture(autouse=True)
def _reuse_recordings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")


def _fail_at(monkeypatch: pytest.MonkeyPatch, lookup: str, asking: str, error: Exception, marker: Path, *,
             always: bool = False, only: Callable[[], bool] = lambda: True) -> None:
    """``lookup`` raises ``error`` for the function ``asking``: the first time in any process, or every time."""
    real = getattr(RetrievalCore, lookup)

    def failing(self: RetrievalCore, *args: Any, **options: Any) -> Any:
        if sys._getframe(1).f_code.co_name == asking and (always or not marker.exists()) and only():
            marker.touch()
            raise error
        return real(self, *args, **options)

    monkeypatch.setattr(RetrievalCore, lookup, failing)


# Where the lane reads, from the package to the judge, with what the machine can do to a read.
HUNT_READS = [
    ("read_source_lines", "source", FULL),                      # the package's own code
    ("read_source_lines", "_read", FULL),                       # further source for the verifier
    ("find", "_retrieve", FULL), ("find", "_retrieve", DISK),   # what the model asks for
    ("find", "_retrieve", DATABASE), ("find", "_retrieve", LOST),
    ("find", "resolves", FULL),                                 # the hunter's labels
    ("find", "enclosing_symbol", DISK),                         # is it the same defect?
    ("find", "_resolve_citation_entity", FULL),                 # the verifier's citations
]


@pytest.mark.parametrize(("lookup", "asking", "error"), HUNT_READS,
                         ids=[f"{asking}-{type(error).__name__}-{getattr(error, 'errno', None)}"
                              for _lookup, asking, error in HUNT_READS])
def test_a_fault_in_one_package_runs_the_lane_again_and_pays_for_nothing_twice(
        tmp_path, lane_run, monkeypatch, lookup, asking, error) -> None:  # noqa: F811
    plain_step, plain_infer, *_ = lane_run("plain", recording=True)
    plain = plain_step()
    marker = tmp_path / "failed.marker"
    _fail_at(monkeypatch, lookup, asking, error, marker)
    step, infer, run_root, root = lane_run("failed", recording=True)
    outcome = _guarded(step, run_root, root)

    assert marker.exists() and outcome.attempt_count == 2
    assert str(error) in outcome.first_fault.error_summary
    assert _comparable(outcome.value) == _comparable(plain)
    assert infer.asked() == plain_infer.asked()


def test_an_answer_that_was_on_its_way_in_another_package_is_kept(tmp_path, lane_run, monkeypatch) -> None:  # noqa: F811
    marker = tmp_path / "failed.marker"
    plain_step, plain_infer, *_ = lane_run("plain", recording=True, packages=2)
    plain = plain_step()
    step, infer, run_root, root = lane_run("failed", recording=True, packages=2)
    answer, under_way = infer.inner, tmp_path / "under-way.marker"

    def slow(request: Any, *, timeout_seconds: int) -> Any:
        if "isolated_parse" in json.dumps(request.task_input["input"].get("package")) and not marker.exists():
            under_way.touch()
            _wait_for(marker)
            time.sleep(0.2)
        return answer(request, timeout_seconds=timeout_seconds)

    infer.inner = slow
    _fail_at(monkeypatch, "find", "resolves", FULL, marker, only=lambda: _wait_for(under_way))
    outcome = _guarded(step, run_root, root)

    assert marker.exists() and under_way.exists() and outcome.attempt_count == 2
    assert _comparable(outcome.value) == _comparable(plain)
    assert infer.asked() == plain_infer.asked()


def _wait_for(path: Path) -> bool:
    end = time.monotonic() + 5
    while not path.exists() and time.monotonic() < end:
        time.sleep(0.01)
    return path.exists()


@pytest.mark.parametrize(("lookup", "asking"), [("read_source_lines", "source"), ("find", "_retrieve"),
                                                ("find", "_resolve_citation_entity")])
def test_a_fault_that_stays_stops_the_job_and_nothing_is_accepted(
        tmp_path, lane_run, monkeypatch, lookup, asking) -> None:  # noqa: F811
    _fail_at(monkeypatch, lookup, asking, FULL, tmp_path / "failed.marker", always=True)
    step, infer, run_root, root = lane_run("failed", recording=True)
    root.mkdir(parents=True)
    with pytest.raises(JobStoppedByFaultError, match="too many open files"):
        execute_with_oom_guard(
            step, run_root=run_root, attempt_root=root, run_id=run_root.name, job_id=JOB, attempt_id="attempt_0001",
            unit_id=UNIT, cleanup_dirs=(root,), max_quiesce_seconds=0.0, poll_quiesce_seconds=0.01,
            sleep_fn=lambda _seconds: None, stop_on_fault=True)
    assert not (root / "hunt.jsonl").exists() and not (root / "gaps.jsonl").exists()
    assert not infer.log.exists() or infer.asked()["hypothesis_hunter"] == 1  # Paid once for both tries.


def test_an_unknown_error_in_one_package_runs_the_lane_again_and_is_no_gap(
        tmp_path, lane_run, monkeypatch) -> None:  # noqa: F811
    """Only what is known to concern one question may become a gap. This is a mistake in our own code."""
    plain_step, *_ = lane_run("plain", recording=True)
    plain = plain_step()
    marker = tmp_path / "failed.marker"
    _fail_at(monkeypatch, "read_source_lines", "source", RuntimeError("no such row"), marker)
    step, _infer, run_root, root = lane_run("failed", recording=True)
    outcome = _guarded(step, run_root, root)
    assert marker.exists() and outcome.attempt_count == 2
    assert _comparable(outcome.value) == _comparable(plain)


def _missing(path: Path) -> None:
    path.unlink()


def _unreadable(path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("the superuser reads every file")
    path.chmod(0)


def _link_to_itself(path: Path) -> None:
    path.unlink()
    path.symlink_to(path.name)


def _too_large(path: Path) -> None:
    with path.open("r+b") as stream:
        stream.truncate(MAX_SOURCE_BYTES + 1)


@pytest.mark.parametrize("spoil", [_missing, _unreadable, _link_to_itself, _too_large])
def test_an_odd_file_never_stops_or_repeats_the_lane(
        tmp_path, lane_run, multi_hop_fixture, monkeypatch, spoil) -> None:  # noqa: F811
    target = tmp_path / "target"
    shutil.copytree(multi_hop_fixture["core"].target_root, target)
    spoil(target / "src/sql_sink.cpp")
    opening = RetrievalCore.__init__

    def elsewhere(self: RetrievalCore, *args: Any, **options: Any) -> None:
        opening(self, *args, **options)
        self.target_root = target

    refused, reading = tmp_path / "refused.marker", RetrievalCore.read_source_lines

    def noting(self: RetrievalCore, *args: Any, **options: Any) -> Any:
        located, reason = answer = reading(self, *args, **options)
        if located is None and reason:
            refused.touch()
        return answer

    monkeypatch.setattr(RetrievalCore, "__init__", elsewhere)
    monkeypatch.setattr(RetrievalCore, "read_source_lines", noting)
    step, infer, run_root, root = lane_run("odd", recording=True)
    outcome = _guarded(step, run_root, root)
    assert refused.exists() and outcome.attempt_count == 1
    assert infer.asked()["hypothesis_hunter"] and outcome.value["claims"]


@pytest.fixture
def lead_lane(_packages_template, tmp_path, monkeypatch) -> Iterator[Callable[..., Any]]:  # noqa: F811
    """The job's own lead step over one package, in a run folder of its own."""
    open_lookups_in_process(monkeypatch)
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)

    def prepare(name: str) -> tuple[Callable[[], dict[str, Any]], CountedInfer, Path, Path]:
        base = tmp_path / name
        base.mkdir()
        run_id = _packages_template.run_id
        config_path, run_root = _clone_workspace(_packages_template.base, run_id, base)
        infer = CountedInfer(_fast_infer(ScriptedInfer({"ids": _packages_template.ids})), tmp_path / f"{name}.asked",
                             lambda request: request.role)
        job = build_job(infer=recorded(infer), repository_root=ROOT)
        context = _make_job_ctx(run_root, config_path, run_id, job, typed_settings=_fast_settings(
            load_config(config_path).job(JOB_ID).typed_settings))
        unit_root = context.attempt_root / "steps/lead_review/tasks/teams"

        def step() -> dict[str, Any]:
            with unit_scope(run_root=run_root, job_id=JOB_ID, repository_root=None, target_root=None,
                            attempt_id="attempt-u1", unit_id="lead_review.teams"):
                done = _run_unit(job, context, "lead_review.teams", dict(_packages_template.outputs))
            document = json.loads((run_root / done["artifact"]["path"]).read_text(encoding="utf-8"))
            found = project(merge_shards([run_root / document["ledger_shard"]["path"]]).events)
            return {"claims": sorted(found.claims), "gaps": sorted(gap.reason for gap in found.gaps),
                    "verdicts": sorted(found.judge_verdicts), "status": done["terminal_status"]}
        return step, infer, run_root, unit_root
    yield prepare


def _fail_once_reading(monkeypatch: pytest.MonkeyPatch, asking: str, marker: Path, *,
                       only: Callable[[Path], bool] = lambda _path: True) -> None:
    """The first file that the function ``asking`` opens cannot be opened, in whichever process that happens."""
    def failing(real: Callable[..., Any]) -> Callable[..., Any]:
        def read(self: Path, *args: Any, **options: Any) -> Any:
            if sys._getframe(1).f_code.co_name == asking and not marker.exists() and only(self):
                marker.touch()
                raise FULL
            return real(self, *args, **options)
        return read

    monkeypatch.setattr(Path, "open", failing(Path.open))
    monkeypatch.setattr(Path, "read_text", failing(Path.read_text))


def test_packages_are_counted_once_when_the_lane_fails_after_its_last_answer(
        tmp_path, lead_lane, monkeypatch) -> None:
    """The budget allows one package, so the second try finds room only if the first one gave it back."""
    plain_step, plain_infer, *_ = lead_lane("plain")
    plain = plain_step()
    marker = tmp_path / "failed.marker"
    step, infer, run_root, root = lead_lane("failed")
    reading = lane_job.file_sha256

    def failing(path: Path) -> str:
        if Path(path).name == "ledger.jsonl" and not marker.exists():
            marker.touch()
            raise FULL
        return reading(path)

    monkeypatch.setattr(lane_job, "file_sha256", failing)
    outcome = _guarded(step, run_root, root)

    assert marker.exists() and outcome.attempt_count == 2
    assert plain["claims"] and outcome.value == plain
    assert infer.asked() == plain_infer.asked()


LEAD_READS = [
    ("find", "artifact_security_info"), ("find", "location"), ("find", "route"), ("find", "_rows"),
    ("read_source_lines", "_read"), ("read_source_lines", "source"), ("resolve_evidence", "_resolve_citation_entity"),
]


@pytest.mark.parametrize(("lookup", "asking"), LEAD_READS, ids=[asking for _lookup, asking in LEAD_READS])
def test_the_lead_step_runs_again_after_a_fault(tmp_path, lead_lane, monkeypatch, lookup, asking) -> None:
    plain_step, plain_infer, *_ = lead_lane("plain")
    plain = plain_step()
    marker = tmp_path / "failed.marker"
    _fail_at(monkeypatch, lookup, asking, FULL, marker)
    step, infer, run_root, root = lead_lane("failed")
    outcome = _guarded(step, run_root, root)

    assert marker.exists() and outcome.attempt_count == 2
    assert "too many open files" in outcome.first_fault.error_summary
    assert plain["claims"] and outcome.value == plain
    assert infer.asked() == plain_infer.asked()


def test_a_fault_that_stays_in_the_lead_step_leaves_no_result(tmp_path, lead_lane, monkeypatch) -> None:
    _fail_at(monkeypatch, "find", "location", FULL, tmp_path / "failed.marker", always=True)
    step, _infer, run_root, root = lead_lane("failed")
    root.mkdir(parents=True)
    with pytest.raises(JobStoppedByFaultError, match="too many open files"):
        execute_with_oom_guard(
            step, run_root=run_root, attempt_root=root, run_id=run_root.name, job_id=JOB_ID, attempt_id="attempt-u1",
            unit_id="lead_review.teams", cleanup_dirs=(root,), max_quiesce_seconds=0.0, poll_quiesce_seconds=0.01,
            sleep_fn=lambda _seconds: None, stop_on_fault=True)
    assert not [path for path in root.rglob("*.jsonl") if "ledger" in path.name]


@pytest.mark.parametrize(("lookup", "asking"), [
    ("read_source_lines", "_read_whole_source"), ("query_code_graph", "_wrapped"), ("read_source_lines", "_read"),
    ("find", "_resolve_citation_entity"), ("read_source_lines", "_read_accepted_file_lines")],
    ids=["code of the proposition", "what the model asks for", "further source", "citation", "lines of the evidence"])
def test_the_verification_of_a_club_proposition_runs_again_after_a_fault(
        tmp_path, monkeypatch, lookup, asking) -> None:
    plain_step, plain_asked, _ = _club_run(tmp_path, "plain")
    undisturbed = plain_step()
    marker = tmp_path / "failed.marker"
    _fail_at(monkeypatch, lookup, asking, FULL, marker)
    step, asked, failed = _club_run(tmp_path, "failed", recording=True)
    outcome = _guarded(step, failed["run_root"], failed["unit"].job.attempt_root)

    assert marker.exists() and outcome.attempt_count == 2
    assert _club_outcome(outcome.value) == _club_outcome(undisturbed)
    assert asked.asked() == plain_asked.asked()


def _answer_from_what_it_looked_up(request: Any, *, timeout_seconds: int) -> ModelResult:
    """The verifier rests one predicate on a function that was not handed to it."""
    if not request.transcript:
        return ModelResult({"schema": TURN_SCHEMA, "action": "retrieve", "requests": [
            {"tool": "find", "parameters": {"kind": "symbol", "limit": 5}}]}, input_tokens=80, output_tokens=40)
    answer = _club_answer(request, timeout_seconds=timeout_seconds)
    handed = {row["label"] for row in request.task_input["input"]["area_entities"]}
    found = [row["label"] for item in request.transcript for response in item.get("responses", ())
             for row in response["results"] if row["kind"] == "symbol" and row["label"] not in handed]
    answer.proposal["result"]["per_predicate"]["missing_or_ineffective_guard"]["cites"] = found[:1]
    return answer


@pytest.mark.parametrize("asking", ["_execute_verifier_cell", "_executed_model_from_outcome"])
def test_a_receipt_that_cannot_be_opened_once_takes_no_support_away(tmp_path, monkeypatch, asking) -> None:
    """The function it rests on is in the graph the verifier may ask, and no area of the board hands it out."""
    write, entity = club_fixture._write_bound_ref, club_fixture.EntityRecord

    def in_the_call_graph(identity: Any, title: str, name: str, text: str, payload: Any, *rest: Any) -> Any:
        return entity(identity, title, name, text, {**payload, "scope": {"scope_id": "call_graph"}}, *rest)

    def without_functions(run_root: Path, name: str, document: Any) -> Any:
        for area in document.get("board_items", ()):
            area["entity_ids"] = [item for item in area["entity_ids"] if ":source_file:" in item]
        return write(run_root, name, document)

    monkeypatch.setattr(club_fixture, "_write_bound_ref", without_functions)
    monkeypatch.setattr(club_fixture, "EntityRecord", in_the_call_graph)
    plain_step, plain_asked, _ = _club_run(tmp_path, "plain", _answer_from_what_it_looked_up)
    undisturbed = plain_step()
    assert {row["state"] for row in undisturbed.values()} == {"confirmed"}
    marker = tmp_path / "failed.marker"
    step, asked, failed = _club_run(tmp_path, "failed", _answer_from_what_it_looked_up, recording=True)
    _fail_once_reading(monkeypatch, asking, marker, only=lambda path: path.name.startswith("attempt-"))
    outcome = _guarded(step, failed["run_root"], failed["unit"].job.attempt_root)

    assert marker.exists() and outcome.attempt_count == 2
    assert _club_outcome(outcome.value) == _club_outcome(undisturbed)
    assert asked.asked() == plain_asked.asked()


def test_the_club_does_not_forget_what_a_reviewer_looked_up_through_a_fault(tmp_path, monkeypatch) -> None:
    receipt, seen = tmp_path / "attempt-1.json", set()
    _read_seen_identities(receipt, seen)            # not there
    receipt.write_text("{")
    _read_seen_identities(receipt, seen)            # damaged
    assert seen == set()
    looked_up = f"asr:symbol:{'a' * 64}"
    receipt.write_text(json.dumps({"seen_identities": [looked_up]}))
    _fail_once_reading(monkeypatch, "_read_seen_identities", tmp_path / "failed.marker")
    with pytest.raises((MachineFault, OSError), match="too many open files"):
        _read_seen_identities(receipt, seen)
    _read_seen_identities(receipt, seen)
    assert seen == {looked_up}
