"""A step whose worker is killed runs again in the same attempt folder and ends like an undisturbed run.

Every interrupted run goes through the real ``execute_with_oom_guard``: the first try is a separate process that
really receives SIGKILL, and the second try finds the receipts the first one left behind.
"""
from __future__ import annotations

from collections import Counter
from contextlib import nullcontext
from dataclasses import asdict, replace
from functools import partial
import json
import os
from pathlib import Path
import shutil
import signal
import threading
from typing import Any, Callable, Mapping

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.recording import MODE_ENVIRONMENT, recorded, unit_scope
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review import independent_club_bridge as club, teams
from appsec_review.jobs.job_inference_security_review.stages import verify_receipts
from appsec_review.review.independence import VERIFIER_REQUEST_CHECK_NAME
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import SecurityPredicate
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.oom_guard import (
    OOM_WORKER_START_METHOD_ENV,
    REDUCED_CONCURRENCY_ENV,
    GuardedExecutionOutcome,
    execute_with_oom_guard,
)
from appsec_review.storage import file_sha256
from tests.unit.jobs.test_club_bridge_parallel_and_cwe119 import (
    REPO_ROOT, _build_fixture_in_dir, _labels_by_kind, _make_proposition,
)
from tests.unit.review.test_claim_gate import Model, Review
from tests.unit.review.test_streaming_teams_reanalysis import (
    _fast_unit_fsync, multi_hop_fixture, shared_review_assets,
)

_IMPORTED_FIXTURES = (_fast_unit_fsync, multi_hop_fixture, shared_review_assets)
JOB, UNIT = "job_inference_security_review", "hunt_review.teams"
VERIFIER, JUDGE = "independent_verifier", "adjudication_judge"


@pytest.fixture(autouse=True)
def _forked_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(OOM_WORKER_START_METHOD_ENV, "fork")
    monkeypatch.delenv(REDUCED_CONCURRENCY_ENV, raising=False)
    yield
    unseal_tree(tmp_path)


def _guarded(step: Callable[[], Any], run_root: Path, unit_root: Path) -> GuardedExecutionOutcome:
    unit_root.mkdir(parents=True, exist_ok=True)
    outcome = execute_with_oom_guard(
        step, run_root=run_root, attempt_root=unit_root, run_id=run_root.name, job_id=JOB,
        attempt_id="attempt_0001", unit_id=UNIT, cleanup_dirs=(unit_root,),
        max_quiesce_seconds=0.0, poll_quiesce_seconds=0.01, sleep_fn=lambda seconds: None)
    assert not outcome.degraded, outcome
    return outcome


def _assert_killed_once(outcome: GuardedExecutionOutcome) -> None:
    assert outcome.attempt_count == 2 and outcome.first_fault is not None
    assert outcome.first_fault.signal_name == "SIGKILL"


def _die_once(marker: Path) -> None:
    if not marker.exists():
        marker.touch()
        os.kill(os.getpid(), signal.SIGKILL)


def _kill_before_publishing(monkeypatch: pytest.MonkeyPatch, module: Any, name: str, stem: str, marker: Path) -> None:
    """Kill the first try where it would write its first ``stem`` check: the answer's receipt is there by then."""
    publish = getattr(module, name)

    def dying(*args: Any) -> Any:
        if any(isinstance(item, Path) and item.name.startswith(f"{stem}-") for item in args):
            _die_once(marker)
        return publish(*args)

    monkeypatch.setattr(module, name, dying)


class CountedInfer:
    """Append every question to a file, because a killed worker takes its memory with it."""

    def __init__(self, inner: Callable[..., Any], log: Path, name: Callable[[Any], str]) -> None:
        self.inner, self.log, self.name = inner, log, name

    def __call__(self, request: Any, *, timeout_seconds: int) -> Any:
        with self.log.open("a", encoding="utf-8") as stream:
            stream.write(f"{self.name(request)}\n")
        return self.inner(request, timeout_seconds=timeout_seconds)

    def asked(self) -> Counter[str]:
        return Counter(self.log.read_text(encoding="utf-8").split())


class SupportingModel(Model):
    """The verifier rests every predicate on the function it looked up itself, so its confirmation can count."""

    def _answer(self, request: Any) -> dict[str, Any]:
        answer = super()._answer(request)
        if request.role == VERIFIER and request.transcript:
            found = [row for item in request.transcript for response in item.get("responses", ())
                     for row in response["results"] if row["kind"] == "symbol"]
            for part in answer["result"]["per_predicate"].values():
                part["cites"] = [found[0]["label"]]
        return answer

@pytest.fixture
def lane_run(tmp_path: Path, multi_hop_fixture: Mapping[str, Any], shared_review_assets: Mapping[str, Any]):
    """``_lane_run`` over the small index. Every run copies the index and brings caches of its own."""
    return partial(_lane_run, tmp_path, multi_hop_fixture, shared_review_assets)


def _lane_run(tmp_path: Path, fixture: Mapping[str, Any], assets: Mapping[str, Any], name: str, *,
              recording: bool = False, packages: int = 1) -> tuple[Callable[[], dict[str, Any]], CountedInfer, Path, Path]:
    """The production lane over packages with one claim each, in a run folder of its own."""
    root = tmp_path / name
    run_root = root / fixture["run_id"]
    shutil.copytree(fixture["run_root"], run_root)
    unit_root = run_root / "data/jobs" / JOB / "attempt_0001"
    infer = CountedInfer(SupportingModel(fixture["ids"]), tmp_path / f"{name}.asked", lambda request: request.role)

    def step() -> dict[str, Any]:
        scope = unit_scope(run_root=run_root, job_id=JOB, repository_root=None, target_root=None,
                           attempt_id="attempt_0001", unit_id=UNIT) if recording else nullcontext()
        with scope:
            caches = {"bundles": {}, "populations": {}, "population_lock": threading.Lock()}
            review = Review(root, fixture, {**assets, **caches}, model=recorded(infer) if recording else infer)
            review.context = replace(review.context, receipts_root=unit_root / "cells")
            review.ledger = unit_root / "hunt.jsonl"
            del review.packages[packages:]
            document = review.run()
        projection = project(merge_shards([review.ledger]).events)
        assert verify_receipts(projection, review.context.receipts_root) == len(projection.cells)
        return {
            "independence": document["independence"],
            "judging": document["judging"],
            "cells": [asdict(record) for records in projection.cells.values() for record in records],
            "relations": [asdict(item) for items in projection.relations.values() for item in items],
            "verdicts": [asdict(item) for items in projection.judge_verdicts.values() for item in items],
            "gaps": [asdict(item) for item in projection.gaps],
            "claims": sorted(projection.claims),
        }

    return step, infer, run_root, unit_root


def _comparable(value: Any) -> Any:
    """Drop what a repeat may change: attempt numbers, receipt hashes and the ids and references made from them.

    ``request_markers_absent`` is null where the check comes from the first try, which is the only difference
    that says how the check was obtained.
    """
    if isinstance(value, Mapping):
        return {key: _comparable(item) for key, item in value.items() if key not in {
            "attempts", "receipt_sha256", "retrieval_receipt_sha256", "relation_id", "request_check",
            "request_markers_absent"}}
    if isinstance(value, list | tuple):
        return sorted((_comparable(item) for item in value), key=lambda item: json.dumps(item, default=str))
    return value


def _succeeded(cell: Path) -> list[str]:
    return sorted(path.name for path in cell.glob("attempt-*.json")
                  if json.loads(path.read_text(encoding="utf-8"))["status"] == "succeeded")


def _verifier_row(run: Mapping[str, Any]) -> Mapping[str, Any]:
    (row,), = run["independence"].values()
    return row


@pytest.mark.parametrize(("stem", "again", "counting"), [
    (VERIFIER_REQUEST_CHECK_NAME, {VERIFIER: 2, JUDGE: 1}, 2),
    (teams.JUDGE_REQUEST_CHECK_NAME, {JUDGE: 1}, 1),
], ids=["verifier", "judge"])
def test_an_answer_the_killed_try_did_not_settle_is_asked_again(
        tmp_path, lane_run, monkeypatch, stem, again, counting) -> None:
    plain_step, plain_infer, *_ = lane_run("plain")
    plain = plain_step()
    _kill_before_publishing(monkeypatch, teams, "_publish_check", stem, tmp_path / "killed.marker")
    step, infer, run_root, root = lane_run("killed")
    outcome = _guarded(step, run_root, root)

    _assert_killed_once(outcome)
    assert _comparable(outcome.value) == _comparable(plain)
    assert infer.asked() == plain_infer.asked() + Counter(again)
    row = _verifier_row(outcome.value)
    cell = root / "cells" / row["verifier_cell_id"]
    assert row["independent"] is True
    assert row["audit"]["request_check"]["path"].endswith(f"{cell.name}/independence-attempt-{counting}.json")
    assert _succeeded(cell) == [f"attempt-{number}.json" for number in range(1, counting + 1)]


def test_with_recordings_the_second_try_pays_for_no_answer_again(tmp_path, lane_run, monkeypatch) -> None:
    plain_step, plain_infer, *_ = lane_run("plain")
    plain = plain_step()
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")
    _kill_before_publishing(monkeypatch, teams, "_publish_check", VERIFIER_REQUEST_CHECK_NAME,
                            tmp_path / "killed.marker")
    step, infer, run_root, root = lane_run("killed", recording=True)
    outcome = _guarded(step, run_root, root)

    _assert_killed_once(outcome)
    assert _comparable(outcome.value) == _comparable(plain)
    row = _verifier_row(outcome.value)
    assert row["independent"] is True
    assert _succeeded(root / "cells" / row["verifier_cell_id"]) == ["attempt-1.json", "attempt-2.json"]
    assert infer.asked() == plain_infer.asked()


def _club_answer(request: Any, *, timeout_seconds: int) -> ModelResult:
    labels = _labels_by_kind(request)
    cites = {"affected_construct": ["sink_site", "symbol"], "attacker_input_control": ["entry_point"],
             "source_to_sink_reachability": ["call_site"], "missing_or_ineffective_guard": ["symbol"]}
    return ModelResult({"action": "final", "result": {
        "schema": "appsec-review/verifier-compact/1", "disposition": "confirmed", "why": "Verified.",
        "per_predicate": {name: {"stance": "supports", "cites": [labels[kind] for kind in kinds], "why": "Verified."}
                          for name, kinds in cites.items()}}}, input_tokens=80, output_tokens=40)


def _club_run(tmp_path: Path, name: str, infer: Callable[..., ModelResult] = _club_answer, *,
              recording: bool = False) -> tuple[Callable[[], dict[str, Any]], CountedInfer, Mapping[str, Any]]:
    """The production verification of two club propositions, one after the other, in a run folder of its own."""
    fixture = _build_fixture_in_dir(
        tmp_path / name, shared_target_root=tmp_path / "source", verifier_workers=1, propositions=[
            _make_proposition("prop-0", "stream", cwe_id="CWE-416", statement="A stale header pointer is used.",
                              security_predicate=SecurityPredicate.USE_AFTER_FREE),
            _make_proposition("prop-1", "wire", cwe_id="CWE-93", statement="Line breaks reach the wire headers.",
                              security_predicate=SecurityPredicate.INJECTION)])
    counted = CountedInfer(infer, tmp_path / f"{name}.asked",
                           lambda request: request.task_input["input"]["claim"]["proposition_id"])

    def step() -> dict[str, Any]:
        scope = unit_scope(run_root=fixture["run_root"], job_id=JOB, repository_root=None, target_root=None,
                           attempt_id="attempt_0001", unit_id=UNIT) if recording else nullcontext()
        with scope:
            done = club.verify_independent_club_propositions(
                unit=fixture["unit"], scope=fixture["scope"], settings=fixture["settings"], repository_root=REPO_ROOT,
                infer=recorded(counted) if recording else counted, schemas=fixture["schemas"],
                projection=fixture["projection"])
        assert done is not None
        return {row["proposition_id"]: row
                for row in read_bound_json(fixture["run_root"], done.report_ref)["propositions"]}

    return step, counted, fixture


def _club_outcome(rows: Mapping[str, Mapping[str, Any]]) -> Any:
    """What was decided and on what evidence; the ids made from the receipt hash are replaced by their content."""
    names = {item["relation_id"]: f"{item['predicate']}:{item['kind']}:{item['entity_id']}"
             for row in rows.values() for item in row["resolved_relations"]}
    text = json.dumps({name: {key: row[key] for key in (
        "claim_id", "verifier_cell_id", "verifier_status", "verifier_independent", "state", "deciding_row",
        "counted_relation_ids", "resolved_relations", "predicates", "gaps")} for name, row in rows.items()})
    for identity, name in names.items():
        text = text.replace(identity, name)
    return _comparable(json.loads(text))


def _assert_bound_check(fixture: Mapping[str, Any], row: Mapping[str, Any], attempt: int) -> None:
    folder = fixture["out_dir"] / "cells" / row["verifier_cell_id"]
    path = folder / f"independence-attempt-{attempt}.json"
    assert row["verifier_request_check"] == {
        "path": path.relative_to(fixture["run_root"]).as_posix(), "sha256": file_sha256(path)}
    assert row["verifier_receipt"]["path"].endswith(f"{folder.name}/attempt-{attempt}.json")
    assert row["verifier_receipt"]["sha256"] == file_sha256(folder / f"attempt-{attempt}.json")


@pytest.mark.usefixtures("lookups_in_process")
def test_a_club_proposition_finished_before_the_kill_keeps_its_verdict(tmp_path) -> None:
    plain_step, plain_asked, _ = _club_run(tmp_path, "plain")
    undisturbed = plain_step()

    def die_at_the_second_question(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(asked.asked()) == 2:
            _die_once(tmp_path / "killed.marker")
        return _club_answer(request, timeout_seconds=timeout_seconds)

    step, asked, killed = _club_run(tmp_path, "killed", die_at_the_second_question)
    outcome = _guarded(step, killed["run_root"], killed["unit"].job.attempt_root)

    _assert_killed_once(outcome)
    assert plain_asked.asked() == {"prop-0": 1, "prop-1": 1}
    assert sorted(asked.asked().values()) == [1, 2]
    assert _club_outcome(outcome.value) == _club_outcome(undisturbed)
    for name, times in asked.asked().items():
        row = outcome.value[name]
        assert row["verifier_independent"] is True and row["state"] == "confirmed"
        assert len(_succeeded(killed["out_dir"] / "cells" / row["verifier_cell_id"])) == 1
        _assert_bound_check(killed, row, times)


@pytest.mark.usefixtures("lookups_in_process")
def test_a_club_answer_without_its_check_is_asked_again(tmp_path, monkeypatch) -> None:
    plain_step, _, _ = _club_run(tmp_path, "plain")
    undisturbed = plain_step()
    _kill_before_publishing(monkeypatch, club, "_publish_request_check", VERIFIER_REQUEST_CHECK_NAME,
                            tmp_path / "killed.marker")
    step, asked, killed = _club_run(tmp_path, "killed")
    outcome = _guarded(step, killed["run_root"], killed["unit"].job.attempt_root)

    _assert_killed_once(outcome)
    assert _club_outcome(outcome.value) == _club_outcome(undisturbed)
    assert sorted(asked.asked().values()) == [1, 2]
    for name, times in asked.asked().items():
        row = outcome.value[name]
        assert row["verifier_independent"] is True
        assert len(_succeeded(killed["out_dir"] / "cells" / row["verifier_cell_id"])) == times
        _assert_bound_check(killed, row, times)


@pytest.mark.usefixtures("lookups_in_process")
@pytest.mark.parametrize("change", [{"markers_sha256": "0" * 64}, {"attempt": 7}, {"cell_id": "cell-other"}],
                         ids=["markers", "attempt", "cell"])
def test_a_club_check_of_something_else_proves_nothing(tmp_path, change) -> None:
    step, asked, fixture = _club_run(tmp_path, "run")
    first = step()["prop-0"]
    path = fixture["run_root"] / first["verifier_request_check"]["path"]
    recorded_check = json.loads(path.read_text(encoding="utf-8"))
    path.chmod(0o644)
    path.write_text(json.dumps({**recorded_check, **change}), encoding="utf-8")
    second = step()

    assert first["verifier_independent"] is True and asked.asked() == {"prop-0": 1, "prop-1": 1}
    assert second["prop-0"]["verifier_independent"] is False and second["prop-0"]["state"] != "confirmed"
    assert second["prop-0"]["verifier_request_check"] is None
    assert second["prop-1"]["verifier_independent"] is True
