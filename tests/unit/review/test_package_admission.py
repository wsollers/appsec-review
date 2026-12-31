"""A lane opens its next package only while there is memory for it; nothing else about the review changes."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, replace
import json
from pathlib import Path
import threading
from typing import Any

import pytest

from appsec_review.config.capacity import CapacitySettings
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review import streaming_pipeline
from appsec_review.review.models import Role
from appsec_review.review.value_checks import CHECK, Spot
from appsec_review.runtime import capacity, execution_safety
from appsec_review.runtime.capacity import MIB, Room
from tests.unit.review.test_claim_gate import Model, Review
from tests.unit.review.test_streaming_teams_reanalysis import (  # noqa: F401 - pytest fixtures
    _fast_unit_fsync, _make_hunt_work, multi_hop_fixture, shared_review_assets,
)
from tests.unit.runtime.test_capacity import Machine

PACKAGES = 3
IN_ORDER = [f"hunt_pkg-{number}" for number in range(PACKAGES)]
DISCOVER = teams._on_streaming_discovery
HAND_OUT = streaming_pipeline.CooperatingStagePipeline._add_discovery


class Recording(Model):
    """Keeps every prompt; with ``together`` hunters start answering only once so many packages ask at once."""

    def __init__(self, ids: Mapping[str, str], together: int = 1) -> None:
        super().__init__(ids)
        self.requests: list[str] = []
        self.lock = threading.Lock()
        self.together = threading.Barrier(together)

    def __call__(self, request, *, timeout_seconds: int):
        with self.lock:
            self.requests.append(json.dumps(asdict(request), sort_keys=True, default=str))
        if request.role == Role.HYPOTHESIS_HUNTER.value and not request.task_input["input"]["round"]:
            self.together.wait(5)
        return super().__call__(request, timeout_seconds=timeout_seconds)


class Lane:
    """One small hunt lane on the shared dispatcher, with a record of when each package was open."""

    def __init__(self, root: Path, fixture, assets, monkeypatch, *, together: int = 1) -> None:
        ids = fixture["ids"]
        self.model = Recording(ids, together)
        self.review = Review(root, fixture, assets, model=self.model)
        context = self.review.context
        context.settings = replace(context.settings, rounds=replace(context.settings.rounds, max_reanalysis_bounces=1))
        context.semaphore = teams.OpenTeamSemaphore(context.semaphore.root)
        self.review.packages = [
            _make_hunt_work(fixture, package_id, rel_path="src/sql_sink.cpp", fn_id=ids["sym_sink"],
                            fn_name="exec_raw_sql", entry_id=ids["entry_router"], rank_idx=number)
            for number, package_id in enumerate(IN_ORDER)]
        self.order: list[str] = []
        self.open: set[str] = set()
        self.states: list[Any] = []
        self.most_open = 0
        self.events: list[dict[str, Any]] = []
        self.machine = Machine()
        self.on_wait = lambda: None
        release = context.release_package

        def handed_out(pipeline, state, spool_serializer):
            # One thread hands packages out; the threads that then open them may overtake each other.
            self.order.append(state.work.package_id)
            HAND_OUT(pipeline, state, spool_serializer)

        def opened(coord, state, handle):
            self.states.append(state)
            self.open.add(state.work.package_id)
            self.most_open = max(self.most_open, len(self.open))
            DISCOVER(coord, state, handle)

        def released(package_id):
            self.open.discard(package_id)
            release(package_id)

        monkeypatch.setattr(streaming_pipeline.CooperatingStagePipeline, "_add_discovery", handed_out)
        monkeypatch.setattr(teams, "_on_streaming_discovery", opened)
        context.release_package = released

    def run(self, memory_mb: int | None) -> dict[str, Any]:
        """``None``: without a dispatcher."""
        if memory_mb is None:
            return self.review.run()
        self.machine.room = Room(memory_mb * MIB, 16.0)
        with capacity.active(CapacitySettings(), machine=self.machine, log=self._note) as self.dispatcher:
            return self.review.run()

    def _note(self, event: dict[str, Any]) -> None:
        if event["kind"] == "packages":
            self.events.append(event)
            if event["reason"] == "memory_low_next_package_waits":
                self.on_wait()

    def reasons(self) -> list[str]:
        return [event["reason"] for event in self.events]


@pytest.fixture
def lane(tmp_path, monkeypatch, multi_hop_fixture, shared_review_assets):  # noqa: F811
    monkeypatch.setattr(streaming_pipeline, "_SUPERVISE_SECONDS", 0.02)
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    # The three entities of these packages need as much as those of a large one: 1,500 MB.
    monkeypatch.setattr(capacity, "_ANSWER_START_BYTES", capacity._ANSWER_START_ENTITIES * 400 * MIB)
    return lambda name, **options: Lane(
        tmp_path / name, multi_hop_fixture, shared_review_assets, monkeypatch, **options)


@pytest.mark.parametrize("memory_mb", [64 * 1024, 200], ids=["room", "tight"])
def test_admission_changes_neither_order_nor_identities_nor_prompts(lane, memory_mb: int) -> None:
    tight = memory_mb == 200
    seen = []
    for memory in (None, memory_mb):
        current = lane(f"memory-{memory}", together=1 if tight else PACKAGES)
        document = current.run(memory)
        assert sum('"reanalysis_ticket"' in request for request in current.model.requests) == PACKAGES
        assert current.order == IN_ORDER and not current.open
        # Events and receipts carry their time, so their hashes differ from run to run.
        for row in (document["ledger_shard"], *document["proposal_audit"]["items"]):
            row.pop("sha256", None), row.pop("receipt_sha256", None)
        written = json.dumps(document, default=str).replace(str(current.review.root), "")
        seen.append((sorted(current.model.requests), written))
    assert seen[0] == seen[1]

    # In tight memory judging, follow-up and gate of the open package ran to their end each time.
    assert current.most_open == (1 if tight else PACKAGES)
    waits = PACKAGES - 1 if tight else 0
    assert current.reasons() == [*["memory_low_next_package_waits", "one_package_always_open"] * waits, "lane_ended"]
    assert current.events[-1]["held_times_total"] == waits
    assert current.dispatcher._answer_entities > capacity._ANSWER_START_ENTITIES  # The follow-ups were measured.
    assert not current.dispatcher._packages
    assert all(state.place.built_at is not None for state in current.states)


def test_one_more_look_at_a_left_out_check_never_waits_for_the_memory_of_its_own_package(lane, monkeypatch) -> None:
    current = lane("handed-over")
    first_context, hand_over, verify = teams.claim_context, teams._hand_over_checks, teams._on_streaming_verify_refute
    left_out = Spot(CHECK, "src/isolated_svc.cpp", 2, "isolated_parse", (1, 3), ("raw_input",), entry=True)
    handed: dict[tuple[str, str], int] = {}
    looked: list[tuple[str, bool]] = []

    def context(*args, **options):
        found = first_context(*args, **options)
        return replace(found, checks=replace(found.checks, values=("raw_input",), spots=(left_out,)))

    def handing_over(coord, state, claim_id, *args, bounce_index: int, **options):
        started = hand_over(coord, state, claim_id, *args, bounce_index=bounce_index, **options)
        if started:
            handed[state.work.package_id, claim_id] = bounce_index
        return started

    def verified(coord, payload, handle):
        state, claim_id, bounce_index = payload
        verify(coord, payload, handle)
        if state.claims_by_id[claim_id].handover_round == bounce_index:
            looked.append((state.work.package_id, state.place in current.dispatcher._packages))

    monkeypatch.setattr(teams, "claim_context", context)
    monkeypatch.setattr(teams, "_hand_over_checks", handing_over)
    monkeypatch.setattr(teams, "_on_streaming_verify_refute", verified)
    document = current.run(200)
    assert document["counts"]["claims"] == 1  # All packages ask about the same function.
    assert [package for package, _claim in handed] == IN_ORDER
    assert looked == [(package, True) for package in IN_ORDER]  # Its place was kept until that round was over.
    assert current.order == IN_ORDER and current.most_open == 1 and not current.open
    assert current.reasons() == [
        *["memory_low_next_package_waits", "one_package_always_open"] * (PACKAGES - 1), "lane_ended"]
    assert not current.dispatcher._packages


def test_memory_that_something_else_gives_back_opens_the_next_package(lane) -> None:
    current = lane("freed", together=PACKAGES)  # The first package only ends once all the others are open too.
    current.on_wait = lambda: setattr(current.machine, "room", Room(64 * 1024 * MIB, 16.0))
    current.run(200)
    assert current.order == IN_ORDER and current.most_open == PACKAGES
    assert current.reasons() == ["memory_low_next_package_waits", "memory_ok", "lane_ended"]


def test_a_failed_package_gives_its_memory_back(lane, monkeypatch) -> None:
    current = lane("failed")

    def without_an_index(*_args):
        raise RetrievalGap("no index for this package")

    monkeypatch.setattr(teams, "_red_cells", without_an_index)
    document = current.run(200)
    assert current.order == IN_ORDER
    assert document["counts"]["claims"] == 0 and not current.model.requests
    assert current.events[-1]["reason"] == "lane_ended"
    assert current.events[-1]["before"] == 0


@pytest.mark.parametrize("cause", ["fault", "stop"])
def test_a_fault_or_a_stop_while_a_package_waits_ends_the_lane(lane, monkeypatch, cause: str) -> None:
    current = lane(cause)
    go_on = threading.Event()

    def stopped() -> None:
        go_on.set()
        raise execution_safety.ReviewStopped("stop")

    def broken(*_args):
        assert go_on.wait(5)
        raise teams.IntegrityError("fault")

    current.on_wait = go_on.set if cause == "fault" else (
        lambda: monkeypatch.setattr(execution_safety, "check_running", stopped))
    monkeypatch.setattr(teams, "_red_cells", broken)
    error = teams.IntegrityError if cause == "fault" else execution_safety.ReviewStopped
    with pytest.raises(error, match=cause):
        current.run(200)
    assert current.order == IN_ORDER[:1]
    assert current.reasons() == ["memory_low_next_package_waits", "lane_ended"]
    assert not current.dispatcher._packages
