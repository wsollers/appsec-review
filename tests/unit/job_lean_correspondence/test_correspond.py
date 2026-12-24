"""Records are made, kept, or say why there is none, and one function never costs another its record."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace

from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence.correspond import ImageNotUsable, ModelMismatch, round_gaps
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction
from appsec_review.lean.determination.vocabulary import BoundarySource, CorrespondenceLevel, Disposition
from tests.unit.job_lean_correspondence.fakes import DISAGREED, UNNOTICED, Fake, run, saved
from tests.unit.lean_determination.examples import Target, function, sha

#: Three modeled functions. The contract names ``serve``, which calls the other two.
WHOLE = Target(scope=("serve",))
BOOM = RuntimeError("the container was killed")
OTHER_IMAGE = ImageNotUsable("local image digest mismatch")


def gaps(done) -> list[tuple[str, str]]:
    rows = round_gaps("packet", done, "compare.x")
    assert not any(row["retryable"] for row in rows), "only an image that could not be used is worth repeating the job for"
    return [(row["code"].upper(), row["scope_id"]) for row in rows]


def levels(done) -> dict[str, str]:
    return {name: row.level.value for name, row in sorted(done.records.items())}


@pytest.mark.parametrize("result, reason", [
    (DISAGREED, "1 of 100 inputs disagree"),
    (UNNOTICED, "missed 1 deliberately wrong models: no check"),
    ({"controls": []}, "no deliberately wrong model"),
    ({"reason": "no input generator for a callback"}, "no input generator for a callback"),
], ids=["disagreement", "unnoticed-control", "no-control", "refused"])
def test_a_function_is_tested_only_when_nothing_disagreed_and_the_check_can_fail(result, reason: str) -> None:
    done = run(WHOLE, Fake({"parse": result}))

    assert levels(done) == {"parse": "none", "read_u16": "tested", "serve": "tested"}
    assert reason in (done.records["parse"].reason or "")
    assert not done.unfinished
    assert all(row.bounded is None and row.proven is None for row in done.records.values())


def test_a_disagreement_is_a_result_and_a_refusal_is_one_gap() -> None:
    assert gaps(run(WHOLE, Fake({"parse": DISAGREED}))) == []
    refused = Fake({"parse": {"reason": "no input generator"}, "serve": {"reason": "no input generator"}})
    assert gaps(run(WHOLE, refused)) == [("PRODUCER_REPORTED_GAP", "packet")]


@pytest.mark.parametrize("fault, reason", [(BOOM, "the container was killed"), (None, "returned nothing")],
                         ids=["crash", "no-answer"])
def test_a_function_that_fails_is_tried_alone_and_costs_no_other_its_record(fault, reason: str) -> None:
    fake = Fake({"parse": fault})
    done = run(WHOLE, fake)

    assert levels(done) == {"parse": "none", "read_u16": "tested", "serve": "tested"}
    assert fake.calls[0] == ("parse", "read_u16", "serve") and ("parse",) in fake.calls
    assert done.unfinished == ("parse",) and reason in (done.records["parse"].reason or "")
    assert done.records["parse"].tested is None
    assert gaps(done) == [("PRODUCER_FAILED", "parse")]


@dataclass
class Limited(Fake):
    """A group takes as long as all of its functions together, and is stopped at the time limit."""

    takes: Mapping[str, float] = field(default_factory=dict)
    limit: float = 540

    def compare(self, unit: str, symbols: Sequence[str], again: Any) -> list[Comparison]:
        together = sum(self.takes.get(name, 20) for name in symbols)
        self.seconds = min(together, self.limit)
        made = super().compare(unit, symbols, again)
        if together > self.limit:
            raise RuntimeError("the native run took too long")
        return made


@pytest.mark.parametrize("slow, unfinished", [(400, ()), (600, ("f07",))], ids=["slow", "too-slow-alone"])
def test_a_group_that_runs_out_of_time_leaves_the_records_of_functions_compared_alone(
        slow: float, unfinished: tuple[str, ...]) -> None:
    names = tuple(f"f{i:02}" for i in range(18))
    target = Target(functions=tuple(function(name, 10 * i + 1, name) for i, name in enumerate(names)), scope=names,
                    called=names[:1])
    plan = {"f03": DISAGREED, "f11": {"reason": "no input generator"}}
    group, alone = (Limited(plan, takes={"f07": slow}) for _ in range(2))

    together, each = (run(target, fake, size=size, total=10_000) for fake, size in ((group, 18), (alone, 1)))

    assert group.calls[0] == names and len(alone.calls) == 18
    assert {name: replace(row, cost=Cost()) for name, row in together.records.items()} == {
        name: replace(row, cost=Cost()) for name, row in each.records.items()}
    assert together.unfinished == each.unfinished == unfinished
    assert gaps(together) == gaps(each)


def test_a_group_without_the_memory_build_is_compared_again_in_parts() -> None:
    class NoMemory(Fake):
        def compare(self, unit: str, symbols: Sequence[str], again: Any) -> list[Comparison]:
            if "parse" in symbols:
                self.notes.append(f"{unit}: the memory build failed")
            return super().compare(unit, symbols, again)

    fake = NoMemory()
    done = run(WHOLE, fake)

    assert levels(done) == {"parse": "tested", "read_u16": "tested", "serve": "tested"}
    assert ("parse",) in fake.calls and {"read_u16", "serve"} <= {name for call in fake.calls[1:] for name in call}
    assert done.notes == ("src/packet.cpp: the memory build failed",)

    class OnlyTogether(Fake):
        def compare(self, unit: str, symbols: Sequence[str], again: Any) -> list[Comparison]:
            if len(symbols) > 1:
                self.notes.append(f"{unit}: the memory build failed")
            return super().compare(unit, symbols, again)

    assert run(WHOLE, OnlyTogether()).notes == ()


def test_time_lost_in_a_failed_attempt_is_part_of_the_cost() -> None:
    done = run(WHOLE, Fake({"parse": BOOM}, seconds=9.0))
    # 9 s shared by three, then 9 s in a half with one other or alone.
    assert done.records["parse"].cost.wall_ms > 9000
    assert done.records["parse"].cost.wall_ms == done.records["parse"].cost.container_ms
    assert sum(row.cost.wall_ms for row in done.records.values()) >= 18_000


def test_functions_not_reached_say_so() -> None:
    fake = Fake(seconds=10)
    done = run(WHOLE, fake, total=15, size=1)

    assert len(fake.calls) == 2
    assert len(done.not_reached) == 1 and done.unfinished == done.not_reached
    late = done.records[done.not_reached[0]]
    assert late.level is CorrespondenceLevel.NONE and "not reached within the 15 s" in (late.reason or "")
    assert gaps(done) == [("TRUNCATED", "packet")]


def test_named_functions_are_completed_one_after_the_other_and_the_nearest_to_complete_goes_first() -> None:
    # No model needs ``alone``, because its caller has none.
    target = Target(scope=("assembly", "broad", "small"), not_modeled=frozenset({"assembly"}), functions=(
        function("alone", 1, "alone"),
        function("assembly", 6, "assembly", ("alone",)),
        function("broad", 11, "broad", ("part", "piece")),
        function("part", 21, "part"),
        function("piece", 31, "piece"),
        function("small", 41, "small", ("tail",)),
        function("tail", 51, "tail")))
    fake = Fake({"small": BOOM, "tail": BOOM, "piece": BOOM})
    first = run(target, fake, size=1)

    assert [name for name, in fake.calls] == ["small", "tail", "broad", "part", "piece", "alone"]
    fake = Fake()
    run(target.changed("two"), fake, saved(target, first), size=1)
    assert [name for name, in fake.calls] == ["piece", "small", "tail"], "records that are kept are not left to do"


def test_nothing_starts_when_no_time_is_left() -> None:
    started = []
    done = run(WHOLE, Fake(), total=0, start=lambda: started.append(1))

    assert started == [], "preparing a comparison takes minutes, so it must not start either"
    assert len(done.not_reached) == 3 and done.unfinished == done.not_reached
    assert all("not reached within the 0 s" in (row.reason or "") for row in done.records.values())
    assert gaps(done) == [("TRUNCATED", "packet")]


def test_a_model_the_manifest_does_not_name_is_not_compared() -> None:
    fake = Fake(keys={"parse": ModelMismatch("another model"), "read_u16": KeyError("odd")})
    done = run(WHOLE, fake)

    assert fake.calls == [("serve",)]
    assert levels(done) == {"parse": "none", "read_u16": "none", "serve": "tested"}
    assert gaps(done) == [("PRODUCER_FAILED", "read_u16"), ("PROVENANCE_UNAVAILABLE", "parse")]


def test_unchanged_functions_keep_their_record_without_starting_anything() -> None:
    first = run(WHOLE, Fake({"parse": DISAGREED}))
    fake = Fake()
    again = run(WHOLE.changed("two"), fake, saved(WHOLE, first))

    assert fake.calls == []
    assert {n: r.ref.sha256 for n, r in again.records.items()} == {n: r.ref.sha256 for n, r in first.records.items()}
    assert {row.disposition for row in again.items} == {Disposition.REUSED}
    assert all(row.previous == row.current for row in again.items)


def test_new_text_means_a_new_comparison_and_a_new_place_does_not() -> None:
    """The code is the same in all three snapshots, for example after a new comment. The record names lines of it."""
    first = run(WHOLE, Fake())
    where = first.records["parse"].tested.written_at
    assert (where.source_path, where.start_line, where.end_line) == ("src/packet.cpp", 11, 20)
    moved = WHOLE.changed("two", function("parse", 15, "parse", ("read_u16",)))
    assert run(moved, fake := Fake(), saved(WHOLE, first)).records["parse"].ref == first.records["parse"].ref
    assert fake.calls == []

    noted = WHOLE.changed("two", function("parse", 11, "parse", ("read_u16",), source_text_sha256=sha("with a comment")))
    again = run(noted, fake, saved(WHOLE, first))
    assert fake.calls == [("parse",)] and again.kept == ("read_u16", "serve")
    assert again.records["parse"].tested.written_at.source_text_sha256 == sha("with a comment")


def test_a_changed_function_and_its_callers_get_a_new_record() -> None:
    first = run(WHOLE, Fake())
    fake = Fake()
    changed = WHOLE.changed("two", function("parse", 11, "parse differently", ("read_u16",)))
    again = run(changed, fake, saved(WHOLE, first))

    assert fake.calls == [("parse", "serve")]
    assert again.kept == ("read_u16",)
    assert again.records["read_u16"].ref == first.records["read_u16"].ref
    for name in ("parse", "serve"):
        assert again.records[name].correspondence_id != first.records[name].correspondence_id
    assert {row.subject: row.disposition for row in again.items} == {
        "parse": Disposition.REGENERATED, "read_u16": Disposition.REUSED, "serve": Disposition.REGENERATED}


def names(*callbacks: str) -> Precondition:
    """What ``serve`` needs at its start: ``p`` is one of these functions."""
    return Precondition("callback", "p is one of these.", " ∨ ".join(f'is_function(p, "{name}")' for name in callbacks),
                        ("caller-length",))


def test_other_functions_behind_a_pointer_mean_a_new_comparison() -> None:
    """The inputs use the functions that the contract names, so a record says nothing about other ones."""
    code = (*WHOLE.functions, function("on_packet", 61, "on"), function("on_other", 71, "other", ("helper",)),
            function("helper", 81, "helps"))
    before = replace(WHOLE, functions=code, on_entry=(names("on_packet"),))
    first = run(before, Fake())

    def again(**changes) -> list[tuple[str, ...]]:
        fake = Fake()
        done = run(before.changed("two", *changes.pop("functions", ()), **changes), fake, saved(before, first))
        assert all(done.records[name].ref == first.records[name].ref for name in done.kept)
        return fake.calls

    assert again() == again(functions=(function("on_other", 71, "changed"),)) == []
    assert again(on_entry=(names("on_other"),)) == again(on_entry=(names("on_other", "on_packet"),)) == [("serve",)]
    assert again(functions=(function("on_packet", 61, "changed"),)) == [("serve",)]
    assert again(removed=("on_packet",)) == [("serve",)]

    before = replace(before, on_entry=(names("on_other"),))
    first = run(before, Fake())
    assert again(functions=(function("helper", 81, "changed"),)) == [("serve",)], "it runs what the callback calls"


def test_another_list_of_functions_without_a_model_means_a_new_comparison() -> None:
    """Without a name in the contract, a pointer gets a function of the build, but never one without a model."""
    first = run(WHOLE, Fake())
    fake = Fake()
    outside = BoundaryFunction.of("on_packet", BoundarySource.CONTRACT, (), (BoundaryBody("on_packet", "src/on.cpp", None, True, (), ()),), ())
    run(WHOLE.changed("two", boundary=(outside,)), fake, saved(WHOLE, first))

    assert fake.calls == [("parse", "read_u16", "serve")]


def test_removed_and_no_longer_modeled_functions_are_listed_without_a_record() -> None:
    first = run(WHOLE, Fake())
    smaller = WHOLE.changed("two", removed=("serve",), scope=("parse", "read_u16"), not_modeled=frozenset({"parse"}))
    again = run(smaller, Fake(), saved(WHOLE, first))

    assert set(again.records) == {"read_u16"}
    assert {row.subject: row.disposition for row in again.items} == {
        "parse": Disposition.INVALIDATED, "read_u16": Disposition.REUSED, "serve": Disposition.RETIRED}


def test_an_unfinished_comparison_is_tried_again_although_nothing_changed() -> None:
    first = run(WHOLE, Fake({"parse": BOOM}))
    assert [name for name, row in first.records.items() if row.unfinished] == ["parse"]
    fake = Fake()
    again = run(WHOLE.changed("two"), fake, saved(WHOLE, first))

    assert fake.calls == [("parse",)] and again.kept == ("read_u16", "serve")
    assert levels(again)["parse"] == "tested" and not again.records["parse"].unfinished


def test_when_no_comparison_can_start_kept_records_survive_and_one_gap_says_why() -> None:
    first = run(WHOLE, Fake())
    changed = WHOLE.changed("two", function("parse", 11, "parse differently", ("read_u16",)))

    def start():
        raise FileNotFoundError("the build image is missing")

    again = run(changed, Fake(), saved(WHOLE, first), start=start)

    assert levels(again) == {"parse": "none", "read_u16": "tested", "serve": "none"}
    assert again.unfinished == ("parse", "serve")
    assert "the build image is missing" in (again.records["parse"].reason or "")
    assert gaps(again) == [("PRODUCER_BLOCKED", "packet")]


def test_a_resume_tries_again_when_an_image_could_not_be_used_at_the_start() -> None:
    def start():
        raise OTHER_IMAGE

    gap, = round_gaps("packet", run(WHOLE, Fake(), start=start), "compare.x")

    assert (gap["code"], gap["scope_id"], gap["retryable"]) == ("producer_blocked", "packet", True)
    assert "3 functions" in gap["reason"] and "local image digest mismatch" in gap["reason"]


@pytest.mark.parametrize("plan, total, tested", [
    ({"parse": OTHER_IMAGE}, 1000, ["read_u16", "serve"]),
    ({"parse": OTHER_IMAGE}, 15, []),
], ids=["tried-alone", "then-out-of-time"])
def test_a_resume_tries_again_when_an_image_could_not_be_used_later(plan, total: int, tested: list[str]) -> None:
    done = run(WHOLE, Fake(plan, seconds=10), total=total)

    rows = round_gaps("packet", done, "compare.x")
    assert [name for name, level in levels(done).items() if level == "tested"] == tested
    assert set(done.without_image) == set(done.unfinished) == set(done.records) - set(tested)
    assert [(row["code"], row["scope_id"], row["retryable"]) for row in rows] == [("producer_blocked", "packet", True)]
    assert f"{len(done.unfinished)} functions" in rows[0]["reason"]


@pytest.mark.parametrize("second, expected", [
    (None, []), (BOOM, [("PRODUCER_FAILED", "parse")])], ids=["compared", "other-failure"])
def test_an_image_that_could_be_used_again_leaves_no_gap(second, expected: list[tuple[str, str]]) -> None:
    class Again(Fake):
        def compare(self, unit, symbols, again):
            if not self.calls:
                self.calls.append(tuple(symbols))
                raise OTHER_IMAGE
            return super().compare(unit, symbols, again)

    done = run(WHOLE, Again({"parse": second} if second else {}))

    assert done.without_image == {} and gaps(done) == expected


def test_the_round_of_another_contract_is_refused() -> None:
    first = saved(WHOLE, run(WHOLE, Fake()))
    other = replace(first, contract=replace(first.contract, contract_id="other"))
    with pytest.raises(ValueError, match="previous round is about other"):
        run(WHOLE, Fake(), other)
