"""Records are made, kept, or say why there is none, and one function never costs another its record."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_correspondence.correspond import ModelMismatch, round_gaps
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel, Disposition
from tests.unit.job_lean_correspondence.fakes import DISAGREED, UNNOTICED, Fake, run, saved
from tests.unit.lean_determination.examples import Target, function

#: Three modeled functions. The contract names ``serve``, which calls the other two.
WHOLE = Target(scope=("serve",))
BOOM = RuntimeError("the container was killed")


def gaps(done) -> list[tuple[str, str]]:
    rows = round_gaps("packet", done, "compare.x")
    assert not any(row["retryable"] for row in rows), "one component's gap would make every resume repeat the job"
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
    assert fake.calls[0] == ("parse", "read_u16", "serve") and fake.calls[-1] == ("parse",)
    assert done.unfinished == ("parse",) and reason in (done.records["parse"].reason or "")
    assert done.records["parse"].tested is None
    assert gaps(done) == [("PRODUCER_FAILED", "parse")]


def test_time_lost_in_a_failed_attempt_is_part_of_the_cost() -> None:
    done = run(WHOLE, Fake({"parse": BOOM}, seconds=9.0))
    # 9 s shared by three, then 9 s in a half with one other or alone.
    assert done.records["parse"].cost.wall_ms > 9000
    assert done.records["parse"].cost.wall_ms == done.records["parse"].cost.container_ms
    assert sum(row.cost.wall_ms for row in done.records.values()) >= 18_000


def test_functions_of_the_contract_go_first_and_those_not_reached_say_so() -> None:
    fake = Fake(seconds=10)
    done = run(WHOLE, fake, total=15, size=1)

    assert fake.calls[0] == ("serve",) and len(fake.calls) == 2
    assert len(done.not_reached) == 1 and done.unfinished == done.not_reached
    late = done.records[done.not_reached[0]]
    assert late.level is CorrespondenceLevel.NONE and "not reached within the 15 s" in (late.reason or "")
    assert gaps(done) == [("TRUNCATED", "packet")]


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


def test_the_round_of_another_contract_is_refused() -> None:
    first = saved(WHOLE, run(WHOLE, Fake()))
    other = replace(first, contract=replace(first.contract, contract_id="other"))
    with pytest.raises(ValueError, match="previous round is about other"):
        run(WHOLE, Fake(), other)
