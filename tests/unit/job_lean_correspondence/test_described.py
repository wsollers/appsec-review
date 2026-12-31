"""What recorded calls say about descriptions, and that a missing answer is never taken for a good one."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence.correspond import ComponentRound, _Results, round_gaps
from appsec_review.jobs.job_lean_correspondence.described import LATER, NEVER_CALLED, descriptions, readable
from appsec_review.lean.compare.descriptions import CallChecks, Contradiction
from appsec_review.lean.determination.bundle import CorrespondencePart
from appsec_review.lean.determination.component import ElsewhereRow
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.model import (
    CASE_LIMIT,
    BoundaryBody,
    BoundaryFunction,
    DescriptionTests,
    ModelVariable,
    ReturnReason,
)
from appsec_review.lean.determination.vocabulary import Disposition
from tests.unit.job_lean_correspondence.fakes import (
    DISAGREED,
    HARNESS,
    UNNOTICED,
    Fake,
    compared,
    run,
    saved,
    state_of,
)
from tests.unit.lean_determination.examples import RECV, Target, function, throwing

BOOM = RuntimeError("the container was killed")
#: ``serve`` calls ``parse``, which calls ``recv``. ``read_u16`` makes no call that leaves the model.
SCOPE = ("serve",)


def target(expr: str = "returns or ends", **settings: Any) -> Target:
    facts = (replace(RECV, lean_expr=expr, ends_by_exception=expr.startswith("returns or ends")),)
    return Target(scope=SCOPE, **{**throwing(("server", True)), "facts": facts, **settings})


def checks(**counts: Any) -> dict[str, Any]:
    return {"described": {RECV.assumption_id: CallChecks("recv", **counts)}}


GOOD = checks(checked=40, not_covered=2, undecided=Counter({"bytes that are not known": 3}), unchecked=("keeps variable(log)",))
WRONG = checks(checked=40, contradicted=1, contradictions=[
    Contradiction("3 0 p 4 00000000", 1, "changes", "byte 0 of object 0 was 00 and is 07")])
ALL_GOOD = {"parse": GOOD, "serve": GOOD}


def by_function(done: ComponentRound) -> dict[str, DescriptionTests]:
    """The documents by the function whose record they belong to."""
    from appsec_review.lean.determination.description_tests import tests_id

    names = {tests_id(RECV.assumption_id, row): name for name, row in done.records.items()}
    return {names[name]: row for name, row in done.described.items()}


def gaps(done: ComponentRound) -> list[str]:
    rows = round_gaps("packet", done, "compare.x")
    assert not any(row["retryable"] for row in rows)
    return [row["reason"] for row in rows]


@pytest.mark.parametrize("written, left", [
    (("count@src/a.cpp",), """(errnoFrom' (variedBut' mem' after' ["(errno)"]) after')"""),
    ((), """(errnoFrom' (variedBut' mem' after' ["count@src/a.cpp", "(errno)"]) after')"""),
], ids=["can-write", "can-not-write"])
def test_a_described_call_may_change_the_variables_that_its_code_can_write(written: tuple[str, ...], left: str) -> None:
    state = state_of(target("returns"))
    count = ModelVariable("count@src/a.cpp", "net::count", "int", 4, False)
    body = BoundaryBody("recv", "src/recv.cpp", None, False,
                        (ReturnReason(V.ReturnKind.RETURNS, "It returns.", None, None),), ())
    row = BoundaryFunction.of("recv", V.BoundarySource.CONTRACT, (RECV.assumption_id,), (body,), changed=written)
    functions = tuple(replace(f, variables=(count,)) if f.function_id == "parse" else f for f in state.manifest.functions)
    state = replace(state, manifest=replace(state.manifest, functions=functions, boundary_functions=(row,)))

    outside = descriptions(state)[RECV.assumption_id].outside
    assert outside is not None and outside.kept() == left


def test_each_function_that_can_make_the_call_gets_one_document() -> None:
    fake = Fake(ALL_GOOD)
    done = run(target(), fake)

    tests = by_function(done)
    assert sorted(tests) == ["parse", "serve"]
    row = tests["parse"]
    assert (row.checked, row.not_covered, row.undecided, row.not_run) == (40, 2, 3, None)
    assert row.unchecked == ("keeps variable(log)",)
    assert row.passed and row.assumption.id == RECV.assumption_id
    assert row.transcript_sha256 in fake.transcripts
    assert gaps(done) == []


def test_a_contradiction_names_the_function_and_the_input_and_is_a_result() -> None:
    done = run(target(), Fake({**ALL_GOOD, "parse": WRONG}))

    row = by_function(done)["parse"]
    assert not row.passed and row.contradictions[0].function_id == "parse"
    assert row.contradictions[0].case == "3 0 p 4 00000000" and row.contradictions[0].clause == "changes"
    assert done.records["parse"].level.value == "tested", "the answers were the real ones, so the comparison stands"
    assert gaps(done) == []


@pytest.mark.parametrize("length, kept", [(50_000, True), (CASE_LIMIT + 1, False)], ids=["long", "too long"])
def test_a_contradiction_has_its_input_or_none(length: int, kept: bool) -> None:
    found = Contradiction("c" * length, 1, "changes", "byte 0 of object 0 was 00 and is 07")
    done = run(target(), Fake({**ALL_GOOD, "parse": checks(checked=40, contradicted=1, contradictions=[found])}))
    assert by_function(done)["parse"].contradictions[0].case == (found.case if kept else None)


@pytest.mark.parametrize("fault, why", [
    (BOOM, "the container was killed"), (None, "returned nothing"),
], ids=["crash", "no-answer"])
def test_a_comparison_that_failed_leaves_the_description_open(fault: Any, why: str) -> None:
    done = run(target(), Fake({**ALL_GOOD, "parse": fault}))

    row = by_function(done)["parse"]
    assert row.not_run is not None and row.not_run.startswith(LATER) and why in row.not_run
    assert not row.passed and by_function(done)["serve"].passed


def test_a_comparison_without_a_generator_and_one_that_does_not_report_are_not_passes() -> None:
    done = run(target(), Fake({"parse": {"reason": "no input generator for a callback"}}))

    tests = by_function(done)
    assert tests["parse"].not_run == "no input generator for a callback"
    assert tests["serve"].not_run == "the comparison did not report on it"
    assert "1 of 1" in gaps(done)[-1]


def test_a_description_that_no_call_checked_is_not_tested() -> None:
    done = run(target(), Fake({"parse": checks(), "serve": checks()}))

    assert {row.not_run for row in done.described.values()} == {NEVER_CALLED}
    assert not any(row.passed for row in done.described.values())
    assert "1 of 1" in gaps(done)[-1]


def test_a_description_that_cannot_be_read_is_not_handed_to_the_comparison() -> None:
    odd = target("returns; ensures nonsense(arg7)")

    known, _ = readable(descriptions(state_of(odd)).values())
    done = run(odd, Fake())

    assert known == []
    assert "can't be read" in (by_function(done)["parse"].not_run or "")


def test_a_call_that_changes_memory_elsewhere_is_not_tested() -> None:
    """The recorded calls don't have the parameters that name this memory."""
    table = replace(RECV, assumption_id="RECV-REACHES", lean_expr=None, ends_by_exception=False,
                    elsewhere=(ElsewhereRow(SCOPE, "changes p, 4"),))
    described = replace(RECV, lean_expr="returns; changes elsewhere", ends_by_exception=False, limits=("RECV-REACHES",))
    scene = target(facts=(described, table))

    known, _ = readable(descriptions(state_of(scene)).values())
    done = run(scene, Fake(ALL_GOOD))

    assert known == []
    document = by_function(done)["parse"]
    assert document.checked == 0 and "depends on the function whose call leads to it" in (document.not_run or "")


def test_only_a_description_that_says_so_leaves_out_calls_that_throw() -> None:
    assert readable(descriptions(state_of(target())).values())[1] == {RECV.assumption_id}
    assert readable(descriptions(state_of(target("returns"))).values())[1] == frozenset()


def test_a_document_is_reused_with_its_record() -> None:
    first = run(target(), Fake({**ALL_GOOD, "parse": WRONG}))
    fake = Fake()
    second = run(target(), fake, saved(target(), first))

    assert fake.calls == [] and second.described == first.described
    assert second.records == first.records


def without_documents(done: ComponentRound) -> CorrespondencePart:
    return replace(saved(target(), done), description_tests=())


def dispositions(done: ComponentRound) -> dict[str, Disposition]:
    return {row.subject: row.disposition for row in done.items}


def older_format(done: ComponentRound) -> CorrespondencePart:
    """The documents as they were before they said which description and code they are about."""
    part = saved(target(), done)
    return replace(part, description_tests=tuple(replace(row, basis=None) for row in part.description_tests))


@pytest.mark.parametrize("before", [without_documents, older_format])
def test_a_missing_or_older_document_is_made_again_and_the_record_stays(
        before: Callable[[ComponentRound], CorrespondencePart]) -> None:
    first = run(target(), Fake(ALL_GOOD))
    fake = Fake({**ALL_GOOD, "parse": {**WRONG, "seconds": 7.0}})
    second = run(target(), fake, before(first))

    assert fake.calls == [("serve", "parse")] or fake.calls == [("parse", "serve")]
    assert {name: row.ref for name, row in second.records.items()} == {n: r.ref for n, r in first.records.items()}
    assert set(dispositions(second).values()) == {Disposition.REUSED}
    assert by_function(second)["parse"].contradictions
    assert by_function(second)["parse"].cost.wall_ms == 7000, "no record counts this time"
    assert by_function(second)["parse"].transcript_sha256 in fake.transcripts


def test_another_description_is_tested_although_the_record_stays() -> None:
    first = run(target(), Fake(ALL_GOOD))
    fake = Fake(ALL_GOOD)
    other = target("returns")
    second = run(other, fake, saved(target(), first))

    assert len(fake.calls) == 1 and second.records["parse"].ref == first.records["parse"].ref
    assert by_function(second)["parse"].assumption != by_function(first)["parse"].assumption


@pytest.mark.parametrize("between", ["changed", "gone"])
def test_a_contradiction_comes_back_with_the_code_it_was_found_in(between: str) -> None:
    """The record of round 1 is kept for a decision while the code is different, but its document is not."""
    first = run(target(), Fake({**ALL_GOOD, "parse": WRONG}))
    if between == "changed":
        middle = target().changed("two", function("parse", 11, "parse two", ("read_u16",)))
        second = run(middle, Fake(ALL_GOOD), saved(target(), first))
        assert by_function(second)["parse"].passed
        bundle = replace(saved(middle, second), kept_correspondences=(first.records["parse"],))
    else:
        rest = {name: row for name, row in first.described.items() if row != by_function(first)["parse"]}
        bundle = replace(saved(target(), first), description_tests=tuple(rest.values()))
    fake = Fake({**ALL_GOOD, "parse": WRONG})
    third = run(target(), fake, bundle)

    assert any("parse" in call for call in fake.calls)
    assert third.records["parse"].ref == first.records["parse"].ref
    assert by_function(third)["parse"].contradictions


@pytest.mark.parametrize("settings, why", [
    ({"fake": Fake({"parse": BOOM, "serve": BOOM})}, "the container was killed"),
    ({"fake": Fake(ALL_GOOD), "total": 0}, "0 s this job may take"),
], ids=["crash", "no-time"])
def test_a_repeat_that_does_not_end_costs_no_record_and_is_tried_again(settings: Mapping[str, Any], why: str) -> None:
    first = run(target(), Fake(ALL_GOOD))
    options = dict(settings)
    second = run(target(), options.pop("fake"), without_documents(first), **options)

    assert {name: row.ref for name, row in second.records.items()} == {n: r.ref for n, r in first.records.items()}
    assert set(dispositions(second).values()) == {Disposition.REUSED}
    assert not second.failed and not second.not_reached and not second.unfinished
    assert second.unchecked == ("parse", "serve") and why in (by_function(second)["parse"].not_run or "")
    assert "functions with a kept record" in gaps(second)[0]
    fake = Fake(ALL_GOOD)
    assert by_function(run(target(), fake, saved(target(), second)))["parse"].passed and fake.calls


def test_an_answer_that_would_be_the_same_again_is_not_asked_for_again() -> None:
    refused = checks(not_run="Lean rejected the description")
    first = run(target(), Fake({"parse": refused, "serve": refused}))
    fake = Fake(ALL_GOOD)
    second = run(target(), fake, saved(target(), first))

    assert fake.calls == [] and by_function(second)["parse"].not_run == "Lean rejected the description"


def test_a_repeat_that_shows_a_disagreement_replaces_the_record() -> None:
    first = run(target(), Fake(ALL_GOOD))
    second = run(target(), Fake({**ALL_GOOD, "parse": {**GOOD, **DISAGREED}}), without_documents(first))

    assert second.records["parse"].level.value == "none" and second.records["parse"].tested.disagreed == 1
    assert second.records["parse"].ref != first.records["parse"].ref
    assert dispositions(second)["parse"] is Disposition.REGENERATED
    assert "disagreement" in next(row.reason for row in second.items if row.subject == "parse")
    assert "parse" not in second.kept and "serve" in second.kept


CHOSEN = {"chosen": Counter({"recv": 100}), **checks(not_run="calls recv, which no run may call")}


@pytest.mark.parametrize("fault", [UNNOTICED, BOOM, {"reason": "no input generator for a callback"}],
                         ids=["unnoticed", "crash", "no-generator"])
@pytest.mark.parametrize("answers, stays", [(CHOSEN, False), (GOOD, True)], ids=["chosen", "recorded"])
def test_a_record_gives_way_if_its_answers_were_chosen_from_an_older_text(
        answers: Mapping[str, Any], stays: bool, fault: Any) -> None:
    first = run(target(), Fake({"parse": answers, "serve": answers}))
    assert first.records["parse"].level.value == "tested"
    result = {**answers, **fault} if isinstance(fault, dict) else fault
    second = run(target("returns"), Fake({"parse": result, "serve": answers}), saved(target(), first))

    assert (second.records["parse"].ref == first.records["parse"].ref) is stays
    assert second.records["parse"].level.value == ("tested" if stays else "none")
    reason = next(row.reason for row in second.items if row.subject == "parse")
    assert ("chosen from a description that may say something else now: external:recv" in reason) is not stays


def test_a_record_with_chosen_answers_stays_while_the_description_says_the_same() -> None:
    first = run(target(), Fake({"parse": CHOSEN, "serve": CHOSEN}))
    fake = Fake()
    assert run(target(), fake, saved(target(), first)).records == first.records and not fake.calls
    reworded = target(facts=(replace(RECV, statement="The same in other words."),))
    second = run(reworded, Fake({"parse": UNNOTICED, "serve": BOOM}), saved(target(), first))
    assert second.records == first.records


#: Another file declares ``recv`` with other arguments, so two descriptions are about it.
SECOND = "external:recv/0123456789"
NOT_RUN = "calls recv, which no run may call"
BOTH = {"chosen": Counter(recv=100), "externals": {"recv": ("i32 (ptr)", "i64 (ptr, i64)")},
        "described": {name: CallChecks("recv", not_run=NOT_RUN) for name in (RECV.assumption_id, SECOND)}}


def declared_twice(first: str = "returns or ends", second: str | None = "returns or ends") -> Target:
    """``parse`` calls ``recv`` with both types. The second one has no description if ``second`` is None."""
    settings = throwing(("server", True))
    (_, unknown), = settings["generated"]
    other = replace(unknown, assumption_id=SECOND, statement="recv, compiled as i64 (ptr, i64), is not modeled.")
    facts = tuple(replace(RECV, assumption_id=name, lean_expr=text, ends_by_exception="ends" in text)
                  for name, text in ((RECV.assumption_id, first), (SECOND, second)) if text is not None)
    return Target(**{**settings, "facts": facts, "generated": (("parse", unknown), ("parse", other))})


@pytest.mark.parametrize("before, after, again", [
    ({}, {}, False),
    ({}, {"first": "returns"}, True),
    ({}, {"second": "returns"}, True),
    ({"second": None}, {}, True),
    ({}, {"second": None}, True),
], ids=["same", "first", "second", "added", "removed"])
def test_answers_chosen_from_several_descriptions_need_all_of_them(
        before: dict[str, Any], after: dict[str, Any], again: bool) -> None:
    """A change of either decides whether the record stays. The agreed inputs cannot be told apart."""
    plan = {"parse": BOTH}
    first = run(declared_twice(**before), Fake(plan))
    assert first.records["parse"].tested and first.records["read_u16"].tested, "both can be saved"
    fake = Fake(plan)
    second = run(declared_twice(**after), fake, saved(declared_twice(**before), first))
    assert ([call for call in fake.calls if "parse" in call] != []) is again
    assert (dispositions(second)["parse"] is Disposition.REUSED) is not again


def test_a_result_that_cannot_be_written_costs_only_its_function() -> None:
    """Chosen answers without any description would be answers from nowhere, and no document may have them."""
    done = run(target(), Fake({**ALL_GOOD, "parse": {"chosen": Counter(recv=100)}}))

    assert done.records["serve"].level.value == done.records["read_u16"].level.value == "tested"
    assert done.records["parse"].level.value == "none"
    assert "parse" in done.failed and any("no assumption describes" in reason for reason in gaps(done))


UNDESCRIBED = {"reason": "calls recv, and no assumption says in Lean what it may answer"}


def test_a_new_description_lets_a_function_be_compared_for_the_first_time() -> None:
    """Nothing that the record depends on has changed, but only the description says what the call may answer."""
    nothing = {"parse": UNDESCRIBED, "serve": {**UNDESCRIBED, **checks(not_run=UNDESCRIBED["reason"])}}
    first = run(target(), Fake(nothing))
    assert {row.not_run for row in first.described.values()} == {UNDESCRIBED["reason"]}
    second = run(target("returns"), Fake(ALL_GOOD), saved(target(), first))

    assert {name: second.records[name].level.value for name in ("parse", "serve")} == {"parse": "tested", "serve": "tested"}
    assert all(row.passed for row in second.described.values()) and len(second.described) == 2
    assert dispositions(second)["parse"] is Disposition.REGENERATED and "parse" not in second.kept
    assert "could not be compared before" in next(row.reason for row in second.items if row.subject == "parse")


def test_a_function_that_still_cannot_be_compared_keeps_its_record() -> None:
    first = run(target(), Fake({"parse": UNDESCRIBED, "serve": UNDESCRIBED}))
    second = run(target("returns"), Fake({"parse": UNDESCRIBED, "serve": UNDESCRIBED}), saved(target(), first))

    assert second.records["parse"].ref == first.records["parse"].ref and "parse" in second.kept
    fake = Fake(ALL_GOOD)
    assert not run(target("returns"), fake, saved(target("returns"), second)).overturned and not fake.calls


def test_a_new_result_replaces_only_documents_that_say_nothing() -> None:
    """The document of one description is missing. The other one is about the same calls."""
    first = run(target(), Fake({**ALL_GOOD, "parse": WRONG}))
    state = state_of(target())
    results = _Results(state, HARNESS, first, descriptions(state), lambda *_: None)
    first.kept = ("parse", "serve")
    results.done("parse", compared("parse", **GOOD, **DISAGREED))
    assert first.overturned == ("parse",) and by_function(first)["parse"].contradictions


def test_a_repeat_that_is_only_weaker_does_not_replace_the_record() -> None:
    first = run(target(), Fake(ALL_GOOD))
    second = run(target(), Fake({**ALL_GOOD, "parse": {**GOOD, **UNNOTICED}}), without_documents(first))

    assert second.records["parse"].ref == first.records["parse"].ref and by_function(second)["parse"].passed
