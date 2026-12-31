"""Failures in which a call does not return: it stops the program, throws, or never ends."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.acceptance import (
    check_determination,
    counterexample_matches,
    start_problem,
)
from appsec_review.lean.determination.component import Program
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.model import (
    ProgramExceptions,
    UncaughtException,
    UncaughtReason,
)
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.result import Counterexample, SensitivityCheck
from tests.unit.lean_determination.examples import (
    CLAIM_PLACE,
    PATH,
    Target,
    claim,
    closed,
    confirmed,
    freeze,
    native,
    refuted,
)
from tests.unit.lean_determination.test_acceptance import case, reopened

K, R, X = V.ModelErrorKind, V.UndecidedReason, V.RunEnding
CAUGHT = UncaughtReason(V.UncaughtKind.HANDLER, "main has a handler for exceptions from its call of parse.", PATH, 205)
WHOLE = replace(CLAIM_PLACE, start_line=11, end_line=20)
READER = SourceLocation(PATH, 1, 10, None, "read_u16", None)
ASKED = Property(V.PropertyTemplate.POSTCONDITION, ensures="result.toNat < 9")
LEAVES = "the exception leaves parse, which confirms the finding only if it ends a program, but "


def programs(**answers: bool | None) -> Target:
    """A program for each answer, which says whether an exception from ``parse`` ends it. None is no answer."""
    return Target(
        programs=tuple(Program(name, PATH, True, None) for name in answers),
        uncaught=tuple(ProgramExceptions(name, PATH, (
            UncaughtException("parse", (), ends, () if ends else (CAUGHT,)),))
            for name, ends in answers.items() if ends is not None))


@pytest.mark.parametrize(("reported", "ending", "changes", "shown"), [
    ((X.ABORTS,), X.ABORTS, {}, True),
    ((X.ABORTS,), X.ABORTS, {"site": replace(CLAIM_PLACE, start_line=17)}, False),
    ((X.ABORTS,), X.ABORTS, {"site": None}, False),
    ((X.ABORTS,), X.THROWS, {"site": WHOLE}, False),
    ((X.THROWS,), X.THROWS, {"site": WHOLE}, True),
    ((X.THROWS,), X.THROWS, {"site": READER}, False),
    ((X.THROWS,), X.ABORTS, {}, False),
    ((X.NEVER_ENDS,), X.NEVER_ENDS, {}, False),
    ((), X.ABORTS, {}, False)])
def test_only_the_reported_ending_in_the_reported_place_confirms(
        reported: tuple[V.RunEnding, ...], ending: V.RunEnding, changes: dict[str, Any], shown: bool) -> None:
    target, row, _, _ = case()
    for asked in (Property(V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR), ASKED):
        proposition = freeze(target, row, property=asked, claimed_error_kinds=(), claimed_endings=reported)
        example = confirmed(target, row, proposition, ending=ending).counterexample
        assert example is not None
        assert counterexample_matches(row, proposition, replace(example, **changes), ()) is shown


def test_a_finding_can_name_the_function_without_a_line() -> None:
    target = Target()
    row = claim(target, locations=(SourceLocation(PATH, None, None, None, "parse", None),))
    proposition = freeze(target, row, claimed_error_kinds=(), claimed_endings=(X.THROWS,))
    example = confirmed(target, row, proposition, ending=X.THROWS).counterexample
    assert example is not None
    assert [counterexample_matches(row, proposition, replace(example, site=site), ()) for site in (WHOLE, READER)] == [
        True, False]


@pytest.mark.parametrize(("rule", "ending"), [("CWE-617", X.ABORTS), ("CWE-248", X.THROWS)])
def test_a_wrong_result_shows_no_reported_ending(rule: str, ending: V.RunEnding) -> None:
    target = programs(server=True)
    row = claim(target, cwe=rule, hint=None)
    proposition = freeze(target, row, property=ASKED, claimed_error_kinds=(), claimed_endings=(ending,))
    state = target.checked(row, proposition)
    failed, holds = confirmed(target, row, proposition, ending=ending), refuted(target, row, proposition)
    assert failed.counterexample is not None and holds.sensitivity is not None
    site = CLAIM_PLACE if ending is X.ABORTS else WHOLE
    for shown in (ending, None):
        example = replace(failed.counterexample, ending=shown, site=site)
        assert counterexample_matches(row, proposition, example, ()) is (shown is ending)
        variant = replace(holds, sensitivity=replace(holds.sensitivity, model_error=None, ending=shown))
        assert check_determination(closed(variant), row, proposition, state) == (
            () if shown else ("the statement was not shown to fail where the claimed issue is real",))


@pytest.mark.parametrize(("target", "problems"), [
    (programs(server=True, client=False), ()),
    (programs(server=True, client=None), ()),
    (programs(server=False), (f"{LEAVES}that is not shown for program server: {CAUGHT.detail} ({PATH}:205)",)),
    (programs(server=None, client=False), (
        f"{LEAVES}nothing says what one does in program server",
        f"{LEAVES}that is not shown for program client: {CAUGHT.detail} ({PATH}:205)")),
    (programs(), (f"{LEAVES}the contract lists no program",)),
], ids=["ends-one-program", "ends-one-of-two-looked-at", "caught", "no-answer", "no-programs"])
def test_an_exception_confirms_only_if_it_ends_a_program(target: Target, problems: tuple[str, ...]) -> None:
    row = claim(target, cwe="CWE-248", hint=None)
    proposition = freeze(target, row, claimed_error_kinds=(), claimed_endings=(X.THROWS,))
    state = target.checked(row, proposition)
    result = closed(confirmed(target, row, proposition, ending=X.THROWS))
    assert check_determination(result, row, proposition, state) == problems
    open_ = closed(reopened(result, R.EXCEPTION_MAY_BE_CAUGHT, "parse"))
    assert check_determination(open_, row, proposition, state) == (
        () if problems else ("the result keeps no exception that is not shown to end a program",))


def test_an_exception_below_an_entry_function_confirms_nothing() -> None:
    target = programs(server=True)
    row = claim(target, locations=(READER,))
    proposition = freeze(target, row, function_id="read_u16", claimed_error_kinds=(), claimed_endings=(X.THROWS,))
    for start, problem in (("parse", "the exception leaves read_u16, but the run started in parse, which can catch it"),
                           ("read_u16", start_problem(native("read_u16"), target.contract))):
        result = confirmed(target, row, proposition, ending=X.THROWS, run=native(start))
        assert problem is not None
        assert problem in check_determination(result, row, proposition, target.checked(row, proposition))


def test_a_new_handler_reopens_a_confirmation_by_an_exception() -> None:
    def rests_on(target: Target, ending: V.RunEnding) -> set[Any]:
        row = claim(target)
        proposition = freeze(target, row, claimed_error_kinds=(), claimed_endings=(ending,))
        return {item for item in confirmed(target, row, proposition, ending=ending).depends_on
                if item.kind is V.DependencyKind.UNCAUGHT_EXCEPTIONS}

    before, after = programs(server=True, client=True), programs(server=True, client=False)
    (old,), (new,) = rests_on(before, X.THROWS), rests_on(after, X.THROWS)
    assert old.subject == new.subject == "parse" and None not in (old.sha256, new.sha256) and old != new
    assert rests_on(before, X.ABORTS) == set()


def test_a_failure_has_a_fault_or_an_ending_but_not_both() -> None:
    target, row, proposition, _ = case()
    example, variant = confirmed(target, row, proposition).counterexample, refuted(target, row, proposition).sensitivity
    assert example is not None and variant is not None
    for record in (example, variant):
        kind: type[Counterexample] | type[SensitivityCheck] = type(record)
        raw = plain(record)
        assert "ending" not in raw
        with pytest.raises(ValueError, match="names a fault and another ending"):
            kind.from_mapping({**raw, "ending": "aborts"}, "record")
        assert kind.from_mapping({**raw, "ending": "aborts", "model_error": None}, "record").ending is X.ABORTS
    with pytest.raises(ValueError, match="so the statement has to fail"):
        SensitivityCheck.from_mapping(
            {**plain(variant), "ending": "never_ends", "model_error": None, "statement_fails": False}, "record")


def test_a_statement_without_endings_is_the_same_record_as_before() -> None:
    target, row, proposition, _ = case()
    assert "claimed_endings" not in plain(proposition)
    ended = freeze(target, row, claimed_endings=(X.ABORTS,))
    assert plain(ended)["claimed_endings"] == ["aborts"]
    assert ended.mapping_sha256 != proposition.mapping_sha256
