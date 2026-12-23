"""Claims about a failure that every model leaves out, so that finding no error says nothing about them."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.mapping import templates_for
from appsec_review.lean.determination.render import NotRendered
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import Target, claim, lead, refuted
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_acceptance import case, reopened

R = V.UndecidedReason
STACK = "model:stack-depth"
NEEDS = ("readable(p, n.toNat)",)

USES_STACK = (
    "Deep recursion in the parser crashes the server.",
    "parse() recurses once per bracket and never stops.",
    "The function calls itself for every element of the message.",
    "The nesting depth of the input is not limited.",
    "Deeply nested arrays crash the reader.",
    "Unbounded nesting in the message is accepted.",
    "A long message exhausts the stack.",
    "The reader can run out of stack.",
    "Stack exhaustion through a crafted message.",
    "Large messages use too much stack space.",
    "The call skips the guard page.",
    "Every level of nesting adds a frame.",
)
# These words can mean something else too, which a rule that names a failure settles.
MAY_USE_STACK = (
    "Stack overflow in the reader.",
    "A long message overflows the stack.",
    "The recursive reader crashes on some messages.",
    "The size of an alloca call comes from the message.",
    "A nested JSON document crashes the reader.",
)


@pytest.mark.parametrize("rule", [None, "CWE-121", "CWE-787", "CWE-20"])
@pytest.mark.parametrize("text", USES_STACK)
def test_a_claim_about_running_out_of_stack_gets_no_statement(text: str, rule: str | None) -> None:
    """The model has no stack limit, so a proof of no undefined behaviour would dismiss a real crash."""
    result = Scene.of(*NEEDS).freeze(claim(Target(), cwe=rule, hint=None, statement=text), NO_UB)
    assert isinstance(result, DeterminationResult)
    assert (result.undecided_reason, result.undecided_subject) == (R.STACK_USE_NOT_MODELED, STACK), result.explanation


@pytest.mark.parametrize("rule", [None, "CWE-20", "CWE-400", "CWE-770", "CWE-789"])
@pytest.mark.parametrize("text", MAY_USE_STACK)
def test_unclear_words_count_if_no_rule_names_the_failure(text: str, rule: str | None) -> None:
    with pytest.raises(NotRendered) as found:
        templates_for(claim(Target(), cwe=rule, hint=None, statement=text))
    assert found.value.reason is R.STACK_USE_NOT_MODELED


@pytest.mark.parametrize("text", [
    "Stack overflow: the name is copied into a buffer of 16 bytes.",
    "A long name overflows the stack buffer and the return address.",
    "The recursive reader writes past the end of the name.",
    "The stack-based buffer is too small for the name.",
    "A recursive mutex is taken before the write without a limit check.",
    "The write exceeds the stack buffer.",
])
def test_an_ordinary_overflow_of_a_buffer_on_the_stack_gets_its_statement(text: str) -> None:
    Scene.of(*NEEDS).frozen(claim(Target(), cwe="CWE-125", hint=None, statement=text), NO_UB)


@pytest.mark.parametrize("text", [
    "Stack overflow in the recursive reader.",
    "The recursive reader has no limit on its input.",
    "The size given to alloca is unbounded.",
    "A large local array overflows the stack.",
])
def test_a_memory_rule_does_not_settle_it_if_something_recursive_or_large_overflows_the_stack(text: str) -> None:
    with pytest.raises(NotRendered) as found:
        templates_for(claim(Target(), cwe="CWE-787", hint=None, statement=text))
    assert found.value.reason is R.STACK_USE_NOT_MODELED


def test_the_rule_about_recursion_has_a_reason_of_its_own() -> None:
    with pytest.raises(NotRendered, match="CWE-674.*enough stack") as found:
        templates_for(claim(Target(), cwe="CWE-674", hint=None, statement="The reader crashes."))
    assert found.value.reason is R.STACK_USE_NOT_MODELED


def test_a_failure_that_was_chosen_for_a_lead_counts_too() -> None:
    row, scene = lead(Target()), Scene.of(*NEEDS)
    kinds = (V.ModelErrorKind.OUT_OF_BOUNDS_READ,)
    result = scene.freeze(row, NO_UB, derived_failure="Recursion without a limit.", claimed_error_kinds=kinds)
    assert isinstance(result, DeterminationResult)
    assert result.undecided_reason is R.STACK_USE_NOT_MODELED


def test_a_statement_that_was_frozen_earlier_refutes_nothing() -> None:
    target, row, proposition, state = case()
    assert not refutation_obstacles(row, proposition, state)
    late = replace(row, statement="Deep recursion in the parser crashes the server.")
    assert [(item.reason, item.subject) for item in refutation_obstacles(late, proposition, state)] == [
        (R.STACK_USE_NOT_MODELED, STACK)]
    wrong = reopened(refuted(target, row, proposition), R.STACK_USE_NOT_MODELED, STACK)
    assert f"nothing shows that {STACK} is stack_use_not_modeled" in check_determination(wrong, row, proposition, state)
