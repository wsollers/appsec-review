"""What a call gets that the two sides keep in different places or can't both name: arguments passed by value,
exception objects, and pointers to memory of a library."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.judge import Case, Verdict, judge, parse

CASE = Case(2, frozenset({0}), frozenset(), lambda site: site, outside=frozenset({"look"}))
PLAIN = Case(1, frozenset(), frozenset(), lambda site: site, outside=frozenset({"look"}))
ANSWER = "answer look p>i given"
OUT = "R 1 b 4 1 02000000 ]"


def verdict(native: str, model: str, case: Case, end: str) -> Verdict:
    """The verdict on a program that calls ``look`` once and then ends the same way on both sides."""
    there, here = (parse(f"0 ok i 5 {end}")[1] for _ in range(2))
    there.calls, here.calls = ([parse(f"0 call look p>i {text}")[1]] for text in (native, model))
    there.calls[0].answer = parse(f"0 {ANSWER}")[1]
    return judge(there, here, None, case)


@pytest.mark.parametrize(
    ("copy", "result"),
    [
        ("p 2 0 R 0 b 2 1 0102 ] {out} R 2 s 2 1 0109 ]", "value"),
        ("p 2 0 R 0 b 2 1 0102 ] {out} R 2 s 2 1 0102 ]", "mismatch"),
        # The caller's own object, to which an input can point as well.
        ("p 0 0 R 0 b 2 1 0102 ] {out}", "value"),
        ("p 1 0 R 0 b 2 1 0102 ] {out}", "mismatch"),
        ("x @7ffe00001000 R 0 b 2 1 0102 ] {out}", "inconclusive"),
        ("n R 0 b 2 1 0102 ] {out}", "mismatch"),
    ],
    ids=["same", "lost store", "original", "other block", "copy not shown", "null"],
)
def test_an_argument_passed_by_value_is_compared_where_a_pointer_leads_to_it(copy: str, result: str) -> None:
    """The program stored 9 in its own copy. Native keeps that apart from the argument, the model does not."""
    found = verdict(copy.format(out=OUT), f"p 0 0 R 0 b 2 1 0109 ] {OUT}", CASE, f"R 0 b 2 1 0109 ] {OUT}")
    assert found.result == result, found


@pytest.mark.parametrize(
    ("native", "model", "result"),
    [
        ("p 1 0 {b} R 1 e 4 1 05000000 ]", "p 7 0 {b} R 7 e 4 1 05000000 ]", "value"),
        ("p 1 0 {b} R 1 e 4 1 06000000 ]", "p 7 0 {b} R 7 e 4 1 05000000 ]", "mismatch"),
        ("p 1 4 {b} R 1 e 4 1 05000000 ]", "p 7 0 {b} R 7 e 4 1 05000000 ]", "mismatch"),
        # The library made this one, so its size and what is in front of it are not known.
        ("p 1 128 {b} R 1 h 132 1 {head}05000000 ]", "p 7 0 {b} R 7 e 4 1 05000000 ]", "inconclusive"),
        ("p 1 0 {b} R 1 e 4 1 05000000 ]", "p 7 0 {b} R 7 e 4 1 ******** ]", "inconclusive"),
        ("n {b}", "p 7 0 {b} R 7 e 4 1 05000000 ]", "mismatch"),
    ],
    ids=["same", "other value", "other offset", "of a library", "unknown to the model", "null"],
)
def test_an_exception_object_that_is_passed_on_is_compared(native: str, model: str, result: str) -> None:
    block, head = "R 0 b 1 1 00 ]", "00" * 128
    found = verdict(native.format(b=block, head=head), model.format(b=block), PLAIN, block)
    assert found.result == result, found


@pytest.mark.parametrize(
    ("native", "kind", "result"),
    [
        ("11be 0 ** 1", "b", "value"),
        ("bebe", "b", "value"),
        ("1100 0 ** 2", "b", "value"),
        ("1112", "b", "mismatch"),
        ("0000", "b", "mismatch"),
        # Native code clears whole variables where the program sets only a part.
        ("0000", "s", "inconclusive"),
    ],
)
def test_a_byte_of_a_library_is_unset_or_part_of_a_pointer_without_a_name(native: str, kind: str, result: str) -> None:
    block = "R 0 b 1 1 00 ]"
    found = verdict(f"p 1 0 {block} R 1 {kind} 2 1 {native} ]", f"p 4 0 {block} R 4 b 2 1 **** ]", PLAIN, block)
    assert found.result == result, found


@pytest.mark.parametrize(("native", "result"), [("bebe", "value"), ("bee1", "inconclusive")])
def test_a_returned_byte_of_a_library_is_only_equal_to_an_unset_one(native: str, result: str) -> None:
    case = Case(0, frozenset(), frozenset(), lambda site: site, used=frozenset({0, 1}))
    assert judge(parse(f"0 ok h {native}")[1], parse("0 ok h ****")[1], None, case).result == result
