"""Storage and exceptions that a finished call leaves behind."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.judge import LEFT_UNKNOWN, Case, judge, parse, same_outcome, visible

CASE = Case(1, frozenset(), frozenset(), lambda site: None)
OK = "ok u R 0 b 2 1 0102 ]"
THREW = "threw std::bad_alloc R 0 b 2 1 0102 ]"


def verdict(native: str, model: str) -> tuple[str, str]:
    run = parse(f"1.0 {native}")[1]
    run.memory = parse("1.0 " + native.split(" R ")[0])[1]
    v = judge(run, parse(f"1.0.0 {model}")[1], None, CASE)
    return v.result, v.why


@pytest.mark.parametrize("end", [OK, THREW], ids=["returned", "threw"])
def test_an_unreachable_block_must_be_left_by_both(end: str) -> None:
    assert verdict(end + " L 0 24 -1", end + " L 0 24 5")[0] == "value"
    assert verdict(end + " L 0", end + " L 0 24 5") == (
        "mismatch",
        "heap blocks that nothing leads to any more: sizes [24] in the model, [] in native",
    )
    assert verdict(end + " L 0 24 -1", end + " L 0 25 5")[0] == "mismatch"


def test_a_block_that_the_result_reaches_is_compared_by_its_contents() -> None:
    kept = "ok u R 0 b 8 1 {2} 0 {0} 0 ] R {0} n 4 1 0102030{1} ] L 0 4 {0}"
    model = kept.format(7, 4, "pp" * 8)
    assert verdict(kept.format(1, 4, "00" * 8), model)[0] == "value"
    result, why = verdict(kept.format(1, 5, "00" * 8), model)
    assert result == "mismatch" and "byte 3" in why


def test_an_exception_must_be_handled_to_its_end_by_both() -> None:
    assert verdict(OK + " L 1", OK + " L 0") == ("mismatch", "an exception is still being handled in native only")
    assert verdict(OK + " L 0", OK + " L 1") == ("mismatch", "an exception is still being handled in the model only")
    assert not same_outcome(parse(f"1 {OK} L 0")[1], parse(f"1 {OK} L 1")[1], lambda site: site)


@pytest.mark.parametrize(("native", "model"), [(OK, OK + " L 1 24 5"), (OK + " L 0 24 -1", OK)], ids=["native", "model"])
def test_a_side_that_cannot_tell_what_is_left_says_nothing(native: str, model: str) -> None:
    assert verdict(native, model)[0] == "value"
    # The model has a block that nothing leads to, freed or not, and nothing can check that.
    for block in (" R 5 b 4 0 - ]", " R 5 b 4 1 01020304 ]"):
        shown = model.replace(OK, OK + block)
        assert verdict(native, shown) == ("inconclusive", LEFT_UNKNOWN)


@pytest.mark.parametrize(
    ("argument", "same"), [("0102", True), ("pp" * 8 + " 0 5 0", False)], ids=["unreachable", "in-an-argument"])
def test_a_program_that_ended_itself_shows_only_the_blocks_that_something_leads_to(argument: str, same: bool) -> None:
    size = 2 if same else 8
    freed, live = (parse(f"1 aborted abort R 0 b {size} 1 {argument} ] R 5 b 4 {end} ]")[1] for end in ("0 -", "1 01020304"))
    assert not same_outcome(freed, live, lambda site: site)
    assert same_outcome(visible(freed, None, 1), visible(live, None, 1), lambda site: site) is same


@pytest.mark.parametrize(
    ("native", "model", "result"),
    [("_ZTISt9bad_alloc", "std::bad_alloc", "value"), ("_ZTI3Low", "_ZTI3Low", "value"), ("_ZTI3Low", "_ZTI4High", "mismatch")],
    ids=["library", "own", "another"],
)
def test_both_name_the_class_of_an_exception_alike(native: str, model: str, result: str) -> None:
    assert verdict(THREW.replace("std::bad_alloc", native), THREW.replace("std::bad_alloc", model))[0] == result


def test_the_message_of_an_exception_is_compared_if_both_know_it() -> None:
    bad, bat, empty = (THREW.replace("std::bad_alloc", f"std::runtime_error w {text}") for text in ("626164", "626174", "-"))
    assert verdict(bad, bad)[0] == verdict(empty, empty)[0] == verdict(bad, THREW.replace("bad_alloc", "runtime_error"))[0] == "value"
    assert verdict(bad, bat) == ("mismatch", "the exception says 'bat' in the model, 'bad' in native")
    assert verdict(empty, bad)[0] == "mismatch"
    assert not same_outcome(parse(f"1 {bad}")[1], parse(f"1 {bat}")[1], lambda site: site)


@pytest.mark.parametrize(
    ("block", "result"),
    [("R 1 h 4 1 01020304 ]", "mismatch"), ("R 1 h 4 0 - ]", "value"), ("", "value")],
    ids=["heap", "freed", "stack"],
)
def test_a_pointer_to_no_printed_block_has_no_live_block_in_native(block: str, result: str) -> None:
    """The model prints neither its stack nor a block that it does not have."""
    link = "p 1 0" if block else "x"
    native = parse(f"1.0 ok {link} @5000 R 0 b 1 1 00 ] {block}".rstrip())[1]
    model = parse("1.0.0 ok p 7 0 R 0 b 1 1 00 ]")[1]
    assert judge(native, model, None, CASE).result == result
