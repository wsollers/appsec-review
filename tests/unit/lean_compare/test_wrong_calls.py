"""Wrong models that differ from native only at a call to outside code, or only in how many calls they make."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.compare.controls import OUTSIDE, choose, counting_printer
from appsec_review.lean.compare.judge import UNOBSERVED, Case, Run, Verdict, judge, parse
from appsec_review.lean.compare.run import read_runs

CASE = Case(1, frozenset(), frozenset(), lambda site: ("a.c", site[1]), outside=frozenset({"look"}))
GIVEN = pytest.mark.parametrize("answer", ["answer look p>i r 1 i 5 0 0 0 0", "answer look p>i given"], ids=["recorded", "chosen"])


def at_call(native: str, model: str, answer: str = "answer look p>i given") -> Verdict:
    """The verdict on a program that makes one call and then ends the same way on both sides."""
    there, here = (parse("0 ok i 5 R 0 b 1 1 00 ]")[1] for _ in range(2))
    there.calls = [parse(f"0 call look p>i {native}")[1]]
    there.calls[0].answer = parse(f"0 {answer}")[1]
    here.calls = [parse(f"0 call look p>i {model}")[1]]
    return judge(there, here, None, CASE)


def calling(run: Run, calls: int) -> Run:
    for _ in range(calls):
        run.calls.append(parse("0 call look p>i p 0 0 R 0 b 1 1 00 ]")[1])
        run.calls[-1].answer = parse("0 answer look p>i given")[1]
    return run


def report(message: str, line: int, tool: str = "asan") -> Run:
    return Run("report", report={"tool": tool, "message": message, "file": "a.c", "line": line, "frames": [["f", "a.c", line]]})


def overflow(line: int = 7) -> Run:
    return report("heap-buffer-overflow on address 0x1", line)


BUFFER = " R 0 b 1 1 00 ]"


@GIVEN
@pytest.mark.parametrize(
    ("native", "model", "result"),
    [
        ("05000000", "05000000", "value"),
        ("bebebebe", "????????", "value"),
        ("05000000", "????????", "mismatch"),
        ("05bebebe", "05??????", "value"),
        # Padding of a constant that was copied, or a lost store of 0.
        ("05000000", "05??????", "inconclusive"),
        # The 1 decides, wherever the zeros are.
        ("00000001", "????????", "mismatch"),
    ],
)
def test_what_a_model_stored_in_a_local_variable_is_compared_at_a_call(
    native: str, model: str, result: str, answer: str
) -> None:
    verdict = at_call(f"p 1 0{BUFFER} R 1 s 4 1 {native} ]", f"p 2 0{BUFFER} R 2 b 4 1 {model} ]", answer)
    assert verdict.result == result, verdict


@pytest.mark.parametrize(
    ("model", "calls", "result"),
    [
        ("ok i 5", 0, "mismatch"),
        ("ub oobRead a.c 7", 0, "mismatch"),
        # Native may have made its call before the read or after it.
        ("ub uninitRead a.c 7", 0, "inconclusive"),
        ("ok i 5", 1, "inconclusive"),
    ],
)
def test_a_model_that_leaves_out_a_call_that_ends_the_native_run_does_not_agree(model: str, calls: int, result: str) -> None:
    here = parse(f"0 {model}")[1]
    here.calls = [parse("0 call half x>x")[1] for _ in range(calls)]
    memory = report("use-of-uninitialized-value", 7, "msan")
    there = replace(parse("0 refused half")[1], memory=memory)
    assert judge(there, here, None, CASE).result == result


UNSET = "ub uninitRead a.c 7"


def unset_read(address: Run, calls: int, line: int = 7) -> Run:
    """Native runs that the memory build stops at an unset value after ``calls`` calls."""
    return replace(address, memory=calling(report("use-of-uninitialized-value", line, "memory"), calls))


@pytest.mark.parametrize("address", [parse("0 ok i 5")[1], overflow(5)], ids=["passes the read", "stops elsewhere"])
@pytest.mark.parametrize(
    ("model", "program", "result"),
    [
        (0, 0, "error"),
        (1, 1, "error"),
        # if (x >= 3) look(p); return v > 0;   and a model with x > 3
        (0, 1, "mismatch"),
        (1, 3, "mismatch"),
        # The address build makes the calls of the model, so the memory build took another path.
        (1, 0, "inconclusive"),
        (3, 1, "inconclusive"),
    ],
)
def test_the_calls_before_an_unset_read_are_those_of_the_model(model: int, program: int, result: str, address: Run) -> None:
    """The address build goes on after the read, so its three calls say nothing about where the read is."""
    native = unset_read(calling(replace(address, calls=[]), 3), program)
    verdict = judge(native, calling(parse(f"0 {UNSET}")[1], model), None, CASE)
    assert verdict.result == result, verdict
    if result == "mismatch":
        assert f"native calls look (call {model}) before it reads the indeterminate value" in verdict.why


def test_a_load_that_native_does_not_check_can_come_before_the_calls_that_native_makes() -> None:
    """Two loads on one line with a call between them. Native reports only the second."""
    case = replace(CASE, unwatched=lambda site: "native does not check this load")
    for judged, result in ((case, "inconclusive"), (CASE, "mismatch")):
        native = unset_read(calling(parse("0 ok i 5")[1], 1), 1)
        verdict = judge(native, parse(f"0 {UNSET}")[1], None, judged)
        assert verdict.result == result, verdict


def test_a_call_that_only_a_chosen_answer_could_end_is_still_a_missing_call() -> None:
    """The model had no call to choose an answer for, so the memory build stops at it."""
    memory = parse("0 unanswered look")[1]
    memory.calls = [parse("0 call look p>i p 0 0 R 0 b 1 1 00 ]")[1]]
    native = replace(memory, calls=list(memory.calls), memory=memory)
    assert judge(native, parse(f"0 {UNSET}")[1], None, CASE).result == "mismatch"


@pytest.mark.parametrize("address", [overflow(5), parse("0 refused half")[1]], ids=["error", "refused"])
def test_an_unset_read_is_not_agreed_on_if_the_address_build_may_have_stopped_before_it(address: Run) -> None:
    native = calling(unset_read(replace(address, calls=[]), 1), 1)
    assert judge(native, calling(parse(f"0 {UNSET}")[1], 1), None, CASE).result == "inconclusive"


def test_an_unset_read_inside_outside_code_is_no_difference() -> None:
    """The memory build reports it where the value is used, which can be behind the call that got it."""
    memory = calling(report("use-of-uninitialized-value", 90, "memory"), 1)
    memory.report["frames"] = [["look", "a.c", 90], ["f", "a.c", 7]]
    native = calling(replace(parse("0 ok i 5")[1], memory=memory), 1)
    assert judge(native, calling(parse("0 ub uninitRead a.c 8")[1], 1), None, CASE).result == "inconclusive"


def test_a_zero_that_the_model_never_set_is_a_difference_outside_local_variables() -> None:
    assert at_call(f"p 1 0{BUFFER} R 1 b 1 1 00 ]", f"p 2 0{BUFFER} R 2 b 1 1 ?? ]").result == "mismatch"


@pytest.mark.parametrize(
    ("native", "why"),
    [
        ("n", "native has null"),
        (f"x @{'be' * 8}", "native has never set it"),
        ("p 4 0", "native has a block for this pointer"),
    ],
)
def test_a_pointer_to_a_block_that_the_model_does_not_show_is_not_taken_for_equal(native: str, why: str) -> None:
    block = " R 4 b 1 1 00 ]" if native[0] == "p" else ""
    verdict = at_call(f"{native}{BUFFER}{block}", f"p 3 0{BUFFER}")
    assert (verdict.result, why in verdict.why) == ("mismatch", True), verdict


@pytest.mark.parametrize(
    ("shown", "result"),
    [(" R g:.str c 2 1 6100 ]", "mismatch"), (" R g:.str c 2 1 6200 ]", "value"), ("", "inconclusive")],
    ids=["another", "same", "none"],
)
def test_a_constant_that_only_a_local_variable_points_to_is_compared(shown: str, result: str) -> None:
    native = f"p 1 0{BUFFER} R 1 s 8 1 0010000000000000 0 2 0 ] R 2 b 2 1 6200 ]"
    model = f"p 3 0{BUFFER} R 3 b 8 1 pppppppppppppppp 0 g:.str 0 ]{shown}"
    assert at_call(native, model).result == result


@pytest.mark.parametrize(
    ("native", "model", "result", "why"),
    [
        (1, 1, "error", "oobRead"),
        (3, 1, "mismatch", "before which native calls look (call 1)"),
        (1, 3, "mismatch", "the model calls look (call 1), native does not"),
    ],
)
def test_both_sides_make_the_same_calls_before_an_error(native: int, model: int, result: str, why: str) -> None:
    verdict = judge(calling(overflow(), native), calling(parse("0 ub oobRead f 7")[1], model), None, CASE)
    assert (verdict.result, why in verdict.why) == (result, True), verdict


@pytest.mark.parametrize("kind", sorted(UNOBSERVED))
def test_native_may_go_on_only_after_an_error_that_no_check_sees(kind: str) -> None:
    """The model may not make a call that native doesn't make, whatever it stops at."""
    there = calling(parse("0 ok i 1")[1], 1)
    there.memory = report("use-of-uninitialized-value", 7, "memory")
    wrong = judge(there, calling(parse(f"0 ub {kind} f 7")[1], 3), None, CASE)
    assert wrong == Verdict("mismatch", "the model calls look (call 1), native does not")
    longer = calling(parse("0 ok i 1")[1], 3)
    longer.memory = there.memory
    assert judge(longer, calling(parse(f"0 ub {kind} f 7")[1], 1), None, CASE).result != "mismatch"


@pytest.mark.parametrize(("line", "result"), [(3, "inconclusive"), (7, "error")])
def test_a_missing_value_is_not_confirmed_if_the_address_check_stopped_elsewhere(line: int, result: str) -> None:
    """The model may have missed the overflow in line 3."""
    there = overflow(line)
    there.memory = report("use-of-uninitialized-value", 7, "memory")
    assert judge(there, parse("0 ub uninitRead f 7")[1], None, CASE).result == result


@pytest.mark.parametrize(
    "native", [overflow, lambda: report("use-of-uninitialized-value", 7, "memory")], ids=["address", "memory"]
)
def test_two_unknown_places_are_not_the_same_place(native: Callable[[], Run]) -> None:
    there, kind = native(), "oobRead"
    there.report.update(file="", frames=[])
    if there.report["tool"] == "memory":
        kind, there = "uninitRead", Run("ok", values=[("i", 1)], memory=there)
    case = Case(0, frozenset(), frozenset(), lambda site: None)
    assert judge(there, parse(f"0 ub {kind} default 0")[1], None, case).result == "inconclusive"


def test_the_calls_before_an_error_are_the_ones_that_the_model_with_all_checks_makes(tmp_path: Path) -> None:
    """Lean prints the calls of the run that has fewer checks, and says how many the other one makes."""
    call = "call look p>i p 0 0 R 0 b 1 1 00 ]"
    (tmp_path / "out").write_text(f"0@0 {call}\n0@1 {call}\n0 ub ptrArith f 7 1\n0~ ok i 5\n")
    runs = read_runs(tmp_path / "out")
    assert [len(runs[k].calls) for k in ("0", "0~")] == [1, 2]
    assert (runs["0"].kind, runs["0"].site) == ("ptrArith", ("f", 7))


def test_wrong_models_of_outside_code_are_never_left_out() -> None:
    counted = counting_printer()
    for rule in ("loadInt", "storeInt", "ptrIndex", "ptrAdd", "addS", "Libc.memcpy", "Libc.memset", "loadPtr", "storePtr", "ext"):
        counted.ops.get(rule)
    for rule in ("eq", "ne", "add", "sext", "zext", "isnull"):
        counted.pure.get(rule)
    names = [name for name, _ in choose(counted, 12)]
    assert len(names) == 12
    assert set(names) >= OUTSIDE and len(OUTSIDE) == 3
