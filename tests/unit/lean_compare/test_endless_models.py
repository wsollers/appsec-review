"""A deliberately wrong model may never end. It gets few steps, and running out of them exposes it."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.lean.compare.calls import SHORT_FUEL, Entry, lean_driver
from appsec_review.lean.compare.judge import Case, judge, parse
from appsec_review.lean.compare.run import FUEL, UNFINISHED_FUEL, Comparer, _Plan
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project

LOOP = """
define dso_local i32 @f() {
entry:
  br label %head
head:
  %i = phi i32 [ 0, %entry ], [ %next, %body ]
  %more = icmp ult i32 %i, 3
  br i1 %more, label %body, label %end
body:
  %next = add i32 %i, 1
  br label %head
end:
  ret i32 %i
}
"""


def plan() -> tuple[Comparer, _Plan]:
    comparer = Comparer(Library(project(LOOP)), None, None, None, None)  # type: ignore[arg-type]
    made = comparer.plan(("0.cpp", "f"), 1, 1, 1)
    assert isinstance(made, _Plan) and len(made.variants) == 1
    return comparer, made


def test_only_a_wrong_model_gets_the_short_limit_and_only_where_the_right_one_ends_in_time() -> None:
    _, p = plan()
    wrong = p.variants[0][1]
    text = lean_driver(
        [Entry(p.translated, p.module, FUEL), Entry(p.translated, wrong, FUEL, p.module)], [], 1
    )
    right, other = text.split("  | 0, ")[1].split("  | 1, ")
    assert f"{p.module.name}.run {FUEL}" in right and "limit" not in right
    assert (
        f"let limit := (match {p.module.name}.run {SHORT_FUEL} m with "
        f"| .outOfFuel => {FUEL} | _ => {SHORT_FUEL});" in other
    )
    assert f"{wrong.name}.run limit" in other


@pytest.mark.parametrize(
    ("right", "exposed"), [("ok i 3", True), ("fuel", False)], ids=["right-ends", "right-is-endless"]
)
def test_a_wrong_model_that_never_ends_is_exposed(right: str, exposed: bool) -> None:
    comparer, p = plan()
    answers = {"0.0.0": parse(f"0.0.0 {right}")[1], "0.0.1": parse("0.0.1 fuel")[1]}
    coverage = SimpleNamespace(of=lambda symbol, counted: (1, 1, []))
    native = {"0.0": parse("0.0 ok i 3")[1]}
    comparer.score(0, p, native, answers, lambda site: None, (), {}, coverage)  # type: ignore[arg-type]
    assert [c.detected for c in p.result.controls] == [exposed]
    assert p.result.tested is exposed


def test_a_wrong_model_is_exposed_when_it_never_ends_after_a_stop_that_native_code_does_not_make() -> None:
    comparer, p = plan()
    texts = {"0.0.0": "ub oobRead m 4", "0.0.1": "ub ptrArith m 3", "0.0.1~": "fuel"}
    report = '{"tool": "asan", "message": "heap-buffer-overflow READ", "frames": [["f", "a.c", 9]]}'
    native = {"0.0": parse(f"0.0 report {report}")[1]}
    answers = {cid: parse(f"{cid} {text}")[1] for cid, text in texts.items()}
    coverage = SimpleNamespace(of=lambda symbol, counted: (1, 1, []))
    comparer.score(0, p, native, answers, lambda site: ("a.c", 9), (set(), set()), {}, coverage)  # type: ignore[arg-type]
    assert [c.detected for c in p.result.controls] == [True] and not p.result.mismatches


STOPPED = '{"tool": "signal", "code": %d, "message": "", "frames": []}'


@pytest.mark.parametrize("code", [1014, 1024], ids=["waits", "runs"])
def test_an_input_that_neither_side_finishes_does_not_spoil_the_others(code: int) -> None:
    comparer, p = plan()
    p.cases = [p.cases[0]] * 2
    native = {"0.0": parse("0.0 ok i 3")[1], "0.1": parse(f"0.1 report {STOPPED % code}")[1]}
    # The wrong model did not run for the second input.
    texts = {"0.0.0": "ok i 3", "0.0.1": "ok i 4", "0.1.0": "fuel"}
    answers = {cid: parse(f"{cid} {text}")[1] for cid, text in texts.items()}
    coverage = SimpleNamespace(of=lambda symbol, counted: (1, 1, []), taken={})
    comparer.score(0, p, native, answers, lambda site: None, (), {}, coverage)  # type: ignore[arg-type]
    r = p.result
    assert r.tested and r.values == 1 and dict(r.inconclusive) == {"neither side finished within its limit": 1}


def test_only_the_right_model_runs_for_an_input_that_native_code_does_not_finish(tmp_path, monkeypatch) -> None:
    comparer, p = plan()
    comparer.build = SimpleNamespace(folder=tmp_path, add=lambda modules: None, compile=lambda names: {})
    p.cases = [p.cases[0]] * 2
    asked: list[str] = []
    monkeypatch.setattr(comparer, "driven", lambda rows, *_: asked.extend(rows) or {})
    comparer.model([p], {"0.1"})
    text = (tmp_path / "Driver.lean").read_text()
    assert [r.split(" ", 2)[:2] for r in asked] == [["0.0.0", "0"], ["0.0.1", "1"], ["0.1.0", "2"]]
    assert f"{p.module.name}.run {UNFINISHED_FUEL}" in text.split("  | 2, ")[1]
    assert f"run {FUEL}" in text.split("  | 1, ")[0]


@pytest.mark.parametrize(
    ("model", "result"),
    [("stuck f 2 outside", "inconclusive"), ("ok i 3", "mismatch")],
    ids=["model-calls-it-too", "model-does-not"],
)
def test_a_program_that_waits_in_a_function_outside_the_model(model: str, result: str) -> None:
    native = parse(f"0 report {STOPPED % 1014}")[1]
    native.calls = [parse("0@0 call wait >")[1]]
    mine = parse(f"0 {model}")[1]
    mine.calls = [parse("0@0 call wait >")[1]] if result == "inconclusive" else []
    v = judge(native, mine, None, Case(0, frozenset(), set(), lambda site: None, outside={"wait"}))
    assert v.result == result and "wait" in v.why
