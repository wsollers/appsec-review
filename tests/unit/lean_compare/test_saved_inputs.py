"""Inputs on which a model and the compiled code differed run again, if the function can still take them."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.compare import variables
from appsec_review.lean.compare.inputs import Generator, Unfit, read_case
from appsec_review.lean.compare.pointees import Pointees
from appsec_review.lean.compare.run import OPEN, Comparer, Coverage, _Plan, _Running
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project
from .test_pointer_inputs import PROGRAM

#: An input for ``apply`` with a pointer to ``twice`` and the number 5.
TWICE = "case 0 0 2 p @f:twice 0 i 5"


@pytest.fixture
def library() -> Library:
    return Library(project(PROGRAM))


def generator(library: Library, symbol: str) -> Generator:
    unit = library.project.units["0.cpp"]
    used = variables.variables(library.project.statics, library.state(("0.cpp", symbol)))
    fn = unit.module.function(symbol)
    return Generator(unit.module, unit.layout, fn, [fn], "m", 1, used, Pointees(library), "0.cpp")


def planned(library: Library, symbol: str, *again: str, count: int = 20) -> _Plan:
    comparer = Comparer(library, None, None, None, Path())  # type: ignore[arg-type]
    plan = comparer.plan(("0.cpp", symbol), count, 1, 2, answers=True, again=again)
    assert isinstance(plan, _Plan)
    return plan


@pytest.mark.parametrize("symbol", ["apply", "keep", "last", "poke", "wide"])
def test_every_generated_input_can_be_saved_and_read_again(library: Library, symbol: str) -> None:
    gen = generator(library, symbol)
    for case in gen.generate(100):
        text = case.line("case", 0)
        assert gen.saved(text).line("case", 0) == text


def test_every_kind_of_argument_and_the_saved_answers_come_back() -> None:
    text = "7 3 2 m 16 0 - 0" + " g:v 8 12 ??0a" + "00" * 10 + " 1 4 @f:h -8 5 f 32 7fc00000 h 01?? i ff n p 1 -3"
    case = read_case(f"{text} 1 send i>i r 0 0 0 0 0")
    assert [(b.kind, b.align, len(b.data), b.links) for b in case.buffers] == [("m", 16, 0, {}), ("g:v", 8, 12, {4: ("f:h", -8)})]
    assert case.buffers[1].data[:2] == [None, 10]
    assert case.args == [("f", 0x7FC00000, 32), ("h", "01??", 0), ("i", 255, 0), ("n", 0, 0), ("p", 1, -3)]
    assert case.answers == "1 send i>i r 0 0 0 0 0"
    assert case.line("7", 3) == f"{text} {case.answers}"


@pytest.mark.parametrize("text", [
    "", "case 0", "case 0 1 m 16 2 00 0 0", "case 0 1 m 16 4 00000000 1 0 0 0 0", "case 0 0 1 q 5", "case 0 0 1 p 0 0",
    "case 0 0 1 p -1 0", "case 0 x",
], ids=["empty", "cut short", "size", "link outside", "kind", "no such buffer", "negative buffer", "count"])
def test_a_text_that_is_no_input_is_refused(text: str) -> None:
    with pytest.raises(Unfit, match="the saved text is not an input"):
        read_case(text)


@pytest.mark.parametrize(("symbol", "text", "why"), [
    ("apply", "case 0 0 1 i 5", "it has 1 arguments, and the function takes 2"),
    ("last", "case 0 0 2 i 5 i 6", "it has 2 arguments, and the function takes 1"),
    ("apply", "case 0 0 2 i 5 i 6", "argument 1 has another type now"),
    ("apply", "case 0 0 2 n f 64 0", "argument 2 has another type now"),
    ("keep", TWICE, "the function uses other variables now"),
    ("apply", "case 0 1 g:before 4 4 00000000 0 2 p @f:twice 0 i 5", "the function uses other variables now"),
    ("poke", "case 0 1 m 16 4 00000000 0 1 p 0 0", "argument 1 points to 4 bytes, and its type has 8 now"),
    ("_ZN4Leaf4pokeEv", "case 0 1 m 16 8 0000000000000000 0 1 p 0 0", "argument 1 points to 8 bytes, and its type has 16 now"),
])
def test_an_input_that_no_longer_fits_says_why(library: Library, symbol: str, text: str, why: str) -> None:
    with pytest.raises(Unfit) as found:
        generator(library, symbol).saved(text)
    assert str(found.value) == why


def test_the_objects_that_a_search_added_are_not_passed_to_the_function(library: Library) -> None:
    case = generator(library, "last").saved("case 0 2 g:before 4 4 01000000 0 m 16 1 07 0 2 i 5 p 1 0")
    assert case.args == [("i", 5, 0)] and len(case.buffers) == 2


def test_saved_inputs_run_once_after_the_generated_ones(library: Library) -> None:
    plain, plan = planned(library, "apply"), planned(library, "apply", TWICE, TWICE)
    assert [c.line("", 0) for c in plan.cases[:20]] == [c.line("", 0) for c in plain.cases]
    assert plan.saved == {20: TWICE} and plan.cases[20].line("case", 0) == TWICE and len(plan.cases) == 21
    assert plan.result.repeated == {}


def test_an_input_that_does_not_fit_is_listed_and_the_others_still_run(library: Library) -> None:
    gone, short = "case 0 0 2 p @f:gone 0 i 5", "case 0 0 1 i 5"
    plan = planned(library, "apply", gone, TWICE, short)
    assert plan.saved == {20: TWICE}
    assert {text: (x.result, x.why) for text, x in plan.result.repeated.items()} == {
        gone: (OPEN, "the saved input does not fit the function: it points to gone, which no unit defines now"),
        short: (OPEN, "the saved input does not fit the function: it has 1 arguments, and the function takes 2"),
    }


def test_a_saved_input_brings_the_function_it_points_to(library: Library) -> None:
    """Without generated inputs, only the saved one says that the pointer can lead to ``twice``."""
    plan = planned(library, "apply", TWICE, count=0)
    assert ("0.cpp", "twice") in plan.library.closure(("0.cpp", "apply"))


def test_a_saved_input_can_set_variables_that_only_a_statement_names() -> None:
    """Two statements about one function can name different ones. The generated inputs stay as they were."""
    more = "@near = dso_local global i32 3, align 4\n@far = dso_local global i64 3, align 8\n"
    library = Library(project(PROGRAM, more))
    near, far = "g:near 4 4 07000000 0", "g:far 8 8 0700000000000000 0"
    texts = [f"case 0 {n} {held} 2 p @f:twice 0 i 5" for n, held in ((1, near), (2, f"{near} {far}"), (1, far))]
    wrong = ["case 0 1 g:near 4 8 0700000000000000 0 2 p @f:twice 0 i 5", "case 0 1 g:gone 4 4 07000000 0 2 p @f:twice 0 i 5"]
    plan = planned(library, "apply", *texts, *wrong)
    assert list(plan.saved.values()) == texts and [c.line("case", 0) for c in plan.cases[20:]] == texts
    assert {x.why for x in plan.result.repeated.values()} == {
        "the saved input does not fit the function: the function uses other variables now"} and set(plan.result.repeated) == set(wrong)
    plain = planned(library, "apply")
    assert [c.line("", 0) for c in plan.cases[:20]] == [c.line("", 0) for c in plain.cases] and not plain.beside
    comparer = Comparer(library, None, None, None, Path())  # type: ignore[arg-type]
    assert {"near", "far"} <= set(comparer.variables([plan])) and comparer.linked_units("0.cpp", [plan]) == ["1.cpp"]


def test_the_functions_that_ran_come_from_the_blocks_of_the_case(library: Library) -> None:
    """``twice`` and ``thrice`` have code of their own. Nobody can tell whether ``negate`` and ``quiet`` ran."""
    plan = planned(library, "apply", TWICE, count=60)
    blocks = [("apply", "a.cpp", 1), ("twice", "a.cpp", 2), ("thrice", "a.cpp", 3)]
    running = _Running(plan, Coverage(blocks, [[0, 1], [1], [0]], {"0.0": 0, "0.1": 1, "0.2": 2}))

    def names(found: frozenset[tuple[str, str]] | None) -> set[str]:
        assert found is not None
        return {symbol for _, symbol in found}

    sure, possible = running.of("0.0")
    assert (names(sure), names(possible)) == ({"apply", "twice"}, {"apply", "twice", "negate", "quiet"})
    # The function under test always counts, and one that did not run is no way to the others.
    assert [names(x) for x in running.of("0.1")] == [{"apply", "twice"}, {"apply", "twice", "negate", "quiet"}]
    assert names(running.of("0.2")[0]) == {"apply"}
    assert running.of("0.9") == (None, None)


def test_a_function_that_the_compiler_put_into_a_caller_may_have_run_without_its_own_blocks(library: Library) -> None:
    plan = planned(library, "apply", TWICE, count=60)
    blocks = [("apply", "a.cpp", 1), ("twice", "a.cpp", 2), ("thrice", "a.cpp", 3)]
    running = _Running(plan, Coverage(blocks, [[0], [0, 1]], {"0.0": 0, "0.1": 1}, frozenset({"twice"})))

    def names(n: int) -> list[set[str]]:
        return [{symbol for _, symbol in found or ()} for found in running.of(f"0.{n}")]

    assert names(0) == [{"apply"}, {"apply", "twice", "negate", "quiet"}]
    assert names(1) == [{"apply", "twice"}, {"apply", "twice", "negate", "quiet"}]


def test_a_file_local_name_of_two_units_does_not_say_which_function_ran() -> None:
    text = """
define dso_local i32 @f() {
  %r = call i32 @g()
  ret i32 %r
}
define internal i32 @g() {
  ret i32 1
}
"""
    other = text.replace("@f", "@h")
    for units, sure in ((project(text), {"f", "g"}), (project(text, other), {"f"})):
        plan = planned(Library(units), "f")
        found = _Running(plan, Coverage([("f", "", 1), ("g", "", 2)], [[0, 1]], {"0.0": 0})).of("0.0")
        assert [{s for _, s in x or ()} for x in found] == [sure, {"f", "g"}]
