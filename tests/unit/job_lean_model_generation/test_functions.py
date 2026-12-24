"""What the report says about each function of a component since its previous round."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_model_generation.functions import (
    Cause, Change, Comparison, FunctionRow, counted, function_rows, new_elsewhere,
)
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint, IncompleteUnit
from appsec_review.lean.determination.model import ModelManifest
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.harness import Outcome, save_round
from tests.unit.job_lean_model_generation.test_boundary import Code
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, bench
from tests.unit.lean_determination.examples import Target, function, sha

__all__ = ["bench"]
A = "low and 1\nnext call low\nprint call puts\n"
FILES = {"a.c": A, "b.c": "other and 7\n"}
NAMES = ("low", "next", "print")


class Rounds:
    """Two versions of a small project, and what the report says about the functions of its contract."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def report(self, new: Mapping[str, str], old: Mapping[str, str] = FILES, entries: Collection[str] = NAMES,
               entries_now: Collection[str] | None = None) -> dict[str, FunctionRow]:
        before = Code(self.folder / "before", old, entries)
        after = Code(self.folder / "after", new, entries if entries_now is None else entries_now)
        rows = function_rows(Comparison(before.graph, after.graph), before.manifest(before.contract()),
                             after.manifest(after.contract()))
        return {row.function_id.split(":")[0]: row for row in rows}


@pytest.fixture
def rounds(tmp_path: Path) -> Rounds:
    return Rounds(tmp_path)


def changes(rows: Mapping[str, FunctionRow]) -> dict[str, str]:
    return {name: str(row.change) for name, row in rows.items()}


def test_moved_code_is_unchanged_and_gets_its_new_lines(rounds: Rounds) -> None:
    rows = rounds.report({**FILES, "a.c": "\n\n" + A})

    assert changes(rows) == dict.fromkeys(NAMES, "unchanged")
    low = rows["low"]
    assert low.before and low.now and (low.before.start_line, low.now.start_line) == (1, 3)
    assert low.before.model_sha256 == low.now.model_sha256


def test_a_change_reaches_the_callers_and_names_what_changed(rounds: Rounds) -> None:
    files = {"a.c": A + "last call next\n", "b.c": "other and 7\n"}
    entries = (*NAMES, "last")
    rows = rounds.report({**files, "a.c": files["a.c"].replace("low and 1", "low and 3")}, files, entries)

    assert changes(rows) == {"low": "changed", "next": "changed", "last": "changed", "print": "unchanged"}
    assert rows["low"].causes == (Cause.REPRESENTATION,) and rows["low"].changed_callees == ()
    for name in ("next", "last"):
        assert rows[name].causes == (Cause.CALLEE,) and rows[name].changed_callees == ("low",), name


def test_a_manifest_tells_a_change_of_the_function_from_one_of_what_it_calls(tmp_path: Path) -> None:
    def rows(name: str, files: Mapping[str, str]) -> dict[str | None, tuple[str | None, str | None]]:
        code = Code(tmp_path / name, files, NAMES)
        return {row.linkage_name: (row.model_sha256, row.model_text_sha256) for row in code.manifest(code.contract()).functions}

    before, now = rows("before", FILES), rows("after", {**FILES, "a.c": A.replace("low and 1", "low and 3")})

    assert {name: tuple(a == b for a, b in zip(before[name], now[name], strict=True)) for name in now} == {
        "low": (False, False), "next": (False, True), "print": (True, True)}


def test_a_new_caller_changes_nothing(rounds: Rounds) -> None:
    assert changes(rounds.report({**FILES, "b.c": "other call low\n"})) == dict.fromkeys(NAMES, "unchanged")


def test_added_and_removed_functions(rounds: Rounds) -> None:
    rows = rounds.report({**FILES, "a.c": A.replace("next call low\n", "") + "extra and 2\n"},
                         entries_now=("low", "print", "extra"))

    assert changes(rows) == {"low": "unchanged", "print": "unchanged", "next": "removed", "extra": "added"}
    assert rows["next"].now is None and rows["extra"].before is None


def test_a_renamed_function_is_removed_and_says_where_it_may_be(rounds: Rounds) -> None:
    rows = rounds.report({**FILES, "a.c": A.replace("print call", "show call")}, entries_now=("low", "next", "show"))

    assert (rows["print"].change, rows["show"].change) == (Change.REMOVED, Change.ADDED)
    assert "It may be show now" in rows["print"].reason


def test_a_contract_can_say_that_a_function_has_another_name_now(rounds: Rounds) -> None:
    before = Code(rounds.folder / "before", FILES, ("print",))
    after = Code(rounds.folder / "after", {**FILES, "a.c": A.replace("print call", "show call")}, ("show",))
    contract, renamed = before.contract(), after.contract()
    renamed = replace(renamed, functions=tuple(
        replace(row, function_id=contract.functions[0].function_id) for row in renamed.functions))
    row, = function_rows(Comparison(before.graph, after.graph), before.manifest(contract), after.manifest(renamed))

    assert row.before and row.now and (row.before.key, row.now.key) == ("print", "show")
    assert row.change is Change.CHANGED and Cause.REPRESENTATION in row.causes


def test_a_lost_model_is_newly_refused_also_through_a_callee(rounds: Rounds) -> None:
    rows = rounds.report({**FILES, "a.c": A.replace("low and 1", "low asm")})

    assert changes(rows) == {"low": "newly_refused", "next": "newly_refused", "print": "unchanged"}
    assert rows["low"].reason.startswith("It has no model any more: ") and "a.c:1" in rows["low"].reason
    assert rows["next"].causes == (Cause.CALLEE,)


def test_a_first_model_is_newly_modeled(rounds: Rounds) -> None:
    rows = rounds.report(FILES, {**FILES, "a.c": A.replace("low and 1", "low asm")})

    assert changes(rows) == {"low": "newly_modeled", "next": "newly_modeled", "print": "unchanged"}


def test_a_function_that_joins_the_contract_is_not_new_code(rounds: Rounds) -> None:
    rows = rounds.report(FILES, entries=("low",), entries_now=("low", "print"))

    assert changes(rows) == {"low": "unchanged", "print": "unchanged"}
    assert rows["print"].before and rows["print"].before.modeled is None
    assert "did not have it before" in rows["print"].reason


# Inventories written by hand, for what the small language cannot express.


def content(name: str, start: int = 1, body: str | None = None, callees: tuple[str, ...] = (),
            **more: Any) -> FunctionFingerprint:
    return function(name, start, body or name, callees, **{"interface_sha256": sha("interface"), **more})


def graphs(old: tuple[FunctionFingerprint, ...], new: tuple[FunctionFingerprint, ...],
           lost: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())) -> tuple[CallGraph, CallGraph]:
    first, second = (Target(name, rows, tuple(IncompleteUnit(path, "error") for path in paths)).graph
                     for name, rows, paths in (("one", old, lost[0]), ("two", new, lost[1])))
    return first, second


def causes(old: tuple[FunctionFingerprint, ...], new: tuple[FunctionFingerprint, ...], key: str = "f",
           **more: Any) -> tuple[Cause, ...]:
    return Comparison(*graphs(old, new, **more)).causes(key, key)


@pytest.mark.parametrize("field, cause", [
    ("representation_sha256", Cause.REPRESENTATION), ("types_sha256", Cause.TYPES), ("build_sha256", Cause.BUILD),
    ("interface_sha256", Cause.INTERFACE)])
def test_each_digest_is_a_cause_of_its_own(field: str, cause: Cause) -> None:
    changed = replace(content("f"), **{field: sha("other")})

    assert causes((content("f"),), (content("f"),)) == ()
    assert causes((content("f"),), (changed,)) == (cause,)


def test_types_that_were_not_recorded_count_as_changed_except_in_code_of_the_compiler() -> None:
    unknown = content("f", interface_sha256=None)
    helper = replace(unknown, compiler_generated=True)

    assert causes((unknown,), (unknown,)) == (Cause.INTERFACE,)
    assert causes((unknown,), (content("f"),)) == (Cause.INTERFACE,)
    assert causes((helper,), (helper,)) == ()


def copy(symbol: str, unit: str, body: str = "copy") -> FunctionFingerprint:
    return content(symbol, 50, body, unit=unit)


def test_another_choice_among_equal_copies_of_a_callee_is_no_change() -> None:
    plain, one, two = content("lib", 50, "copy"), copy("lib", "a.c"), copy("lib", "b.c", "strict")

    old, new = (content("f", callees=("lib",)), plain), (content("f", callees=("lib@a.c",)), one, two)
    assert causes(old, new) == ()
    assert causes(old, (content("f", callees=("lib@b.c",)), one, two)) == (Cause.CALLEE,)
    c = Comparison(*graphs((plain,), (one,)))
    assert (c.now("lib"), c.before("lib@a.c")) == ("lib@a.c", "lib")
    assert Comparison(*graphs((plain,), (one, two))).now("lib") is None, "it could be either"


def test_a_change_deep_in_a_cycle_of_calls_is_found() -> None:
    def build(body: str) -> tuple[FunctionFingerprint, ...]:
        return (content("f", callees=("g",)), content("g", 11, callees=("h",)), content("h", 21, body, ("g",)))

    assert causes(build("h"), build("h")) == ()
    assert causes(build("h"), build("other")) == (Cause.CALLEE,)
    assert Comparison(*graphs(build("h"), build("other"))).changed_callees("f", "f") == ("h",)


def pointers(target: str) -> tuple[FunctionFingerprint, ...]:
    return (content("f", callees=("g",)), content("g", 11, has_indirect_calls=True), content("low", 31),
            content("t", 21, target, address_taken=True))


def test_other_targets_of_a_pointer_are_a_cause_only_for_functions_that_call_through_one() -> None:
    assert causes(pointers("t"), pointers("t")) == ()
    assert causes(pointers("t"), pointers("other")) == (Cause.POINTER_CALL,)
    assert causes(pointers("t"), pointers("other"), "low") == ()


def test_a_file_that_does_not_compile_puts_only_calls_through_pointers_in_doubt() -> None:
    lost = ((), ("lost.c",))

    assert causes(pointers("t"), pointers("t"), lost=lost) == (Cause.POINTER_CALL,)
    assert causes(pointers("t"), pointers("t"), "low", lost=lost) == ()


def judged(models: tuple[str | None, str | None], old: tuple[FunctionFingerprint, ...],
           new: tuple[FunctionFingerprint, ...], **more: Any) -> FunctionRow:
    """The row of ``f``, with the digests of its models in both rounds; None is a function without a model."""
    def manifest(model: str | None) -> ModelManifest:
        target = Target(functions=(content("f"), *(row for row in old if row.linkage_name != "f")), scope=("f",),
                        not_modeled=frozenset() if model else frozenset({"f"}))
        rows = [row for row in target.manifest.functions if row.linkage_name == "f"]
        return replace(target.manifest, functions=tuple(replace(row, model_sha256=model and sha(model)) for row in rows))

    row, = function_rows(Comparison(*graphs(old, new, **more)), *map(manifest, models))
    return row


def test_a_call_through_a_pointer_is_settled_by_a_model_that_covers_it() -> None:
    same = judged(("m", "m"), pointers("t"), pointers("other"))
    other = judged(("m", "n"), pointers("t"), pointers("other"))
    without = judged((None, None), pointers("t"), pointers("other"))

    assert [row.change for row in (same, other, without)] == [Change.UNCHANGED, Change.CHANGED, Change.CHANGED]
    assert all(row.causes == (Cause.POINTER_CALL,) for row in (same, other, without))
    assert counted((same, other, without)) == {"unchanged": 1, "changed:pointer_call": 2}


def test_the_same_model_does_not_hide_a_change_of_the_types() -> None:
    row = judged(("m", "m"), (content("f"),), (content("f", interface_sha256=sha("grown")),))

    assert (row.change, row.causes) == (Change.CHANGED, (Cause.INTERFACE,))


def test_another_translator_is_named_and_is_no_change_of_the_code() -> None:
    row = judged(("m", "n"), (content("f"),), (content("f"),))

    assert row.change is Change.UNCHANGED and "the tools that write it changed" in row.reason


def test_a_function_of_a_file_that_does_not_compile_is_never_unchanged_or_removed() -> None:
    lost = ((), ("lost.c",))

    assert judged(("m", None), (content("f"),), (), lost=lost).change is Change.NEWLY_REFUSED
    row = judged((None, None), (content("f"),), (), lost=lost)
    assert row.change is Change.CHANGED and "lost.c" in row.reason
    assert judged((None, None), (), (), lost=(("lost.c",), ())).change is Change.CHANGED


def test_new_code_outside_the_components() -> None:
    def helper(path: str) -> FunctionFingerprint:
        return content("helper", 3, path, unit=path, source_path=path)

    old = (content("f"), helper("a.c"), copy("inline", "a.c"))
    new = (*old, content("fresh", 71), helper("b.c"), copy("inline", "b.c", "strict"), content("mine", 81),
           content("late", 5, source_path="lost.c"))
    c = Comparison(*graphs(old, new, lost=(("lost.c",), ())))

    assert [row["key"] for row in new_elsewhere(c.new, [c], {"mine"})] == ["helper@b.c", "fresh"]


# The job


def functions(got: Outcome) -> dict[str, dict[str, Any]]:
    rows = got.read("lean_model_round_items", f"{NAME}/model-round-items.json")["functions"]
    return {row["function_id"].split(":")[0]: row for row in rows}


def test_the_job_reports_each_function_and_code_that_no_component_has(bench: Bench) -> None:
    contract = bench.contract()
    first = bench.run({NAME: contract})
    assert first.component(NAME)["since_previous_round"] is None
    assert first.result["new_functions_outside_components"] == {}

    files = {"a.c": A.replace("low and 1", "low and 3"), "b.c": "other and 7\nfresh and 2\n"}
    got = bench.run({NAME: contract}, files, save_round(first, NAME, bench.folder), commit="b" * 40)

    assert {name: row["change"] for name, row in functions(got).items()} == {
        "low": "changed", "next": "changed", "print": "unchanged"}
    assert got.component(NAME)["since_previous_round"] == {"changed": 2, "unchanged": 1}
    row, = got.result["new_functions_outside_components"][fakes.PROFILE]
    assert (row["name"], row["source_path"], row["start_line"]) == ("fresh", "b.c", 2)
    assert "has a function that the previous round did not have" in got.messages and "it: fresh (b.c:2)" in got.messages


def test_an_unchanged_target_has_nothing_to_report(bench: Bench) -> None:
    contract = bench.contract()
    got = bench.run({NAME: contract}, settings=save_round(bench.run({NAME: contract}), NAME, bench.folder))

    assert got.component(NAME)["since_previous_round"] == {"unchanged": 3} and got.messages == ""
