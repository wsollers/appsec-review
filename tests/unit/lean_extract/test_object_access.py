"""Who can change what a contract's facts speak of, for each program that the contract names."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.object_access import AccessWay, FactAccess, ObjectAccess, ObjectKind
from appsec_review.lean.extract import objects
from appsec_review.lean.extract.object_access import object_access
from tests.unit.job_lean_model_generation import fakes

FACT = "count-small"
#: Two programs that share a file. Only the second one has ``bump``, and each has its own ``pick``.
FILES = {
    "shared.c": "count top global i32 0\nset ir store i32 1, ptr @count ; ret i32 0\nidle and 1\n",
    "a.c": "main call pick set\npick and 3\n",
    "b.c": ("count top external global i32\nmain call pick set\npick call bump\n"
            "bump ir store i32 %x, ptr @count ; ret i32 0\n"),
}


def stated(folder: Path, files: Mapping[str, str], *programs: str, name: str = "one", listed: str = "set",
           text: str = "u32(variable(count)) \u2264 4", keepers: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """A contract whose fact is kept by one function, for the programs with these files."""
    contract = fakes.contract_for(folder / name, files, (listed,), name)
    here = [row["function_id"] for row in contract["functions"]]
    fact = {"assumption_id": FACT, "kind": "data_invariant", "statement": "count is at most 4.",
            "guarantor": "component_owner", "guarantor_detail": "shared.c", "formal_role": "hypothesis",
            "lean_expr": text, "origin": "model", "source_refs": ["shared.c: count"], "describes": [],
            "keepers": {"classes": [], "established_by": [], "kept_by": here, "ended_by": [], "wordings": [],
                        **(keepers or {})}}
    rows = [{"program_id": path.removesuffix(".c"), "main_path": path, "callers_checked": True, "function_ids": None}
            for path in programs]
    return {**contract, "assumptions": [*contract["assumptions"], fact], "programs": rows}


def answers(folder: Path, files: Mapping[str, str], *contracts: Mapping[str, Any]) -> list[FactAccess]:
    program, graph = fakes.compiled(folder / "all", files)
    found = object_access(program, graph, [ComponentContract.from_mapping(row) for row in contracts], "access")
    assert found is not None
    assert ObjectAccess.from_mapping(found.to_dict()) == found, "it can be read back"
    return list(found.facts)


def test_only_the_functions_of_the_programs_of_a_contract_count(tmp_path: Path) -> None:
    one, two, both, whole = answers(
        tmp_path, FILES, stated(tmp_path, FILES, "a.c", name="one"), stated(tmp_path, FILES, "b.c", name="two"),
        stated(tmp_path, FILES, "a.c", "b.c", name="both"), stated(tmp_path, FILES, name="whole"))

    assert [row.obstacles for row in (one, two, both, whole)] == [()] * 4
    assert {row.key: row.ways for row in one.functions} == {"set": (AccessWay.WRITE,)}
    assert {row.key for row in two.functions} == {row.key for row in both.functions} == {"set", "bump"}
    assert {row.key for row in whole.functions} == {"set", "bump"}, "without a program everything counts"
    assert (one.programs, both.programs, whole.programs) == (("a.c",), ("a.c", "b.c"), ())
    assert [(row.kind, row.name) for row in one.objects] == [(ObjectKind.VARIABLE, "count")]


def test_a_variable_that_several_programs_define_is_a_different_one_in_each(tmp_path: Path) -> None:
    files = {**FILES, "c.c": "count top global i32 7\nmain call over\nover ir store i32 9, ptr @count ; ret i32 0\n"}
    one, both, whole = answers(
        tmp_path, files, stated(tmp_path, files, "a.c", name="one"), stated(tmp_path, files, "a.c", "c.c", name="both"),
        stated(tmp_path, files, name="whole"))
    assert {row.key for row in one.functions} == {row.key for row in both.functions} == {"set"}
    assert {row.key for row in whole.functions} == {"set", "bump", "over"}, "which definition is linked is not known"


def test_code_that_several_programs_have_is_followed_in_the_one_that_is_looked_at(tmp_path: Path) -> None:
    library = ("image deep ir store i32 2, ptr @count ; ret i32 0\nimage wrap call deep\n"
               "count top external global i32\nmain call ")
    files = {"shared.c": FILES["shared.c"], "a.c": library + "set\n", "b.c": library + "set wrap\n"}
    one, two = answers(tmp_path, files, stated(tmp_path, files, "a.c"), stated(tmp_path, files, "b.c", name="two"))
    assert {row.key for row in one.functions} == {"set"}
    assert {row.key: row.ways for row in two.functions} == {"set": (AccessWay.WRITE,), "main@b.c": (AccessWay.WRITE,)}


def test_an_answer_is_only_for_the_text_and_the_functions_it_was_made_for(tmp_path: Path) -> None:
    contract = stated(tmp_path, FILES, "a.c")
    [found] = answers(tmp_path, FILES, contract)
    fact = ComponentContract.from_mapping(contract).assumptions[-1]

    assert found.answers(fact.content_sha256, ["set"])
    assert not found.answers(fact.content_sha256, ["set", "idle"])
    assert not found.answers("0" * 64, ["set"])


@pytest.mark.parametrize("more,reason", [
    ({"c.c": "error no such header\n"}, "c.c did not compile"),
    ({"c.c": "text assembly .text\nmore and 1\n"}, "c.c has assembly code outside of any function"),
    ({"c.c": "text assembly .globl more\nmore and 1\n"}, None),
    ({"c.c": "main call more\ntext assembly .text\nmore and 1\n"}, None),
    ({"shared.c": FILES["shared.c"] + "near top alias i32, ptr @count\n"}, "shared.c gives a variable the second name near"),
], ids=["incomplete", "assembly", "harmless-assembly", "assembly-elsewhere", "second-name"])
def test_what_the_compiled_code_does_not_show_leaves_a_fact_open(
        tmp_path: Path, more: Mapping[str, str], reason: str | None) -> None:
    files = {**FILES, **more}
    [found] = answers(tmp_path, files, stated(tmp_path, files, "a.c"))
    assert [row.startswith(reason) for row in found.obstacles] == [True] if reason else found.obstacles == ()


@pytest.mark.parametrize("changes,reason", [
    ({"programs": ["gone.c"]}, "the build has no main in gone.c"),
    ({"listed": "idle"}, "no program that was looked at runs any function that keeps the fact"),
    ({"keepers": {"contracts": ["other"]}}, "contract other, whose functions keep the fact too, does not state it"),
    ({"text": "u32(errno) \u2264 4"}, "the fact cannot be followed"),
], ids=["no-main", "never-runs", "other-contract", "errno"])
def test_a_fact_that_cannot_be_followed_is_left_open(tmp_path: Path, changes: dict[str, Any], reason: str) -> None:
    programs = changes.pop("programs", ["a.c"])
    [found] = answers(tmp_path, FILES, stated(tmp_path, FILES, *programs, **changes))
    assert len(found.obstacles) == 1 and found.obstacles[0].startswith(reason)
    assert not found.answers(found.content_sha256, found.listed)


def test_a_program_with_files_missing_from_the_build_leaves_a_fact_open(tmp_path: Path) -> None:
    contract = stated(tmp_path, FILES, "a.c")
    contract["programs"][0]["callers_checked"] = False
    [found] = answers(tmp_path, FILES, contract)
    assert found.obstacles == ("the build does not have every file of program a",)


def test_a_program_that_is_too_large_leaves_its_facts_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(objects, "WORK", 1)
    [found] = answers(tmp_path, FILES, stated(tmp_path, FILES, "a.c"))
    assert len(found.obstacles) == 1 and "too large" in found.obstacles[0]


def test_the_functions_of_every_contract_that_keeps_the_fact_are_listed(tmp_path: Path) -> None:
    one = stated(tmp_path, FILES, "a.c", name="one", keepers={"contracts": ["two"]})
    two = stated(tmp_path, FILES, "b.c", name="two", listed="bump", keepers={"contracts": ["one"]})
    for found in answers(tmp_path, FILES, one, two):
        assert (found.listed, found.programs, found.obstacles) == (("bump", "set"), ("a.c", "b.c"), ())


def test_a_stored_function_pointer_is_what_a_condition_about_it_speaks_of(tmp_path: Path) -> None:
    files = {"a.c": ("hook top global ptr null\nmain call set run\nlow and 1\n"
                     "set ir store ptr @low, ptr @hook ; ret i32 0\n"
                     "clear ir store ptr null, ptr @hook ; ret i32 0\n"
                     "run ir %p = load ptr, ptr @hook ; %r = call i32 %p(i32 %x) ; ret i32 %r\n")}
    [found] = answers(tmp_path, files, stated(tmp_path, files, "a.c", text='is_function(ptr(variable(hook)), "low")'))
    assert {row.key: row.ways for row in found.functions} == {"set": (AccessWay.WRITE,)}, "clear never runs"
    assert found.obstacles == () and [row.name for row in found.objects] == ["hook"]


def test_contracts_without_a_fact_need_no_answer(tmp_path: Path) -> None:
    program, graph = fakes.compiled(tmp_path / "all", FILES)
    contract = fakes.contract_for(tmp_path / "c", FILES, ("set",))
    assert object_access(program, graph, [ComponentContract.from_mapping(contract)], "access") is None


def test_library_code_that_only_outside_code_runs_is_named_itself(tmp_path: Path) -> None:
    files = {"a.c": ("count top global i32 0\nset ir store i32 1, ptr @count ; ret i32 0\n"
                     "image reset ir store i32 0, ptr @count ; ret i32 0\n"
                     "main ir call i32 @set(i32 1) ; call void @unknown(ptr @reset) ; ret i32 0\n")}
    [found] = answers(tmp_path, files, stated(tmp_path, files, "a.c"))
    assert {row.key: row.ways for row in found.functions} == {"set": (AccessWay.WRITE,), "reset": (AccessWay.WRITE,)}


def test_the_real_callers_of_the_listed_functions_are_named(tmp_path: Path) -> None:
    files = {
        "a.c": ("count top global i32 0\nhook top global ptr null\nset ir store i32 1, ptr @count ; ret i32 0\n"
                "main call direct keep through wraps hands\ndirect call set\nkeep ir store ptr @set, ptr @hook ; ret i32 0\n"
                "through ir %p = load ptr, ptr @hook ; %r = call i32 %p(i32 %x) ; ret i32 %r\n"
                "image wrap call set\nwraps call wrap\nhands ir call void @unknown(ptr @set) ; ret i32 0\n"
                "never_run call set\n"),
        # The same type of callback in a file that the program does not have.
        "b.c": "other top global ptr null\nmain ir %p = load ptr, ptr @other ; %r = call i32 %p(i32 %x) ; ret i32 %r\n",
    }
    [found] = answers(tmp_path, files, stated(tmp_path, files, "a.c"))
    assert found.obstacles == () and set(found.around) == {"direct", "through", "wraps"}
    assert found.called_outside == ("set",)


def test_for_a_variable_the_order_matters_from_the_start_of_the_program(tmp_path: Path) -> None:
    files = {"a.c": ("count top global i32 9\nset ir store i32 1, ptr @count ; ret i32 0\n"
                     "use ir %r = load i32, ptr @count ; ret i32 %r\n"
                     "main call early start idle\nearly call deep\ndeep call use\nstart call set\nidle and 1\n")}
    kept = stated(tmp_path, files, "a.c", name="kept", listed="use")
    made = stated(tmp_path, files, "a.c", name="made", listed="set")
    use, make = (row["assumptions"][-1]["keepers"]["kept_by"] for row in (kept, made))
    made["functions"] += kept["functions"]
    made["assumptions"][-1]["keepers"].update(established_by=make, kept_by=use)
    before, after = answers(tmp_path, files, kept, made)
    assert before.around == ("deep",), "it is true from the start and nothing ends it"
    assert (after.obstacles, set(after.around)) == ((), {"main", "early", "deep", "start"})
