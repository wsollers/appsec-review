"""A contract names variables that no model uses, and the manifest says what they are."""
from __future__ import annotations

from typing import Any

import pytest

from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, bench, functions_of, manifest_of

__all__ = ["bench"]
FILES = {"a.c": "\n".join((
    "text top internal global [16 x i8] zeroinitializer", "total top global i32 0", "table top constant i32 7",
    "elsewhere top external global i32",
    "fill ir store i8 1, ptr @text ; store i32 1, ptr @total ; ret i32 0",
    "note ir store i32 1, ptr @total ; ret i32 0", "start call note", "alone and 1", ""))}


def saying(contract: dict[str, Any], text: str) -> dict[str, Any]:
    """The contract with this condition, which the callers of ``start`` have to meet."""
    needs = {"precondition_id": "where", "statement": "It leads there.", "lean_expr": text, "assumption_ids": ["where"]}
    fact = {"assumption_id": "where", "kind": "caller_obligation", "statement": "It leads there.",
            "guarantor": "caller", "guarantor_detail": "whoever calls", "formal_role": "hypothesis", "lean_expr": text,
            "origin": "model", "source_refs": ["a.c: start"], "describes": []}
    return {**contract, "assumptions": [*contract["assumptions"], fact], "functions": [
        {**row, "preconditions": [needs]} if row["function_id"].startswith("start") else row
        for row in contract["functions"]]}


def test_the_manifest_has_the_size_of_a_variable_that_only_the_contract_names(bench: Bench) -> None:
    plain = bench.contract(FILES, ("start",))
    got = bench.run({NAME: saying(plain, "in_variable(p, variable(text@a.c)) ∨ i32(variable(total)) = 0")}, FILES)
    row, = [row for row in manifest_of(got).named_variables if row.name == "text@a.c"]
    assert (row.size, row.constant) == (16, False)
    # The model of ``note`` has it, so nothing has to be added.
    assert "total" in {row.name for row in manifest_of(got).variables}
    assert set(functions_of(got)) == {"start", "note"} and got.result["gaps"] == []

    before = bench.run({NAME: plain}, FILES)
    assert "named_variables" not in manifest_of(before).to_dict() or not manifest_of(before).named_variables


def test_the_rows_of_described_functions_say_whether_they_write_it(bench: Bench) -> None:
    contract = fakes.describing(saying(bench.contract(FILES, ("start",)), "in_variable(p, variable(text@a.c))"), "note")
    note, = manifest_of(bench.run({NAME: contract}, FILES)).boundary_functions
    assert note.changed_variables is not None and "text@a.c" not in note.changed_variables

    files = {"a.c": FILES["a.c"].replace("start call note", "start call fill")}
    contract = fakes.describing(saying(bench.contract(files, ("start",), "other"), "in_variable(p, variable(text@a.c))"), "fill")
    fill, = manifest_of(bench.run({"other": contract}, files), "other").boundary_functions
    assert fill.changed_variables is not None and "text@a.c" in fill.changed_variables


@pytest.mark.parametrize(("name", "said"), [
    ("txet@a.c", "the build has no variable of this name"),
    ("text", "it has to be written as text@a.c"),
    ("table", "it is a constant"),
    ("elsewhere", "no source file of the build defines it"),
    ("alone", "this is a function, not a variable"),
])
def test_a_name_that_no_pointer_could_lead_into_stops_the_component(bench: Bench, name: str, said: str) -> None:
    got = bench.run({NAME: saying(bench.contract(FILES, ("start",)), f"in_variable(p, variable({name}))")}, FILES)
    assert not got.has("lean_model_manifest")
    assert f"variable({name}) in the contract cannot be used: " in got.messages and said in got.messages


def test_what_a_condition_reads_is_listed_if_it_can_be_and_stops_nothing(bench: Bench) -> None:
    plain = bench.contract(FILES, ("start",))
    got = bench.run({NAME: saying(plain, "u8(variable(text@a.c)) = 0 ∧ i32(variable(elsewhere)) = 0")}, FILES)
    assert "text@a.c" in {row.name for row in manifest_of(got).named_variables}
    assert "elsewhere" not in {row.name for row in manifest_of(got).variables}