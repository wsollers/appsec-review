"""A contract says which functions a pointer can hold, and the job makes them callable in the model."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.model import NamedFunction
from appsec_review.lean.extract import callbacks
from appsec_review.lean.extract.manifest import component_library, scoped_functions
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, bench, functions_of, manifest_of

__all__ = ["bench"]
RUN = "run ir %p = load ptr, ptr @hook ; %r = call i32 %p(i32 %x) ; ret i32 %r"
SETS = "set{0} ir store ptr @{0}, ptr @hook ; ret i32 0"
FILES = {"a.c": f"hook top global ptr null\n{RUN}\nstart call run\nlow and 1\nother and 1\n{SETS.format('low')}\n"}
HOLDS = 'is_function(ptr(variable(hook)), {})'


def holding(contract: dict[str, Any], names: Collection[str], *functions: str, kept: bool = False) -> dict[str, Any]:
    """The contract with the condition that the pointer holds one of ``names`` when ``functions`` start.

    The callers have to see to it, unless it is ``kept``: then these functions keep it true themselves.
    """
    text = HOLDS.format(", ".join(f'"{name}"' for name in names))
    needs = {"precondition_id": "holds", "statement": "hook holds a function of the list.", "lean_expr": text,
             "assumption_ids": ["hook"]}
    here = [row["function_id"] for row in contract["functions"] if row["function_id"].split(":")[0] in functions]
    fact = {"assumption_id": "hook", "kind": "caller_obligation", "statement": "hook holds a function of the list.",
            "guarantor": "caller", "guarantor_detail": "whoever calls", "formal_role": "hypothesis", "lean_expr": text,
            "origin": "model", "source_refs": ["a.c: hook"], "describes": []}
    if kept:
        fact |= {"kind": "data_invariant", "guarantor": "component_owner",
                 "keepers": {"classes": [], "established_by": [], "kept_by": here, "ended_by": [], "wordings": []}}
    rows = [{**row, "preconditions": [needs]} if row["function_id"] in here else row for row in contract["functions"]]
    return {**contract, "functions": rows, "assumptions": [*contract["assumptions"], fact]}


def asked(folder: Path, files: Mapping[str, str], contract: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    program, graph = fakes.compiled(folder, files)
    read = ComponentContract.from_mapping(contract)
    names = callbacks.given(read, program, scoped_functions(read, graph)[0])
    return {key[1]: names(key) for key in program.keys if names(key)}


def test_the_model_can_call_a_function_that_only_the_contract_names(bench: Bench) -> None:
    plain = bench.contract(FILES, ("start",))
    before = bench.run({NAME: plain}, FILES)
    after = bench.run({NAME: holding(plain, ["low"], "start")}, FILES)

    assert after.result["gaps"] == [] and manifest_of(after).function_names == ("low",)
    assert manifest_of(after).named_functions[0].keys == (functions_of(after)["low"].key,)
    assert set(functions_of(before)) == {"start", "run"} and set(functions_of(after)) == {"start", "run", "low"}
    assert all(row.modeled for row in functions_of(after).values())


def test_only_the_functions_that_start_under_the_condition_get_the_names(tmp_path: Path) -> None:
    plain = fakes.contract_for(tmp_path / "c", FILES, ("start", "run", "low"))
    assert asked(tmp_path / "none", FILES, plain) == {}
    assert asked(tmp_path / "one", FILES, holding(plain, ["low", "other"], "start")) == {"start": ("low", "other")}

    described = holding(plain, ["low"], "start")
    outside = fakes.describing(described, "find")
    outside["assumptions"][-1]["lean_expr"] = 'returns; ensures is_function(result, "other")'
    assert asked(tmp_path / "out", FILES, outside) == {"start": ("low", "other"), "run": ("other",), "low": ("other",)}


def test_a_name_that_the_build_does_not_have_stops_the_component(bench: Bench) -> None:
    got = bench.run({NAME: holding(bench.contract(FILES, ("start",)), ["lwo"], "start")}, FILES)

    assert not got.has("lean_model_manifest")
    assert 'is_function(p, "lwo") in the contract cannot be used: the build has no function of this name' in got.messages


def test_a_caller_list_that_leaves_out_a_function_of_the_same_type_is_a_gap(bench: Bench) -> None:
    plain = bench.contract(FILES, ("start",))
    got = bench.run({NAME: holding(plain, ["other"], "start")}, FILES)
    assert "hook lists the functions a pointer can hold. 1 other functions" in got.messages and "low (a.c:4)" in got.messages
    assert all(row.modeled for row in functions_of(got).values()), "the condition is checked elsewhere"

    kept = bench.run({NAME: holding(plain, ["other"], "start", kept=True)}, FILES)
    assert kept.result["gaps"] == []


def test_a_listed_function_that_the_model_cannot_run_is_a_gap(bench: Bench) -> None:
    files = {"a.c": FILES["a.c"] + "wait asm\nask call outer\n"}
    plain = holding(bench.contract(files, ("start",)), ["low", "outer", "wait"], "start")
    got = bench.run({NAME: plain}, files)
    assert "calls to wait (a.c:7) through a pointer stay undecided, because it is a function " in got.messages
    assert "calls to outer through a pointer stay undecided, because the model has no code for it" in got.messages
    assert "external:outer" in got.messages and "low (a.c" not in got.messages
    assert NamedFunction("outer", ()) in manifest_of(got).named_functions

    described = bench.run({NAME: fakes.describing(plain, "outer")}, files)
    assert "outer" not in described.messages
