"""The manifest lists the accesses past a part of an object that a model does not report."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.model import CallPlace, OwnObject, UncheckedLimit
from appsec_review.lean.determination.vocabulary import LimitAccess

from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_boundary import Code
from tests.unit.lean_determination.examples import closed
from tests.unit.lean_extract.test_limits import FOLDER

#: Writes at an index of the caller's choice through a pointer to the first of two rows.
ROW = (
    "%s = alloca [2 x [8 x i8]], align 1; %p = getelementptr inbounds [2 x [8 x i8]], ptr %s, i64 0, i64 0; "
    "%q = getelementptr inbounds [8 x i8], ptr %p, i64 0, i64 0; %n = zext i32 %x to i64; "
    "br label %more; more:; %r = getelementptr inbounds i8, ptr %q, i64 %n; store i8 0, ptr %r, align 1; ret i32 0"
)


def test_a_row_lists_what_the_function_and_its_callees_leave_unchecked(tmp_path: Path) -> None:
    files = {"a.c": f"low ir {ROW}\nhigh and 1\nnext call high low low\nwait asm\n"}
    code = Code(tmp_path, files, ("next", "high", "wait"))
    rows = {row.linkage_name: row for row in code.manifest(code.contract()).functions}

    write = ("a.c", 1, 1, LimitAccess.WRITE)
    assert rows["low"].unchecked_limits == (UncheckedLimit(*write, None),)
    assert rows["next"].unchecked_limits == (UncheckedLimit(*write, CallPlace("a.c", 3)),)
    assert rows["high"].unchecked_limits == ()
    assert not rows["wait"].modeled and rows["wait"].unchecked_limits is None


def test_a_row_lists_what_only_leaves_an_element_of_an_array_apart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, compiled = ((FOLDER / name).read_text("utf-8") for name in ("elements.cpp", "elements.ll"))
    monkeypatch.setattr(fakes, "compiled_form", lambda path, text: compiled.replace('directory: "/w"', 'directory: "/target"'))
    names = {"right_one_row": "_Z13right_one_rowP4RowsmPK3Row", "wrong_length_in_a_call": "_Z22wrong_length_in_a_callP4Rowsmm",
             "wrong_rows_of_two_sizes": "_Z23wrong_rows_of_two_sizesbP4RowsP4Namemm"}
    code = Code(tmp_path, {"elements.cpp": source}, tuple(names.values()))
    manifest = closed(code.manifest(code.contract()))
    rows = {row.linkage_name: row for row in manifest.functions}
    found = {name: rows[symbol] for name, symbol in names.items()}
    assert {name: (len(row.unchecked_limits or ()), len(row.unchecked_elements or ())) for name, row in found.items()} == {
        "right_one_row": (0, 0), "wrong_length_in_a_call": (0, 1), "wrong_rows_of_two_sizes": (1, 0)}
    lines = source.splitlines()
    (place,) = found["wrong_length_in_a_call"].unchecked_elements or ()
    assert place.line and place.called_from and place.called_from.line
    assert (lines[place.line - 1].strip(), place.access) == ("memset(p, 0, n); // unchecked", LimitAccess.LIBRARY_CALL)
    assert lines[place.called_from.line - 1].strip() == "fill(&v->begin[i], n);"
    assert all(row.unchecked_elements is not None for row in manifest.functions if row.modeled)


#: Reads a number through a pointer that a variable holds.
FOLLOW = ("%b = alloca i32, align 4; store i32 %x, ptr %b, align 4; %s = alloca {i32, ptr}, align 8; "
          "%f = getelementptr inbounds {i32, ptr}, ptr %s, i64 0, i32 1; store ptr %b, ptr %f, align 8; "
          "%q = load ptr, ptr %f, align 8; %v = load i32, ptr %q, align 4; ret i32 %v")


def test_a_row_says_whether_the_function_or_a_callee_follows_a_pointer_from_memory(tmp_path: Path) -> None:
    files = {"a.c": f"low ir {FOLLOW}\nhigh and 1\nnext call high low low\nwait asm\n"}
    code = Code(tmp_path, files, ("next", "high", "wait"))
    rows = {row.linkage_name: row for row in code.manifest(code.contract()).functions}
    assert {name: rows[name].uses_stored_pointers for name in ("low", "next", "high", "wait")} == {
        "low": True, "next": True, "high": False, "wait": None}
    assert rows["low"].unchecked_limits == ()


def test_a_row_names_the_parameters_that_its_list_relies_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, compiled = ((FOLDER / name).read_text("utf-8") for name in ("objects.cpp", "objects.ll"))
    monkeypatch.setattr(fakes, "compiled_form", lambda path, text: compiled.replace('directory: "/w"', 'directory: "/target"'))
    names = {"own_second": "_Z10own_secondP6MiddleP3Rowj", "part_one_of_two": "_Z15part_one_of_twoP6MiddleP3Rowj",
             "not_the_last": "_Z12not_the_lastP6Middlej"}
    code = Code(tmp_path, {"objects.cpp": source}, tuple(names.values()))
    rows = {row.linkage_name: row for row in closed(code.manifest(code.contract())).functions}
    found = {name: rows[symbol] for name, symbol in names.items()}

    assert {name: (len(row.unchecked_limits or ()), row.own_objects) for name, row in found.items()} == {
        "own_second": (0, (OwnObject("r", 12),)), "part_one_of_two": (1, (OwnObject("r", 12),)), "not_the_last": (1, ())}


def test_the_contract_says_how_much_an_outside_function_uses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, compiled = ((FOLDER / name).read_text("utf-8") for name in ("outside.cpp", "outside.ll"))
    monkeypatch.setattr(fakes, "compiled_form", lambda path, text: compiled.replace('directory: "/w"', 'directory: "/target"'))
    symbols = "_Z18right_whole_memberP6Packet", "_Z23wrong_one_byte_too_manyP6Packet"
    code = Code(tmp_path, {"outside.cpp": source}, symbols)

    def listed(text: str | None) -> list[int]:
        draft = fakes.describing(code.draft, *["fill"] * (text is not None))
        if text is not None:
            draft["assumptions"][-1]["lean_expr"] = text
        rows = {row.linkage_name: row for row in code.manifest(ComponentContract.from_mapping(draft)).functions}
        return [len(rows[symbol].unchecked_limits or ()) for symbol in symbols]

    assert listed("returns; requires writable(arg1, arg2.toNat); changes arg1, arg2.toNat") == [0, 1]
    assert listed("returns; changes arg1, 13") == [1, 1]
    assert listed("returns; changes arg1, many") == [1, 1], "a description that cannot be read"
    assert listed(None) == [1, 1]
