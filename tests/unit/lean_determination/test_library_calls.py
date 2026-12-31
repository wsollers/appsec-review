"""How a function of a described library is read, and what is refused."""
from __future__ import annotations

from typing import Any

import pytest

from appsec_review.lean.determination.expressions import ExpressionError, condition, defined, say, show
from appsec_review.lean.determination.frame import Code
from appsec_review.lean.determination.library_calls import LibraryCall, read_outside
from appsec_review.lean.determination.library_module import library_module
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.vocabulary import ModelErrorKind as K

from .boxes import RAW, box
from .scenes import NO_UB, Scene

WORDS = library_module(box()[1]).words
TEXTS = {row["entry_id"]: row["lean_expr"] for row in RAW["functions"]}


def read(text: str, compiled: str = "void (ptr, ptr)") -> LibraryCall:
    return LibraryCall.read("external:f", Signature.of("f", compiled), ("caller",), text, WORDS)


def test_changed_object_must_be_valid_and_apart_from_every_other_object_of_the_call() -> None:
    add = read(TEXTS["add"])
    assert add.covered is not None and add.ensures is not None and add.thrown is not None
    assert show(add.covered) == "box(arg1) ∧ box(arg2) ∧ apart(box(arg1), box(arg2))"
    # Whatever it owns afterwards it owned before, or the call allocated it.
    owned = "owns only memory that is new or that the box at arg1 owned before the call"
    assert owned in say(add.ensures, False) and say(add.thrown, False).count("valid") == 1 and owned in say(add.thrown, False)


def test_objects_that_only_have_to_be_valid_may_be_the_same() -> None:
    assert "apart" not in show(read("returns; requires box(arg1) ∧ box(arg2)").covered)


def test_new_object_needs_free_room_apart_from_what_the_constructor_reads() -> None:
    covered = show(read("returns; makes box(arg1); requires box(arg2)").covered)
    assert "writable(arg1, 16)" in covered and "aligned(arg1, 8)" in covered and "apart(arg1, 16, box(arg2))" in covered
    assert "box(arg1)" not in covered


def test_changed_range_may_not_touch_an_object() -> None:
    assert "apart(arg1, 4, box(arg2))" in show(read("returns; requires box(arg2); changes arg1, 4").covered)


def test_condition_of_a_use_is_kept_where_it_must_be_apart() -> None:
    covered = show(read("returns; alters box(arg1); requires arg3.toNat = 0 → box(arg2)", "void (ptr, ptr, i32)").covered)
    assert "arg3.toNat = 0 → apart(box(arg1), box(arg2))" in covered


ROW = "returns or throws; makes box(arg1); alters box(arg2, arg3.toNat); requires each(i, arg3.toNat, {}); thrown box(arg2, arg3.toNat)"


def test_object_that_is_there_for_some_indices_is_not_taken_to_be_there_for_all() -> None:
    known = "total(i, 2, count(item(b, i)) if i < count(b)) = 1"
    scope = WORDS.scope((("b", "Ptr"),))
    one, both = (defined(condition(text, scope)) for text in (known, f"{known} ∧ every(i, 2, count(item(b, i)) = 1)"))
    assert one is not None and both is not None
    there = "((library_box_1'.box' mem' (library_box_1'.item' mem' b (i'' : Int))).isSome = true)"
    assert one.count(there) == 1 and both.count(there) == 2


def test_condition_on_each_object_of_a_row_of_unknown_length() -> None:
    row = read(ROW.format("count(arg2 + size(box) * i) = 0 ∨ box(item(arg2 + size(box) * i, 0))"), "void (ptr, ptr, i64)")
    covered = show(row.covered)
    assert "each(i, arg3.toNat, count(arg2 + 16 * i) = 0 ∨ box(item(arg2 + 16 * i, 0)))" in covered
    # Object number i of the row is part of the row. What it refers to must be apart from the new object, for each i.
    assert covered.count("apart(arg1, 16, box(arg2, arg3.toNat))") == 1 and "apart(arg1, 16, box(arg2 + 16 * i))" not in covered
    assert "each(i, arg3.toNat, ¬(count(arg2 + 16 * i) = 0) → apart(arg1, 16, box(item(arg2 + 16 * i, 0))))" in covered
    assert "for each whole number i from 0 to one less than" in say(row.covered)
    text = "\n".join(row.definitions(0))
    assert "∀ i'' : Nat, i'' < Int.toNat" in text and row.unclear == ()


def test_what_an_exception_leaves_valid_can_depend_on_the_state_before() -> None:
    thrown = show(read("returns or throws; alters box(arg1); alters box(arg2); "
                       "thrown box(arg2) ∧ (old(count(arg1)) ≠ 0 → box(arg1))").thrown, False)
    assert "old(count(arg1)) ≠ 0 → box(arg1)" in thrown
    assert "old(count(arg1)) ≠ 0 → apart(box(arg1), box(arg2))" in thrown


def test_call_may_change_variables_and_errno_like_every_other_call() -> None:
    def call(text: str, code: Code = Code()) -> LibraryCall:
        return LibraryCall.read("external:f", Signature.of("f", "void (ptr, ptr)"), ("caller",), text, WORDS,
                                (ModelVariable("hits", "hits", "int", 4, False), ModelVariable("LIMIT", "LIMIT", "int const", 4, True)),
                                code)

    text = "returns; alters box(arg1)"
    row = call(text)
    # Unless more is known, it may be any code of the project. A constant stays what it is.
    lean = "\n".join(row.definitions(0))
    assert lean.count("(variedBut' ") == 1 and "LIMIT" not in lean and "errnoFrom'" not in lean
    assert "every variable of the program that is not constant" in " ".join(row.reading())
    assert "errnoFrom'" in "\n".join(row.with_errno().definitions(0))
    # An installed library cannot name a variable of the project, but it could call back.
    lean = "\n".join(call(text, Code(library=True)).definitions(0))
    assert "after' [arg2] [])" in lean and "variedBut'" not in lean, "there is a box at arg1, so it is no function"
    assert "calledBack'" not in "\n".join(call(f"{text}; changes variables", Code(library=True)).definitions(0))
    assert "after' [\"hits\"])" in "\n".join(call(text, Code(written=())).definitions(0)), "its code cannot write it"
    stays = call(f"{text}; ensures unchanged(variable(hits), 4)")
    assert stays.ensures is not None and "unchanged(variable(hits), 4)" in show(stays.ensures, False)
    with pytest.raises(ExpressionError, match="misses"):
        call(f"{text}; ensures unchanged(variable(misses), 4)")


def _ways(text: str) -> dict[str, str]:
    """What a stand-in has to show about how the calls can end: name to the line with the conditions."""
    return {name: source.splitlines()[3] for name, source in read(text).possible(3)}


def test_call_that_keeps_every_variable_cannot_also_change_one() -> None:
    text = "returns; alters box(arg1); keeps variables"
    assert read(text).frame.keeps_all and not read(text.rpartition(";")[0]).frame.keeps_all
    for more in ("changes variables", "changes variable(total), 4"):
        with pytest.raises(ExpressionError, match="keeps variables"):
            LibraryCall.read("external:f", Signature.of("f", "void (ptr, ptr)"), ("caller",), f"{text}; {more}", WORDS,
                             (ModelVariable("total", "total", "int", 4, False),))


def test_function_that_may_throw_has_to_be_able_to_end_either_way() -> None:
    assert _ways("returns; alters box(arg1)") == {}
    ways = _ways("returns or throws; alters box(arg1); ensures count(arg1) = 1; thrown box(arg1)")
    assert set(ways) == {"Returns3", "Throws3"} and not any("count'" in row for row in ways.values())
    # Nothing is said about the state after an exception, so nothing there can contradict itself.
    assert set(_ways("returns or throws; makes box(arg1)")) == {"Returns3"}


def test_a_call_need_not_return_where_the_description_rules_it_out() -> None:
    ways = _ways("returns or throws; requires box(arg1); ensures kind(arg1) = paper; thrown kind(arg1) = wood")
    assert "kind' mem' arg1) = " in ways["Returns3"] and "paper'" in ways["Returns3"] and "wood'" in ways["Throws3"]
    ways = _ways("returns or throws; alters box(arg1); ensures old(kind(arg1)) = paper ∧ kind(arg1) = wood")
    assert "paper'" in ways["Returns3"] and "wood'" not in ways["Returns3"]


def test_question_can_have_a_number_of_64_bits_or_a_double_as_its_answer() -> None:
    def asks(raw: dict[str, Any]) -> None:
        for name, result in (("serial", "bits64"), ("weight", "double")):
            raw["terms"]["questions"].append({"name": name, "parameters": [{"name": "b", "type": "box"}],
                                              "meaning": "A value.", "result": result})

    module = library_module(box(asks)[1])
    call = LibraryCall.read("external:f", Signature.of("f", "{ i64, double } (ptr)"), ("caller",), (
        "returns; requires box(arg1) ∧ trunc(weight(arg1)) < 5; "
        "ensures result.1.toInt = serial(arg1).toInt ∧ serial(arg1).toNat < 9 ∧ result.2 = weight(arg1)"), module.words)
    text = "\n".join(call.definitions(0))
    assert "BitVec.toInt (library_box_1'.serial' after' arg1)" in text and "(library_box_1'.weight' mem' arg1)).trunc" in text
    assert "(serial : BitVec 64)" in module.source and "(weight : CxxModel.Fp 64)" in module.source
    changed = LibraryCall.read("external:f", Signature.of("f", "void (ptr)"), ("caller",), (
        "returns; alters box(arg1); ensures serial(arg1).toNat = old(serial(arg1).toNat)"), module.words)
    assert "serial(arg1).toNat = old(serial(arg1).toNat)" in show(changed.ensures, False)
    for wrong in ("serial(arg1) = 1", "weight(arg1) < weight(arg1)", "weight(arg1).toInt = 1"):
        with pytest.raises(ExpressionError):
            LibraryCall.read("external:f", Signature.of("f", "void (ptr)"), ("caller",), f"returns; requires {wrong}", module.words)


def test_text_that_only_has_to_be_there() -> None:
    call = read("returns; requires has_text(arg1) ∧ has_c_text(arg2)")
    assert show(call.covered) == "has_text(arg1) ∧ has_c_text(arg2)" and call.unclear == ()
    assert "apart(arg1, 16, c_text(arg2))" in show(read("returns; makes box(arg1); requires has_c_text(arg2)").covered)


def test_function_can_make_and_change_a_string_of_the_standard_library() -> None:
    made = read("returns; makes string(arg1); requires box(arg2); ensures u64(arg1 + 8) = count(arg2)")
    covered = show(made.covered)
    assert "writable(arg1, 32)" in covered and "aligned(arg1, 8)" in covered and "apart(arg1, 32, box(arg2))" in covered
    assert "string(arg1)" in show(made.ensures, False)
    # What the string owned may pass to the new object.
    moved = read("returns or throws; makes box(arg1); alters string(arg2); thrown string(arg2)")
    assert "string(arg2)" in show(moved.covered) and moved.unclear == ()
    assert "that the string at arg2 owned before the call" in say(moved.ensures, False)
    text = "\n".join(moved.definitions(0))
    assert "(CxxObjects.string mem' arg2).isSome = true" in text and "library_box_1'.string" not in text


LINE = ("returns or throws; changes arg1, 280; alters string(arg2); requires initialized(arg1, 280); ensures result = arg1", "ptr (ptr, ptr)")


def _plain(text: str, compiled: str) -> LibraryCall:
    call = read_outside("external:f", Signature.of("f", compiled), ("caller",), text)
    assert isinstance(call, LibraryCall)
    return call


def test_function_of_a_library_without_words_can_change_a_string() -> None:
    call = _plain(*LINE)
    covered = show(call.covered)
    assert "string(arg2)" in covered and "apart(string(arg2), arg1, 280)" in covered and call.unclear == ()
    assert "that the string at arg2 owned before the call" in say(call.ensures, False)
    text = "\n".join(call.definitions(0))
    # The old block of the string is taken from the memory after the call, so it may be kept, changed or released.
    assert "CxxObjects.privately" in text and "Meaning" not in text and "library" not in text
    lines = " ".join(call.reading())
    assert "f is outside the model. It is called by caller" in lines and "belongs to" not in lines


def test_way_of_ending_that_the_text_says_more_about_has_to_be_possible() -> None:
    def ways(text: str, compiled: str = "void (ptr, ptr)") -> list[str]:
        lines = _plain(text, compiled).definitions(0)[-1].splitlines()
        return [line.strip() for line in lines if line.strip().startswith("(∃")]

    returned = "(∃ value' after', Answer0 mem' arg1 arg2 (.ok value' after')) →"
    thrown = "(∃ place' after', Answer0 mem' arg1 arg2 (.threw place' after')) →"
    assert ways(*LINE) == [returned]
    assert ways("returns or throws; alters string(arg1); ensures string(arg1); thrown string(arg1)") == []
    assert ways("returns or throws; alters string(arg1); ensures result = arg1; thrown string(arg1) ∧ size' = 0"
                .replace("size'", "u64(arg1 + 8)"), "ptr (ptr, ptr)") == [returned, thrown]
    assert ways("returns; alters string(arg1); ensures has_text(arg1)") == ["(∃ after', Answer0 mem' arg1 arg2 (.ok .unit after')) →"]
    assert "could not return as described" in " ".join(_plain(*LINE).reading())
    # The stand-in of a described library shows it once for all calls.
    assert "(∃" not in read("returns; makes box(arg1); ensures count(arg1) = 1").definitions(0)[-1]


@pytest.mark.parametrize("text", [
    "returns; requires readable(arg1, 4) ∧ initialized(arg1, 4)", "returns or throws; changes arg1, 8; releases arg2",
    "returns; creates; ensures result = null ∨ created(result)"])
def test_text_without_objects_is_read_as_before(text: str) -> None:
    assert isinstance(read_outside("external:f", Signature.of("f", "ptr (ptr, ptr)"), (), text), Outside)


def test_statement_about_a_string_from_outside_needs_no_library() -> None:
    scene = Scene.of("readable(p, 4)", outside={"next_line": LINE[::-1]}, model="Model.t.lines")
    statement = scene.statement(NO_UB)
    assert "import CxxObjects\n" in statement.source and "CxxObjects" in statement.sources
    assert "Outside0 ext'" in statement.source and "Meaning" not in statement.source


@pytest.mark.parametrize(("text", "message"), [
    ("returns; alters string(arg1); releases arg2", "releases: a description with objects says which"),
    ("returns; makes arg1 = null", r"write it as string\(p\)"),
    ("for some box o; returns", "box is not a type of objects$"),
    ("returns; alters string(arg1); ensures count(arg1) = 1", "count"),
])
def test_text_with_strings_is_refused_with_a_reason(text: str, message: str) -> None:
    with pytest.raises(ExpressionError, match=message):
        _plain(text, "void (ptr, ptr)")


@pytest.mark.parametrize(("text", "message"), [
    (ROW.format("arg1 = null").replace("arg3.toNat, arg1", "4, arg1"), "write every"),
    (ROW.format("arg1 = null"), "does not use"),
    (ROW.format("i = 0").replace("each(i,", "each(arg1,"), "arg1"),
    ("returns; requires box(arg1) ∧ size(stone) = 0", "stone"),
    ("returns; releases arg1", "says which of them the call ends or alters"),
    ("returns; ends arg1 = null", "is no object"),
    ("returns; ends box(old(arg1))", "ends"),
    ("returns; ends box(arg1, 2)", "one object at a time"),
    ("returns; ends box(arg1); alters box(arg1)", "two of the clauses"),
    ("returns; ends box(arg1); ends box(arg1)", "two of the clauses"),
    ("returns; ends box(arg1); thrown count(arg2) = 0", "only a function that 'returns or throws'"),
    ("returns or throws; makes box(arg1); thrown box(arg1)", "whose construction failed does not exist"),
    ("returns; changes arg1, 4 if box(arg2)", "says which memory is there"),
    ("returns; changes arg1, 4 if inside(box(arg1), box(arg2))", "says which memory is there"),
    ("returns; alters box(arg1); ensures box(arg1) ∧ old(count(arg1)) = 1 ∧ ¬ box(arg1)", "nothing can meet"),
    ("returns; ensures old(count(arg1)) = 0", "neither the result nor memory after the call"),
    ("returns; ensures count(arg1) = kind(arg1)", "kind"),
    ("returns; ensures kind(arg1) = stone", "stone"),
    ("returns; ensures kind(arg1) < wood", "kind"),
    ("returns; ensures place_of(arg1, 3) = 1", "place"),
    ("for some place p; returns", "not a type of objects"),
    ("for some box o; for some box o; returns", "already has a meaning"),
    ("for some box o", "has to continue with"),
    ("returns; for some box o", "is not a clause"),
])
def test_text_without_an_exact_or_a_usable_meaning_is_refused(text: str, message: str) -> None:
    with pytest.raises(ExpressionError, match=message.replace("(", r"\(")):
        read(text, "void (ptr, ptr, i64)" if "arg3" in text else "void (ptr, ptr)")


def test_failures_that_show_as_an_uncovered_call() -> None:
    found = read(TEXTS["drop"], "void (ptr)").detects
    assert {K.CALLEE_PRECONDITION, K.DANGLING_POINTER, K.NULL_DEREFERENCE, K.UNINITIALIZED_READ} <= found
    # The description says nothing about how the library writes, so an overflow in it would not be seen.
    assert K.OUT_OF_BOUNDS_WRITE not in found


def test_reader_is_told_what_stays_open() -> None:
    lines = " ".join(read("returns or throws; alters box(arg1); requires box(arg2)").reading())
    assert "How much it allocates is not known" in lines
    assert "nothing is known about what it may change" in lines
    assert "there is no box at" in " ".join(read(TEXTS["drop"], "void (ptr)").reading())
    assert list(read("returns; requires box(arg1)").warnings())


def test_pointer_needs_a_word_about_its_memory() -> None:
    assert read("returns; requires box(arg1)").unclear == ("arg2",)
    assert read("returns; makes box(arg1); requires box(arg2)").unclear == ()
