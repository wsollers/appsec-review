"""Statements about functions that use the objects of a described library."""
from __future__ import annotations

from dataclasses import replace
import re
from types import SimpleNamespace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.counterexample import NotRun, evaluate
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.facts import misfiled_state
from appsec_review.lean.determination.helper_module import shared_modules
from appsec_review.lean.determination.libraries import LibraryDescriptions
from appsec_review.lean.determination.library_module import about_contents, library_module, stand_in_statement
from appsec_review.lean.determination.member_bounds import unseen
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, Property
from appsec_review.lean.determination.render import NotRendered, describe_outside
from appsec_review.lean.determination.stated import read
from appsec_review.lean.determination.statement_check import assumption_task
from tests.unit.lean_determination.boxes import COMPILED, box, described
from tests.unit.lean_determination.examples import Target, claim, closed, confirmed, refuted, sha, tool
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_outside import definition

BOX = (("b", "Box *", "Ptr"), ("q", "Box *", "Ptr"), ("n", "size_t", "BitVec 64"))
LIB = "library_box_1'"
CLAIM = claim(Target())
ABOUT_MEMORY = claim(Target(), cwe="CWE-789", hint=None, statement="The size is not checked.")
MEMORY = Property(V.PropertyTemplate.BOUNDED_OUTPUT, measure="allocated()", bound="100")
COST, UNCONFIRMED = V.UndecidedReason.COST_NOT_MODELED, V.UndecidedReason.ASSUMPTION_UNCONFIRMED
MODULE = library_module(box()[1]).name
WORLD = f"({LIB} : {MODULE}.Meaning) (ext' : CxxModel.Ext)"


def calling(*needs: str, calls: tuple[str, ...] = ("add",), library=box(), **more) -> Scene:
    return Scene.of(*needs, parameters=BOX, outside={name: (COMPILED[name], None) for name in calls}, **more).using(library)


def decided(scene: Scene) -> DecisionState:
    return DecisionState(scene.contract, scene.manifest, scene.graph, {}, tool("checker"), sha("s"), sha("n"))


def without_calls(*needs: str) -> Scene:
    return Scene.of(*needs, parameters=BOX).using(box())


def test_statement_is_about_every_meaning_and_behaviour_that_fit_the_descriptions() -> None:
    statement = calling("box(b)", "box(q)", "apart(box(b), box(q))", calls=("add", "empty")).statement(ensures("count(b) ≤ 9"))
    source = statement.source
    assert statement.imports == ("CxxModel", shared_modules()[0][0], "Model.t.parse", MODULE)
    assert definition(source, "statement").splitlines()[1:] == [
        f"  ∀ {WORLD}, Outside {LIB} ext' → ∀ (mem' : CxxModel.Mem) (b : CxxModel.Ptr) (q : CxxModel.Ptr) (n : BitVec 64), "
        f"Allowed {LIB} mem' b q n →",
        f"    ∃ fuel' : Nat, Holds {LIB} ext' fuel' mem' b q n"]
    assert definition(source, "Outside").endswith(f"{MODULE}.Lawful {LIB} ∧ Outside0 {LIB} ext' ∧ Outside1 {LIB} ext'")
    assert LIB not in definition(source, "outcome")
    assert f"(Claimed {LIB} mem' b q n)" in definition(source, "Holds")


def test_one_meaning_behaviour_and_input_have_to_fit_together() -> None:
    source = calling("box(b)", "box(q)").statement(NO_UB).source
    assert f"∃ {WORLD} (mem' : CxxModel.Mem)" in definition(source, "satisfiable")
    assert f"Outside {LIB} ext' ∧ Allowed {LIB} mem' b q n" in definition(source, "satisfiable")
    assert f"∃ {WORLD} (fuel' : Nat) (mem' : CxxModel.Mem)" in definition(source, "exercised")
    assert f"Outside {LIB} ext' ∧ Allowed {LIB} mem' b q n ∧ Occurs which' {LIB} ext' fuel' mem' b q n" in definition(
        source, "exercised")


@pytest.mark.parametrize("need", ["box(b)", "count(b) = 0", "apart(box(b), q, n.toNat)", "inside(box(b), box(q))"])
def test_library_named_only_in_a_condition_is_part_of_the_statement(need: str) -> None:
    statement = without_calls(need).statement(NO_UB)
    assert statement.imports[-1] == MODULE
    assert f"∀ ({LIB} : {MODULE}.Meaning), Outside {LIB} → ∀ (mem' : CxxModel.Mem)" in definition(statement.source, "statement")
    assert definition(statement.source, "Outside").endswith(f"  {MODULE}.Lawful {LIB}")
    assert "ext'" not in statement.source


@pytest.mark.parametrize("need, larger", [
    ("apart(box(b), q, 8)", False), ("¬ apart(box(b), q, 8)", True), ("apart(box(b), box(q)) → count(b) = 0", True),
    ("disjoint(box(b), (q, 8))", False), ("¬ disjoint(box(b), (q, 8))", True),
    ("distinct(box(b, 4))", False), ("¬ distinct(box(b, 4))", True),
    ("inside(box(b), box(q))", True), ("count(b) = 0 ∨ inside(box(b), box(q))", True), ("¬ inside(box(b), box(q))", False)])
def test_condition_that_puts_one_object_into_another_hides_accesses(need: str, larger: bool) -> None:
    found = unseen(without_calls("box(b)", need).question(NO_UB), only_past_end=False)
    assert bool(found) is larger


@pytest.mark.parametrize("need", ["string(b)", "has_text(b)"])
def test_word_that_every_library_has_needs_no_library(need: str) -> None:
    statement = without_calls(need).statement(NO_UB)
    assert statement.imports[-1] == "CxxObjects"
    assert [row.name for row in statement.modules] == [shared_modules()[0][0], "CxxObjects"]
    assert LIB not in statement.source
    # Together with a library, that library's module brings the definitions.
    both = without_calls(need, "box(q)").statement(NO_UB)
    assert both.imports[-1] == MODULE
    assert [row.name for row in both.modules] == [shared_modules()[0][0], "CxxObjects", MODULE]


@pytest.mark.parametrize("need", [
    "string(b + 24)", "string(b, 4)", "distinct(string(b, 4))", "ptr(b) = null ∨ string(ptr(b))",
    "every(i, 8, i < u32(b) → string(b + 416 + 48 * i))", "each(i, u32(b), string(ptr(b + 8) + 40 * i))",
    "apart(string(b), q, n.toNat)", "apart(string(b + 8), b, 8)",
    "every(i, 8, every(j, 8, i < j → apart(string(b + 48 * i), string(b + 48 * j))))",
    "text(b) = text(q)", "text(b) = c_text(q)", "has_text(b)", "has_c_text(q)"])
def test_strings_can_be_described_in_a_contract_without_a_library(need: str) -> None:
    statement = Scene.of(need, parameters=BOX).statement(NO_UB)
    assert [row.name for row in statement.modules] == [shared_modules()[0][0], "CxxObjects"]
    assert "CxxObjects." in definition(statement.source, "Allowed")
    assert statement == without_calls(need).statement(NO_UB)
    assert not about_contents(statement)


# Conditions about a std::map from numbers to numbers, which has 16 bytes in an entry, or from strings to strings.
@pytest.mark.parametrize("need, said", [
    ("map(b, 16)", "(CxxMaps.map mem' 16 b).isSome = true"),
    ("ptr(b) = null ∨ map(ptr(b), 16)", "(CxxMaps.map mem' 16 ((pointer' mem' b).getD .null)).isSome = true"),
    ("every(i, 3, map(b + 48 * i, 16))", "(CxxMaps.map mem' 16 (moved' b ((48 : Int) * (i'' : Int)))).isSome = true"),
    ("apart(map(b, 16), string(b + 48))", "CxxObjects.apart b 48 (CxxObjects.owns (CxxMaps.map mem' 16 b)) (moved' b (48 : Int)) 32"),
    ("apart(owned(string(q)), map(b, 16))",
     "CxxObjects.apart CxxModel.Ptr.null 0 (CxxObjects.owns (CxxObjects.string mem' q)) b 48 (CxxObjects.owns"),
    ("map(b, 64) ∧ apart(b, 48, owned(string(q, 2)))",
     "[(b, (48 : Int), {})] ((CxxObjects.row q (2 : Int) 32 (CxxObjects.string mem')).map fun x' => (CxxModel.Ptr.null, 0, x'.2.2))"),
    ("entry(b, 16, 0) = q", "(CxxMaps.hasEntry mem' 16 b (0 : Int) = true) ∧ ((CxxMaps.entry mem' 16 b (0 : Int)) = q)"),
    ("map(b, 64) ∧ each(i, u64(b + 40), string(entry(b, 64, i)))", "CxxObjects.string mem' (CxxMaps.entry mem' 64 b (i'' : Int))"),
    ("map(b, 64) ∧ each(i, u64(b + 40), each(j, u64(b + 40), i < j → "
     "apart(string(entry(b, 64, i)), string(entry(b, 64, j)))))", "CxxMaps.hasEntry mem' 64 b (j'' : Int) = true")])
def test_maps_and_their_entries_can_be_described_without_a_library(need: str, said: str) -> None:
    statement = Scene.of(need, parameters=BOX).statement(NO_UB)
    assert [row.name for row in statement.modules] == [shared_modules()[0][0], "CxxObjects", "CxxMaps"]
    assert statement.imports[-2:] == ("CxxObjects", "CxxMaps")
    assert said in definition(statement.source, "Allowed")
    assert not about_contents(statement)


@pytest.mark.parametrize("need, why", [
    ("map(b)", "expected ','"), ("map(b, n.toNat)", r"map\(p, SIZE\): the size of an entry has to be written as a number"),
    ("map(b, 0)", "at least 1; 0 is not"), ("entry(b, 0) = q", r"entry\(p, SIZE, i\): the size of an entry"),
    ("distinct(map(b, 16))", r"map\(p, SIZE\) is one"), ("apart(owned(b, 8), map(b, 16))", r"owned\(...\) is about objects"),
    ("apart(owned(text(q)), map(b, 16))", r"owned\(...\) is about objects"), ("owned(map(b, 16))", r"a side of apart\(...\)"),
    ("distinct(owned(string(b, 2)))", r"a side of apart\(...\)"), ("map(b, 16, 3)", r"expected '\)'")])
def test_map_without_the_size_of_its_entries_is_refused(need: str, why: str) -> None:
    with pytest.raises(NotRendered, match=why):
        Scene.of(need, parameters=BOX).statement(NO_UB)


COUNT = "Int.toNat (((number' mem' (moved' b (40 : Int)) 8).getD 0 : Nat) : Int)"


@pytest.mark.parametrize("need, said", [
    ("disjoint(string(b), text(q), (b + 32, n.toNat))",
     ["(CxxObjects.distinct (List.flatten [[(b, 32, CxxObjects.owns (CxxObjects.string mem' b))], (CxxObjects.",
      "[((moved' b (32 : Int)), (BitVec.toNat n : Int), {})]]) = true)"]),
    ("map(b, 64) ∧ disjoint(map(b, 64), each(i, u64(b + 40), owned(string(entry(b, 64, i)))))",
     [f"(∀ i'' : Nat, i'' < {COUNT} → (CxxMaps.hasEntry mem' 64 b (i'' : Int) = true))",
      f"((List.range ({COUNT})).flatMap fun (i'' : Nat) => ([(CxxModel.Ptr.null, 0, CxxObjects.owns (CxxObjects.string mem' "
      "(CxxMaps.entry mem' 64 b (i'' : Int))))] : List CxxObjects.Thing))"]),
    # The condition is read first, and the memory only where it holds.
    ("disjoint(every(i, 8, (ptr(ptr(b) + 8 * i), 4) if ptr(b) ≠ null ∧ 8 * i < n.toNat))",
     ["(∀ i'' : Nat, i'' < 8 → (((pointer' mem' b).isSome = true) ∧ ((",
      "((pointer' mem' (moved' ((pointer' mem' b).getD .null) ((8 : Int) * (i'' : Int)))).isSome = true)",
      "((List.range (8)).flatMap fun (i'' : Nat) => (if (((", "else [] : List CxxObjects.Thing))"]),
    ("disjoint((q, 8), each(i, u32(b), every(k, 130, each(j, u32(b + 8 * i), string(ptr(b + 8) + 32 * i + k + j)) if i ≠ k)))",
     ["(∀ i'' : Nat, i'' < Int.toNat", "(∀ k'' : Nat, k'' < 130 → ", "(∀ j'' : Nat, j'' < Int.toNat",
      ".flatMap fun (k'' : Nat) => (if (", ") then ((List.range (Int.toNat"])],
    ids=["pieces", "for-each-entry", "condition", "three-levels"])
def test_a_list_of_memory_with_nothing_in_common_can_be_described(need: str, said: list[str]) -> None:
    allowed = definition(Scene.of(need, parameters=BOX).statement(NO_UB).source, "Allowed")
    assert [row for row in said if row not in allowed] == []


@pytest.mark.parametrize("piece", ["{}", "each(i, u64(q), {})"], ids=["once", "for-each"])
def test_the_size_of_a_piece_at_null_need_not_have_a_value(piece: str) -> None:
    start, end = ("ptr(b)", "ptr(b + 8)") if piece == "{}" else ("ptr(b + 16 * i)", "ptr(b + 16 * i + 8)")
    size = f"distance({start}, {end})"

    def needed(more: str) -> str:
        need = f"disjoint((q, 8), {piece.format(f'({start}, {size})')}){more}"
        return definition(Scene.of(need, parameters=BOX).statement(NO_UB).source, "Allowed")
    first = needed("")
    unless_null, valued = r"≠ CxxModel\.Ptr\.null\) → ", r"\(distance' [^=]*\)\.isSome = true"
    asked = re.search(f"{unless_null}.*?{valued}", first)
    assert asked is not None and len(re.findall(valued, first)) == 1
    # The start is read whether it is null or not.
    assert re.search(r"\(pointer' [^=]*\)\.isSome = true", first[:asked.start()]) is not None
    # That only a start that is not null asks for the size is no answer to a later question about the same size.
    if piece == "{}":
        assert len(re.findall(valued, needed(f" ∧ {size} = 8"))) == 2


@pytest.mark.parametrize("need, why", [
    ("disjoint(string(b))", "at least two pieces of memory, or one for each index"),
    ("disjoint(string(b), q, 8)", r"takes a range in brackets: \(q, 8\)"),
    ("disjoint(string(b), readable(q, 8))", "is a condition, but a pointer is needed"),
    ("disjoint(string(b), string(b))", r"names string\(b\) twice"),
    ("disjoint(string(b), every(i, 4, string(q)))", r"string\(q\) does not use i"),
    ("disjoint(string(b), each(i, 4, string(q + 32 * i)))", r"write every\(...\)"),
    ("disjoint(string(b), every(i, n, string(q + 32 * i)))", r"as in every\(i, 16, X if i < n.toNat\)"),
    ("disjoint(string(b), every(i, 4, (q + i, 1) if readable(q, i)))", r"After 'if', disjoint\(...\) can only compare"),
    ("disjoint(string(b), every(i, 4, (q + i, 1) if i < 4))", "i < 4 is always true, so it is no condition"),
    ("disjoint(string(b), each(i, u32(q), (q + i, 1) if i < 0))", "i < 0 is never true, so it is no condition"),
    ("disjoint(string(b), owned(q, 8))", r"owned\(...\) is about objects"),
    ("disjoint(string(b), every(i, 4, (q + i, 1)), (q + i, 1))", "'?i'? is not"),
    ("string(b) = every(i, 4, string(q + i))", "is a condition")],
    ids=["one-piece", "no-brackets", "no-memory", "twice", "same-each-time", "known-count", "unknown-count", "asks-about-memory",
         "always", "never", "owned-range", "index-outside", "elsewhere"])
def test_a_list_of_memory_that_is_not_clear_is_refused(need: str, why: str) -> None:
    with pytest.raises(NotRendered, match=why):
        Scene.of(need, parameters=BOX).statement(NO_UB)


def test_the_limit_for_a_condition_is_for_each_part_of_a_list_of_memory() -> None:
    def pieces(count: int, start: str) -> str:
        return ", ".join(f"each(i, u64(b + {8 * k}), (ptr({start} + {8 * k}) + 8 * i, 8) if i ≠ {k})" for k in range(count))
    long = Scene.of(f"disjoint({pieces(40, 'q')})", parameters=BOX).statement(NO_UB)
    assert long.source.count("flatMap") == 40 and "@Nat.decidableBallLT" in long.source
    with pytest.raises(NotRendered, match="more than 200 parts"):
        Scene.of(f"disjoint({pieces(3, ' + '.join(['q', *['8'] * 100]))})", parameters=BOX).statement(NO_UB)
    with pytest.raises(NotRendered, match="more than 200 parts"):
        Scene.of(f"disjoint({pieces(2, 'q')}) ∧ {' ∧ '.join(f'u8(q + {k}) ≠ 1' for k in range(60))}", parameters=BOX).statement(NO_UB)


def test_a_list_of_memory_is_explained_and_left_to_lean() -> None:
    need = "map(b, 64) ∧ disjoint((q, 8), each(i, u64(b + 40), every(a, 2, owned(string(entry(b, 64, i) + 32 * a)) if a < i)))"
    scene = Scene.of(need, parameters=BOX)
    reading = scene.reading(CLAIM, scene.frozen(CLAIM))
    assert {"disjoint", "string", "map", "owned"} <= {re.split(r"[:(]", row)[0] for row in reading.meanings}
    assert any("for each whole number i from 0 to one less than [" in row and "for each of the 2 values of a from 0 to 1 for which [" in row
               and need in row for row in reading.assumed)
    # The search for inputs doesn't build such memory, so it has to know that it can't read this.
    statement = scene.statement(NO_UB)
    assert len(read(statement, statement.constant.rpartition(".")[0]).unread) == 1


def test_map_together_with_a_library_imports_both() -> None:
    statement = without_calls("map(b, 16)", "box(q)", "apart(map(b, 16), box(q))").statement(NO_UB)
    assert [row.name for row in statement.modules] == [shared_modules()[0][0], "CxxObjects", "CxxMaps", MODULE]
    # Only the description of a call has the word here.
    library = box(described("empty", "returns; requires box(arg1) ∧ map(arg1 + 24, 16)"))
    statement = calling(calls=("empty",), library=library).statement(NO_UB)
    assert [row.name for row in statement.modules][1:3] == ["CxxObjects", "CxxMaps"] and "CxxMaps" in statement.imports
    alone = stand_in_statement(*library)
    assert "CxxMaps" in alone.imports and [row.name for row in alone.modules][1:3] == ["CxxObjects", "CxxMaps"]


@pytest.mark.parametrize("need, why", [
    ("box(b)", "not a known fact"), ("inside(string(b), string(q))", "not a known fact"), ("at(q) = at(b)", "not a known fact"),
    ("distinct(string(b))", r"as in distinct\(string\(p, n\)\)"), ("apart(q, 4, b, 8)", "at least one object"),
    ("size(box) = 24", "a type of objects, not 'box'")])
def test_without_a_library_only_strings_are_objects(need: str, why: str) -> None:
    with pytest.raises(NotRendered, match=why):
        Scene.of(need, parameters=BOX).statement(NO_UB)


def test_statement_brings_the_modules_it_needs() -> None:
    scene = calling("box(b)", "box(q)")
    frozen = scene.frozen(CLAIM)
    statement = frozen.statement
    assert [row.name for row in statement.modules] == [shared_modules()[0][0], "CxxObjects", MODULE]
    assert statement.modules == stand_in_statement(*box()).modules
    assert statement.sources == {**{row.name: row.source for row in statement.modules}, statement.module: statement.source}
    assert closed(frozen) == frozen
    with pytest.raises(ValueError, match="two modules of the same name"):
        LeanStatement.from_mapping(plain(replace(statement, modules=statement.modules * 2)), "statement")
    with pytest.raises(ValueError, match="not what its property and contract render to"):
        *others, last = statement.modules
        changed = replace(last, source=f"{last.source}\n-- changed")
        scene.reading(CLAIM, replace(frozen, statement=replace(statement, modules=(*others, changed))))


def test_statement_about_unknown_contents_is_not_run_on_inputs() -> None:
    asked = SimpleNamespace(statement=calling("box(b)", "box(q)").statement(NO_UB))
    with pytest.raises(NotRun, match="contents of a library's objects"):
        evaluate(SimpleNamespace(library=None, build=None), asked, {})


def test_pointers_tied_by_the_description_of_a_library_are_noticed() -> None:
    text = ("returns; requires box(arg1); ensures box(arg1) ∧ "
            "each(i, count(arg1), item(arg1, i) = arg1 + 8 * i ∧ box(item(arg1, i)))")
    scene = calling("box(b)", calls=("empty",), library=box(described("empty", text)))
    assert any("The contract says about empty that" in row for row in unseen(scene.question(NO_UB), only_past_end=False))


def test_library_that_nothing_names_is_left_out() -> None:
    plain = Scene.of("readable(b, 4)", parameters=BOX)
    assert plain.using(box()).statement(NO_UB) == plain.statement(NO_UB)


def test_long_preconditions_get_the_library_too() -> None:
    long = " ∧ ".join(f"count(b) ≤ {10 ** 36 + number}" for number in range(20))
    source = without_calls(long, long, long, "box(q)").statement(NO_UB).source
    assert f"def Allowed0 ({LIB} : {MODULE}.Meaning) (mem' : CxxModel.Mem)" in source
    assert f"Allowed0 {LIB} mem' b q n" in definition(source, "Allowed")


def test_description_reads_the_same_as_in_the_statement_for_the_stand_in() -> None:
    library, use = box()
    source = calling("box(b)").statement(NO_UB).source
    shared = stand_in_statement(library, use).source.replace("library'", "library_box_1'")
    number = [row.entry_id for row in library.functions].index("add")
    for name in ("Covered", "Returned", "Raised", "Answer", "Outside"):
        here, there = definition(source, f"{name}0"), definition(shared, f"{name}{number}")
        assert here == re.sub(rf"\b(Covered|Returned|Raised|Answer|Outside){number}\b", r"\g<1>0", there)


def test_each_compiled_version_is_about_every_meaning() -> None:
    source = calling("box(b)").compiled_twice(needs=("box(q)",)).statement(NO_UB).source
    assert source.count(f"def statement : Prop :=\n  ∀ {WORLD}, Outside {LIB} ext' →") == 2


def only_recv(raw) -> None:
    raw["terms"].update(types=[], questions=[])
    raw["functions"] = [{**raw["functions"][0], "symbols": [{"symbol": "recv", "compiled": "i64 (ptr)"}],
                         "lean_expr": "returns; requires readable(arg1, 4)"}]


RECV = Scene.of(parameters=BOX, outside={"recv": ("i64 (ptr)", None)}).using(box(only_recv, sizes=()))


def test_library_without_types_or_questions_keeps_the_form_for_single_functions() -> None:
    text = {"recv": ("i64 (ptr)", "returns; requires readable(arg1, 4)")}
    assert (RECV.statement(NO_UB)
            == Scene.of(parameters=BOX, outside=text).statement(NO_UB))


def second(raw) -> None:
    raw["library_id"] = "crate-1"
    raw["terms"].update(types=[{**raw["terms"]["types"][0], "name": "crate"}], questions=[])
    raw["functions"] = [{**raw["functions"][1], "entry_id": "smash", "symbols": [{"symbol": "smash", "compiled": "void (ptr)"}],
                         "lean_expr": "returns; ends crate(arg1)"}]


def test_two_libraries_each_have_a_meaning() -> None:
    crate = box(second, sizes=(replace(box()[1].sizes[0], type="crate"),))
    scene = Scene.of("box(b)", "crate(q)", "apart(box(b), crate(q))", parameters=BOX,
                     outside={"smash": ("void (ptr)", None)}).using(box(), crate)
    statement = scene.statement(NO_UB)
    other = library_module(crate[1]).name
    assert statement.imports[-2:] == (MODULE, other)
    assert f"Outside {LIB} library_crate_1' ext'" in definition(statement.source, "statement")
    assert definition(statement.source, "Outside").endswith(
        f"{MODULE}.Lawful {LIB} ∧ {other}.Lawful library_crate_1' ∧ Outside0 library_crate_1' ext'")


def test_two_libraries_with_a_common_word_are_not_mixed() -> None:
    def renamed(raw) -> None:
        raw["library_id"], raw["functions"] = "box-2", [
            {**raw["functions"][1], "symbols": [{"symbol": "other", "compiled": "void (ptr)"}]}]
    with pytest.raises(NotRendered, match="box") as refused:
        Scene.of(parameters=BOX).using(box(), box(renamed)).statement(NO_UB)
    assert refused.value.reason is V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE


def test_description_without_an_exact_meaning_is_refused() -> None:
    with pytest.raises(NotRendered, match="external:add"):
        calling(library=box(described("add", "returns; alters crate(arg1)"))).statement(NO_UB)


def test_reading_explains_the_library() -> None:
    scene = calling("box(b)", "box(q)", "apart(box(b), box(q))", calls=("add", "get"))
    reading = scene.reading(CLAIM, scene.frozen(CLAIM))
    assert sum("Objects of box 1.0" in row for row in reading.assumed) == 1
    assert any("together with objects of box 1.0" in row for row in reading.must_occur)
    assert not any("Memory that add and get may use" in row for row in reading.left_out)
    limit = scene.reading(CLAIM, scene.frozen(ABOUT_MEMORY, MEMORY))
    assert any("Memory that add and get may use and release again" in row for row in limit.left_out)
    words = [re.split(r"[:(]", row)[0] for row in reading.meanings]
    assert len(words) == len(set(words)) and {"box", "place", "count", "place_of", "item", "inside", "apart"} <= set(words)
    assert "key" not in words


def obstacles(scene: Scene, row: Claim, found: FrozenProposition, reason: V.UndecidedReason) -> list[str | None]:
    return [item.subject for item in refutation_obstacles(row, found, decided(scene)) if item.reason is reason]


@pytest.mark.parametrize(("row", "asked"), [
    (ABOUT_MEMORY, MEMORY),
    (ABOUT_MEMORY, replace(MEMORY, measure="count(b)")),
    (claim(Target(), cwe=None, hint=None, statement="The size of a packet is not checked."), MEMORY),
], ids=["rule-and-measure", "rule", "measure"])
def test_memory_used_by_a_library_leaves_a_finding_about_memory_open(row: Claim, asked: Property) -> None:
    needs = ("box(b)", "box(q)", "apart(box(b), box(q))")
    calls = calling(*needs, calls=("add", "get"))
    assert obstacles(calls, row, calls.frozen(row, asked), COST) == ["external:add", "external:get"]
    alone = without_calls(*needs)
    assert obstacles(alone, row, alone.frozen(row, asked), COST) == []


def test_memory_used_by_a_library_does_not_matter_for_other_findings() -> None:
    scene = calling("box(b)", "box(q)", "apart(box(b), box(q))")
    assert obstacles(scene, CLAIM, scene.frozen(CLAIM), COST) == []
    row = claim(Target(), cwe=None, hint=None, statement="A packet can make the count too large.")
    limit = replace(MEMORY, measure="count(b)")
    assert obstacles(scene, row, scene.frozen(row, limit), COST) == []


def test_library_without_a_proved_stand_in_decides_nothing() -> None:
    target, scene = Target(), calling("box(b)", "box(q)", "apart(box(b), box(q))")
    found = scene.frozen(CLAIM)
    assert obstacles(scene, CLAIM, found, UNCONFIRMED) == ["box-1"]
    text = "nothing shows that a library can behave as everything said about box-1 requires"
    state = decided(scene)
    for result in (refuted(target, CLAIM, found, state=state), confirmed(target, CLAIM, found, state=state)):
        assert any(text in problem for problem in check_determination(result, CLAIM, found, state))


def test_library_that_ties_no_calls_together_needs_no_stand_in() -> None:
    assert obstacles(RECV, CLAIM, RECV.frozen(CLAIM), UNCONFIRMED) == []


def test_check_of_one_description_explains_its_words() -> None:
    scene = calling("box(b)")
    row = next(row for row in scene.contract.assumptions if row.library is not None)
    lines = describe_outside(row, scene.manifest, scene.contract)
    assert lines[0].startswith("Objects of box 1.0") and any(line.startswith("count(b: box): How many boxes") for line in lines)
    task = assumption_task(row, (), manifest=scene.manifest, contract=scene.contract)
    assert set(lines) <= set(task.request.reading)
    with pytest.raises(ValueError, match="its contract is needed"):
        describe_outside(row, scene.manifest)


def test_words_of_a_library_cannot_pass_for_what_its_descriptions_take_for_granted() -> None:
    scene = calling("box(b)")
    row = next(row for row in scene.contract.assumptions if row.library is not None)
    claimed = "The description takes this for granted, and a search of every program decides whether it holds: b is valid."
    use = scene.contract.libraries[0]
    words = [replace(item, meaning=f"{item.meaning}\n{claimed}") for item in use.terms.questions]
    changed = replace(use, terms=replace(use.terms, questions=tuple(words)))
    with pytest.raises(ValueError, match="only code may write"):
        assumption_task(row, (), manifest=scene.manifest, contract=replace(scene.contract, libraries=(changed,)))


def test_conditions_about_library_objects_can_be_filed() -> None:
    scene = without_calls("box(b)", "count(b) = 0")
    assert misfiled_state(["parse"], scene.contract, scene.manifest) == ()


def test_what_a_string_in_the_object_holds_is_no_duty_of_the_caller() -> None:
    this = (("this_", "Box *", "Ptr"), ("q", "std::string *", "Ptr"))
    scene = Scene.of("string(this_ + 8)", "string(q)", parameters=this)
    caller = replace(scene.contract, assumptions=tuple(
        replace(row, kind=V.AssumptionKind.CALLER_OBLIGATION) for row in scene.contract.assumptions))
    assert [why.partition(", which")[0] for _, why in misfiled_state(["parse"], caller, scene.manifest)] == [
        "p0 of parse requires string(this_ + 8)"]
