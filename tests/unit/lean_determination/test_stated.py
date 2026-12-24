"""Reading a statement's own Lean text back, for a search that aims at what it says."""
from __future__ import annotations

import re
from dataclasses import replace

import pytest

from appsec_review.lean.determination import stated
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.expressions import condition, lean_condition
from appsec_review.lean.determination.model import ModelVariable, RegisterLayout, RegisterMember
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.vocabulary import PropertyTemplate
from tests.unit.lean_determination.boxes import box
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_named_functions import LOCAL, PLAIN, named
from tests.unit.lean_determination.test_smoke_contracts import contracts, scope

OUT = (("n", "unsigned int", "BitVec 32"), ("out", "size_t *", "Ptr"))


@pytest.mark.parametrize("said, expected", (
    (ensures("initialized(out, 8)"), True), (ensures("n.toNat = 0 -> plain(out, n.toNat)"), True),
    (ensures("initialized(out, 8) /\\ u64(out) = 0"), False), (ensures("u64(out) = old(u64(out))"), False),
    (ensures("same(out, out + 8, 8)"), False), (ensures("terminated(out)"), False), (NO_UB, False),
    (Property(PropertyTemplate.POSTCONDITION, ensures="initialized(out, 8)", may_throw=True), True)))
def test_only_a_statement_about_unset_bytes_counts_them(said: Property, expected: bool) -> None:
    statement = Scene.of("writable(out, 16)", parameters=OUT, result="Bool", model="Model.t.f").statement(said)
    assert stated.read(statement, statement.constant.rpartition(".")[0]).about_unset_bytes is expected


def test_every_condition_is_read_in_a_long_statement_and_in_each_version() -> None:
    needs = tuple(f"n.toNat != {k} \\/ readable(out, {k} + u8(out + {k}))" for k in range(1, 20))
    scene = Scene.of(*needs, parameters=OUT, result="Unit").compiled_twice(needs=("n.toInt < -3",))
    statement = scene.statement(NO_UB)
    space = statement.constant.rpartition(".")[0]
    first, second = (stated.read(statement, f"{space}.Version{k}") for k in (0, 1))
    assert "def Allowed18 " in stated.text_of(statement, f"{space}.Version0")
    assert (len(first.allowed), first.unread, len(second.allowed), second.unread) == (19, (), 1, ())
    assert first.parameters == second.parameters == {"n": "BitVec 32", "out": "CxxModel.Ptr"}


def test_only_what_a_call_is_given_counts_as_a_parameter() -> None:
    """The meaning of a library's objects comes before the memory."""
    statement = Scene.of("box(b)", parameters=(("b", "Box *", "Ptr"),), result="Unit").using(box()).statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert "(library_box" in statement.source and said.parameters == {"b": "CxxModel.Ptr"}


def test_an_address_of_a_variable_is_read_but_not_that_of_errno() -> None:
    """A case has the contents of each variable, but not of ``errno``."""
    needs = "i32(variable(tries@src/a-1.cpp)) = 7", "plain(variable(tries@src/a-1.cpp) + 1, 2)", "i32(errno) = 7"
    scene = Scene.of(*needs, parameters=OUT, result="Unit", variables=(
        ModelVariable("tries@src/a-1.cpp", "tries", "int", 4, False),))
    statement = scene.statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert (len(said.allowed), len(said.unread)) == (2, 1) and "errno" in said.unread[0]

    def leaves(t: stated.Node) -> set[tuple[str, object]]:
        return {(t.op, t.value)} if not t.args else {x for a in t.args for x in leaves(a)}
    assert all(("variable", "tries@src/a-1.cpp") in leaves(t) for t in said.allowed)


def test_the_functions_that_a_pointer_can_lead_to_are_read() -> None:
    scene = named(Scene.of(f'is_function(ptr(out), "{PLAIN}", "{LOCAL}")', parameters=OUT, result="Unit"))
    statement = scene.statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert said.unread == () and all(f"op='function', args=(), value='{name}'" in str(said.allowed) for name in (PLAIN, LOCAL))


@pytest.mark.parametrize("need, member", (
    ("mark.at.toNat = 5", stated.Node("member", value=("mark", 4, 2))), ("is_set(mark.at)", stated.Node("isSet", value=("mark", 4, 2))),
    ("mark.at.toInt < -5", stated.Node("signed", (stated.Node("get", (stated.Node("member", value=("mark", 4, 2)),)),), 16)),
    ("is_set(mark)", stated.Node("isSet", value=("mark", 0, 1)))), ids=("unsigned", "one set", "signed", "all set"))
def test_a_member_of_a_structure_in_a_register_is_read(need: str, member: stated.Node) -> None:
    layout = RegisterLayout("mark", 8, (RegisterMember("on", "bool", 0, 1, False), RegisterMember("at", "short", 4, 2, False)))
    scene = Scene.of(need, parameters=(("mark", "Mark", "Held 8"),), result="Unit", registers=(layout,))
    statement = scene.statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])

    def parts(t: stated.Node) -> list[stated.Node]:
        return [t, *(x for a in t.args for x in parts(a))]
    assert len(said.allowed) == 1 and not said.unread and member in parts(said.allowed[0])


@pytest.mark.parametrize("old, new", (("readable'", "odd'"), ("8", "8 - 2 - 1"), ("8", "other")))
def test_a_condition_in_an_unknown_form_is_left_out(old: str, new: str) -> None:
    statement = Scene.of("n.toNat = 7", "readable(out, 8)", parameters=OUT, result="Unit").statement(NO_UB)
    line, = (line for line in statement.source.splitlines() if line.startswith("  (") and "readable'" in line)
    said = stated.read(replace(statement, source=statement.source.replace(line, line.replace(old, new))),
                       statement.constant.rpartition(".")[0])
    assert (len(said.allowed), len(said.unread)) == (1, 1)


@pytest.mark.parametrize("need, indexes", (
    ("every(i, 64, u8(out + i) = 1)", 64), ("every(i, 4000, u8(out + i) = 1)", 8),
    ("every(i, 64, every(j, 64, i < j -> u8(out + i) <= u8(out + j)))", 8),
    ("every(i, 2, every(j, 1000, u8(out + 2 * j + i) = 1))", 2)))
def test_a_long_condition_is_read_for_the_first_indexes(need: str, indexes: int) -> None:
    statement = Scene.of(need, "n.toNat = 7", parameters=OUT, result="Unit").statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert (len(said.allowed), said.unread) == (2, ())
    # That each value is there is one loop, and what it has to be is another.
    assert [len(loop.args) for loop in said.allowed[0].args] == [indexes, indexes]


def test_a_long_sum_is_not_read_in_part() -> None:
    statement = Scene.of("total(i, 4000, u8(out + i)) = 9", "n.toNat = 7", parameters=OUT, result="Unit").statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert [str(node).count("'+'") for node in said.allowed if "'='" in str(node)] == [0], "only the condition on n"
    assert len(said.unread) == 1


@pytest.mark.parametrize("need, conditions", (
    ("chained(i, n.toNat, 4, 4 + u8(out + i), u8(out + i + 1) = 35)", 2), ("chained(i, n.toNat, 4, 4 + u8(out + i))", 2),
    ("every(k, 3, chained(i, u8(out + k), 1, u8(out + 8 * k + i)))", 1),
    ("different_objects(out, ptr(out)) /\\ !(dangling(ptr(out)))", 1), ("not_in_variable(ptr(out))", 1),
    ("in_variable(ptr(out), variable(text))", 1)),
    ids=["entries", "entries-without-a-condition", "chains-in-a-loop", "objects", "variable", "one-variable"])
def test_the_newer_forms_are_read(need: str, conditions: int) -> None:
    statement = Scene.of(need, parameters=OUT, result="Unit").statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert said.unread == () and len(said.allowed) == 1 and said.allowed[0].size > conditions


def test_a_list_is_left_out_of_the_search() -> None:
    statement = Scene.of("linked(x, out, ptr(x + 8), from_heap(x))", "n.toNat = 7", parameters=OUT, result="Unit").statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert (len(said.allowed), len(said.unread)) == (1, 1) and "linked'" in said.unread[0]


TABLE = (("p", "table *", "Ptr"), ("n", "size_t", "BitVec 64"))


@pytest.mark.parametrize("need, unread", (
    ("map(p, 72) /\\ u64(p + 40) <= 64", 0),
    ("each(i, u64(p + 40), u64(entry(p, 72, i) + 8) < 65535 /\\ every(k, 6, 1 <= u64(entry(p, 72, i) + 16 + 8 * k)))", 0),
    ("each(i, u64(p + 40), u64(entry(p, 72, i) + 40) = 0 \\/ text(entry(p, 72, i) + 32) = text(entry(p, 72, i)))", 0),
    ("each(i, u64(p + 40), each(j, u64(p + 40), i != j -> ptr(entry(p, 72, i) + 64) != ptr(entry(p, 72, j) + 64)))", 0),
    ("each(i, n.toNat, u8(p + i) = 7)", 0), ("each(i, u64(p + 40), string(entry(p, 72, i)) /\\ u8(entry(p, 72, i) + 32) = 7)", 1),
    ("map(p, 72) /\\ apart(map(p, 72), p + 48, 8) /\\ n.toNat = 7", 1)),
    ids=["count", "limits", "texts", "pairs", "array", "part of an entry", "part"])
def test_conditions_about_maps_and_counts_are_read(need: str, unread: int) -> None:
    """Of a condition that nothing here reads, the other parts are still read, each with what stands before it."""
    statement = Scene.of(need, parameters=TABLE, result="Unit").statement(NO_UB)
    said = stated.read(statement, statement.constant.rpartition(".")[0])
    assert (len(said.unread), len(said.allowed) > 1) == (unread, unread > 0)
    assert any(word in str(said.allowed) for word in ("'each'", "'map'"))
    assert not unread or "value=7" in str([row.value.at(1) if row.op == "each" else row for row in said.allowed])


@contracts
def test_every_form_in_the_published_contracts_is_known(contract: ComponentContract) -> None:
    """One index of each loop shows the form of the rest.

    The search leaves out that a library's object is valid or apart from others: the inputs it makes are like that.
    """
    seen = set()
    for function in contract.functions:
        for need in function.preconditions:
            if need.lean_expr not in (None, "allocations_succeed"):
                here = scope(contract, function)
                types = dict(here.parameters)
                for part in stated._pieces(stated._nested(lean_condition(condition(need.lean_expr, here)))):
                    said = str(part)
                    if (said, str(types)) not in seen and set(re.findall(r"CxxObjects\.\w+", said)) <= {stated.TEXT}:
                        seen.add((said, str(types)))
                        try:
                            assert stated._Reader(types, 1).read([part], {}).size, need.lean_expr
                        except stated._TooLong:
                            assert "total'" in said, need.lean_expr
