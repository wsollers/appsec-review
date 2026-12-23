"""Conditions that say which functions a pointer can hold."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_proposition_freeze.author import memory_facts
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.expressions import ExpressionError, Scope, condition, function_names, show
from appsec_review.lean.determination.member_bounds import unseen
from appsec_review.lean.determination.model import ModelManifest, NamedFunction
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.render import NotRendered
from tests.unit.lean_determination.examples import Target, claim, closed
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_member_bounds import READER, scene as bounded
from tests.unit.lean_determination.test_outside import definition, why

PLAIN, LOCAL = "_Z5closev", "_ZN1a3$_08__invokeEv@src/a%20b.cpp"
ROWS = (NamedFunction(PLAIN, ()), NamedFunction(LOCAL, ("key-of-close",)))
CODE = '(CxxModel.Ptr.loc (.code "{}") 0)'


def named(row: Scene, *functions: NamedFunction) -> Scene:
    return replace(row, manifest=replace(row.manifest, named_functions=functions or ROWS))


def test_a_condition_compares_the_pointer_with_each_address() -> None:
    row = named(Scene.of(f'is_function(ptr(p + 24), "{PLAIN}", "{LOCAL}")'))
    allowed = definition(row.statement(NO_UB).source, "Allowed")
    assert f'{CODE.format(PLAIN)} ∨ ' in allowed and f'= {CODE.format(LOCAL)}' in allowed
    asked = row.frozen(claim(Target()))
    said = "\n".join(row.reading(claim(Target()), asked).lines)
    assert f"is the address of one of the functions {PLAIN}, {LOCAL}" in said
    assert 'is_function(p, "f", "g"): ' in said and "Null is not." in said


@pytest.mark.parametrize("text", [
    f'is_function(p, "{PLAIN}")',
    f'p = null ∨ is_function(p, "{PLAIN}", "{LOCAL}")',
    f'¬is_function(ptr(p + 16), "{LOCAL}") ∧ readable(ptr(p), 8)',
])
def test_names_come_back_unchanged(text: str) -> None:
    scope = Scope((("p", "Ptr"),), functions=(PLAIN, LOCAL))
    term = condition(text, scope)
    assert condition(show(term), scope) == term and function_names(show(term)) == function_names(text)


@pytest.mark.parametrize(("text", "said"), [
    ('is_function(p, "_Z5clsoev")', "_Z5clsoev is not listed under named_functions"),
    ("is_function(p)", "0 are given"),
    ("is_function(p, _Z5closev)", "names of functions in quotation marks"),
    (f'is_function(p, "{PLAIN}", "{PLAIN}")', "twice"),
    (f'is_function(null, "{PLAIN}")', "null is never the address of a function"),
    (f'is_function(n, "{PLAIN}")', "n.toNat"),
    (f'p = "{PLAIN}"', PLAIN),
])
def test_what_is_refused(text: str, said: str) -> None:
    assert said in str(why(named(Scene.of(text))))


def test_a_name_counts_only_if_the_manifest_lists_it() -> None:
    text = f'is_function(p, "{PLAIN}")'
    assert "is not listed" in str(why(Scene.of(text)))
    with pytest.raises(NotRendered, match="is not listed"):
        named(Scene.of(), ROWS[1]).statement(ensures(f'¬is_function(ptr(p), "{PLAIN}")'))


def test_a_statement_without_names_stays_as_it_was() -> None:
    plain = Scene.of("readable(p, n.toNat)")
    assert named(plain).statement(NO_UB) == plain.statement(NO_UB)
    assert "named_functions" not in plain.manifest.to_dict()


def test_a_condition_can_be_longer_than_a_sentence() -> None:
    names = tuple(f"_ZN{n}{'x' * 400}Ev" for n in range(16))
    text = "is_function(p, " + ", ".join(f'"{name}"' for name in names) + ")"
    row = named(Scene.of(text), *(NamedFunction(name, ()) for name in names))
    contract = ComponentContract.from_mapping(row.contract.to_dict())
    assert text in [need.lean_expr for function in contract.functions for need in function.preconditions]
    assert names[-1] in definition(row.statement(NO_UB).source, "Allowed")


def test_the_manifest_keeps_the_names_and_what_they_stand_for() -> None:
    document = closed(named(Scene.of()).manifest).to_dict()
    assert document["named_functions"] == [{"name": PLAIN, "keys": []}, {"name": LOCAL, "keys": ["key-of-close"]}]
    assert ModelManifest.from_mapping(document).function_names == (PLAIN, LOCAL)
    for bad in ({"name": "a b", "keys": []}, {"name": "", "keys": []}):
        with pytest.raises(ValueError):
            ModelManifest.from_mapping({**document, "named_functions": [bad]})
    with pytest.raises(ValueError):
        ModelManifest.from_mapping({**document, "named_functions": [document["named_functions"][0]] * 2})


def test_a_function_outside_the_model_can_be_said_to_return_one() -> None:
    def read(*functions: str) -> Outside:
        return Outside.read("external:find", Signature.read("find, compiled as ptr (), is not modeled."), ("parse",),
                            f'returns; ensures is_function(result, "{PLAIN}")', functions=functions)

    assert any(PLAIN in line for line in read(PLAIN).reading())
    with pytest.raises(ExpressionError, match="not listed under named_functions"):
        read()


def test_an_overflow_can_still_be_refuted_next_to_such_a_condition() -> None:
    needs = ("readable(r, 32)", f'is_function(ptr(r + 24), "{PLAIN}")', f'ptr(r + 16) = null ∨ is_function(ptr(r + 16), "{LOCAL}")')
    assert unseen(named(bounded(*needs, parameters=READER)).question(NO_UB), only_past_end=False) == ()


def test_the_author_learns_of_the_fact_only_with_names_to_use() -> None:
    assert not any("is_function" in row["write"] for row in memory_facts())
    row, = (row for row in memory_facts((PLAIN, LOCAL)) if "is_function" in row["write"])
    assert row["names"] == [PLAIN, LOCAL]
    assert memory_facts() == [row for row in memory_facts((PLAIN,)) if "is_function" not in row["write"]]
