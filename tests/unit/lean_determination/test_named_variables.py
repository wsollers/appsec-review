"""Conditions and calls that name a variable of the program although the model of the question does not use it."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_proposition_freeze.author import memory_facts
from appsec_review.lean.determination.expressions import ExpressionError, Scope, condition, show
from appsec_review.lean.determination.facts import fact_needs
from appsec_review.lean.determination.frame import Code
from appsec_review.lean.determination.member_bounds import unseen
from appsec_review.lean.determination.model import ModelManifest, ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from tests.unit.lean_determination.examples import closed
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_elsewhere import FACTS, RING, changed, kept, lines_of, relying, source
from tests.unit.lean_determination.test_frame import ALL, OWN, SHARED, THEIRS, in_project, left, logging
from tests.unit.lean_determination.test_member_bounds import scene as bounded
from tests.unit.lean_determination.test_outside import definition, why

TEXT = ModelVariable("message@src/a.cpp", "load()::message", "char[256]", 256, False)
SENT = ModelVariable("sent", "net::sent", "FILE *", 8, False)
INSIDE = "in_variable(p, variable(message@src/a.cpp))"
PLACE = '(CxxModel.Ptr.loc (.glob "{}") 0)'


def listing(scene: Scene, *rows: ModelVariable) -> Scene:
    """The same records if the manifest lists these variables because the contract names them."""
    return replace(scene, manifest=replace(scene.manifest, named_variables=rows or (TEXT, SENT)))


def needs(*texts: str) -> Scene:
    return listing(Scene.of(*texts))


# -- where a pointer leads

def test_a_pointer_leads_into_the_variable_with_the_size_that_the_build_gives_it() -> None:
    scene = needs(f"not_in_variable(p) ∨ {INSIDE}")
    allowed = definition(scene.statement(NO_UB).source, "Allowed")
    assert "(inVariable' mem' p \"message@src/a.cpp\" 256 = true)" in allowed
    lines = "\n".join(lines_of(scene))
    assert "or [p points into the variable message@src/a.cpp]" in lines and "\n- in_variable(p, variable(x)): " in lines
    assert "also name storage that the code does not use by name: load()::message (char[256])" in lines


@pytest.mark.parametrize("text", [INSIDE, f"p = null ∨ ¬{INSIDE}", "in_variable(ptr(p + 8) + 4, variable(message@src/a.cpp))"])
def test_the_condition_comes_back_unchanged(text: str) -> None:
    scope = Scope((("p", "Ptr"),), named=(("message@src/a.cpp", 256),))
    term = condition(text, scope)
    assert condition(show(term), scope) == term


@pytest.mark.parametrize(("text", "said"), [
    ("in_variable(p, variable(mesage))", "mesage"),
    ("in_variable(p, out)", "out"),
    ("in_variable(p)", "expected ','"),
    ("in_variable(n, variable(sent))", "n"),
    ("p = variable(mesage)", "is not a variable of this model"),
])
def test_what_is_refused(text: str, said: str) -> None:
    assert said in str(why(needs(text)))


def test_only_the_alternative_of_a_pointer_that_can_lead_anywhere_keeps_an_overrun_visible() -> None:
    def reasons(*texts: str) -> tuple[str, ...]:
        return unseen(listing(bounded("readable(p, 4)", *texts)).question(NO_UB), only_past_end=True)

    both = f"not_in_variable(p) ∨ {INSIDE}"
    assert not reasons(both) and not reasons(f"not_in_variable(p) ∨ {INSIDE} ∨ in_variable(p, variable(sent))")
    assert not reasons(f"¬{INSIDE}")
    # Now 256 bytes are there, however few the contract promises.
    assert reasons(INSIDE) and reasons(f"not_in_variable(out) ∨ {INSIDE}") and reasons(both, INSIDE)


def test_the_author_of_a_statement_is_not_offered_the_condition() -> None:
    assert "'in_variable(" not in str(memory_facts())


# -- what a call leaves alone

def test_a_call_keeps_the_variables_that_its_description_names() -> None:
    text = "returns; keeps variable(retries@src/a.cpp); keeps variable(stderr)"
    both = f'["{OWN.name}", "stderr"]'
    assert left(logging("returns; keeps variable(stderr)")) == "(calledBack' mem' after' [arg1] [\"stderr\"])"
    assert left(logging(text)) == f"(calledBack' mem' after' [arg1] {both})"
    assert left(logging(f"{text}; changes variables")) == f"(variedBut' mem' after' {both})"
    unknown = in_project(logging("returns"), "log", reason="it calls through a pointer")
    assert left(unknown) == ALL
    assert left(in_project(logging(text), "log", reason="it calls through a pointer")) == f"(variedBut' mem' after' {both})"


def test_nothing_changes_for_a_variable_that_the_code_cannot_write_anyway() -> None:
    plain, said = in_project(logging("returns"), "log"), in_project(logging("returns; keeps variable(stderr)"), "log")
    assert plain.statement(NO_UB).source == said.statement(NO_UB).source
    assert "The description says that log does not change" not in "\n".join(lines_of(said))


def test_the_reader_is_asked_to_check_what_only_the_description_says() -> None:
    keeping = logging("returns; keeps variable(retries@src/a.cpp)")
    said = "The description says that log does not change net::retries. The build does not show that."
    assert said in "\n".join(lines_of(keeping)) and "may write to" not in "\n".join(lines_of(keeping))
    assert "log may write to net::retries." in "\n".join(lines_of(in_project(keeping, "log", OWN.name)))


def test_a_variable_that_the_model_lacks_is_kept_if_a_condition_names_it() -> None:
    text = "returns; keeps variable(message@src/a.cpp)"
    around = THEIRS.format("(calledBack' mem' after' [arg1] {})")
    assert left(listing(logging(text))) == around.format("[]")
    named = listing(logging(text, f"not_in_variable(p) ∨ {INSIDE}"))
    assert left(named) == around.format('["message@src/a.cpp"]')
    assert left(in_project(named, "log")) == f'(variedBut\' mem\' after\' ["{OWN.name}", "stderr", "message@src/a.cpp"])'
    left_out = "What the text says about message@src/a.cpp is left out"
    assert left_out in "\n".join(lines_of(listing(logging(text)))) and left_out not in "\n".join(lines_of(named))


@pytest.mark.parametrize(("text", "said"), [
    ("returns; keeps errno", "one variable of the program"),
    ("returns; keeps arg1", "one variable of the program"),
    ("returns; keeps variable(sent) + 8", "one variable of the program"),
    ("returns; keeps", "is not a clause"),
    ("returns; changes variable(sent), 4; keeps variable(sent)", "says that the call may change sent"),
    ("returns; ensures in_variable(arg1, variable(sent))", "in_variable"),
])
def test_a_description_that_says_something_else_is_refused(text: str, said: str) -> None:
    with pytest.raises(ExpressionError, match=said):
        Outside.read("external:log", Signature.of("log", "void (ptr)"), ("parse",), text, (SENT,), Code())


def test_a_call_can_require_that_an_argument_leads_into_the_variable() -> None:
    scene = listing(logging(f"returns; requires not_in_variable(arg1) ∨ {INSIDE.replace('p,', 'arg1,')}"))
    assert "(inVariable' mem' arg1 \"message@src/a.cpp\" 256 = true)" in definition(scene.statement(NO_UB).source, "Covered0")


# -- what a variable holds

def test_a_condition_can_say_what_a_variable_holds_that_the_code_does_not_use() -> None:
    text = "ptr(variable(sent)) = null ∨ from_heap(ptr(variable(sent)))"
    assert "is not a variable of this model" in str(why(listing(Scene.of(text), TEXT)))
    scene = needs(text)
    assert f"pointer' mem' {PLACE.format('sent')}" in definition(scene.statement(NO_UB).source, "Allowed")
    # Nothing says that it is there with its size, except where a condition reads it.
    assert "variables'" not in scene.statement(NO_UB).source
    assert scene.statement(ensures("i32(variable(sent)) = 0")).source.count(PLACE.format("sent")) > 1


def test_a_listed_variable_changes_no_statement_that_does_not_name_it() -> None:
    for scene in (Scene.of("readable(p, n.toNat)"), logging("returns; ensures unchanged(variable(sent), 8)"), kept()):
        assert listing(scene).statement(NO_UB) == scene.statement(NO_UB)


def test_facts_that_a_call_keeps_can_be_about_a_variable_that_the_code_does_not_use() -> None:
    open_file = "ptr(variable(sent)) = null ∨ writable(ptr(variable(sent)), 216)"
    scene = changed(kept("plain(this_, 32)", open_file, keeps=(RING,),
                         row="with s = ptr(variable(sent)); changes s, 216 if s ≠ null; changes this_ + 8, 4"),
                    RING, lean_expr=f"({FACTS[RING]}) ∧ ({open_file})")
    assert "is not a variable of this model" in str(why(scene))
    text = source(listing(scene))
    for name in ("Kept0", "Elsewhere0", "Reached0"):
        assert PLACE.format("sent") in definition(text, name), name


def test_a_function_that_never_uses_the_variable_can_keep_a_fact_about_it() -> None:
    scene = changed(relying(kept(keeps=(RING,)), RING), RING, lean_expr=f"({FACTS[RING]}) ∧ ptr(variable(sent)) = null")

    def own(scene: Scene) -> tuple[bool, str]:
        row, = (row for row in fact_needs((RING,), scene.contract, scene.manifest, scene.graph) if row.function_id == "parse")
        return row.statement is not None, row.problem or ""

    assert not own(scene)[0] and "sent" in own(scene)[1]
    assert own(listing(scene))[0]


# -- the manifest

def test_the_contract_says_which_variables_have_to_be_looked_up() -> None:
    contract = logging("returns; keeps variable(kept); ensures unchanged(variable(read), 4)", INSIDE, "i32(variable(held)) = 0").contract
    assert contract.variable_names == ("kept", "message@src/a.cpp")
    assert contract.mentioned_variables == ("held", "kept", "message@src/a.cpp", "read")


def test_the_manifest_lists_every_variable_once() -> None:
    manifest = listing(logging("returns"), replace(OWN, size=4), TEXT).manifest
    assert [row.name for row in manifest.variables] == [OWN.name, SHARED.name, "limit", TEXT.name]
    document = closed(manifest).to_dict()
    assert ModelManifest.from_mapping(document).named_variables == manifest.named_variables
    assert "named_variables" not in Scene.of().manifest.to_dict()
