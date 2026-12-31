"""Statements about functions during which a call to outside code changes memory that no argument leads to."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import (
    ComponentContract,
    ElsewhereRow,
    ExternalAssumption,
    FactKeepers,
    FactWording,
    Precondition,
)
from appsec_review.lean.determination.description_tests import description_sha256
from appsec_review.lean.determination.facts import fact_needs
from appsec_review.lean.determination.identity import Dependency
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.render import NotRendered, read_versions
from appsec_review.lean.determination.statement_check import assumption_sha256, assumption_task, kinds_to_check
from tests.unit.lean_determination.examples import Target, claim, closed, sha
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_outside import definition, why

CONNECTION = (("this_", "Connection *", "Ptr"), ("n", "int", "BitVec 32"))
LOG = "returns; requires terminated(arg1); changes elsewhere"
RING, COUNT = "RING", "COUNT"
FACTS = {RING: "plain(this_, 32)", COUNT: "i32(this_ + 8) ≤ 1023"}


def fact(name: str, text: str, kept_by: tuple[str, ...] = ("parse", "read_u16")) -> ExternalAssumption:
    return ExternalAssumption(
        name, V.AssumptionKind.DATA_INVARIANT, f"{name} holds.", V.Guarantor.COMPONENT_OWNER, "the class",
        V.FormalRole.HYPOTHESIS, text, V.AuthorKind.HUMAN, (), (), FactKeepers(
            ("Connection",), (), kept_by, (), wordings=(FactWording("read_u16", text.replace("this_", "p")),)))


def table(*rows: ElsewhereRow) -> ExternalAssumption:
    return ExternalAssumption(
        "LOG-LINES", V.AssumptionKind.LIBRARY_BEHAVIOR, "A log line changes nothing else and releases nothing.",
        V.Guarantor.LIBRARY, "log", V.FormalRole.HYPOTHESIS, None, V.AuthorKind.HUMAN, (), (), elsewhere=rows)


def logging(row: str | None = "changes this_ + 8, 4", *needs: str, keeps: tuple[str, ...] = (),
            outside: Mapping[str, tuple[str, str]] | None = None, facts: Mapping[str, str] | None = None,
            parameters: tuple[tuple[str, str, str], ...] = CONNECTION, **more: Any) -> Scene:
    """``parse`` works on a connection and calls ``log``. ``row`` says what that changes in the connection."""
    outside = outside or {"log": ("void (ptr, i32)", LOG)}
    scene = Scene.of(*(needs or ("plain(this_, 32)",)), parameters=parameters, outside=outside, **more)
    rows = [ElsewhereRow(("parse",), row, keeps, ("read_u16",) if keeps else ())] if row is not None else [
        ElsewhereRow(("read_u16",), "changes nothing")]
    known = [replace(item, limits=("LOG-LINES",)) if item.lean_expr is not None and "elsewhere" in item.lean_expr else item
             for item in scene.contract.assumptions]
    contract = replace(scene.contract, assumptions=(
        *known, *(fact(name, text) for name, text in (facts or FACTS).items() if name in keeps), table(*rows)))
    return replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref))


def kept(*needs: str, row: str = "changes this_ + 8, 4", keeps: tuple[str, ...] = (RING, COUNT), **more: Any) -> Scene:
    return logging(row, *needs, keeps=keeps, **more)


def changed(scene: Scene, name: str, **parts: Any) -> Scene:
    """The same records with another version of one assumption."""
    contract = replace(scene.contract, assumptions=tuple(
        replace(row, **parts) if row.assumption_id == name else row for row in scene.contract.assumptions))
    return replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref))


def relying(scene: Scene, *facts: str) -> Scene:
    """The same records if ``read_u16`` has these facts as preconditions. It calls the connection ``p``."""
    rows = tuple(Precondition(name.lower(), f"{name} holds.", FACTS[name].replace("this_", "p"), (name,)) for name in facts)
    contract = replace(scene.contract, functions=tuple(
        replace(row, preconditions=(*row.preconditions, *rows)) if row.function_id == "read_u16" else row
        for row in scene.contract.functions))
    return replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref))


def source(scene: Scene) -> str:
    return scene.statement(NO_UB).source


def lines_of(scene: Scene) -> tuple[str, ...]:
    row = claim(Target())
    return tuple(scene.reading(row, scene.frozen(row)).lines)


def test_calls_with_the_same_table_share_its_definitions() -> None:
    text = source(kept(outside={"log": ("void (ptr, i32)", LOG), "note": ("void (ptr, i32)", LOG)}))
    assert [text.count(f"def {name}0 ") for name in ("Kept", "Reached", "Elsewhere")] == [1, 1, 1]
    for number in "01":
        assert "Reached0 mem' this_ n ∧ Kept0 mem' this_ n" in definition(text, f"Covered{number}")
        assert "Kept0 after' this_ n" in definition(text, f"Returned{number}")
        assert "(Elsewhere0 mem' this_ n after')" in definition(text, f"Answer{number}")
    assert "Kept1" not in text


def test_without_facts_nothing_is_said_about_the_new_contents() -> None:
    text = source(logging())
    assert "Kept0" not in text
    assert "(taken' mem' after' (moved' this_ (8 : Int)) (4 : Int))" in definition(text, "Elsewhere0")
    assert "writable' mem' (moved' this_ (8 : Int)) (4 : Int) = true" in definition(text, "Reached0")


def test_a_pointer_behind_a_parameter_is_the_one_at_the_start_and_still_has_to_be_there() -> None:
    text = source(logging("with c = ptr(this_ + 16); changes c + 8, 4"))
    stored = "pointer' mem' (moved' this_ (16 : Int)) = some c"
    assert f"∀ c : CxxModel.Ptr, {stored} → Outside0 ext' this_ n c" in definition(text, "Outside")
    assert stored in definition(text, "Reached0")


def test_a_pointer_in_a_variable_is_read_when_the_call_is_made() -> None:
    scene = logging("with s = ptr(variable(sent)); changes s, 216 if s ≠ null; changes this_ + 8, 4",
                    variables=(ModelVariable("sent", "net::sent", "FILE *", 8, False),))
    text = source(scene)
    assert "∀ s" not in text and "some s" not in text
    assert "Outside0 ext' this_ n" in definition(text, "Outside")
    assert "is the one that is there when the call is made" in "\n".join(lines_of(scene))
    reached = definition(text, "Reached0")
    assert reached.count('pointer\' mem\' (CxxModel.Ptr.loc (.glob "sent") 0)') >= 2
    assert "takenIf'" in definition(text, "Elsewhere0")


def test_every_slot_of_an_array_is_named_once() -> None:
    text = source(kept(row="changes every(i, 128, this_ + 352 * i + 40, 80)"))
    assert "∀ i'' : Nat, i'' < 128 → (writable'" in definition(text, "Reached0")
    assert "takenEach' after'" in definition(text, "Elsewhere0")


def test_a_function_for_which_nothing_changes_has_the_statement_of_a_call_without_a_table() -> None:
    plain = {"log": ("void (ptr, i32)", LOG.removesuffix("; changes elsewhere"))}
    without = Scene.of("plain(this_, 32)", parameters=CONNECTION, outside=plain)
    assert source(logging("changes nothing")) == source(without)


def test_a_function_without_a_row_has_no_statement() -> None:
    refused = why(logging(None))
    assert refused.reason is V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE
    assert "LOG-LINES" in str(refused) and refused.subject == "LOG-LINES"


@pytest.mark.parametrize(("row", "part"), [
    ("changes ptr(this_ + 16) + 8, 4", "Name the pointer first"),
    ("changes this_ + 8, u32(this_)", "reads memory"),
    ("changes this_ + 8, 4 if u32(this_) = 0", "reads memory"),
    ("with c = this_ + 16; changes c, 4", "is not a pointer that is stored in memory"),
    ("with n = ptr(this_ + 16); changes n, 4", "already has a meaning"),
    ("with Kept0 = ptr(this_ + 16); changes Kept0, 4", "already has a meaning"),
    ("with c = ptr(this_ + 16); changes this_, 4", "c is never used"),
    ("changes this_, 4; with c = ptr(this_ + 16)", "is not a clause here"),
    ("changes this_, 4; ensures u32(this_) = 0", "is not a clause here"),
    ("changes this_, 4; changes nothing", "is not a clause here"),
    ("returns", "is not a clause here"),
    ("with c = ptr(this_ + 16)", "does not say what the call changes"),
    ("changes this_, 4 if 1 = 1", "so it is no condition"),
    ("changes arg1, 4", "arg1"),
    ("changes result, 4", "result"),
    ("changes variable(errno), 4", "errno"),
    ("changes variable(unknown), 4", "unknown"),
])
def test_a_row_without_an_exact_meaning_is_refused(row: str, part: str) -> None:
    refused = why(logging(row))
    assert refused.subject == "LOG-LINES" and part in str(refused)


def test_the_facts_that_a_call_keeps_have_to_be_proved() -> None:
    row = claim(Target())
    frozen = kept().frozen(row)
    assert {RING, COUNT, "LOG-LINES", "external:log"} <= {*frozen.assumption_ids}
    assert not {RING, COUNT} & {*logging().frozen(row).assumption_ids}


def test_keeps_has_to_name_every_fact_that_the_functions_behind_the_call_rely_on() -> None:
    assert "Kept0" in source(relying(kept(), RING, COUNT))
    one = relying(kept(keeps=(COUNT,)), COUNT)
    assert "Kept0" in source(one)
    both = relying(replace(one, contract=replace(one.contract, assumptions=(
        *one.contract.assumptions, fact(RING, FACTS[RING])))), RING)
    refused = why(both)
    assert refused.subject == "LOG-LINES" and "read_u16 relies on RING" in str(refused)


@pytest.mark.parametrize(("parts", "message"), [
    ({"keeps": ("caller-length",)}, "must each be a data_invariant"),
    ({"keeps": (RING,), "runs": ("serve",)}, "not functions of this contract"),
    ({"function_ids": ("serve",)}, "not functions of this contract"),
    ({"runs": ()}, "requires keeps and runs together"),
], ids=["duty", "runs", "function", "no-runs"])
def test_a_table_names_facts_and_functions_of_its_contract(parts: Mapping[str, Any], message: str) -> None:
    scene = kept()
    closed(scene.contract)
    with pytest.raises(ValueError, match=message):
        closed(changed(scene, "LOG-LINES", elsewhere=(replace(table_of(scene).elsewhere[0], **parts),)).contract)


@pytest.mark.parametrize("keepers", [
    FactKeepers(("Connection",), (), ("parse",), ()), FactKeepers(("Connection",), (), ("parse",), ("read_u16",)),
], ids=["not-listed", "ends-it"])
def test_a_function_behind_the_call_has_to_keep_each_fact(keepers: FactKeepers) -> None:
    with pytest.raises(ValueError, match="has to be among the functions that keep or establish it"):
        closed(changed(kept(), RING, keepers=keepers).contract)


@pytest.mark.parametrize(("name", "parts", "message"), [
    ("external:log", {"limits": ()}, "exactly one assumption that has elsewhere"),
    ("external:log", {"lean_expr": "returns"}, "must say 'changes elsewhere'"),
    ("LOG-LINES", {"elsewhere": ()}, "requires lean_expr or elsewhere"),
], ids=["no-table", "not-said", "no-rows"])
def test_a_description_and_its_table_name_each_other(name: str, parts: Mapping[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        closed(changed(kept(), name, **parts).contract)


def table_of(scene: Scene) -> ExternalAssumption:
    return next(row for row in scene.contract.assumptions if row.elsewhere)


def relied(scene: Scene, name: str) -> dict[str | None, tuple[V.FactPart, tuple[str, ...]] | None]:
    """What the statement about each listed function claims, and which assumptions it relies on."""
    return {row.function_id: row.statement and (row.statement.part, row.statement.assumption_ids)
            for row in fact_needs((name,), scene.contract, scene.manifest, scene.graph)}


def pinned(scene: Scene, *subjects: str, kind: V.DependencyKind = V.DependencyKind.FUNCTION_CLOSURE) -> Scene:
    """The same records if the table names the code of these functions as what it describes."""
    code = [scene.graph.dependency(kind, name) for name in subjects]
    return changed(scene, "LOG-LINES", describes=(Dependency(V.DependencyKind.LIBRARY, "log", sha("liblog")), *code))


def test_a_function_that_keeps_a_fact_relies_on_all_facts_that_the_call_keeps() -> None:
    needs = relied(pinned(relying(kept(), RING, COUNT), "read_u16"), RING)
    assert (own := needs["parse"]) is not None and (other := needs["read_u16"]) is not None
    assert own[0] is other[0] is V.FactPart.KEPT
    assert {RING, COUNT, "LOG-LINES"} <= {*own[1]} and "LOG-LINES" not in other[1]


def test_a_function_that_makes_a_fact_true_does_not_rely_on_it() -> None:
    scene = changed(relying(kept(), RING, COUNT), RING, keepers=FactKeepers(("Connection",), ("parse",), ("read_u16",), ()))
    assert (own := relied(pinned(scene, "read_u16"), RING)["parse"]) is not None
    assert own[0] is V.FactPart.ESTABLISHED and RING not in own[1] and COUNT in own[1]


@pytest.mark.parametrize(("subjects", "kind", "missing"), [
    (("read_u16",), V.DependencyKind.FUNCTION_CLOSURE, False), (("parse",), V.DependencyKind.FUNCTION_CLOSURE, False),
    (("program",), V.DependencyKind.PROGRAM, False), ((), V.DependencyKind.PROGRAM, True),
    (("read_u16",), V.DependencyKind.DIRECT_CALLERS, True),
], ids=["itself", "reaches-it", "program", "nothing", "callers"])
def test_a_fact_is_open_while_the_table_does_not_name_the_code_behind_the_call(
        subjects: tuple[str, ...], kind: V.DependencyKind, missing: bool) -> None:
    scene = pinned(relying(kept(), RING, COUNT), *subjects, kind=kind)
    problems = [row.problem or "" for row in fact_needs((RING,), scene.contract, scene.manifest, scene.graph)]
    assert any("run read_u16, and none of the functions" in text for text in problems) is missing


def test_what_real_calls_said_ends_with_another_table() -> None:
    scene = kept()
    log = next(row for row in scene.contract.assumptions if row.assumption_id == "external:log")

    def digest(row: ExternalAssumption, contract: ComponentContract) -> str:
        return description_sha256(row, contract)

    other = changed(scene, "LOG-LINES", elsewhere=(replace(table_of(scene).elsewhere[0], lean_expr="changes this_, 4"),))
    words = changed(scene, "LOG-LINES", statement="Other words.")
    assert digest(log, scene.contract) != digest(log, other.contract)
    assert digest(log, scene.contract) == digest(log, words.contract)


def test_the_question_about_a_table_says_which_memory_and_which_facts() -> None:
    scene = pinned(kept(row="with c = ptr(this_ + 16); changes c + 8, 4"), "read_u16")
    request = assumption_task(table_of(scene), (), manifest=scene.manifest, contract=scene.contract).request
    text = "\n".join(request.reading)
    assert "While parse runs, a covered call to log may also change memory" in text
    assert "RING holds. Here that is" in text and "COUNT holds. Here that is" in text
    assert "only through read_u16" in text
    assert "another thread or a stored callback" in request.question and "half changed" in request.question
    alone = pinned(logging(), "read_u16")
    asked = assumption_task(table_of(alone), (), manifest=alone.manifest, contract=alone.contract).request
    assert "half changed" not in asked.question


def test_the_answer_about_a_table_is_for_the_code_whose_memory_it_names() -> None:
    scene = pinned(kept(), "read_u16")
    row, contract, manifest = table_of(scene), scene.contract, scene.manifest

    def altered(function_id: str) -> str:
        return assumption_sha256(row, contract, manifest=replace(manifest, functions=tuple(
            replace(item, depends_on=tuple(replace(pin, sha256=sha("other")) if isinstance(pin, Dependency) else pin
                                           for pin in item.depends_on)) if item.function_id == function_id else item
            for item in manifest.functions)))

    first = assumption_sha256(row, contract, manifest=manifest)
    assert first == assumption_sha256(row, contract, manifest=manifest)
    assert len({first, altered("parse"), altered("read_u16")}) == 3
    with pytest.raises(ValueError, match="requires the models"):
        assumption_sha256(row, contract)


def test_the_kind_of_a_table_is_not_asked_about() -> None:
    assert "LOG-LINES" not in [row.assumption_id for row in kinds_to_check(["LOG-LINES", "caller-length"], kept().contract)]


def test_the_reader_of_a_statement_learns_what_the_call_changes_and_keeps() -> None:
    lines = "\n".join(lines_of(kept()))
    assert "a covered call to log may also change memory to which none of its arguments leads" in lines
    assert "covered only if all of these facts hold just before it" in lines


def test_long_conditions_about_the_memory_are_decided_part_by_part() -> None:
    many = "; ".join(f"changes this_ + {8 * number}, 4" for number in range(60))
    text = source(logging(many))
    assert "delta Reached0; infer_instance" not in text
    assert text.count("def Reached0 ") == 1


def test_each_compiled_version_needs_a_row() -> None:
    twice = logging().compiled_twice()
    row = table_of(twice).elsewhere[0]
    both = changed(twice, "LOG-LINES", elsewhere=(replace(row, function_ids=("parse", "parse_b")),))

    def versions(scene: Scene) -> tuple[int, str]:
        function = scene.manifest.function("parse")
        assert function is not None
        found = read_versions(NO_UB, function, scene.contract, scene.manifest)
        return len(found.questions), " ".join(str(why) for _, why in found.left)

    assert versions(both) == (2, "")
    assert versions(twice)[0] == 1 and "does not say what that is for this function" in versions(twice)[1]
