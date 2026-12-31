"""Facts that a function can only keep if another fact holds too, such as where a stored pointer leads."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import refutation_obstacles
from appsec_review.lean.determination.component import (
    ComponentContract,
    ElsewhereRow,
    ExternalAssumption,
    FactWording,
    Precondition,
)
from appsec_review.lean.determination.facts import FactStatement, fact_needs, facts_needed
from appsec_review.lean.determination.model import ModelManifest
from tests.unit.lean_determination.examples import (
    FACT,
    HOLDS,
    Target,
    buffered,
    claim,
    freeze,
    function,
    shared,
)
from tests.unit.lean_determination.test_elsewhere import COUNT as COUNTED
from tests.unit.lean_determination.test_elsewhere import RING, changed, kept
from tests.unit.lean_determination.test_outside import definition

COUNT, ROOM = "buffer-count", "buffer-room"
WHERE = "separate(ptr(p), 4, p, 64)"
ROOM_LINE = f"Allowed means: The packets of a buffer lie outside it. In the exact notation: {WHERE}"
SCHEMAS = Path(__file__).parents[3] / "docs/schemas/lean"
START = ExternalAssumption(
    "buffer-start", V.AssumptionKind.CALLER_OBLIGATION, "Whoever makes a buffer starts it empty.",
    V.Guarantor.CALLER, "serve", V.FormalRole.AMBIENT, None, V.AuthorKind.HUMAN, (), ())


def keeping(fact: ExternalAssumption, **changes: Any) -> ExternalAssumption:
    assert fact.keepers is not None
    return replace(fact, keepers=replace(fact.keepers, **changes))


def room(**changes: Any) -> ExternalAssumption:
    """What ``buffer-count`` needs. ``changes`` are its keepers."""
    return keeping(replace(FACT, assumption_id=ROOM, statement="The packets of a buffer lie outside it.", lean_expr=WHERE),
                   **changes)


def needing(*more: ExternalAssumption, needed: ExternalAssumption | None = None, on_entry: tuple[Precondition, ...] = (HOLDS,),
            **changes: Any) -> Target:
    """A target in which ``buffer-count`` needs ``buffer-room``. ``changes`` are the keepers of ``buffer-count``."""
    return replace(buffered(on_entry=on_entry),
                   facts=(keeping(FACT, needs=(ROOM,), **changes), needed or room(), *more))


def statements(target: Target, name: str = COUNT) -> dict[str, FactStatement]:
    return {row.function_id: row.statement for row in fact_needs((name,), target.contract, target.manifest, target.graph)
            if row.fact == name and row.statement is not None and row.function_id is not None}


def problems(target: Target, name: str = COUNT) -> list[tuple[str | None, str]]:
    return [(row.function_id, row.problem) for row in fact_needs((name,), target.contract, target.manifest, target.graph)
            if row.fact == name and row.problem is not None]


def test_a_function_that_keeps_a_fact_may_use_the_facts_it_needs_and_one_that_makes_it_true_may_not() -> None:
    before, after = statements(buffered()), statements(needing())
    assert problems(needing()) == []
    assert after["buffer_new"].ref == before["buffer_new"].ref
    for name in ("buffer_add", "parse"):
        assert ROOM_LINE in after[name].reading and ROOM_LINE not in before[name].reading
        assert after[name].assumption_ids == tuple(sorted({*before[name].assumption_ids, ROOM}))
        assert after[name].statement_sha256 != before[name].statement_sha256
        # The search for an allowed input runs this text, so that input satisfies the needed fact as well.
        assert "separate'" in definition(after[name].statement.source, "Allowed")
        assert "separate'" not in definition(before[name].statement.source, "Allowed")
        assert "separate'" not in definition(after[name].statement.source, "Claimed")


def test_facts_that_leave_no_object_together_are_not_asked_about() -> None:
    none = replace(room(), lean_expr="¬(u32(p) ≤ 4)")
    assert {(name, text.partition(",")[0]) for name, text in problems(needing(needed=none))} == {
        ("buffer_add", "the preconditions contradict each other"), ("parse", "the preconditions contradict each other")}


def test_a_needed_fact_has_to_be_proved_too() -> None:
    def open_facts(target: Target) -> set[str]:
        row = claim(target)
        proposition = freeze(target, row)
        return {item.subject for item in refutation_obstacles(row, proposition, target.checked(row, proposition))}

    assert open_facts(needing()) == set()
    # The function that makes the needed fact true can't be asked about it, so nothing proves the needed fact.
    assert ROOM in open_facts(needing(needed=room(wordings=(FactWording("buffer_new", "u32(p) ≤ no"),))))


def test_two_facts_may_need_each_other() -> None:
    target = needing(needed=room(needs=(COUNT,)))
    assert problems(target) == problems(target, ROOM) == []
    both = {name: statements(target, name)["buffer_add"] for name in (COUNT, ROOM)}
    assert {row.assumption_ids for row in both.values()} == {(COUNT, ROOM)}
    assert statements(target, ROOM)["buffer_new"].assumption_ids == ()


def test_a_needed_fact_that_the_function_requires_anyway_is_named_once() -> None:
    placed = Precondition("placed", "The packets of a buffer lie outside it.", WHERE, (ROOM,))
    parse = statements(needing(on_entry=(HOLDS, placed)))["parse"]
    assert parse.reading.count(ROOM_LINE) == 1
    assert parse.assumption_ids == statements(needing())["parse"].assumption_ids


@pytest.mark.parametrize("needed, own, text", [
    (room(established_by=(), kept_by=("buffer_new", "buffer_add", "parse")), {},
     "which is not made true by net::Buffer::Buffer"),
    (room(ended_by=("buffer_free", "read_u16")), {}, "which ends in read_u16 although this fact does not"),
    (room(kept_by=("buffer_add",)), {}, "which is not said to be kept by parse"),
    (room(kept_by=("buffer_add",), established_by=("buffer_new", "parse")), {}, None),
    (room(ended_by=()), {}, None),
    (room(), {"starts_by": START.assumption_id},
     "and buffer-start creates objects for which this fact is true, but buffer-room does not start with it"),
    (room(starts_by="buffer-made"), {"starts_by": START.assumption_id}, "but buffer-room does not start with it"),
    (room(starts_by=START.assumption_id), {"starts_by": START.assumption_id}, None),
    (room(starts_by=START.assumption_id), {}, None),
    (room(classes=("net::Buffer", "net::Pool")), {}, "which is about other classes"),
], ids=["start", "end", "kept", "kept-by-making-it-true", "ends-less-often", "no-starting-duty", "other-starting-duty",
        "same-starting-duty", "needed-starts-elsewhere-too", "classes"])
def test_a_needed_fact_has_to_hold_whenever_the_fact_does(needed: ExternalAssumption, own: dict[str, Any],
                                                          text: str | None) -> None:
    target = needing(START, replace(START, assumption_id="buffer-made"), needed=needed, **own)
    found = problems(target)
    if text is None:
        assert found == []
    else:
        (name, problem), = found
        assert name is None and problem.endswith(text)


def test_a_function_that_keeps_a_fact_uses_the_needed_one_in_its_own_words() -> None:
    words = f"{WHERE} ∧ aligned(ptr(p), 4)"
    target = needing(needed=room(wordings=(FactWording("buffer_add", words),)))
    rows = statements(target)
    assert any(line.endswith(f"In the exact notation: {words}") for line in rows["buffer_add"].reading)
    assert ROOM_LINE in rows["parse"].reading


def apart(name: str, thing: str) -> ExternalAssumption:
    return ExternalAssumption(name, V.AssumptionKind.CALLER_OBLIGATION, f"The output is not part of a buffer ({name}).",
                              V.Guarantor.CALLER, "serve", V.FormalRole.HYPOTHESIS, f"separate({thing}, 4, p, 64)",
                              V.AuthorKind.HUMAN, (), ())


def test_a_needed_fact_is_about_the_same_object_that_the_function_does_not_receive() -> None:
    own = (FactWording("buffer_add", "u32(object) ≤ 4", "object", "apart"),)
    words = FactWording("buffer_add", "separate(ptr(object), 4, object, 64)", "object", "apart-too")
    duties = (apart("apart", "object"), apart("apart-too", "object"))
    row = statements(needing(*duties, needed=room(wordings=(words,)), wordings=own))["buffer_add"]
    assert {"apart", "apart-too", COUNT, ROOM} <= set(row.assumption_ids)
    assert sum("The output is not part of a buffer (apart-too)" in line for line in row.reading) == 1
    for other in ((), (replace(words, object="another"),)):
        found = problems(needing(*duties, needed=room(wordings=other), wordings=own))
        assert found == [("buffer_add", "buffer-count needs buffer-room, and the two name the object differently for "
                                        "net::Buffer::add")]


def both(*, needs: tuple[str, ...] = (ROOM,), alone: bool = False, **theirs: Any) -> Target:
    """``shared`` with ``buffer-room`` in both contracts, unless it is ``alone`` in ours."""
    target = shared()
    other, = target.beside
    parts = ("contracts", "established_by", "kept_by", "ended_by")

    def placed(fact: ExternalAssumption, **changes: Any) -> ExternalAssumption:
        assert fact.keepers is not None
        return room(**{name: getattr(fact.keepers, name) for name in parts} | changes)

    (mine,), (said,) = target.facts, other.facts
    beside = replace(other, facts=(keeping(said, needs=needs), placed(said, **theirs)))
    return replace(target, facts=(keeping(mine, needs=(ROOM,)), placed(mine, **({"contracts": ()} if alone else {}))),
                   beside=(beside,))


def texts(target: Target) -> set[tuple[str, str]]:
    parts = {row.contract.contract_id: row.state for row in (target, *target.beside)}
    found = facts_needed({target.contract.contract_id: (COUNT,)}, parts)
    return {(name, row.problem) for name, part in found.items() for row in part.needs
            if row.fact == COUNT and row.problem is not None}


def test_every_contract_that_states_a_fact_states_what_it_needs() -> None:
    assert texts(both()) == set()
    assert texts(both(needs=())) >= {
        ("packet", "contract buffers does not name the same facts that it needs"),
        ("buffers", "contract packet does not name the same facts that it needs")}
    assert ("packet", f"it needs {ROOM}, which is not stated together with buffers") in texts(both(alone=True))


def test_a_needed_fact_must_not_end_in_a_contract_that_does_not_state_the_fact() -> None:
    """Our own contract can't see that by itself, because it lists only its own functions."""
    target = needing(needed=room(contracts=("buffers",)))
    drain = function("buffer_drain", 65, "drain", qualified_name="net::Buffer::drain")
    target = replace(target, functions=(*target.functions, drain))

    def beside(**changes: Any) -> Target:
        parts = {"established_by": (), "kept_by": ("buffer_drain",), "ended_by": (), "contracts": ("packet",), **changes}
        return replace(target, beside=(Target(functions=target.functions, facts=(room(**parts),), component="buffers",
                                              scope=("buffer_drain",), called=("buffer_drain",)),))

    ends = "it needs buffer-room, which ends in net::Buffer::drain of contract buffers although this fact does not"
    assert ends not in {text for _, text in texts(beside())}
    assert ends in {text for _, text in texts(beside(kept_by=(), ended_by=("buffer_drain",)))}


@pytest.mark.parametrize("keeps", [(RING, COUNTED), (COUNTED,)], ids=["both", "only-the-fact"])
def test_a_call_to_outside_code_that_keeps_a_fact_keeps_what_it_needs(keeps: tuple[str, ...]) -> None:
    scene = kept()
    fact, = (row for row in scene.contract.assumptions if row.assumption_id == COUNTED)
    assert fact.keepers is not None
    scene = changed(scene, COUNTED, keepers=replace(fact.keepers, needs=(RING,)))
    scene = changed(scene, "LOG-LINES", elsewhere=(ElsewhereRow(("parse",), "changes this_ + 8, 4", keeps, ("read_u16",)),))
    found = {row.problem for row in fact_needs((COUNTED,), scene.contract, scene.manifest, scene.graph)}
    text = "it needs RING, and LOG-LINES says that a call to outside code keeps this fact without saying so of RING"
    assert (text in found) is (RING not in keeps)


@pytest.mark.parametrize("needs", [(COUNT,), ("caller-length",), ("no-such-fact",)], ids=["itself", "a-duty", "unknown"])
def test_only_another_fact_of_the_contract_can_be_needed(needs: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match=rf"{COUNT} names \['{needs[0]}'\] in keepers.needs, which must each be another"):
        _ = replace(needing(), facts=(keeping(FACT, needs=needs), room())).contract


def test_needed_facts_are_recorded_only_where_there_are_any() -> None:
    contract, manifest = needing().contract, needing().manifest
    rows = {row["assumption_id"]: row["keepers"] for row in contract.to_dict()["assumptions"] if row["keepers"]}
    assert rows[COUNT]["needs"] == [ROOM] and "needs" not in rows[ROOM]
    assert ComponentContract.from_mapping(contract.to_dict()) == contract
    assert ModelManifest.from_mapping(manifest.to_dict()) == manifest
    assert keeping(FACT, needs=(ROOM,)).content_sha256 != FACT.content_sha256
    for name, document in (("component-contract", contract), ("model-manifest", manifest)):
        schema = json.loads((SCHEMAS / f"lean-{name}.schema.json").read_text(encoding="utf-8"))
        assert [error.message for error in Draft202012Validator(schema).iter_errors(document.to_dict())] == []
