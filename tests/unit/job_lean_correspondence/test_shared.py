"""When a comparison made for one contract counts for another, and what then says so."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence.comparing import names_for_callbacks
from appsec_review.jobs.job_lean_correspondence.correspond import Budget, ComponentRound, ImageNotUsable, round_gaps
from appsec_review.jobs.job_lean_correspondence.shared import SharedComparisons
from appsec_review.lean.compare.descriptions import CallChecks
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction
from tests.unit.job_lean_correspondence.fakes import HARNESS, Fake, state_of, update_of
from tests.unit.lean_determination.examples import RECV, Target, function, throwing, tool

BUDGET = Budget(1000, 1000, 6)
#: ``parse`` calls ``recv``, which the contract describes, and ``read_u16`` calls nothing outside the model.
CALLS = {"externals": {"recv": ("i32 (ptr)",)}, "described": {RECV.assumption_id: CallChecks("recv", checked=5)}}
OTHER = "another"


def described(expr: str = "returns or ends", **settings: Any) -> Target:
    facts = (replace(RECV, lean_expr=expr, ends_by_exception=expr.startswith("returns or ends")),)
    return Target(**{**throwing(("server", True)), "facts": facts, **settings})


def both(first: Target, second: Target, plan: dict[str, Any] | None = None, notes: tuple[str, ...] = (),
         **settings: Any) -> tuple[ComponentRound, ComponentRound, Fake]:
    """The round of one contract, that of the next one, and what the second one had compared."""
    known, one, two = SharedComparisons(), Fake(plan or {}), Fake()
    if notes:
        compare = one.compare
        one.compare = lambda *what: (one.notes.extend(notes), compare(*what))[1]  # type: ignore[method-assign]
    done = []
    for target, fake, more in ((first, one, {}), (second, two, settings)):
        update = update_of(target, fake, shared=known, **more)
        budget = replace(BUDGET, clock=fake.clock)
        update.compare(budget)
        done.append(update.finish(budget))
    return done[0], done[1], two


def test_two_contracts_with_the_same_function_need_one_comparison() -> None:
    packet, another = described(), described(component=OTHER)
    first, second, fake = both(packet, another, {"parse": CALLS})

    assert fake.calls == [] and fake.transcripts == {}
    mine, theirs = second.records["parse"], first.records["parse"]
    assert mine.level is V.CorrespondenceLevel.TESTED and mine.tested == theirs.tested
    assert (mine.model, theirs.model) == tuple(state_of(row).manifest.ref for row in (another, packet))
    assert (theirs.cost.container_ms, mine.cost.container_ms) == (1000, 0), "the time counts once"
    tests, = (row for row in second.described.values() if row.checked)
    assert tests.assumption.id == RECV.assumption_id
    reasons = {row.subject: row.reason for row in second.items}
    assert all("made for contract packet in this run" in reasons[name] and "one/transcripts" in reasons[name]
               for name in ("parse", "read_u16"))
    assert not any("made for contract" in row.reason for row in first.items)
    assert round_gaps(OTHER, second, "compare.x") == []


def test_another_description_of_an_outside_function_needs_another_comparison() -> None:
    _, second, fake = both(described(), described("returns", component=OTHER), {"parse": CALLS})
    assert fake.calls == [("parse",)], "read_u16 makes no such call"
    assert sorted(second.taken) == ["read_u16"]


def test_a_description_of_a_function_that_is_not_called_does_not_matter() -> None:
    first, second = described(), described("returns", component=OTHER)
    assert both(first, second, {"parse": {"externals": {"send": ("i32 (ptr)",)}}})[2].calls == []


def test_it_does_not_matter_who_else_calls_the_outside_function() -> None:
    more = described(component=OTHER, scope=("serve",))
    vars(more)["manifest"] = replace(more.manifest, functions=tuple(
        replace(row, assumption_ids=(RECV.assumption_id,)) if row.function_id == "serve" else row
        for row in more.manifest.functions))
    _, second, fake = both(described(), more, {"parse": CALLS})
    assert fake.calls == [("serve",)] and sorted(second.taken) == ["parse", "read_u16"]


BOUNDARY = BoundaryFunction.of("_Z4dumpv", V.BoundarySource.CONTRACT, (), (
    BoundaryBody("_Z4dumpv", "src/packet.cpp", None, True, (), ()),))


@pytest.mark.parametrize("settings, changes", [
    ({"names": lambda _: ("callback",)}, {}),
    ({"names": lambda _: None}, {}),
    ({"harness": replace(HARNESS, cases=HARNESS.cases + 1)}, {}),
    ({}, {"translator": tool("translator", "2")}),
    ({}, {"rewritten": ("parse", "read_u16")}),
    ({}, {"functions": tuple(replace(row, build_sha256="1" * 64) for row in Target().functions)}),
    ({}, None),
], ids=["callbacks", "not-in-the-build", "cases", "generator", "model", "build", "boundary"])
def test_whatever_can_change_the_result_needs_another_comparison(
        monkeypatch: pytest.MonkeyPatch, settings: dict[str, Any], changes: dict[str, Any] | None) -> None:
    second = Target(component=OTHER, **changes or {})
    if changes is None:
        vars(second)["manifest"] = replace(second.manifest, boundary_functions=(BOUNDARY,))
    done = both(Target(), second, **settings)
    assert sorted(name for call in done[2].calls for name in call) == ["parse", "read_u16"] and not done[1].taken


def test_other_functions_without_a_model_only_matter_where_a_pointer_can_lead_to_one() -> None:
    second = Target(component=OTHER)
    vars(second)["manifest"] = replace(second.manifest, boundary_functions=(BOUNDARY,))
    _, done, fake = both(Target(), second, {"parse": {"looked_up": False}, "read_u16": {"looked_up": True}})
    assert fake.calls == [("read_u16",)] and sorted(done.taken) == ["parse"]


@pytest.mark.parametrize("plan, notes", [
    ({"parse": {"reason": "no input generator"}}, ()),
    ({"parse": {"failed": [("3", "the program ran too long")]}}, ()),
    ({"parse": {"externals": None}}, ()),
    ({}, ("the memory build failed",)),
], ids=["not-comparable", "failed-cases", "calls-unknown", "weaker-batch"])
def test_a_result_that_other_functions_may_have_spoiled_is_not_used_again(
        plan: dict[str, Any], notes: tuple[str, ...]) -> None:
    _, second, fake = both(Target(), Target(component=OTHER), plan, notes)
    assert "parse" in fake.calls[0] and "parse" not in second.taken


def test_what_a_later_contract_compared_reaches_one_that_had_no_time_or_failed() -> None:
    known, late = SharedComparisons(), Fake()
    names = [row.function_id for row in state_of(Target()).manifest.functions]
    waiting = update_of(Target(), Fake(), shared=known)
    waiting.compare(replace(BUDGET, deadline=0, clock=late.clock))
    failing = update_of(Target(component="failing"), Fake(dict.fromkeys(names, RuntimeError("killed"))), shared=known)
    failing.compare(replace(BUDGET, clock=late.clock))
    without = update_of(Target(component="without"), Fake(dict.fromkeys(names, ImageNotUsable("no image"))), shared=known)
    without.compare(replace(BUDGET, clock=late.clock))
    assert sorted(failing.failed) == sorted(without.without_image) == names

    update_of(Target(component=OTHER), late, shared=known).compare(replace(BUDGET, clock=late.clock))

    for update in (waiting, failing, without):
        update.take_over()
        done = update.finish(BUDGET)
        assert sorted(done.taken) == names and round_gaps("packet", done, "compare.x") == []
        assert {row.level for row in done.records.values()} == {V.CorrespondenceLevel.TESTED}


def test_a_function_whose_model_does_not_match_takes_nothing_over() -> None:
    """The contract's own models are then not those of its manifest, so the digest there proves nothing."""
    from appsec_review.jobs.job_lean_correspondence.correspond import ModelMismatch
    known = SharedComparisons()
    wrong = update_of(Target(), Fake(keys={"parse": ModelMismatch("another model")}), shared=known)
    wrong.compare(BUDGET)
    update_of(Target(component=OTHER), Fake(), shared=known).compare(BUDGET)
    wrong.take_over()
    assert "parse" not in wrong.finish(BUDGET).taken


def test_the_names_are_those_of_the_contracts_conditions_for_functions_of_the_build() -> None:
    named = Precondition("callback", "p is the callback.", 'is_function(p, "on_packet")', ("caller-length",))
    target = Target(on_entry=(named,), functions=(*Target().functions, function("on_packet", 61, "on")))
    state = state_of(target)
    rows = {row.function_id: row for row in state.manifest.functions}
    program: Any = SimpleNamespace(by_key={row.key: row.key for row in rows.values() if row.function_id != "read_u16"}
                                   | {state.graph.rows["read_u16"].key: "read_u16"}, canonical=lambda key: key)

    names = names_for_callbacks(state, program)

    assert names(rows["parse"]) == ("on_packet",) and names(rows["read_u16"]) == ()
    assert names(replace(rows["parse"], unit="src/other.cpp")) is None
