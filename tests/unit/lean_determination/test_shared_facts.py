"""Facts whose first step or whose other functions lie outside the contract that uses them."""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles, undecided
from appsec_review.lean.determination.bundle import RoundBundle
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ExternalAssumption, FactKeepers, FactWording
from appsec_review.lean.determination.dependencies import DecisionState, Grounds
from appsec_review.lean.determination.facts import fact_needs
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.searching import NameUse
from appsec_review.lean.determination.shared import shared_problems
from appsec_review.lean.determination.statement_check import assumption_task
from appsec_review.lean.determination.upkeep import UpkeepAction as A
from appsec_review.lean.determination.upkeep import kept_state, plan_upkeep
from tests.unit.lean_determination.examples import (
    BUFFER,
    EXCERPT,
    FACT,
    HOLDS,
    Target,
    buffered,
    claim,
    closed,
    confirmed,
    ending,
    finished,
    freeze,
    function,
    part_checks,
    refuted,
    searching,
    shared,
    throwing,
)

UNPROVED = V.UndecidedReason.INTERNAL_FACT_NOT_PROVED
THEIRS = FactKeepers(("net::Buffer",), ("buffer_new",), ("buffer_add",), ("buffer_free",), contracts=("packet",))


def case(target: Target) -> tuple[Claim, FrozenProposition, DecisionState]:
    row = claim(target)
    proposition = freeze(target, row)
    return row, proposition, target.checked(row, proposition)


def obstacles(target: Target) -> set[tuple[V.UndecidedReason, str, str]]:
    return {(row.reason, row.subject, row.text) for row in refutation_obstacles(*case(target))}


def round_of(target: Target) -> tuple[RoundBundle, RoundBundle]:
    """The bundles of both contracts of one round, with a refutation in the first."""
    row, proposition, state = case(target)
    part, = Grounds.of(proposition, state).parts
    other = undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped.")
    return (finished(target, (row,), (proposition,), (refuted(target, row, proposition),)),
            replace(finished(target.beside[0], (row,), (), (other,)), statement_checks=part_checks(part)))


@pytest.mark.parametrize("reasons", [(), (V.ReturnKind.RETURNS,), (V.ReturnKind.THROWS,)],
                         ids=["confirmed", "contradicted", "unconfirmed"])
def test_a_fact_kept_by_another_contract_needs_its_never_returns_confirmed_too(
        reasons: tuple[V.ReturnKind, ...]) -> None:
    target = shared(buffers=ending(*reasons, caller="buffer_add"))
    row, proposition, state = case(target)
    found = refutation_obstacles(row, proposition, state)
    assert [(item.reason, item.subject) for item in found] == [
        (V.UndecidedReason.DESCRIPTION_CONTRADICTED if item is V.ReturnKind.RETURNS
         else V.UndecidedReason.ASSUMPTION_UNCONFIRMED, "external:recv") for item in reasons]
    assert all(item.text.startswith("contract buffers: ") for item in found)
    assert bool(check_determination(refuted(target, row, proposition), row, proposition, state)) == bool(reasons)


def test_a_refutation_shows_what_another_contract_proved_and_assumed_for_it() -> None:
    target = shared()
    row, proposition, state = case(target)
    result = closed(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ()
    assert [(item.fact, item.function_id) for item in result.facts] == [("buffer-count", "parse")]
    part, = result.shared
    assert part.contract.id == "buffers"
    assert [item.function_id for item in part.facts] == ["buffer_add", "buffer_new"]
    assert [item.assumption_id for item in part.assumptions] == ["buffer-count", "caller-length"]
    assert check_determination(replace(result, shared=()), row, proposition, state) == (
        "result does not list what it rests on in the other contracts that keep the same facts",)


@pytest.mark.parametrize("target, text", [
    (shared(buffers={"proved": False}),
     "contract buffers: buffer-count is not proved for buffer_add: no attempt to prove it is recorded"),
    (shared(packet={"beside": ()}), "the functions of contract buffers keep it as well, and that contract has no model"),
    (shared(buffers={"facts": ()}), "the functions of contract buffers keep it as well, and that contract does not state"),
    (shared(fact={"lean_expr": "u32(p) ≤ 5"}), "contract buffers states it with other words, another expression"),
    (shared(fact={"keepers": replace(THEIRS, contracts=())}), "contract buffers does not name the same contracts for it"),
    (shared(fact={"keepers": replace(THEIRS, established_by=(), ended_by=("buffer_new", "buffer_free"))}),
     "the contract names no function that makes it true"),
    (shared(function("buffer_size", 61, "size", qualified_name="net::Buffer::size")),
     "net::Buffer::size (buffer_size) is a member of net::Buffer"),
], ids=["not-proved-there", "contract-missing", "not-stated-there", "stated-differently", "not-named-back",
        "never-established", "member-in-no-list"])
def test_a_fact_that_two_contracts_keep_needs_both(target: Target, text: str) -> None:
    found = obstacles(target)
    assert any(reason is UNPROVED and text in problem for reason, _, problem in found)
    assert {subject for _, subject, _ in found} == {"buffer-count"}


@pytest.mark.parametrize("ends", [True, False])
def test_an_exception_that_the_other_contract_leaves_out_has_to_end_the_program_too(ends: bool) -> None:
    buffers = throwing(("server", ends), caller="buffer_add")
    found = obstacles(shared(buffers={**buffers, "facts": (*shared().beside[0].facts, *buffers["facts"])}))
    assert [(reason, subject) for reason, subject, _ in found] == ([] if ends else [(UNPROVED, "buffer-count")])
    assert all("contract buffers, whose functions keep buffer-count: external:recv leaves out exceptions" in text
               for _, _, text in found)


@pytest.mark.parametrize("uses", [(), (NameUse("set_recv_hook", "serve", "src/packet.cpp", 205, None),)],
                         ids=["used-nowhere", "used"])
def test_what_a_description_in_the_other_contract_takes_for_granted_has_to_hold_too(uses: tuple[NameUse, ...]) -> None:
    buffers = searching(("server", uses), caller="buffer_add")
    found = obstacles(shared(buffers={**buffers, "facts": (*shared().beside[0].facts, *buffers["facts"])}))
    assert [(reason, subject) for reason, subject, _ in found] == ([(UNPROVED, "buffer-count")] if uses else [])
    assert all("contract buffers, whose functions keep buffer-count: limit:libc/no-hook is not shown to hold for external:recv" in text
               for _, _, text in found)


def test_a_call_from_a_function_of_another_contract_has_to_be_covered_there() -> None:
    drain = function("buffer_drain", 65, "drain", ("parse",), qualified_name="net::Buffer::drain")
    scope = ("buffer_add", "buffer_new", "buffer_free", "buffer_drain")
    covered = shared(drain, buffers={"scope": scope}, fact={
        "keepers": replace(THEIRS, kept_by=("buffer_add", "buffer_drain"))})
    ending = shared(drain, buffers={"scope": scope}, fact={
        "keepers": replace(THEIRS, ended_by=("buffer_free", "buffer_drain"))})
    assert obstacles(covered) == set()
    assert {text for _, _, text in obstacles(ending)} == {
        "net::Buffer::drain calls parse itself, and buffer-count is not shown to hold at that point"}


def test_facts_of_two_contracts_must_not_each_need_the_other_first() -> None:
    """Each contract alone shows no circle."""
    size = replace(FACT, assumption_id="buffer-size", lean_expr="u32(p) ≤ 9")
    first, second = replace(HOLDS, assumption_ids=("buffer-count",)), replace(
        HOLDS, precondition_id="sized", lean_expr="u32(p) ≤ 9", assumption_ids=("buffer-size",))
    both = ("packet", "buffers")

    def stated(fact: ExternalAssumption, other: str, made: tuple[str, ...], kept: tuple[str, ...]) -> ExternalAssumption:
        return replace(fact, keepers=FactKeepers(("net::Buffer",), made, kept, (), contracts=(other,)))

    rows = {row.linkage_name: row for row in (*Target().functions, *BUFFER)}
    theirs = Target(functions=tuple(rows.values()), component=both[1], scope=("buffer_add",), on_entry=(first,),
                    facts=(stated(FACT, both[0], (), ("buffer_add",)), stated(size, both[0], ("buffer_add",), ())))
    ours = Target(functions=tuple(rows.values()), on_entry=(second,), beside=(theirs,),
                  facts=(stated(FACT, both[1], ("parse",), ()), stated(size, both[1], (), ("parse",))))
    assert any("need it already, through a fact that another contract states" in text for _, _, text in obstacles(ours))


def test_a_change_in_one_contract_reopens_what_rests_on_it_in_the_other() -> None:
    before = shared()
    packet, buffers = round_of(before)
    after = shared(function("buffer_add", 41, "add again", qualified_name="net::Buffer::add"), packet={"name": "two"},
                   buffers={"name": "two"})

    def plan(target: Target) -> Any:
        bare = {row.component: replace(row.state, correspondences={}, facts={}) for row in (target, *target.beside)}
        others = {"buffers": kept_state(buffers, bare["buffers"])}
        return plan_upkeep(packet, replace(bare["packet"], others=others)).claims[0]

    assert plan(before).decision.action is A.KEEP
    row = plan(after)
    assert (row.decision.action, row.outcome) == (A.RECHECK, V.Outcome.UNDECIDED)
    assert V.DependencyKind.SHARED_FACTS in {item.kind for item in row.decision.changes}


def test_a_run_shows_when_a_result_names_what_the_other_contract_did_not_record() -> None:
    packet, buffers = round_of(shared())
    assert shared_problems((packet, buffers)) == ()
    assert [text.partition(" rests on ")[2] for text in shared_problems((packet,))] == [
        "contract buffers, which has no bundle in this run"]
    proofs = {row.statement.id for row in buffers.fact_proofs}
    problems = shared_problems((packet, replace(buffers, fact_proofs=())))
    assert len(problems) == len(proofs) == 2 and all("did not record" in text for text in problems)


def test_an_object_that_a_caller_makes_starts_with_what_the_caller_promises() -> None:
    """A local variable of a caller is made by no function of any contract."""
    unmade: dict[str, Any] = {"established_by": (), "ended_by": ("buffer_new", "buffer_free")}
    start = ExternalAssumption(
        "buffer-start", V.AssumptionKind.CALLER_OBLIGATION, "Whoever makes a buffer starts it with a count of zero.",
        V.Guarantor.CALLER, "serve", V.FormalRole.AMBIENT, None, V.AuthorKind.HUMAN, (), ())
    pinned = replace(start, describes=tuple(Target().graph.dependency(kind, "parse") for kind in (
        V.DependencyKind.DIRECT_CALLERS,)))
    target = buffered(keepers=unmade)
    assert {text for _, _, text in obstacles(target)} == {
        "buffer-count is not proved: the contract names no function that makes it true"}
    fact, = target.facts
    assert fact.keepers is not None
    target = replace(target, facts=(replace(fact, keepers=replace(fact.keepers, starts_by="buffer-start")), pinned))
    row, proposition, state = case(target)
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ()
    assert [item.assumption_id for item in result.assumptions if item.support is V.AssumptionSupport.JUDGED] == [
        "buffer-start", "caller-length"]
    stated = target.contract.assumption("buffer-count")
    assert stated is not None
    asked = assumption_task(stated, (EXCERPT,), contract=target.contract)
    assert f"True from the start: {start.statement}" in asked.request.reading


def unreceived(name: str = "object", fact: str | None = None, apart: str | None = None,
               function: str = "buffer_add") -> Target:
    """``buffer_add`` keeps the fact about an object that it does not receive."""
    condition = ExternalAssumption(
        "apart", V.AssumptionKind.CALLER_OBLIGATION, "The output is not part of a buffer.", V.Guarantor.CALLER, "serve",
        V.FormalRole.HYPOTHESIS, apart or f"separate({name}, 4, p, 64)", V.AuthorKind.HUMAN, (), ())
    wording = FactWording(function, fact or f"u32({name}) ≤ 4", name, "apart")
    target = buffered(keepers={"wordings": (wording,)})
    return replace(target, facts=(*target.facts, condition))


def test_fact_about_an_object_that_a_function_does_not_receive_is_asked_about_every_pointer() -> None:
    target = unreceived()
    needs = {row.function_id: row for row in fact_needs(
        ("buffer-count",), target.contract, target.manifest, target.graph)}
    assert {row.problem for row in needs.values()} == {None}
    found = needs["buffer_add"].statement
    assert found is not None and found.assumption_ids == tuple(sorted({"apart", "buffer-count", *found.assumption_ids}))
    source, reading = found.statement.source, "\n".join(found.reading)
    assert re.search(r"def statement : Prop :=\n  ∀ \(mem' : \S+\).* \(object : \S+Ptr\), Allowed mem' .*object →", source)
    run = re.search(r"def outcome .*:=\n  (.*)", source)
    assert run is not None and "object" not in run[1]
    assert "Input object" not in reading and "object stands for every address there may be" in reading
    others = [row.statement for name, row in needs.items() if name != "buffer_add"]
    assert all(row is not None and "stands for every address" not in "\n".join(row.reading) for row in others)


def test_function_does_not_make_a_fact_true_of_an_object_that_it_does_not_receive() -> None:
    target = unreceived(function="buffer_new")
    problems = {row.function_id: row.problem for row in fact_needs(
        ("buffer-count",), target.contract, target.manifest, target.graph)}
    assert "Buffer::Buffer does not receive object" in str(problems["buffer_new"]) and problems["buffer_add"] is None


@pytest.mark.parametrize("changes, words", [
    ({"name": "p"}, "cannot be called p, because that name already has a meaning"),
    ({"name": "null", "fact": "u32(p) ≤ 4", "apart": "u32(p) ≤ 4"}, "cannot be called null"),
    ({"fact": "u32(p) ≤ 4"}, "the fact: it says nothing about object"),
    ({"apart": "u32(p) ≤ 9"}, "apart: it says nothing about object"),
], ids=["parameter", "keyword", "other-object", "apart-from-nothing"])
def test_unclear_object_that_a_function_does_not_receive_leaves_the_fact_unproved(
        changes: dict[str, str], words: str) -> None:
    target = unreceived(**changes)
    problems = {row.function_id: row.problem for row in fact_needs(
        ("buffer-count",), target.contract, target.manifest, target.graph)}
    assert words in str(problems["buffer_add"]) and problems["buffer_new"] is None
    row, proposition, state = case(target)
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()
